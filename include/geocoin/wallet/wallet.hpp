#pragma once

#include "geocoin/types.hpp"
#include "geocoin/core/block.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/crypto/falcon512.hpp"
#include "geocoin/state/state.hpp"
#include "geocoin/nft/nft_types.hpp"
#include "geocoin/wallet/multisig.hpp"  // Для MultisigConfig
#include "geocoin/utils/observer.hpp"
#include <map>
#include <limits>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <optional>
#include <span>
#include <utility>
#include <vector>
#include <condition_variable>
#include <thread>
#include <unordered_map>
#include <memory>
#include <mutex>

namespace geocoin::wallet {

enum class WalletFileFormat { UNKNOWN, LEGACY_V11, LEGACY_V12, NATIVE_V13, VAULT_GEOV };
enum class WalletLoadError {
    NONE, IO_ERROR, INVALID_FORMAT, UNSUPPORTED_VERSION, PASSWORD_REQUIRED,
    AUTHENTICATION_FAILED, CORRUPT_DATA, RESOURCE_LIMIT
};

struct WalletLoadResult {
    WalletLoadError error = WalletLoadError::NONE;
    WalletFileFormat format = WalletFileFormat::UNKNOWN;
    uint32_t version = 0;
    bool migration_needed = false;
    bool encrypted = false;
    bool authenticated = false; // GEOV authenticates sealed keys, not its public metadata.
    bool recovered_from_backup = false;
    std::string source_path;
    bool ok() const noexcept { return error == WalletLoadError::NONE; }
};

struct WalletMigrationOptions {
    bool confirmed = false;
    std::string output_path; // Empty means replace the source.
    std::string backup_path; // Empty: output + ".pre-v13.bak" (source if in-place); never overwritten.
};

enum class WalletMigrationError {
    NONE, CONFIRMATION_REQUIRED, LOAD_FAILED, NOT_NEEDED, INVALID_PATH,
    DESTINATION_EXISTS, BACKUP_FAILED, WRITE_FAILED, VALIDATION_FAILED,
    SOURCE_CHANGED, COMMIT_FAILED
};

const char* wallet_load_error_name(WalletLoadError error) noexcept;
const char* wallet_migration_error_name(WalletMigrationError error) noexcept;

struct WalletMigrationResult {
    WalletMigrationError error = WalletMigrationError::NONE;
    WalletLoadResult source;
    std::string output_path;
    std::string backup_path;
    bool committed = false;
    bool durable = false;
    bool ok() const noexcept { return error == WalletMigrationError::NONE && committed; }
};

enum class WalletScanStatus { COMPLETE, READ_ERROR, HISTORY_PRUNED, CHAIN_CHANGED, NO_ADDRESSES };

struct WalletScanResult {
    WalletScanStatus status = WalletScanStatus::COMPLETE;
    Height target_height = 0;
    Height next_height = 0; // First height that still needs to be scanned.
    size_t peak_owned_outputs = 0;
    std::string error;
    bool complete() const noexcept { return status == WalletScanStatus::COMPLETE; }
};

struct Hash256Hasher {
    size_t operator()(const Hash256& h) const noexcept {
        // FNV-1a по 32 байтам
        size_t v = 1469598103934665603ull;
        for (byte b : h) {
            v ^= static_cast<size_t>(b);
            v *= 1099511628211ull;
        }
        return v;
    }
};

/**
 * @brief Информация о ключе
 */
struct KeyInfo {
    secure_bytes private_key;       // Приватный ключ (32 байта, secure allocator)
    Address address;                // Адрес кошелька (GEO...)
    std::string label;              // Метка (опционально)
    uint64_t created_at;            // Время создания (Unix timestamp)
    bool used;                      // Использован ли адрес
};

/**
 * @brief Информация о транзакции в кошельке
 *
 * Как в Bitcoin CWalletTx - кэширует дебет/кредит для производительности
 */
struct WalletBlockLocation {
    Hash256 hash{};
    Height height = 0;
    uint32_t index = 0;
    Timestamp time = 0;
};

// Public payment data only. A confirmation binds the exact ordered inputs
// and outputs, including the fee absorbed from a sub-dust remainder.
struct PaymentPreview {
    struct Input {
        Hash256 tx_hash;
        uint32_t vout;
        Address address;
        Amount value;
        bool operator==(const Input&) const = default;
    };
    std::vector<Input> inputs;
    Address recipient;
    Amount amount = 0;
    Amount requested_fee = 0;
    Amount minimum_fee = 0;
    Amount actual_fee = 0;
    Amount total_input = 0;
    Amount change = 0;
    Address change_address;

    Amount total() const { return total_input - change; }
    bool operator==(const PaymentPreview&) const = default;
};

enum class PaymentCreationResult { CREATED, CHANGED, FAILED };

struct WalletTransaction {
    core::Transaction tx;
    Hash256 tx_hash;
    Height block_height;            // 0 если в mempool
    uint64_t timestamp;
    int64_t amount;                 // Положительное = получено, отрицательное = отправлено
    uint64_t fee;
    bool is_coinbase;
    std::string memo;               // Локальная заметка кошелька, не часть транзакции/txid.
    Hash256 block_hash{};
    uint32_t block_index = 0;
    Timestamp block_time = 0;
    std::vector<WalletBlockLocation> removed_blocks;
    std::vector<uint32_t> change_outputs;
    bool broadcast = false;
    uint64_t received_at = 0;
    std::vector<std::pair<Hash256, WalletBlockLocation>> conflicts;

    void note_conflict(const Hash256& txid, const WalletBlockLocation& location) {
        if (std::none_of(conflicts.begin(), conflicts.end(), [&](const auto& value) {
            return value.first == txid && value.second.hash == location.hash;
        })) conflicts.emplace_back(txid, location);
    }

    void disconnect() {
        if (block_hash != Hash256{}) {
            const auto duplicate = std::find_if(removed_blocks.begin(), removed_blocks.end(),
                [&](const auto& location) { return location.hash == block_hash; });
            if (duplicate == removed_blocks.end())
                removed_blocks.push_back({block_hash, block_height, block_index, block_time});
        }
        block_height = 0;
        block_hash = {};
        block_index = 0;
        block_time = 0;
        mark_dirty();
    }

    // Кэш (как в Bitcoin CWalletTx) - только в памяти, не сохраняется на диск
    mutable bool debit_cached;
    mutable bool credit_cached;
    mutable int64_t debit_cache;
    mutable int64_t credit_cache;

    WalletTransaction()
        : block_height(0)
        , timestamp(0)
        , amount(0)
        , fee(0)
        , is_coinbase(false)
        , debit_cached(false)
        , credit_cached(false)
        , debit_cache(0)
        , credit_cache(0)
    {}

    // Пометить как измененный - сброс кэша (как в Bitcoin)
    void mark_dirty() {
        debit_cached = false;
        credit_cached = false;
        debit_cache = 0;
        credit_cache = 0;
    }
};

struct WalletHistorySnapshot {
    std::vector<WalletTransaction> transactions;
    std::vector<Address> addresses;
    std::vector<Address> spendable_addresses;
    Height scanned_height = 0;
    Hash256 scanned_hash{};
};

/**
 * @brief Простой кошелек GeoCoin (без HD деривации)
 *
 * Управляет приватными ключами и создает транзакции.
 * Каждый ключ независим (не детерминированный).
 * Подходит для Proof-of-Equity где один адрес = один акционер.
 */
class Wallet {
public:
    Wallet();
    ~Wallet();

    /**
     * @brief Инициализировать новый кошелек с приватным ключом
     *
     * @param private_key Приватный ключ (32 байта)
     * @return true при успехе
     */
    bool initialize(const bytes& private_key);

    /**
     * @brief Создать новый случайный ключ
     *
     * @param label Метка для адреса
     * @return Адрес
     */
    Address create_new_key(const std::string& label = "");

    /**
     * @brief Импортировать приватный ключ
     *
     * @param private_key Приватный ключ (32 байта)
     * @param label Метка
     * @return true при успехе
     */
    bool import_private_key(const bytes& private_key, const std::string& label = "");

    /**
     * @brief Получить все адреса кошелька
     *
     * @return Список всех адресов
     */
    std::vector<Address> get_all_addresses() const;

    /**
     * @brief Получить адреса, которыми кошелек может распоряжаться (есть приватные ключи)
     */
    std::vector<Address> get_spendable_addresses() const;

    /**
     * @brief Получить watch-only адреса (например, мультисиг GEOM...), без приватных ключей
     */
    std::vector<Address> get_watch_only_addresses() const;

    /**
     * @brief Получить информацию о ключе
     *
     * @param address Адрес
     * @param info [out] Информация о ключе
     * @return true если найден
     */
    bool get_key_info(const Address& address, KeyInfo& info) const;

    /**
     * @brief Получить приватный ключ
     *
     * @param address Адрес
     * @param private_key [out] Приватный ключ
     * @return true если найден
     */
    bool get_private_key(const Address& address, bytes& private_key) const;

    /**
     * @brief Проверить, есть ли ключ
     *
     * @param address Адрес
     * @return true если есть
     */
    bool has_key(const Address& address) const;

    /**
     * @brief Удалить ключ из кошелька (очищает приватный ключ в памяти)
     *
     * @param address Адрес
     * @return true если ключ был найден и удален
     */
    bool remove_key(const Address& address);

    /**
     * @brief Получить баланс адреса
     *
     * @param address Адрес
     * @param chain_state ChainState для проверки UTXO
     * @return Баланс в angles
     */
    Amount get_balance(const Address& address, std::shared_ptr<state::ChainState> chain_state) const;

    /**
     * @brief Получить общий баланс всех адресов
     *
     * @param chain_state ChainState для проверки UTXO
     * @return Баланс в angles
     */
    Amount get_total_balance(std::shared_ptr<state::ChainState> chain_state) const;

    /**
     * @brief Оценить требуемую комиссию для суммы
     *
     * minimum_fee задает нижнюю границу (не ниже MIN_TX_FEE). Подбор входов
     * выполняется с учетом этой границы: большая комиссия может потребовать
     * больше входов и, значит, большего размера транзакции.
     */
    Amount estimate_required_fee(
        Amount amount,
        std::shared_ptr<state::ChainState> chain_state,
        std::span<const core::Transaction> pending = {},
        Amount minimum_fee = 0
    ) const;

    std::optional<PaymentPreview> preview_payment(
        const Address& recipient, Amount amount, Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        std::span<const core::Transaction> pending = {},
        uint64_t rate_per_kb = 0, const Address& change_address = {}
    ) const;

    PaymentCreationResult create_confirmed_payment(
        const PaymentPreview& confirmed, uint64_t rate_per_kb,
        std::shared_ptr<state::ChainState> chain_state, core::Transaction& tx,
        std::span<const core::Transaction> pending = {}
    );

    /**
     * @brief Создать и подписать транзакцию
     *
     * @param to_address Адрес получателя
     * @param amount Сумма в angles
     * @param fee Комиссия в angles
     * @param chain_state ChainState для выбора UTXO
     * @param tx [out] Созданная транзакция
     * @return true при успехе
     */
    bool create_transaction(
        const Address& to_address,
        Amount amount,
        Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        core::Transaction& tx,
        std::span<const core::Transaction> pending = {}
    );

    /**
     * @brief Создать транзакцию с указанием адреса для сдачи
     *
     * Позволяет отправить сдачу на другой адрес кошелька.
     * Полезно для "внутреннего перевода" между адресами одного кошелька.
     *
     * @param to_address Адрес получателя
     * @param amount Сумма в angles
     * @param fee Комиссия в angles
     * @param change_address Адрес для сдачи (если пустой, используется адрес источника)
     * @param chain_state ChainState для выбора UTXO
     * @param tx [out] Созданная транзакция
     * @return true при успехе
     */
    bool create_transaction_with_change(
        const Address& to_address,
        Amount amount,
        Amount fee,
        const Address& change_address,
        std::shared_ptr<state::ChainState> chain_state,
        core::Transaction& tx,
        std::span<const core::Transaction> pending = {}
    );

    /**
     * @brief Sign each transaction input independently with the wallet key for input_addresses[i].
     */
    bool sign_transaction_with_inputs(
        core::Transaction& tx,
        const std::vector<Address>& input_addresses
    );

    /**
     * @brief Build and sign a multi-output STANDARD payout transaction across all wallet addresses.
     */
    bool create_multi_output_transaction(
        const std::vector<std::pair<Address, Amount>>& recipients,
        Amount fee_rate,
        const state::ChainState& chain_state,
        core::Transaction& tx,
        const std::vector<core::Transaction>& pending = {},
        const std::optional<Address>& change_address = std::nullopt
    );

    /**
     * @brief Переместить все монеты с одного адреса на другой (внутри кошелька)
     *
     * Полезно для:
     * - Ротации ключей (перевод на новый адрес)
     * - Консолидации UTXO
     * - Миграции после компрометации ключа
     *
     * @param from_address Адрес источника (должен быть в кошельке)
     * @param to_address Адрес назначения (может быть любой)
     * @param fee Комиссия в angles
     * @param chain_state ChainState для выбора UTXO
     * @param tx [out] Созданная транзакция
     * @return true при успехе
     */
    bool move_funds(
        const Address& from_address,
        const Address& to_address,
        Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        core::Transaction& tx,
        std::span<const core::Transaction> pending = {}
    );

    bool create_nft_create(
        const nft::NFTMetadata& metadata,
        uint32_t royalty_percent,
        Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        core::Transaction& tx,
        std::span<const core::Transaction> pending = {}
    );

    bool create_nft_transfer(
        const Hash256& nft_id,
        const Address& to,
        Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        core::Transaction& tx,
        std::span<const core::Transaction> pending = {}
    );

    bool create_nft_burn(
        const Hash256& nft_id,
        Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        core::Transaction& tx,
        std::span<const core::Transaction> pending = {}
    );

    /**
     * @brief Добавить транзакцию в историю
     *
     * @param wallet_tx Транзакция кошелька
     */
    void add_transaction(const WalletTransaction& wallet_tx);
    bool get_transaction(const Hash256& txid, WalletTransaction& result) const;
    // History and its scan cursor must be captured under the same lock.
    WalletHistorySnapshot get_history_snapshot() const;
    void mark_broadcast_transaction(const Hash256& txid);

    /**
     * @brief Получить историю транзакций
     *
     * @param address Адрес (пустой = все адреса)
     * @param limit Максимум транзакций (0 = все после offset)
     * @param offset Пропустить столько подходящих транзакций
     * @return Список транзакций
     */
    std::vector<WalletTransaction> get_transactions(
        const Address& address = "",
        size_t limit = 0,
        size_t offset = 0
    ) const;

    /**
     * @brief Получить последние транзакции истории
     *
     * Страница отсчитывается от самой новой записи: skip пропускает столько
     * последних подходящих транзакций. Результат упорядочен от старых к новым.
     * Фильтр по адресу учитывает и выходы, и входы, тратящие выходы адреса.
     */
    std::vector<WalletTransaction> get_recent_transactions(
        const Address& address,
        size_t limit,
        size_t skip
    ) const;

    /**
     * @brief Удалить из истории неподтвержденную транзакцию
     *
     * Для транзакции, созданной кошельком, но отклоненной при отправке.
     * Подтвержденные записи (block_height != 0) не удаляются.
     * @return true, если запись была удалена
     */
    bool discard_unconfirmed_transaction(const Hash256& tx_hash);

    /**
     * @brief Сохранить кошелек в файл
     *
     * @param filename Имя файла
     * @param password Пароль для шифрования AES-256
     * @return true при успехе
     */
    bool save_to_file(
        const std::string& filename,
        const std::string& password
    ) const;

    bool save_to_file(
        const std::string& filename,
        const std::string& password,
        bool preserve_backup
    ) const;

    /** Atomically authenticate the old password and persist a new verifier/ciphertext. */
    bool change_password(
        const std::string& filename,
        const std::string& old_password,
        const std::string& new_password
    );

    /**
     * @brief Загрузить кошелек из файла
     *
     * @param filename Имя файла
     * @param password Пароль для расшифровки
     * @return true при успехе
     */
    bool load_from_file(const std::string& filename, const std::string& password);

    // Persistence filenames and result paths are UTF-8, including on Windows.
    // Parse/authenticate completely before replacing state. No implicit backup recovery.
    // Legacy loads are read-only until explicitly migrated. GEOV may open locked
    // without a password; authenticated is false for that public-metadata-only load.
    WalletLoadResult load_from_file_result(const std::string& filename,
        const std::string& password, bool allow_backup = false);
    WalletLoadResult last_load_result() const;

    // Caller must hold exclusive source/output ownership (e.g. Qt's wallet locks).
    // No password/security change. Pre-commit failure leaves source bytes unchanged.
    // A committed result with durable=false must not be treated as an uncommitted failure.
    static WalletMigrationResult migrate_file(const std::string& filename,
        const std::string& password, const WalletMigrationOptions& options);

    /**
     * @brief Получить основной адрес кошелька
     *
     * @return Основной адрес
     */
    Address get_address() const;

    /**
     * @brief Экспортировать приватный ключ основного адреса
     *
     * @param password Пароль для проверки
     * @return Приватный ключ (32 байта)
     */
    bytes export_private_key(const std::string& password) const;

    /**
     * @brief Запомнить пароль (сохраняется только хеш)
     */
    void remember_password(const std::string& password);

    /**
     * @brief Проверить пароль без сохранения приватных данных
     */
    bool verify_password(const std::string& password) const;

    /**
     * @brief Проверить, зашифрован ли кошелек паролем
     */
    bool has_password_protection() const;
    // Exchange wallet vault v1: public history remains available while keys are locked.
    bool enable_vault(const std::string& password);
    bool is_vault() const;
    bool is_locked() const;
    bool unlock(const std::string& password, uint32_t timeout_seconds);
    void lock();
    uint64_t unlocked_until() const;
    bool backup(const std::string& destination) const;

    /**
     * Move-only RAII guard granting temporary access to vault private keys
     * without extending or shortening any explicit unlock_deadline_.
     *
     * Lifetime precondition: ScopedVaultAccess holds a non-owning pointer to
     * its originating Wallet. Callers must keep the Wallet alive for the full
     * lifetime of every active ScopedVaultAccess (or call release() before the
     * Wallet is destroyed).
     */
    class ScopedVaultAccess {
    public:
        ScopedVaultAccess() noexcept = default;
        ~ScopedVaultAccess();

        ScopedVaultAccess(ScopedVaultAccess&& other) noexcept;
        ScopedVaultAccess& operator=(ScopedVaultAccess&& other) noexcept;
        ScopedVaultAccess(const ScopedVaultAccess&) = delete;
        ScopedVaultAccess& operator=(const ScopedVaultAccess&) = delete;

        explicit operator bool() const noexcept { return valid_; }
        void release() noexcept;

    private:
        friend class Wallet;
        ScopedVaultAccess(Wallet* wallet, bool valid) noexcept
            : wallet_(wallet), valid_(valid) {}

        Wallet* wallet_ = nullptr;
        bool valid_ = false;
    };

    ScopedVaultAccess acquire_vault_access(const std::string& password);

    /**
     * @brief Очистить кэш пароля
     */
    void clear_password_cache();

    /**
     * @brief Очистить кошелек
     */
    void clear();

    /**
     * @brief Получить количество ключей
     *
     * @return Количество
     */
    size_t get_key_count() const;

    /**
     * @brief Сканировать блокчейн и добавить транзакции кошелька
     *
     * @param chain_state ChainState для сканирования
     * @param from_height Начальная высота (0 = с начала)
     */
    WalletScanResult scan_blockchain(std::shared_ptr<state::ChainState> chain_state, Height from_height = 0);

    /**
     * Reconcile confirmed wallet transactions against the active chain after
     * an observer-stream gap. Transactions at or above from_height are first
     * demoted to unconfirmed and then rediscovered from authoritative blocks.
     */
    WalletScanResult reconcile_blockchain(
        std::shared_ptr<state::ChainState> chain_state,
        Height from_height = 0
    );

    /**
     * @brief Получить последнюю отсканированную высоту (как Bitcoin's GetBestBlock)
     *
     * @return Высота последнего обработанного блока
     */
    Height get_last_scanned_height() const;

    /** Hash of the active block that anchors get_last_scanned_height(). */
    Hash256 get_last_scanned_block_hash() const;

    WalletScanResult get_last_scan_result() const;

    /**
     * @brief Обработать транзакцию из блока (callback от ноды)
     *
     * @param tx Транзакция
     * @param block_height Высота блока
     * @param timestamp Время блока
     * @param chain_state ChainState для проверки UTXO
     */
    void sync_transaction(const core::Transaction& tx, Height block_height, uint64_t timestamp,
        std::shared_ptr<state::ChainState> chain_state, const Hash256& block_hash = {}, uint32_t block_index = 0);
    WalletScanResult synchronize(std::shared_ptr<state::ChainState> chain_state,
        std::span<const core::Transaction> pending = {});
    void abort_scan() { scan_abort_requested_.store(true); }
    void stop_scans() { scan_shutdown_requested_.store(true); abort_scan(); }
    bool is_scanning() const { return scan_jobs_.load() != 0; }

    /** Mark wallet transactions from a disconnected active block unconfirmed. */
    void sync_disconnected_block(
        const core::Block& block,
        Height disconnected_height,
        Height new_tip_height,
        const Hash256& new_tip_hash = {}
    );

    /**
     * @brief Получить путь к файлу кошелька по умолчанию
     *
     * @return Путь к файлу
     */
    static std::string get_default_wallet_path();
    std::string get_file_path() const;
    bool save(const std::string& password) const;
    enum class SaveStatus { FAILED, COMMITTED_NOT_DURABLE, DURABLE };
    SaveStatus last_save_status() const;

    /**
     * @brief Установить путь к файлу кошелька по умолчанию
     */
    static void set_default_wallet_path(const std::string& path);

    /**
     * @brief Добавить мультиподпись адрес для отслеживания
     *
     * @param config Конфигурация мультиподписи
     * @return true при успехе
     */
    bool add_multisig_address(const wallet::MultisigConfig& config);

    /**
     * @brief Получить все мультиподпись адреса
     *
     * @return Список конфигураций
     */
    std::vector<wallet::MultisigConfig> get_multisig_addresses() const;

    /**
     * @brief Удалить мультиподпись адрес
     *
     * @param address Мультиподпись адрес
     * @return true при успехе
     */
    bool remove_multisig_address(const std::string& address);

    /**
     * @brief Восстановить предыдущее состояние записи мультиподписи (для отката при ошибке сохранения)
     *
     * @param address Мультиподпись адрес
     * @param previous Предыдущая конфигурация или std::nullopt для удаления
     */
    void restore_multisig_address(
        const std::string& address,
        const std::optional<MultisigConfig>& previous
    );

    /**
     * @brief Вычислить debit для транзакции (сколько потратили) - как Bitcoin GetDebit
     *
     * @param wtx Транзакция кошелька
     * @param chain_state ChainState для поиска предыдущих транзакций
     * @return Сумма потраченных средств
     */
    int64_t get_debit(WalletTransaction& wtx, std::shared_ptr<state::ChainState> chain_state) const;

    /**
     * @brief Вычислить credit для транзакции (сколько получили) - как Bitcoin GetCredit
     *
     * @param wtx Транзакция кошелька
     * @return Сумма полученных средств
     */
    int64_t get_credit(const WalletTransaction& wtx) const;

    /** Сигналы для уведомления интерфейса (как в Биткоине) */

    /** Транзакция изменилась (добавлена/обновлена) - вызывается при удержании мьютекса */
    ObserverList<Wallet*, const Hash256&> NotifyTransactionChanged;

    /** Статус изменен (зашифрован/заблокирован) */
    ObserverList<Wallet*> NotifyStatusChanged;

    ObserverList<Wallet*, const WalletScanResult&> NotifyScanFinished;
    // Emitted after a batch is committed, outside mutex_, for progress observers.
    ObserverList<Wallet*, Height> NotifyScanProgress;

private:
    bool vault_mode_ = false;
    bool vault_keys_dirty_ = true;
    mutable bool vault_needs_primary_repair_ = false;
    mutable Hash256 vault_saved_checksum_{};
    uint64_t wallet_revision_ = 0;
    uint64_t vault_generation_{0};
    mutable uint64_t vault_saved_revision_ = (std::numeric_limits<uint64_t>::max)();
    bytes wrapped_master_key_;
    bytes encrypted_keys_;
    bytes vault_meta_mac_;
    secure_bytes vault_master_key_;
    size_t temp_unlock_refs_ = 0;
    std::chrono::steady_clock::time_point unlock_deadline_{};
    uint64_t unlock_until_ = 0;
    std::condition_variable vault_cv_;
    std::thread vault_timer_;
    bool vault_timer_stop_ = false;
    bool explicit_unlock_active_locked() const;
    bool check_auto_lock_locked();
    void release_vault_access() noexcept;
    void lock_keys_locked();
    bool vault_locked_locked() const;
    bool verify_vault_password_locked(const std::string& password) const;
    bool decrypt_vault_keys_into_memory_locked(const secure_bytes& master);
    bool refresh_vault_keys_locked();
    bool refresh_vault_meta_mac_locked(const byte* master_data, size_t master_len);
    bool serialize_vault_document_locked(
        const bytes& wrapped_master,
        const bytes& encrypted_keys,
        const bytes& meta_mac,
        bytes& out_file,
        Hash256& out_checksum
    ) const;
    bool change_vault_password_locked(
        const std::string& filename,
        const std::string& old_password,
        const std::string& new_password
    );
    bool save_vault_locked(const std::string& filename, bool preserve_backup) const;
    bool load_vault_locked(const std::string& filename, const std::string& password,
        WalletLoadResult& result);
    mutable std::mutex mutex_;
    mutable std::string file_path_;
    mutable SaveStatus last_save_status_{SaveStatus::FAILED};
    WalletLoadResult last_load_result_;
    WalletFileFormat loaded_format_ = WalletFileFormat::UNKNOWN;
    bool loaded_encrypted_ = false;
    // Serialize history scans and chain events without holding mutex_ during disk reads.
    std::recursive_mutex scan_mutex_;
    WalletScanResult last_scan_result_;
    std::atomic<bool> scan_abort_requested_{false};
    std::atomic<bool> scan_shutdown_requested_{false};
    std::atomic<uint32_t> scan_jobs_{0};

    // Ключи: address -> KeyInfo
    std::map<Address, KeyInfo> keys_;
    // Кэш расширенных Falcon-512 ключей только в оперативной памяти (никогда не пишется на диск).
    // Иммутабельные объекты затираются деструктором ~ExpandedKeyPair() при освобождении всех ссылок.
    mutable std::map<Address, std::shared_ptr<const crypto::falcon512::ExpandedKeyPair>> expanded_key_cache_;
    std::shared_ptr<const crypto::falcon512::ExpandedKeyPair> get_expanded_keypair_locked(
        const Address& address
    ) const;
    std::shared_ptr<const crypto::falcon512::ExpandedKeyPair> get_expanded_keypair(
        const Address& address
    ) const;
    void clear_expanded_key_cache_locked() const noexcept;
    // Адрес createwallet / initialize; не меняется при import/getnewaddress.
    Address primary_address_;

    // История транзакций
    std::vector<WalletTransaction> transactions_;
    // Индекс: tx_hash -> индекс в transactions_
    std::unordered_map<Hash256, size_t, Hash256Hasher> tx_index_;

    // Мультиподпись адреса для отслеживания: address -> config
    std::map<std::string, wallet::MultisigConfig> multisig_addresses_;

    // Последняя отсканированная высота блокчейна
    Height last_scanned_height_ = 0;
    Hash256 last_scanned_block_hash_{};

    // Верификатор пароля (PBKDF2): хранится отдельно от шифрования файла.
    // password_hash_ содержит 32-байтный PBKDF2-derived verifier.
    bool has_password_hash_ = false;
    Hash256 password_hash_ = {};
    bytes password_salt_;
    uint32_t password_kdf_iterations_ = 0;

    bool sign_payment(const PaymentPreview& payment,
                      std::shared_ptr<state::ChainState> chain_state,
                      core::Transaction& tx);

    /**
     * @brief Выбрать UTXO для транзакции
     */
    std::vector<state::UTXO> select_utxos(
        Amount amount,
        Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        std::span<const core::Transaction> pending = {}
    ) const;

    std::vector<state::UTXO> select_utxos_for_address(
        const Address& address,
        Amount amount,
        Amount fee,
        std::shared_ptr<state::ChainState> chain_state,
        bytes* private_key = nullptr,
        std::span<const core::Transaction> pending = {}
    ) const;

    /**
     * @brief Подписать транзакцию
     */
    bool sign_transaction(
        core::Transaction& tx,
        const std::map<Address, secure_bytes>& keys
    );

    /**
     * @brief Отметить адрес как использованный
     */
    void mark_address_used(const Address& address);

    void rebuild_tx_index_locked();
    int64_t get_debit_locked(WalletTransaction& wtx, std::shared_ptr<state::ChainState> chain_state) const;
    int64_t get_credit_locked(const WalletTransaction& wtx) const;

    bool save_to_file_locked(
        const std::string& filename,
        const std::string& password,
        bool preserve_backup,
        bool replace_password_verifier,
        bool preserve_password_verifier = false
    ) const;
};

} // namespace geocoin::wallet
