#include "geocoin/wallet/wallet_persist_internal.hpp"
#include "geocoin/crypto/encryption.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/geo_area.hpp"
#include "geocoin/utils/bytes.hpp"
#include "geocoin/utils/secure_memory.hpp"
#include "nlohmann_json.hpp"

#include <filesystem>
#include <set>
#include <stdexcept>
#include <type_traits>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace geocoin::wallet {
namespace {
using json = nlohmann::json;

template<class T>
T integer(const json& value) {
    if (value.is_number_unsigned()) {
        const auto number = value.get<uint64_t>();
        if (number <= static_cast<uint64_t>((std::numeric_limits<T>::max)())) return static_cast<T>(number);
    } else if (value.is_number_integer()) {
        const auto number = value.get<int64_t>();
        if constexpr (std::is_signed_v<T>) {
            if (number >= (std::numeric_limits<T>::min)() && number <= (std::numeric_limits<T>::max)())
                return static_cast<T>(number);
        } else if (number >= 0 && static_cast<uint64_t>(number) <= (std::numeric_limits<T>::max)()) {
            return static_cast<T>(number);
        }
    }
    throw std::runtime_error("Invalid wallet integer field");
}

uint64_t unix_time() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

bytes decode(const json& value) {
    bytes result;
    if (!value.is_string() || !utils::hex_to_bytes_checked(value.get_ref<const std::string&>(), result))
        throw std::runtime_error("Invalid wallet hexadecimal field");
    return result;
}

Hash256 hash(const json& value) {
    Hash256 result{};
    if (!value.is_string() || !utils::hex_to_hash256_checked(value.get_ref<const std::string&>(), result))
        throw std::runtime_error("Invalid wallet hash");
    return result;
}

bool compute_vault_meta_mac(
    const byte* master_data,
    size_t master_len,
    const Address& primary,
    const std::map<Address, KeyInfo>& keys,
    const bytes& wrapped_master,
    const bytes& encrypted_keys,
    bytes& out_mac
) {
    if (!master_data || master_len != 32) {
        return false;
    }
    static constexpr char kDomain[] = "geocoin-vault-meta-mac-v1";
    bytes key_material;
    SensitiveBytesGuard key_material_guard{key_material};
    key_material.reserve(sizeof(kDomain) - 1 + master_len);
    key_material.insert(key_material.end(), kDomain, kDomain + sizeof(kDomain) - 1);
    key_material.insert(key_material.end(), master_data, master_data + master_len);
    Hash256 mac_key = crypto::sha256(key_material);
    struct HashCleanser {
        Hash256& value;
        ~HashCleanser() { OPENSSL_cleanse(value.data(), value.size()); }
    } mac_key_guard{mac_key};

    bytes msg;
    const auto append_blob = [&](const byte* data, size_t len) {
        append_u32_le(msg, static_cast<uint32_t>(len));
        msg.insert(msg.end(), data, data + len);
    };
    const auto append_str = [&](const std::string& s) {
        append_u32_le(msg, static_cast<uint32_t>(s.size()));
        msg.insert(msg.end(), s.begin(), s.end());
    };
    append_str(primary.str());
    append_u32_le(msg, static_cast<uint32_t>(keys.size()));
    for (const auto& [address, info] : keys) {
        (void)info;
        append_str(address.str());
    }
    append_blob(wrapped_master.data(), wrapped_master.size());
    append_blob(encrypted_keys.data(), encrypted_keys.size());

    out_mac.assign(32, 0);
    unsigned int mac_len = 0;
    if (!HMAC(EVP_sha256(),
              mac_key.data(),
              static_cast<int>(mac_key.size()),
              msg.data(),
              msg.size(),
              out_mac.data(),
              &mac_len) ||
        mac_len != 32) {
        out_mac.clear();
        return false;
    }
    return true;
}

// The outer document contains public wallet metadata and ciphertext only.
// The checksum detects corruption; critical metadata and private keys are authenticated under master key.
bool commit_document(const std::string& filename, const bytes& body, bool backup, bool replace) {
    std::error_code ec;
    const auto dest_status = std::filesystem::symlink_status(wallet_path(filename), ec);
    const bool dest_present = !ec && dest_status.type() != std::filesystem::file_type::not_found;
    if (ec && dest_status.type() != std::filesystem::file_type::not_found) {
        return false;
    }
    if (dest_present && dest_status.type() == std::filesystem::file_type::symlink) {
        return false;
    }
    if (!replace && dest_present) {
        return false;
    }

    std::string temporary;
    const auto fd = open_secure_temp_file(filename, temporary);
    if (fd < 0) return false;
    const bool written = write_all_to_fd(fd, body.data(), body.size());
    const bool synced = written ? sync_and_close_fd(fd) : (close_fd_without_sync(fd), false);
    if (!synced) { std::filesystem::remove(wallet_path(temporary), ec); return false; }

    if (!replace) {
        // Atomic non-overwriting publish (POSIX link()+unlink(), Windows MoveFileExW without REPLACE_EXISTING).
        if (!publish_wallet_file_exclusive(temporary, filename)) {
            std::filesystem::remove(wallet_path(temporary), ec);
            return false;
        }
        return true;
    }

    if (dest_present) {
        if (!is_regular_private_file(filename)) { std::filesystem::remove(wallet_path(temporary), ec); return false; }
        if (backup) {
            const std::string previous = filename + ".bak";
            std::filesystem::remove(wallet_path(previous), ec);
            if (ec || !rename_file_durably(filename, previous, false, ec)) {
                std::filesystem::remove(wallet_path(temporary), ec); return false;
            }
        }
    }
    if (!rename_file_durably(temporary, filename, true, ec)) {
        if (backup && !std::filesystem::exists(wallet_path(filename))) {
            std::error_code restore;
            (void)rename_file_durably(filename + ".bak", filename, false, restore);
        }
        std::filesystem::remove(wallet_path(temporary), ec);
        return false;
    }
    return true;
}
} // namespace

bool Wallet::vault_locked_locked() const {
    return vault_mode_ && (vault_master_key_.empty() ||
        std::chrono::steady_clock::now() >= unlock_deadline_);
}

bool Wallet::is_vault() const { std::lock_guard<std::mutex> guard(mutex_); return vault_mode_; }
bool Wallet::is_locked() const { std::lock_guard<std::mutex> guard(mutex_); return vault_locked_locked(); }
uint64_t Wallet::unlocked_until() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return vault_locked_locked() ? 0 : unlock_until_;
}

bool Wallet::verify_vault_password_locked(const std::string& password) const {
    bytes master;
    SensitiveBytesGuard guard{master};
    return !password.empty() && crypto::decrypt_aes256(wrapped_master_key_, password, master) && master.size() == 32;
}

bool Wallet::refresh_vault_meta_mac_locked(const byte* master_data, size_t master_len) {
    if (!vault_mode_) return true;
    bytes mac;
    if (!compute_vault_meta_mac(
            master_data,
            master_len,
            primary_address_,
            keys_,
            wrapped_master_key_,
            encrypted_keys_,
            mac)) {
        return false;
    }
    vault_meta_mac_.swap(mac);
    return true;
}

bool Wallet::refresh_vault_keys_locked() {
    if (!vault_mode_) return true;
    if (!vault_keys_dirty_) {
        if (!vault_master_key_.empty() && vault_meta_mac_.empty()) {
            return refresh_vault_meta_mac_locked(vault_master_key_.data(), vault_master_key_.size());
        }
        return true;
    }
    if (vault_master_key_.empty()) return false;
    bytes material;
    SensitiveBytesGuard guard{material};
    append_u32_le(material, static_cast<uint32_t>(keys_.size()));
    for (const auto& [address, info] : keys_) {
        if (info.private_key.size() != 32) return false;
        append_u32_le(material, static_cast<uint32_t>(address.str().size()));
        material.insert(material.end(), address.str().begin(), address.str().end());
        material.insert(material.end(), info.private_key.begin(), info.private_key.end());
    }
    std::string secret(vault_master_key_.begin(), vault_master_key_.end());
    utils::ScopedContainerCleanser secret_guard(secret);
    bytes replacement;
    // One iteration is appropriate here: the secret is a random 256-bit master
    // key. The user password wrapper uses the standard 600,000-iteration KDF.
    if (!crypto::encrypt_aes256(material, secret, replacement, 1)) return false;
    bytes mac;
    if (!compute_vault_meta_mac(
            vault_master_key_.data(),
            vault_master_key_.size(),
            primary_address_,
            keys_,
            wrapped_master_key_,
            replacement,
            mac)) {
        return false;
    }
    encrypted_keys_.swap(replacement);
    vault_meta_mac_.swap(mac);
    vault_keys_dirty_ = false;
    return true;
}

void Wallet::lock_keys_locked() {
    const bool sealed = !vault_mode_ || refresh_vault_keys_locked();
    // Always cleanse plaintext key material and expire the unlock state even if
    // sealing failed, so secret keys are never left resident in RAM after lock().
    clear_expanded_key_cache_locked();
    for (auto& [address, info] : keys_) {
        (void)address;
        if (!info.private_key.empty()) OPENSSL_cleanse(info.private_key.data(), info.private_key.size());
        info.private_key.clear();
    }
    if (!vault_master_key_.empty()) OPENSSL_cleanse(vault_master_key_.data(), vault_master_key_.size());
    vault_master_key_.clear();
    unlock_until_ = 0;
    unlock_deadline_ = {};
    if (!sealed) {
        throw std::runtime_error("Cannot seal wallet keys");
    }
}

void Wallet::lock() {
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (vault_mode_) lock_keys_locked();
        vault_cv_.notify_all();
    }
    NotifyStatusChanged(this);
}

bool Wallet::unlock(const std::string& password, uint32_t timeout_seconds) {
    if (timeout_seconds == 0 || timeout_seconds > 86400) return false;
    std::unique_lock<std::mutex> guard(mutex_);
    if (!vault_mode_) return false;
    bytes master, material;
    SensitiveBytesGuard master_guard{master}, material_guard{material};
    if (!crypto::decrypt_aes256(wrapped_master_key_, password, master) || master.size() != 32) return false;
    if (!vault_meta_mac_.empty()) {
        bytes expected_mac;
        if (!compute_vault_meta_mac(
                master.data(),
                master.size(),
                primary_address_,
                keys_,
                wrapped_master_key_,
                encrypted_keys_,
                expected_mac) ||
            expected_mac.size() != vault_meta_mac_.size() ||
            CRYPTO_memcmp(expected_mac.data(), vault_meta_mac_.data(), expected_mac.size()) != 0) {
            return false;
        }
    }
    std::string secret(master.begin(), master.end());
    utils::ScopedContainerCleanser secret_guard(secret);
    if (!crypto::decrypt_aes256(encrypted_keys_, secret, material, 1)) return false;
    size_t offset = 0;
    auto u32 = [&]() {
        if (material.size() - offset < 4) throw std::runtime_error("Truncated key vault");
        uint32_t value = 0;
        for (unsigned i = 0; i < 4; ++i) value |= uint32_t(material[offset++]) << (8 * i);
        return value;
    };
    std::map<Address, secure_bytes> restored;
    try {
        const auto count = u32();
        if (count != keys_.size()) return false;
        for (uint32_t i = 0; i < count; ++i) {
            const auto length = u32();
            if (length > material.size() - offset || material.size() - offset - length < 32) return false;
            Address address(std::string(material.begin() + offset, material.begin() + offset + length));
            offset += length;
            bytes key(material.begin() + offset, material.begin() + offset + 32);
            SensitiveBytesGuard key_guard{key};
            offset += 32;
            // AES-GCM authenticates the address/key bindings sealed at insertion.
            // Avoid regenerating every Falcon public key on each unlock.
            if (!keys_.contains(address) ||
                !restored.emplace(address, secure_bytes(key.begin(), key.end())).second) return false;
        }
        if (offset != material.size()) return false;
    } catch (...) { return false; }
    for (auto& [address, key] : restored) keys_.at(address).private_key = std::move(key);
    vault_keys_dirty_ = false;
    vault_master_key_.assign(master.begin(), master.end());
    if (vault_meta_mac_.empty()) {
        (void)refresh_vault_meta_mac_locked(vault_master_key_.data(), vault_master_key_.size());
    }
    unlock_deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    unlock_until_ = unix_time() + timeout_seconds;
    if (!vault_timer_.joinable()) {
        try {
            vault_timer_ = std::thread([this] {
                std::unique_lock<std::mutex> timer_guard(mutex_);
                while (!vault_timer_stop_) {
                    if (vault_master_key_.empty()) { vault_cv_.wait(timer_guard); continue; }
                    const auto deadline = unlock_deadline_;
                    if (vault_cv_.wait_until(timer_guard, deadline) == std::cv_status::timeout &&
                        vault_locked_locked()) {
                        try { lock_keys_locked(); } catch (...) {
                            // Accessors enforce the expired deadline even if sealing fails.
                            vault_cv_.wait_for(timer_guard, std::chrono::seconds(1));
                        }
                    }
                }
            });
        } catch (...) { lock_keys_locked(); throw; }
    }
    vault_cv_.notify_all();
    guard.unlock();
    NotifyStatusChanged(this);
    return true;
}

bool Wallet::enable_vault(const std::string& password) {
    std::lock_guard<std::mutex> guard(mutex_);
    if (!file_path_.empty() && (loaded_format_ == WalletFileFormat::LEGACY_V11 ||
        loaded_format_ == WalletFileFormat::LEGACY_V12)) return false;
    if (vault_mode_ || password.empty() || keys_.empty() ||
        (has_password_hash_ && !verify_password_material(password, has_password_hash_, password_hash_, password_salt_, password_kdf_iterations_)))
        return false;
    bytes master(32);
    SensitiveBytesGuard master_guard{master};
    if (RAND_bytes(master.data(), master.size()) != 1 || !crypto::encrypt_aes256(master, password, wrapped_master_key_)) return false;
    vault_master_key_.assign(master.begin(), master.end());
    vault_mode_ = true;
    vault_keys_dirty_ = true;
    ++wallet_revision_;
    unlock_deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    if (!refresh_vault_keys_locked() || !save_vault_locked(file_path_.empty() ? get_default_wallet_path() : file_path_, false)) {
        if (last_save_status_ == SaveStatus::FAILED) {
            vault_mode_ = false; wrapped_master_key_.clear(); encrypted_keys_.clear(); vault_master_key_.clear();
        } else { has_password_hash_ = true; lock_keys_locked(); }
        return false;
    }
    has_password_hash_ = true;
    OPENSSL_cleanse(password_hash_.data(), password_hash_.size());
    utils::cleanse_container(password_salt_); password_kdf_iterations_ = 0;
    lock_keys_locked();
    std::error_code backup_error;
    std::filesystem::remove(wallet_path((file_path_.empty() ? get_default_wallet_path() : file_path_) + ".bak"), backup_error);
    if (backup_error || !sync_parent_directory(file_path_)) { last_save_status_ = SaveStatus::COMMITTED_NOT_DURABLE; return false; }
    return true;
}

bool Wallet::save_vault_locked(const std::string& filename, bool preserve_backup) const {
    auto* self = const_cast<Wallet*>(this);
    last_save_status_ = SaveStatus::FAILED;
    const bool live = file_path_.empty() || absolute_wallet_path(filename) == file_path_;
    if (live && vault_saved_revision_ == wallet_revision_ && is_regular_private_file(filename)) {
        last_save_status_ = SaveStatus::DURABLE; return true;
    }
    if (!self->refresh_vault_keys_locked()) return false;
    if (!vault_master_key_.empty()) {
        if (!self->refresh_vault_meta_mac_locked(vault_master_key_.data(), vault_master_key_.size())) {
            return false;
        }
    }
    json document{{"format", 1}, {"primary", primary_address_.str()},
        {"wrapped_master", utils::bytes_to_hex(wrapped_master_key_)}, {"key_vault", utils::bytes_to_hex(encrypted_keys_)},
        {"scanned_height", last_scanned_height_}, {"scanned_hash", utils::hash256_to_hex(last_scanned_block_hash_)},
        {"keys", json::array()}, {"transactions", json::array()}, {"multisig", json::array()}};
    if (!vault_meta_mac_.empty()) {
        document["meta_mac"] = utils::bytes_to_hex(vault_meta_mac_);
    }
    for (const auto& [address, info] : keys_) document["keys"].push_back({{"address", address.str()},
        {"label", info.label}, {"created", info.created_at}, {"used", info.used}});
    for (const auto& tx : transactions_) {
        json removed = json::array();
        json conflicts = json::array();
        for (const auto& [other, location] : tx.conflicts) conflicts.push_back({{"txid", utils::hash256_to_hex(other)},
            {"hash", utils::hash256_to_hex(location.hash)}, {"height", location.height}, {"index", location.index}, {"time", location.time}});
        for (const auto& location : tx.removed_blocks) removed.push_back({{"hash", utils::hash256_to_hex(location.hash)},
            {"height", location.height}, {"index", location.index}, {"time", location.time}});
        document["transactions"].push_back({{"hex", utils::bytes_to_hex(tx.tx.serialize())}, {"height", tx.block_height},
            {"time", tx.timestamp}, {"amount", tx.amount}, {"fee", tx.fee}, {"memo", tx.memo},
            {"blockhash", utils::hash256_to_hex(tx.block_hash)}, {"blockindex", tx.block_index},
            {"blocktime", tx.block_time}, {"removed", std::move(removed)}, {"change", tx.change_outputs}, {"broadcast", tx.broadcast},
            {"conflicts", std::move(conflicts)}, {"received", tx.received_at}});
    }
    for (const auto& [address, config] : multisig_addresses_) {
        json participants = json::array();
        for (const auto& participant : config.addresses) participants.push_back(participant.str());
        if (participants.empty()) for (const auto& participant : config.participants) participants.push_back(participant.address.str());
        document["multisig"].push_back({{"address", address}, {"m", config.m}, {"n", config.n}, {"participants", participants}});
    }
    const auto serialized = document.dump();
    if (serialized.size() > kMaxWalletPayloadSize) return false;
    bytes file{'G', 'E', 'O', 'V'};
    append_u32_le(file, static_cast<uint32_t>(serialized.size()));
    file.insert(file.end(), serialized.begin(), serialized.end());
    const auto checksum = crypto::sha256(file);
    file.insert(file.end(), checksum.begin(), checksum.end());
    if (live && checksum == vault_saved_checksum_ && is_regular_private_file(filename)) {
        vault_saved_revision_ = wallet_revision_;
        last_save_status_ = SaveStatus::DURABLE; return true;
    }
    if (!commit_document(filename, file, preserve_backup, live)) return false;
    const bool durable = sync_parent_directory(filename);
    if (file_path_.empty()) file_path_ = absolute_wallet_path(filename);
    last_save_status_ = durable ? SaveStatus::DURABLE : SaveStatus::COMMITTED_NOT_DURABLE;
    if (durable && live) { vault_saved_checksum_ = checksum; vault_saved_revision_ = wallet_revision_; }
    return durable;
}

bool Wallet::load_vault_locked(const std::string& filename, const std::string& password,
    WalletLoadResult& result) {
    result.format = WalletFileFormat::VAULT_GEOV;
    result.encrypted = true;
    result.error = WalletLoadError::CORRUPT_DATA;
    try {
        uint64_t size = 0;
        ScopedReadFd fd(open_secure_input_file(filename, size));
        if (fd.get() < 0) { result.error = WalletLoadError::IO_ERROR; return false; }
        if (size > kMaxWalletPayloadSize + 40) { result.error = WalletLoadError::RESOURCE_LIMIT; return false; }
        if (size < 40) return false;
        bytes file(size);
        if (!read_all_from_fd(fd.get(), file.data(), file.size())) return false;
        if (!std::equal(file.begin(), file.begin() + 4, std::array<byte, 4>{'G', 'E', 'O', 'V'}.begin())) return false;
        uint32_t length = 0;
        for (unsigned i = 0; i < 4; ++i) length |= uint32_t(file[4 + i]) << (8 * i);
        if (uint64_t(length) + 40 != size) return false;
        bytes body(file.begin(), file.end() - 32);
        const auto checksum = crypto::sha256(body);
        if (CRYPTO_memcmp(checksum.data(), file.data() + size - 32, 32) != 0) return false;
        const auto document = json::parse(file.begin() + 8, file.end() - 32,
            [](int depth, json::parse_event_t, json&) {
                if (depth > 64) throw std::runtime_error("Wallet metadata nesting limit");
                return true;
            });
        result.version = integer<uint32_t>(document.at("format"));
        if (result.version != 1) { result.error = WalletLoadError::UNSUPPORTED_VERSION; return false; }
        if (!document.at("keys").is_array() || !document.at("transactions").is_array() ||
            !document.at("multisig").is_array()) return false;
        WalletLoadScratch loaded;
        for (const auto& key : document.at("keys")) {
            KeyInfo info;
            info.address = Address(key.at("address").get<std::string>());
            if (!crypto::verify_address(info.address)) return false;
            info.label = key.at("label").get<std::string>();
            info.created_at = integer<uint64_t>(key.at("created")); info.used = key.at("used").get<bool>();
            if (!loaded.keys.emplace(info.address, std::move(info)).second) return false;
        }
        loaded.primary_address = Address(document.at("primary").get<std::string>());
        if (!loaded.keys.contains(loaded.primary_address)) return false;
        for (const auto& entry : document.at("transactions")) {
            WalletTransaction tx;
            tx.tx = core::Transaction::deserialize_canonical(decode(entry.at("hex")));
            tx.tx_hash = tx.tx.get_hash(); tx.is_coinbase = tx.tx.is_coinbase();
            tx.block_height = integer<Height>(entry.at("height")); tx.timestamp = integer<uint64_t>(entry.at("time"));
            tx.amount = integer<Amount>(entry.at("amount")); tx.fee = integer<uint64_t>(entry.at("fee"));
            tx.memo = entry.at("memo").get<std::string>(); tx.block_hash = hash(entry.at("blockhash"));
            tx.block_index = integer<uint32_t>(entry.at("blockindex")); tx.block_time = integer<Timestamp>(entry.at("blocktime"));
            if (!entry.at("change").is_array() || !entry.at("conflicts").is_array() || !entry.at("removed").is_array()) return false;
            for (const auto& index : entry.at("change")) tx.change_outputs.push_back(integer<uint32_t>(index));
            if (std::set<uint32_t>(tx.change_outputs.begin(), tx.change_outputs.end()).size() != tx.change_outputs.size()) return false;
            tx.broadcast = entry.at("broadcast").get<bool>();
            tx.received_at = integer<uint64_t>(entry.at("received"));
            for (const auto& conflict : entry.at("conflicts")) tx.note_conflict(hash(conflict.at("txid")),
                {hash(conflict.at("hash")), integer<Height>(conflict.at("height")), integer<uint32_t>(conflict.at("index")), integer<Timestamp>(conflict.at("time"))});
            for (auto index : tx.change_outputs) if (index >= tx.tx.outputs.size()) return false;
            for (const auto& location : entry.at("removed")) tx.removed_blocks.push_back({hash(location.at("hash")),
                integer<Height>(location.at("height")), integer<uint32_t>(location.at("index")), integer<Timestamp>(location.at("time"))});
            if (!loaded.tx_index.emplace(tx.tx_hash, loaded.transactions.size()).second) return false;
            loaded.transactions.push_back(std::move(tx));
        }
        for (const auto& entry : document.at("multisig")) {
            MultisigConfig config;
            config.address = Address(entry.at("address").get<std::string>());
            config.m = integer<uint8_t>(entry.at("m")); config.n = integer<uint8_t>(entry.at("n"));
            if (!entry.at("participants").is_array()) return false;
            for (const auto& participant : entry.at("participants")) {
                Address address(participant.get<std::string>());
                config.addresses.push_back(address); config.participants.emplace_back(address);
            }
            if (!validate_multisig_config(config.address, config) ||
                !loaded.multisig_addresses.emplace(config.address.str(), config).second) return false;
        }
        auto wrapped = decode(document.at("wrapped_master"));
        auto encrypted = decode(document.at("key_vault"));
        if (wrapped.size() != 76 || encrypted.size() < 48) return false;
        bytes parsed_meta_mac;
        if (document.contains("meta_mac")) {
            parsed_meta_mac = decode(document.at("meta_mac"));
            if (parsed_meta_mac.size() != 32) return false;
        }
        if (!password.empty()) {
            bytes master, material;
            SensitiveBytesGuard guard{master}, material_guard{material};
            if (!crypto::decrypt_aes256(wrapped, password, master) || master.size() != 32) {
                result.error = WalletLoadError::AUTHENTICATION_FAILED; return false;
            }
            if (!parsed_meta_mac.empty()) {
                bytes expected_mac;
                if (!compute_vault_meta_mac(
                        master.data(),
                        master.size(),
                        loaded.primary_address,
                        loaded.keys,
                        wrapped,
                        encrypted,
                        expected_mac) ||
                    expected_mac.size() != parsed_meta_mac.size() ||
                    CRYPTO_memcmp(expected_mac.data(), parsed_meta_mac.data(), expected_mac.size()) != 0) {
                    result.error = WalletLoadError::AUTHENTICATION_FAILED;
                    return false;
                }
            }
            std::string secret(master.begin(), master.end());
            utils::ScopedContainerCleanser secret_guard(secret);
            if (!crypto::decrypt_aes256(encrypted, secret, material, 1)) {
                result.error = WalletLoadError::AUTHENTICATION_FAILED; return false;
            }
            size_t offset = 0;
            auto u32 = [&]() {
                if (material.size() - offset < 4) throw std::runtime_error("Truncated key vault");
                uint32_t value = 0;
                for (unsigned i = 0; i < 4; ++i) value |= uint32_t(material[offset++]) << (i * 8);
                return value;
            };
            if (u32() != loaded.keys.size()) return false;
            std::set<Address> seen;
            for (size_t i = 0; i < loaded.keys.size(); ++i) {
                const auto length = u32();
                if (length > material.size() - offset || material.size() - offset - length < 32) return false;
                Address address(std::string(material.begin() + offset, material.begin() + offset + length));
                offset += length;
                bytes seed(material.begin() + offset, material.begin() + offset + 32);
                SensitiveBytesGuard seed_guard{seed};
                offset += 32;
                Address derived;
                if (!loaded.keys.contains(address) || !seen.insert(address).second ||
                    !crypto::compute_address_from_private_key(seed, derived) || derived != address) return false;
            }
            if (offset != material.size()) return false;
            result.authenticated = true;
        }
        const auto scanned_height = integer<Height>(document.at("scanned_height"));
        const auto scanned_hash = hash(document.at("scanned_hash"));
        auto selected_path = absolute_wallet_path(filename);
        keys_.swap(loaded.keys); transactions_.swap(loaded.transactions); tx_index_.swap(loaded.tx_index);
        clear_expanded_key_cache_locked();
        multisig_addresses_.swap(loaded.multisig_addresses); std::swap(primary_address_, loaded.primary_address);
        wrapped_master_key_.swap(wrapped); encrypted_keys_.swap(encrypted);
        vault_meta_mac_.swap(parsed_meta_mac);
        if (!vault_master_key_.empty()) OPENSSL_cleanse(vault_master_key_.data(), vault_master_key_.size());
        vault_master_key_.clear();
        vault_mode_ = true; vault_keys_dirty_ = false; vault_saved_checksum_ = checksum;
        ++wallet_revision_; vault_saved_revision_ = wallet_revision_;
        has_password_hash_ = true; unlock_until_ = 0; unlock_deadline_ = {};
        OPENSSL_cleanse(password_hash_.data(), password_hash_.size());
        utils::cleanse_container(password_salt_); password_kdf_iterations_ = 0;
        last_scanned_height_ = scanned_height; last_scanned_block_hash_ = scanned_hash;
        last_scan_result_ = {};
        file_path_.swap(selected_path);
        loaded_format_ = WalletFileFormat::VAULT_GEOV;
        loaded_encrypted_ = true;
        result.error = WalletLoadError::NONE;
        vault_cv_.notify_all();
        return true;
    } catch (const std::bad_alloc&) { result.error = WalletLoadError::RESOURCE_LIMIT; return false; }
    catch (...) { return false; }
}

bool Wallet::backup(const std::string& destination) const {
    std::lock_guard<std::mutex> guard(mutex_);
    if (!vault_mode_ || destination.empty() || destination.find('\0') != std::string::npos) {
        return false;
    }
    const auto dest_path = wallet_path(destination);
    for (const auto& part : dest_path) {
        if (part == "..") {
            return false;
        }
    }
    std::error_code error;
    const auto status = std::filesystem::symlink_status(dest_path, error);
    const bool present = !error && status.type() != std::filesystem::file_type::not_found;
    if (present || (error && status.type() != std::filesystem::file_type::not_found) ||
        absolute_wallet_path(destination) == absolute_wallet_path(file_path_)) {
        return false;
    }
    // Serialize the current public history and sealed key vault, including when locked.
    return save_vault_locked(destination, false);
}
} // namespace geocoin::wallet
