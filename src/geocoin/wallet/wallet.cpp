#include "geocoin/wallet/wallet.hpp"
#include "geocoin/utils/logger.hpp"
#if defined(_WIN32)
#include <direct.h>
#else
#include <unistd.h>
#endif
#include <exception>
#include <openssl/crypto.h>

namespace geocoin::wallet {

namespace {
std::string g_default_wallet_path;
}

Wallet::Wallet()
{
}

Wallet::~Wallet() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        vault_timer_stop_ = true;
        vault_cv_.notify_all();
    }
    if (vault_timer_.joinable()) vault_timer_.join();
    try {
        clear();
    } catch (const std::exception& e) {
        // Подавляем исключения в деструкторе
        GEO_LOG_ERROR("wallet", "Error in Wallet destructor: " << e.what());
    } catch (...) {
        // Подавляем все исключения в деструкторе
        GEO_LOG_ERROR("wallet", "Unknown error in Wallet destructor");
    }
}

void Wallet::clear() {
    std::lock_guard<std::recursive_mutex> scan_lock(scan_mutex_);
    std::lock_guard<std::mutex> lock(mutex_);

    for (auto& [address, info] : keys_) {
        if (!info.private_key.empty()) {
            OPENSSL_cleanse(info.private_key.data(), info.private_key.size());
        }
    }

    keys_.clear();
    clear_expanded_key_cache_locked();
    multisig_addresses_.clear();
    file_path_.clear();
    loaded_format_ = WalletFileFormat::UNKNOWN;
    loaded_encrypted_ = false;
    last_load_result_ = {};
    ++wallet_revision_;
    ++vault_generation_;
    vault_mode_ = false;
    vault_keys_dirty_ = true;
    vault_needs_primary_repair_ = false;
    vault_saved_checksum_ = {};
    vault_saved_revision_ = (std::numeric_limits<uint64_t>::max)();
    wrapped_master_key_.clear();
    encrypted_keys_.clear();
    vault_meta_mac_.clear();
    lock_keys_locked();
    primary_address_ = Address();
    transactions_.clear();
    tx_index_.clear();
    last_scanned_height_ = 0;
    last_scanned_block_hash_ = {};
    last_scan_result_ = {};
    has_password_hash_ = false;
    OPENSSL_cleanse(password_hash_.data(), password_hash_.size());
    if (!password_salt_.empty()) {
        OPENSSL_cleanse(password_salt_.data(), password_salt_.size());
    }
    password_salt_.clear();
    password_kdf_iterations_ = 0;
}

std::string Wallet::get_default_wallet_path() {
    if (!g_default_wallet_path.empty()) {
        return g_default_wallet_path;
    }
    char cwd[1024];
    if (
#if defined(_WIN32)
        _getcwd(cwd, static_cast<int>(sizeof(cwd))) != nullptr
#else
        getcwd(cwd, sizeof(cwd)) != nullptr
#endif
    ) {
        return std::string(cwd) + "/wallet.dat";
    }
    return "./wallet.dat";
}

void Wallet::set_default_wallet_path(const std::string& path) {
    g_default_wallet_path = path;
}

} // namespace geocoin::wallet
