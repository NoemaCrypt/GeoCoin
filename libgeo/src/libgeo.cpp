#include "libgeo/libgeo.h"
#include "libgeo_error.hpp"

#include "geocoin/consensus/consensus.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/geo_area.hpp"
#include "geocoin/crypto/signatures.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/utils/secure_memory.hpp"
#include "geocoin/wallet/multisig.hpp"

#include <cstdio>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <string.h>
#include <vector>

struct geo_tx_t {
    geocoin::core::Transaction tx;
};

namespace {
thread_local char g_last_error[libgeo_internal::kLastErrorBufSize] = {0};

void clear_error() noexcept {
    libgeo_internal::clear_error_buf(g_last_error);
}

geo_status_t set_error(geo_status_t code, const char* msg) noexcept {
    return libgeo_internal::set_error_buf(g_last_error, code, msg);
}

static_assert(sizeof(g_last_error) == 512);
static_assert(noexcept(clear_error()));
static_assert(noexcept(set_error(GEO_ERR_INTERNAL, "")));

bool bounded_cstr_copy(const char* s, size_t max_len, std::string& out) {
    if (s == nullptr) {
        return false;
    }
    const size_t len = ::strnlen(s, max_len + 1);
    if (len > max_len) {
        return false;
    }
    out.assign(s, len);
    return true;
}

bool input_index_fits_size_t(uint64_t input_index) noexcept {
    if constexpr ((std::numeric_limits<uint64_t>::max)() > (std::numeric_limits<size_t>::max)()) {
        return input_index <= static_cast<uint64_t>((std::numeric_limits<size_t>::max)());
    }
    (void)input_index;
    return true;
}

geo_status_t write_address(const geocoin::Address& address, char* out, size_t out_len) {
    if (out == nullptr || out_len == 0) {
        return set_error(GEO_ERR_INVALID_ARG, "address_out is null or empty");
    }

    const std::string& s = address.str();
    if (s.size() + 1 > out_len) {
        return set_error(GEO_ERR_BUFFER_TOO_SMALL, "address_out buffer too small");
    }

    std::memcpy(out, s.c_str(), s.size() + 1);
    return GEO_OK;
}

bool load_hash32(const uint8_t* in, geocoin::Hash256& out) {
    if (in == nullptr) {
        return false;
    }
    std::memcpy(out.data(), in, 32);
    return true;
}

}  // namespace

extern "C" {

uint32_t geo_api_version(void) {
    return LIBGEO_API_VERSION;
}

const char* geo_last_error(void) {
    return g_last_error;
}

geo_status_t geo_verify_address(const char* address, int* is_valid) {
    try {
        clear_error();
        if (address == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "address/is_valid is null");
        }

        std::string addr_str;
        if (!bounded_cstr_copy(address, LIBGEO_ADDRESS_MAX_LEN, addr_str) || addr_str.empty()) {
            *is_valid = 0;
            return GEO_OK;
        }

        const geocoin::Address addr(addr_str);
        *is_valid = geocoin::crypto::verify_address(addr) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_derive_address_from_private_key(
    const uint8_t* private_key,
    size_t private_key_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (private_key == nullptr || private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }

        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        geocoin::Address address;
        if (!geocoin::crypto::derive_identity_address_from_private_key(sk, address)) {
            return set_error(GEO_ERR_CRYPTO, "derive_identity_address_from_private_key failed");
        }

        return write_address(address, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_sign_digest32_recoverable(
    const uint8_t msg32[32],
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
) {
    try {
        clear_error();
        if (msg32 == nullptr || private_key == nullptr || signature_out == nullptr || signature_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "null input/output pointer");
        }
        if (private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }

        geocoin::Hash256 msg_hash;
        if (!load_hash32(msg32, msg_hash)) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32 is null");
        }

        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        const geocoin::Signature sig = geocoin::crypto::sign_recoverable_message(msg_hash, sk);

        if (sig.empty()) {
            return set_error(GEO_ERR_CRYPTO, "sign_recoverable_message failed");
        }
        if (sig.size() > signature_out_len) {
            return set_error(GEO_ERR_BUFFER_TOO_SMALL, "signature_out buffer too small");
        }

        std::memcpy(signature_out, sig.data(), sig.size());
        *signature_written = sig.size();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_verify_signed_message(
    const uint8_t msg32[32],
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
) {
    try {
        clear_error();
        if (msg32 == nullptr || signature == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32/signature/is_valid is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }

        geocoin::Hash256 msg_hash;
        if (!load_hash32(msg32, msg_hash)) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32 is null");
        }

        geocoin::Signature sig(signature, signature + signature_len);
        *is_valid = geocoin::crypto::verify_signed_message(msg_hash, sig) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_recover_signer_address(
    const uint8_t msg32[32],
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (msg32 == nullptr || signature == nullptr || address_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32/signature/address_out is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }

        geocoin::Hash256 msg_hash;
        if (!load_hash32(msg32, msg_hash)) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32 is null");
        }

        geocoin::Signature sig(signature, signature + signature_len);
        geocoin::Address signer;
        if (!geocoin::crypto::recover_signer_address_from_signed_message(msg_hash, sig, signer)) {
            return set_error(GEO_ERR_CRYPTO, "recover_signer_address_from_signed_message failed");
        }

        return write_address(signer, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_multisig_create(
    uint8_t m,
    uint8_t n,
    const char* const* participant_addresses,
    char* multisig_address_out,
    size_t multisig_address_out_len
) {
    try {
        clear_error();
        if (participant_addresses == nullptr || multisig_address_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "participant_addresses/multisig_address_out is null");
        }
        if (m < 1 || n < m || n > 15) {
            return set_error(GEO_ERR_INVALID_ARG, "invalid multisig threshold (require 1 <= m <= n <= 15)");
        }

        std::vector<geocoin::Address> participants;
        std::set<std::string> seen_participants;
        participants.reserve(n);
        for (uint8_t i = 0; i < n; ++i) {
            const char* p = participant_addresses[i];
            if (p == nullptr) {
                return set_error(GEO_ERR_INVALID_ARG, "participant address is null");
            }
            std::string p_str;
            if (!bounded_cstr_copy(p, LIBGEO_ADDRESS_MAX_LEN, p_str)) {
                return set_error(GEO_ERR_INVALID_ADDRESS, "address exceeds maximum length");
            }
            geocoin::Address addr(p_str);
            if (!geocoin::crypto::verify_address(addr) ||
                geocoin::wallet::is_multisig_address(addr.str())) {
                return set_error(GEO_ERR_INVALID_ADDRESS, "participant address is invalid");
            }
            if (!seen_participants.insert(addr.str()).second) {
                return set_error(GEO_ERR_INVALID_ARG, "duplicate participant address");
            }
            participants.push_back(addr);
        }

        geocoin::wallet::MultisigAddress ms = geocoin::wallet::create_multisig_address(m, n, participants);
        geocoin::Address ms_addr(ms.address);
        return write_address(ms_addr, multisig_address_out, multisig_address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_multisig_verify(
    const char* multisig_address,
    int* is_valid
) {
    try {
        clear_error();
        if (multisig_address == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "multisig_address/is_valid is null");
        }

        std::string ms;
        if (!bounded_cstr_copy(multisig_address, LIBGEO_ADDRESS_MAX_LEN, ms) || ms.empty()) {
            *is_valid = 0;
            return GEO_OK;
        }

        const geocoin::Address addr(ms);
        *is_valid = (geocoin::wallet::is_multisig_address(ms) && geocoin::crypto::verify_address(addr)) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_hash_from_raw(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    uint8_t out_tx_hash32[32]
) {
    try {
        clear_error();
        if (raw_tx == nullptr || out_tx_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx/out_tx_hash32 is null");
        }
        if (raw_tx_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx exceeds maximum allowed transaction size");
        }

        geocoin::bytes raw(raw_tx, raw_tx + raw_tx_len);
        const geocoin::Hash256 h = geocoin::core::Transaction::canonical_hash_from_serialized(raw);
        std::memcpy(out_tx_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_signing_hash_from_raw(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    uint8_t out_hash32[32]
) {
    try {
        clear_error();
        if (raw_tx == nullptr || out_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx/out_hash32 is null");
        }
        if (raw_tx_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx exceeds maximum allowed transaction size");
        }

        geocoin::bytes raw(raw_tx, raw_tx + raw_tx_len);
        const geocoin::core::Transaction tx =
            geocoin::core::Transaction::deserialize_canonical(raw);
        const geocoin::Hash256 h = tx.get_input_signature_message_hash();
        std::memcpy(out_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::bad_alloc& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INVALID_ARG, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_sign_input(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
) {
    try {
        clear_error();
        if (tx_hash32 == nullptr || private_key == nullptr || signature_out == nullptr || signature_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "null input/output pointer");
        }
        if (private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }
        if (!input_index_fits_size_t(input_index)) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index exceeds platform size_t range");
        }

        geocoin::Hash256 tx_hash{};
        std::memcpy(tx_hash.data(), tx_hash32, tx_hash.size());
        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        const geocoin::Signature sig = geocoin::crypto::sign_transaction_input(
            tx_hash,
            static_cast<size_t>(input_index),
            sk
        );

        if (sig.empty()) {
            return set_error(GEO_ERR_CRYPTO, "sign_transaction_input failed");
        }
        if (sig.size() > signature_out_len) {
            return set_error(GEO_ERR_BUFFER_TOO_SMALL, "signature_out buffer too small");
        }

        std::memcpy(signature_out, sig.data(), sig.size());
        *signature_written = sig.size();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_verify_input_signature(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
) {
    try {
        clear_error();
        if (tx_hash32 == nullptr || signature == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx_hash32/signature/is_valid is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }
        if (!input_index_fits_size_t(input_index)) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index exceeds platform size_t range");
        }

        geocoin::Hash256 tx_hash{};
        std::memcpy(tx_hash.data(), tx_hash32, tx_hash.size());
        geocoin::Signature sig(signature, signature + signature_len);

        *is_valid = geocoin::crypto::verify_transaction_input(
            tx_hash,
            static_cast<size_t>(input_index),
            sig
        ) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_recover_input_signer_address(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (tx_hash32 == nullptr || signature == nullptr || address_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx_hash32/signature/address_out is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }
        if (!input_index_fits_size_t(input_index)) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index exceeds platform size_t range");
        }

        geocoin::Hash256 tx_hash{};
        std::memcpy(tx_hash.data(), tx_hash32, tx_hash.size());
        geocoin::Signature sig(signature, signature + signature_len);
        geocoin::Address signer;
        if (!geocoin::crypto::recover_signer_address_from_transaction_input(
                tx_hash,
                static_cast<size_t>(input_index),
                sig,
                signer)) {
            return set_error(GEO_ERR_CRYPTO, "recover_signer_address_from_transaction_input failed");
        }

        return write_address(signer, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_new(geo_tx_t** tx_out) {
    try {
        clear_error();
        if (tx_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx_out is null");
        }
        *tx_out = new geo_tx_t();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

void geo_tx_free(geo_tx_t* tx) {
    delete tx;
}

geo_status_t geo_tx_deserialize(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    geo_tx_t** tx_out
) {
    try {
        clear_error();
        if (raw_tx == nullptr || tx_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx/tx_out is null");
        }
        if (raw_tx_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx exceeds maximum allowed transaction size");
        }
        geocoin::bytes raw(raw_tx, raw_tx + raw_tx_len);
        size_t offset = 0;
        auto out = std::make_unique<geo_tx_t>();
        out->tx = geocoin::core::Transaction::deserialize(raw, offset);
        if (offset != raw.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx has trailing bytes");
        }
        *tx_out = out.release();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INVALID_ARG, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_serialize(
    const geo_tx_t* tx,
    uint8_t* out_raw_tx,
    size_t out_raw_tx_len,
    size_t* out_written
) {
    try {
        clear_error();
        if (tx == nullptr || out_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/out_written is null");
        }

        geocoin::bytes raw = tx->tx.serialize();
        *out_written = raw.size();

        if (out_raw_tx == nullptr || out_raw_tx_len < raw.size()) {
            return set_error(GEO_ERR_BUFFER_TOO_SMALL, "out_raw_tx buffer too small");
        }

        std::memcpy(out_raw_tx, raw.data(), raw.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_set_header(
    geo_tx_t* tx,
    uint32_t version,
    uint8_t type,
    uint64_t timestamp,
    uint32_t lock_time
) {
    try {
        clear_error();
        if (tx == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is null");
        }
        const auto tx_type = static_cast<geocoin::core::TransactionType>(type);
        if (!geocoin::core::is_known_transaction_type(tx_type)) {
            return set_error(GEO_ERR_INVALID_ARG, "unknown transaction type");
        }
        tx->tx.version = version;
        tx->tx.type = tx_type;
        tx->tx.timestamp = timestamp;
        tx->tx.lock_time = lock_time;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_add_input(
    geo_tx_t* tx,
    const uint8_t prev_tx_hash32[32],
    uint32_t vout,
    uint32_t sequence
) {
    try {
        clear_error();
        if (tx == nullptr || prev_tx_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/prev_tx_hash32 is null");
        }
        if (tx->tx.inputs.size() >= geocoin::consensus::params::MAX_TX_INPUTS) {
            return set_error(GEO_ERR_INVALID_ARG, "transaction input limit exceeded");
        }
        geocoin::core::TxInput in;
        std::memcpy(in.prev_tx_hash.data(), prev_tx_hash32, in.prev_tx_hash.size());
        in.vout = vout;
        in.sequence = sequence;
        tx->tx.inputs.push_back(std::move(in));
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_add_output(
    geo_tx_t* tx,
    int64_t value,
    const char* address
) {
    try {
        clear_error();
        if (tx == nullptr || address == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/address is null");
        }
        if (value < 0 || value > 21000000LL * geocoin::COIN) {
            return set_error(GEO_ERR_INVALID_ARG, "output value out of range");
        }
        if (tx->tx.outputs.size() >= geocoin::consensus::params::MAX_TX_OUTPUTS) {
            return set_error(GEO_ERR_INVALID_ARG, "transaction output limit exceeded");
        }
        std::string addr_str;
        if (!bounded_cstr_copy(address, LIBGEO_ADDRESS_MAX_LEN, addr_str)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "address exceeds maximum length");
        }
        geocoin::Address out_addr(addr_str);
        if (!geocoin::crypto::verify_address(out_addr)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "invalid output address");
        }
        geocoin::core::TxOutput out;
        out.value = static_cast<geocoin::Amount>(value);
        out.address = out_addr;
        tx->tx.outputs.push_back(std::move(out));
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_set_input_signature(
    geo_tx_t* tx,
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len
) {
    try {
        clear_error();
        if (tx == nullptr || signature == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/signature is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }
        if (tx->tx.type == geocoin::core::TransactionType::ANGLE_COMMITMENT) {
            if (input_index >= tx->tx.inputs.size()) {
                return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
            }
            const size_t idx = static_cast<size_t>(input_index);
            tx->tx.inputs[idx].signature.assign(signature, signature + signature_len);
            tx->tx.inputs[idx].signature_hash = geocoin::Hash256{};
            return GEO_OK;
        }
        if (tx->tx.is_coinbase()) {
            return set_error(GEO_ERR_INVALID_ARG, "cannot sign coinbase transaction");
        }
        if (!geocoin::core::transaction_requires_input_witness(tx->tx.type)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "transaction type does not support witness input signing"
            );
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        const size_t idx = static_cast<size_t>(input_index);

        geocoin::Signature packed(signature, signature + signature_len);
        geocoin::bytes pub;
        geocoin::Signature raw_sig;
        if (!geocoin::crypto::unpack_falcon_signature(packed, pub, raw_sig)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "signature must be a valid F512-packed Falcon-512 signature"
            );
        }
        if (pub.size() != geocoin::consensus::params::WITNESS_PUBKEY_SIZE || raw_sig.empty()) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "unpacked signature has invalid public key size or empty signature"
            );
        }

        const geocoin::Hash256 pub_hash = geocoin::crypto::sha256(pub);
        const geocoin::Hash256 sig_hash = geocoin::crypto::sha256(raw_sig);
        if (tx->tx.witnesses.size() != tx->tx.inputs.size()) {
            tx->tx.witnesses.resize(tx->tx.inputs.size());
        }
        auto& witness = tx->tx.witnesses[idx];
        witness.public_key = std::move(pub);
        witness.public_key_hash = pub_hash;
        witness.signature = std::move(raw_sig);
        tx->tx.inputs[idx].signature.clear();
        tx->tx.inputs[idx].signature_hash = sig_hash;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_sign_input_inplace(
    geo_tx_t* tx,
    uint64_t input_index,
    const uint8_t* private_key,
    size_t private_key_len
) {
    try {
        clear_error();
        if (tx == nullptr || private_key == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/private_key is null");
        }
        if (private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }
        if (tx->tx.is_coinbase()) {
            return set_error(GEO_ERR_INVALID_ARG, "cannot sign coinbase transaction");
        }
        if (!geocoin::core::transaction_requires_input_witness(tx->tx.type)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "transaction type does not support witness input signing"
            );
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        const size_t idx = static_cast<size_t>(input_index);
        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        if (!tx->tx.try_sign_input(idx, sk)) {
            return set_error(GEO_ERR_CRYPTO, "sign_input failed");
        }
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_hash(
    const geo_tx_t* tx,
    uint8_t out_tx_hash32[32]
) {
    try {
        clear_error();
        if (tx == nullptr || out_tx_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/out_tx_hash32 is null");
        }
        const geocoin::Hash256 h = tx->tx.get_hash();
        std::memcpy(out_tx_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_signing_hash(
    const geo_tx_t* tx,
    uint8_t out_hash32[32]
) {
    try {
        clear_error();
        if (tx == nullptr || out_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/out_hash32 is null");
        }
        const geocoin::Hash256 h = tx->tx.get_input_signature_message_hash();
        std::memcpy(out_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_verify(
    const geo_tx_t* tx,
    int* is_valid
) {
    try {
        clear_error();
        if (tx == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/is_valid is null");
        }
        *is_valid = tx->tx.verify() ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_verify_input(
    const geo_tx_t* tx,
    uint64_t input_index,
    int* is_valid
) {
    try {
        clear_error();
        if (tx == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/is_valid is null");
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        *is_valid = tx->tx.verify_input(static_cast<size_t>(input_index)) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

}  // extern "C"
