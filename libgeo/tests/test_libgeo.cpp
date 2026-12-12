#include "libgeo/libgeo.h"
#include "libgeo_error.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

#define EXPECT_TRUE(cond)                                                        \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__                \
                      << " expected true: " << #cond                             \
                      << " (last_error=\"" << geo_last_error() << "\")\n";       \
            ++g_failures;                                                        \
            return;                                                              \
        }                                                                        \
    } while (0)

#define EXPECT_EQ(lhs, rhs)                                                      \
    do {                                                                         \
        const auto _l = (lhs);                                                   \
        const auto _r = (rhs);                                                   \
        if (_l != _r) {                                                          \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__                \
                      << " expected " << #lhs << " == " << #rhs                  \
                      << " (got " << static_cast<long long>(_l) << " vs "        \
                      << static_cast<long long>(_r) << ", last_error=\""         \
                      << geo_last_error() << "\")\n";                            \
            ++g_failures;                                                        \
            return;                                                              \
        }                                                                        \
    } while (0)

struct TxGuard {
    geo_tx_t* tx = nullptr;
    ~TxGuard() {
        if (tx != nullptr) {
            geo_tx_free(tx);
        }
    }
};

std::array<uint8_t, 32> make_seed(uint8_t tag) {
    std::array<uint8_t, 32> seed{};
    for (size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>((tag * 37u + i * 13u + 7u) & 0xFFu);
    }
    return seed;
}

std::string derive_addr(const std::array<uint8_t, 32>& seed) {
    char buf[LIBGEO_ADDRESS_MAX_LEN] = {0};
    const geo_status_t st =
        geo_derive_address_from_private_key(seed.data(), seed.size(), buf, sizeof(buf));
    if (st != GEO_OK) {
        return {};
    }
    return std::string(buf);
}

std::vector<uint8_t> serialize_tx(const geo_tx_t* tx) {
    size_t needed = 0;
    const geo_status_t probe = geo_tx_serialize(tx, nullptr, 0, &needed);
    if (probe != GEO_ERR_BUFFER_TOO_SMALL || needed == 0) {
        return {};
    }
    std::vector<uint8_t> out(needed);
    size_t written = 0;
    const geo_status_t st = geo_tx_serialize(tx, out.data(), out.size(), &written);
    if (st != GEO_OK || written != needed) {
        return {};
    }
    return out;
}

// F-TOOLS-01: 2-input external signing flow + signing-hash stability + F512 validation
void test_external_two_input_signing_flow() {
    const auto sk0 = make_seed(1);
    const auto sk1 = make_seed(2);
    const auto sk_out = make_seed(3);
    const std::string recipient = derive_addr(sk_out);
    EXPECT_TRUE(!recipient.empty());

    TxGuard guard;
    EXPECT_EQ(geo_tx_new(&guard.tx), GEO_OK);
    EXPECT_TRUE(guard.tx != nullptr);
    EXPECT_EQ(geo_tx_set_header(guard.tx, 2, 0 /* STANDARD */, 1700000000ULL, 0), GEO_OK);

    const auto prev0 = make_seed(10);
    const auto prev1 = make_seed(11);
    EXPECT_EQ(geo_tx_add_input(guard.tx, prev0.data(), 0, 0xFFFFFFFFu), GEO_OK);
    EXPECT_EQ(geo_tx_add_input(guard.tx, prev1.data(), 1, 0xFFFFFFFFu), GEO_OK);
    EXPECT_EQ(geo_tx_add_output(guard.tx, 100000000LL, recipient.c_str()), GEO_OK);

    uint8_t signing_hash_initial[32] = {0};
    uint8_t tx_hash_initial[32] = {0};
    EXPECT_EQ(geo_tx_signing_hash(guard.tx, signing_hash_initial), GEO_OK);
    EXPECT_EQ(geo_tx_hash(guard.tx, tx_hash_initial), GEO_OK);
    // Unsigned STANDARD tx has zero signature_hash fields, so initial txid == signing hash.
    EXPECT_TRUE(std::memcmp(signing_hash_initial, tx_hash_initial, 32) == 0);

    const std::vector<uint8_t> raw_unsigned = serialize_tx(guard.tx);
    EXPECT_TRUE(!raw_unsigned.empty());
    uint8_t signing_hash_raw_unsigned[32] = {0};
    uint8_t tx_hash_raw_unsigned[32] = {0};
    EXPECT_EQ(
        geo_tx_signing_hash_from_raw(raw_unsigned.data(), raw_unsigned.size(), signing_hash_raw_unsigned),
        GEO_OK
    );
    EXPECT_EQ(
        geo_tx_hash_from_raw(raw_unsigned.data(), raw_unsigned.size(), tx_hash_raw_unsigned),
        GEO_OK
    );
    EXPECT_TRUE(std::memcmp(signing_hash_raw_unsigned, signing_hash_initial, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_raw_unsigned, tx_hash_initial, 32) == 0);

    // Reject malformed non-F512 signatures on STANDARD tx
    const std::array<uint8_t, 64> garbage_sig{};
    EXPECT_EQ(
        geo_tx_set_input_signature(guard.tx, 0, garbage_sig.data(), garbage_sig.size()),
        GEO_ERR_INVALID_ARG
    );
    // Reject F512 header with wrong public key length (!= 897)
    std::vector<uint8_t> bad_publen_f512 = {'F', '5', '1', '2', 0x00, 0x04, 0x00, 0x04, 1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_EQ(
        geo_tx_set_input_signature(guard.tx, 0, bad_publen_f512.data(), bad_publen_f512.size()),
        GEO_ERR_INVALID_ARG
    );

    // Sign input 0 externally using signing_hash_initial
    std::array<uint8_t, 4096> sig0{};
    size_t sig0_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(signing_hash_initial, 0, sk0.data(), sk0.size(), sig0.data(), sig0.size(), &sig0_len),
        GEO_OK
    );
    EXPECT_TRUE(sig0_len > 8);
    EXPECT_EQ(geo_tx_set_input_signature(guard.tx, 0, sig0.data(), sig0_len), GEO_OK);

    // After attaching input 0 signature: signing hash MUST remain stable, while canonical tx_hash MUST change.
    uint8_t signing_hash_after_0[32] = {0};
    uint8_t tx_hash_after_0[32] = {0};
    EXPECT_EQ(geo_tx_signing_hash(guard.tx, signing_hash_after_0), GEO_OK);
    EXPECT_EQ(geo_tx_hash(guard.tx, tx_hash_after_0), GEO_OK);
    EXPECT_TRUE(std::memcmp(signing_hash_after_0, signing_hash_initial, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_after_0, tx_hash_initial, 32) != 0);

    // Sign input 1 externally using signing_hash_after_0
    std::array<uint8_t, 4096> sig1{};
    size_t sig1_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(signing_hash_after_0, 1, sk1.data(), sk1.size(), sig1.data(), sig1.size(), &sig1_len),
        GEO_OK
    );
    EXPECT_TRUE(sig1_len > 8);
    EXPECT_EQ(geo_tx_set_input_signature(guard.tx, 1, sig1.data(), sig1_len), GEO_OK);

    // Verify both inputs and entire transaction
    int valid0 = 0;
    int valid1 = 0;
    int valid_all = 0;
    EXPECT_EQ(geo_tx_verify_input(guard.tx, 0, &valid0), GEO_OK);
    EXPECT_EQ(geo_tx_verify_input(guard.tx, 1, &valid1), GEO_OK);
    EXPECT_EQ(geo_tx_verify(guard.tx, &valid_all), GEO_OK);
    EXPECT_EQ(valid0, 1);
    EXPECT_EQ(valid1, 1);
    EXPECT_EQ(valid_all, 1);

    // Serialize signed transaction and check signing hash stability vs txid change
    const std::vector<uint8_t> raw_signed = serialize_tx(guard.tx);
    EXPECT_TRUE(!raw_signed.empty());

    uint8_t signing_hash_from_raw[32] = {0};
    uint8_t tx_hash_from_raw[32] = {0};
    uint8_t tx_hash_final[32] = {0};
    EXPECT_EQ(geo_tx_hash(guard.tx, tx_hash_final), GEO_OK);
    EXPECT_EQ(
        geo_tx_signing_hash_from_raw(raw_signed.data(), raw_signed.size(), signing_hash_from_raw),
        GEO_OK
    );
    EXPECT_EQ(
        geo_tx_hash_from_raw(raw_signed.data(), raw_signed.size(), tx_hash_from_raw),
        GEO_OK
    );
    EXPECT_TRUE(std::memcmp(signing_hash_from_raw, signing_hash_initial, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_from_raw, tx_hash_final, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_final, tx_hash_initial, 32) != 0);
    EXPECT_TRUE(std::memcmp(tx_hash_final, tx_hash_after_0, 32) != 0);

    // Round-trip deserialize and re-verify
    TxGuard roundtrip;
    EXPECT_EQ(geo_tx_deserialize(raw_signed.data(), raw_signed.size(), &roundtrip.tx), GEO_OK);
    int rt_valid = 0;
    EXPECT_EQ(geo_tx_verify(roundtrip.tx, &rt_valid), GEO_OK);
    EXPECT_EQ(rt_valid, 1);

    // Trailing bytes rejected by geo_tx_signing_hash_from_raw
    std::vector<uint8_t> raw_with_trailing = raw_signed;
    raw_with_trailing.push_back(0x00);
    EXPECT_EQ(
        geo_tx_signing_hash_from_raw(raw_with_trailing.data(), raw_with_trailing.size(), signing_hash_from_raw),
        GEO_ERR_INVALID_ARG
    );

    // ANGLE_COMMITMENT stores raw bytes in input.signature and zeroes signature_hash
    TxGuard angle_tx;
    EXPECT_EQ(geo_tx_new(&angle_tx.tx), GEO_OK);
    EXPECT_EQ(geo_tx_set_header(angle_tx.tx, 2, 1 /* ANGLE_COMMITMENT */, 1700000001ULL, 0), GEO_OK);
    EXPECT_EQ(geo_tx_add_input(angle_tx.tx, prev0.data(), 0, 0xFFFFFFFFu), GEO_OK);
    const std::array<uint8_t, 16> raw_angle_sig = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    EXPECT_EQ(
        geo_tx_set_input_signature(angle_tx.tx, 0, raw_angle_sig.data(), raw_angle_sig.size()),
        GEO_OK
    );
    const std::vector<uint8_t> raw_angle = serialize_tx(angle_tx.tx);
    EXPECT_TRUE(!raw_angle.empty());
}

// F-TOOLS-02: 1 MiB oversized GEO/GEOM addresses rejected fast without copying
void test_oversized_address_rejection() {
    const std::string valid_addr1 = derive_addr(make_seed(20));
    const std::string valid_addr2 = derive_addr(make_seed(21));
    EXPECT_TRUE(!valid_addr1.empty() && !valid_addr2.empty());

    const std::string huge_geo = "GEO" + std::string(1024u * 1024u, '1');
    const std::string huge_geom = "GEOM2" + std::string(1024u * 1024u, '1');
    const std::string just_over = "GEO" + std::string(LIBGEO_ADDRESS_MAX_LEN, '1');

    const auto start = std::chrono::steady_clock::now();

    int is_valid = 1;
    EXPECT_EQ(geo_verify_address(huge_geo.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_verify_address(just_over.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_verify_address("", &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_multisig_verify(huge_geom.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_multisig_verify("", &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    char ms_out[LIBGEO_ADDRESS_MAX_LEN] = {0};
    const char* bad_participants[2] = {valid_addr1.c_str(), huge_geo.c_str()};
    EXPECT_EQ(
        geo_multisig_create(1, 2, bad_participants, ms_out, sizeof(ms_out)),
        GEO_ERR_INVALID_ADDRESS
    );
    EXPECT_TRUE(std::strstr(geo_last_error(), "maximum length") != nullptr);

    TxGuard tx;
    EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
    EXPECT_EQ(geo_tx_add_output(tx.tx, 5000, huge_geo.c_str()), GEO_ERR_INVALID_ADDRESS);
    EXPECT_TRUE(std::strstr(geo_last_error(), "maximum length") != nullptr);

    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start
    ).count();
    EXPECT_TRUE(elapsed_ms < 250);

    // Sanity check valid addresses still pass
    is_valid = 0;
    EXPECT_EQ(geo_verify_address(valid_addr1.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 1);

    const char* good_participants[2] = {valid_addr1.c_str(), valid_addr2.c_str()};
    EXPECT_EQ(
        geo_multisig_create(2, 2, good_participants, ms_out, sizeof(ms_out)),
        GEO_OK
    );
    is_valid = 0;
    EXPECT_EQ(geo_multisig_verify(ms_out, &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 1);
}

// F-TOOLS-11: witness signing APIs reject non-witness/coinbase tx types and succeed on STANDARD
void test_sign_input_inplace_validation() {
    const auto sk = make_seed(30);
    const std::string recipient = derive_addr(make_seed(31));
    EXPECT_TRUE(!recipient.empty());
    const auto prev = make_seed(32);

    // Prepare a genuinely valid F512-packed signature so geo_tx_set_input_signature
    // rejections below exercise the tx-type/coinbase guard rather than F512 unpacking.
    const auto dummy_sighash = make_seed(33);
    std::array<uint8_t, 4096> valid_sig{};
    size_t valid_sig_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(
            dummy_sighash.data(),
            0,
            sk.data(),
            sk.size(),
            valid_sig.data(),
            valid_sig.size(),
            &valid_sig_len
        ),
        GEO_OK
    );
    EXPECT_TRUE(valid_sig_len > 8);

    // ANGLE_COMMITMENT: inplace witness signing is rejected, while raw signature attachment stays intact
    {
        TxGuard angle;
        EXPECT_EQ(geo_tx_new(&angle.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(angle.tx, 2, 1 /* ANGLE_COMMITMENT */, 1700000000ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(angle.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(angle.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
        const std::array<uint8_t, 8> raw_angle_sig = {1, 2, 3, 4, 5, 6, 7, 8};
        EXPECT_EQ(
            geo_tx_set_input_signature(angle.tx, 0, raw_angle_sig.data(), raw_angle_sig.size()),
            GEO_OK
        );
    }

    // Non-witness multisig and protocol types: rejected by both inplace signing and witness sig attachment,
    // whether constructed via builder APIs or deserialized via geo_tx_deserialize with an input present.
    const uint8_t non_witness_types[] = {
        2,   // MULTISIG_SPEND
        3,   // DELEGATION_PROOF
        4,   // REVOKE_DELEGATION
        31,  // SPEND_DEPOSIT
        36,  // UPDATE_FOUNDATION_ADDRESS
        37,  // SIDECHAIN_CHECKPOINT
        40,  // BATCH_SIDECHAIN_CHECKPOINT
        41,  // INTEREST_DISTRIBUTION
    };
    for (uint8_t tx_type : non_witness_types) {
        TxGuard tx;
        EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(tx.tx, 2, tx_type, 1700000000ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(tx.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(tx.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
        EXPECT_EQ(
            geo_tx_set_input_signature(tx.tx, 0, valid_sig.data(), valid_sig_len),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);

        // Round-trip through geo_tx_deserialize with the input present
        const std::vector<uint8_t> raw = serialize_tx(tx.tx);
        EXPECT_TRUE(!raw.empty());
        TxGuard deserialized;
        EXPECT_EQ(geo_tx_deserialize(raw.data(), raw.size(), &deserialized.tx), GEO_OK);
        EXPECT_TRUE(deserialized.tx != nullptr);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(deserialized.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
        EXPECT_EQ(
            geo_tx_set_input_signature(deserialized.tx, 0, valid_sig.data(), valid_sig_len),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
    }

    // Coinbase transaction (STANDARD, 1 input with zero prev_tx_hash and vout == 0xFFFFFFFF)
    {
        TxGuard coinbase;
        EXPECT_EQ(geo_tx_new(&coinbase.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(coinbase.tx, 2, 0 /* STANDARD */, 1700000000ULL, 0), GEO_OK);
        const std::array<uint8_t, 32> zero_hash{};
        EXPECT_EQ(geo_tx_add_input(coinbase.tx, zero_hash.data(), 0xFFFFFFFFu, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(geo_tx_add_output(coinbase.tx, 5000000000LL, recipient.c_str()), GEO_OK);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(coinbase.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "coinbase") != nullptr);
        EXPECT_EQ(
            geo_tx_set_input_signature(coinbase.tx, 0, valid_sig.data(), valid_sig_len),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "coinbase") != nullptr);
    }

    // Normal STANDARD transaction succeeds and verifies
    {
        TxGuard tx;
        EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(tx.tx, 2, 0 /* STANDARD */, 1700000000ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(tx.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(geo_tx_add_output(tx.tx, 100000000LL, recipient.c_str()), GEO_OK);
        EXPECT_EQ(geo_tx_sign_input_inplace(tx.tx, 0, sk.data(), sk.size()), GEO_OK);
        int is_valid = 0;
        EXPECT_EQ(geo_tx_verify(tx.tx, &is_valid), GEO_OK);
        EXPECT_EQ(is_valid, 1);
    }
}

// F-TOOLS-03: geo_last_error() fixed-buffer truncation, noexcept, format safety, thread-local isolation
void test_last_error_safety() {
    char buf[libgeo_internal::kLastErrorBufSize] = {0};
    static_assert(sizeof(buf) == 512);
    static_assert(noexcept(libgeo_internal::clear_error_buf(buf)));
    static_assert(noexcept(libgeo_internal::set_error_buf(buf, GEO_ERR_INTERNAL, "")));

    // >512B truncation safety
    const std::string huge_msg(2048, 'E');
    EXPECT_EQ(
        libgeo_internal::set_error_buf(buf, GEO_ERR_INTERNAL, huge_msg.c_str()),
        GEO_ERR_INTERNAL
    );
    EXPECT_EQ(std::strlen(buf), static_cast<size_t>(511));
    EXPECT_EQ(buf[511], '\0');
    EXPECT_TRUE(std::memcmp(buf, huge_msg.data(), 511) == 0);

    // Format specifier literal safety (must not interpret %s/%n)
    const char* fmt_msg = "literal %s %n %x %p";
    EXPECT_EQ(
        libgeo_internal::set_error_buf(buf, GEO_ERR_INVALID_ARG, fmt_msg),
        GEO_ERR_INVALID_ARG
    );
    EXPECT_TRUE(std::strcmp(buf, fmt_msg) == 0);

    // Null message handled safely
    EXPECT_EQ(
        libgeo_internal::set_error_buf(buf, GEO_ERR_CRYPTO, nullptr),
        GEO_ERR_CRYPTO
    );
    EXPECT_EQ(buf[0], '\0');

    // Clear resets to empty
    EXPECT_EQ(libgeo_internal::set_error_buf(buf, GEO_ERR_INTERNAL, "err"), GEO_ERR_INTERNAL);
    libgeo_internal::clear_error_buf(buf);
    EXPECT_EQ(buf[0], '\0');

    // Public C API fixed thread-local buffer checks
    EXPECT_EQ(geo_verify_address(nullptr, nullptr), GEO_ERR_INVALID_ARG);
    const char* err_ptr1 = geo_last_error();
    EXPECT_TRUE(err_ptr1 != nullptr);
    EXPECT_TRUE(std::strlen(err_ptr1) > 0 && std::strlen(err_ptr1) < 512);

    EXPECT_EQ(geo_tx_new(nullptr), GEO_ERR_INVALID_ARG);
    const char* err_ptr2 = geo_last_error();
    EXPECT_TRUE(err_ptr2 == err_ptr1);  // Fixed buffer address, never reallocates

    // Succeeding API call clears g_last_error
    int valid = 0;
    EXPECT_EQ(geo_verify_address("invalid", &valid), GEO_OK);
    EXPECT_EQ(geo_last_error()[0], '\0');

    // Thread-local isolation
    std::string worker_err;
    std::thread worker([&worker_err]() {
        (void)geo_tx_new(nullptr);
        worker_err = geo_last_error();
    });
    worker.join();
    EXPECT_TRUE(!worker_err.empty());
    EXPECT_EQ(geo_last_error()[0], '\0');
}

// Sanity test for input signing/recovery API and API version
void test_api_version_and_recover() {
    EXPECT_EQ(geo_api_version(), static_cast<uint32_t>(LIBGEO_API_VERSION));

    const auto sk = make_seed(40);
    const std::string expected_addr = derive_addr(sk);
    EXPECT_TRUE(!expected_addr.empty());

    const auto tx_hash = make_seed(41);
    std::array<uint8_t, 4096> sig{};
    size_t sig_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(tx_hash.data(), 0, sk.data(), sk.size(), sig.data(), sig.size(), &sig_len),
        GEO_OK
    );

    int valid = 0;
    EXPECT_EQ(
        geo_tx_verify_input_signature(tx_hash.data(), 0, sig.data(), sig_len, &valid),
        GEO_OK
    );
    EXPECT_EQ(valid, 1);

    char recovered[LIBGEO_ADDRESS_MAX_LEN] = {0};
    EXPECT_EQ(
        geo_tx_recover_input_signer_address(tx_hash.data(), 0, sig.data(), sig_len, recovered, sizeof(recovered)),
        GEO_OK
    );
    EXPECT_TRUE(expected_addr == recovered);
}

}  // namespace

int main() {
    test_external_two_input_signing_flow();
    test_oversized_address_rejection();
    test_sign_input_inplace_validation();
    test_last_error_safety();
    test_api_version_and_recover();

    if (g_failures != 0) {
        std::cerr << "test_libgeo: " << g_failures << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "test_libgeo: all tests passed\n";
    return EXIT_SUCCESS;
}
