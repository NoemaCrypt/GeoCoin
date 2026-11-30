#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/challenge_response.hpp"
#include "geocoin/crypto/falcon512.hpp"
#include "geocoin/crypto/geo_area.hpp"
#include "geocoin/crypto/signatures.hpp"
#include "geocoin/network/falcon_auth.hpp"
#include "geocoin/state/state.hpp"
#include "geocoin/utils/bytes.hpp"
#include "geocoin/wallet/wallet.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace geocoin;

constexpr size_t kFalcon512PublicKeySize = 897;
constexpr size_t kFalcon512SecretKeySize = 1281;
constexpr size_t kFalcon512MaxSignatureSize = 666;

int checks = 0;

void expect(bool condition, const std::string& message) {
    ++checks;
    if (!condition) {
        throw std::runtime_error("FAIL: " + message);
    }
}

bytes make_seed(uint8_t base) {
    bytes seed(32);
    for (size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<byte>((base + i * 7U) & 0xFFU);
    }
    return seed;
}

Hash256 make_digest(uint8_t base) {
    Hash256 h{};
    for (size_t i = 0; i < h.size(); ++i) {
        h[i] = static_cast<byte>((base + i * 13U) & 0xFFU);
    }
    return h;
}

// Build a synthetic Falcon-512 header+nonce+compressed-s2 signature containing a
// valid-looking 512-coefficient stream where coefficient 0 encodes -0 (sign=1,
// low7=0, unary=0 => 0x80 followed by 1-bit terminator in MSB-first bit stream).
// Actually for -0: bit0=1 (sign), bits1..7=0000000 (low7), bit8=1 (unary k=0).
// Remaining 511 zero coefficients: each is 9 bits = 00000000 1 (sign=0, low7=0, unary=1).
bytes build_minus_zero_compressed_signature() {
    bytes sig;
    sig.push_back(0x39); // Falcon-512 header
    for (size_t i = 0; i < 40; ++i) {
        sig.push_back(static_cast<byte>(0xA0 + (i & 0x1F)));
    }
    // Bit-pack 512 coefficients: coeff 0 = -0 (1, 0000000, 1), coeffs 1..511 = +0 (0, 0000000, 1)
    uint32_t acc = 0;
    int bits = 0;
    auto push_bit = [&](uint32_t bit) {
        acc = (acc << 1) | (bit & 1U);
        ++bits;
        if (bits == 8) {
            sig.push_back(static_cast<byte>(acc & 0xFFU));
            acc = 0;
            bits = 0;
        }
    };
    for (int coeff = 0; coeff < 512; ++coeff) {
        push_bit(coeff == 0 ? 1U : 0U); // sign bit (-0 on coeff 0)
        for (int b = 0; b < 7; ++b) {
            push_bit(0U);               // low 7 bits = 0
        }
        push_bit(1U);                   // unary high = 0 (terminated by single 1-bit)
    }
    if (bits > 0) {
        sig.push_back(static_cast<byte>((acc << (8 - bits)) & 0xFFU));
    }
    return sig;
}

void test_golden_vectors_and_keygen_determinism() {
    // OQS-4: Pin exact deterministic PQClean CLEAN keygen output for fixed seed32
    // so any accidental liboqs/PQClean upgrade that alters deterministic seed->key
    // derivation fails immediately before consensus splits.
    const bytes seed = make_seed(0x11);
    bytes pk_only;
    expect(crypto::falcon512::public_key_from_seed32(seed, pk_only),
           "public_key_from_seed32 succeeds");

    crypto::falcon512::ExpandedKeyPair expanded;
    expect(crypto::falcon512::expand_keypair_from_seed32(seed, expanded),
           "expand_keypair_from_seed32 succeeds");
    expect(expanded.valid(), "ExpandedKeyPair is valid after expansion");
    expect(expanded.public_key.size() == kFalcon512PublicKeySize,
           "Falcon-512 public key size is 897");
    expect(expanded.secret_key.size() == kFalcon512SecretKeySize,
           "Falcon-512 secret key size is 1281");
    expect(expanded.public_key[0] == 0x09, "Falcon-512 public key header byte is 0x09");
    expect(expanded.secret_key[0] == 0x59, "Falcon-512 secret key header byte is 0x59");
    expect(expanded.public_key == pk_only,
           "ExpandedKeyPair public_key matches public_key_from_seed32");

    Address addr_from_pk;
    Address addr_from_sk;
    expect(crypto::address_from_public_key(expanded.public_key, addr_from_pk),
           "address_from_public_key succeeds");
    expect(crypto::derive_identity_address_from_private_key(seed, addr_from_sk),
           "derive_identity_address_from_private_key succeeds");
    expect(addr_from_pk == addr_from_sk && crypto::verify_address(addr_from_pk),
           "address derived from pk equals address derived from seed and verifies");

    const std::string pk_sha256 = utils::hash256_to_hex(crypto::sha256(expanded.public_key));
    const std::string sk_sha256 = utils::hash256_to_hex(
        crypto::sha256(expanded.secret_key.data(), expanded.secret_key.size()));

    // Pinned golden vectors for bundled liboqs 0.15.0 / PQClean Falcon-512 CLEAN keygen.
    // Any change here indicates a consensus-breaking key derivation drift.
    expect(pk_sha256 == "5dc60f0dc391fe2e335c9cea24b25ffdbf16d10e78fc74272bf06747cd0d0095",
           "pinned Falcon-512 public key SHA-256 matches bundled liboqs 0.15.0 golden vector");
    expect(sk_sha256 == "8cf407d2a45e307d78bbed547fde548d4c2da036148b00e16cc9b24a1ac07d79",
           "pinned Falcon-512 secret key SHA-256 matches bundled liboqs 0.15.0 golden vector");
    expect(addr_from_pk.str() == "GEO15MDKvFhGK1zs5AqYt3gP1evjjdhhErah1",
           "pinned Falcon-512 GEO address matches bundled liboqs 0.15.0 golden vector");

    // Repeat derivation to confirm repeatability across calls.
    crypto::falcon512::ExpandedKeyPair expanded2;
    expect(crypto::falcon512::expand_keypair_from_seed32(seed, expanded2),
           "repeated expand_keypair_from_seed32 succeeds");
    expect(expanded2.public_key == expanded.public_key &&
               expanded2.secret_key.size() == expanded.secret_key.size() &&
               std::equal(expanded2.secret_key.begin(), expanded2.secret_key.end(),
                          expanded.secret_key.begin()),
           "deterministic Falcon-512 keygen is bit-exact across calls");

    // Verify ExpandedKeyPair::clear zeroes secret key material.
    expanded.clear();
    expect(!expanded.valid() && expanded.public_key.empty() && expanded.secret_key.empty(),
           "ExpandedKeyPair::clear empties and invalidates key material");
}

void test_clean_and_avx2_cross_verification() {
    const bytes seed = make_seed(0x22);
    const Hash256 digest = make_digest(0x33);

    crypto::falcon512::ExpandedKeyPair expanded;
    expect(crypto::falcon512::expand_keypair_from_seed32(seed, expanded),
           "expand keypair for CLEAN/AVX2 cross-verification");

    bytes sig_default;
    expect(crypto::falcon512::sign_digest32_with_expanded(digest, expanded, sig_default),
           "sign_digest32_with_expanded succeeds");
    expect(crypto::falcon512::is_canonical_signature_encoding(sig_default),
           "default signature is canonical");
    expect(crypto::falcon512::verify_digest32(digest, expanded.public_key, sig_default),
           "verify_digest32 verifies default signature");
    expect(crypto::falcon512::verify_digest32_clean(digest, expanded.public_key, sig_default),
           "CLEAN verifier accepts signature produced by default (AVX2/CLEAN) signer");

    bytes sig_clean;
    expect(crypto::falcon512::sign_digest32_clean(digest, expanded, sig_clean),
           "sign_digest32_clean succeeds");
    expect(crypto::falcon512::is_canonical_signature_encoding(sig_clean),
           "CLEAN signature is canonical");
    expect(crypto::falcon512::verify_digest32(digest, expanded.public_key, sig_clean),
           "default (AVX2/CLEAN) verifier accepts signature produced by CLEAN signer");
    expect(crypto::falcon512::verify_digest32_clean(digest, expanded.public_key, sig_clean),
           "CLEAN verifier accepts CLEAN signature");

    // Tampered digest fails both verifiers.
    Hash256 bad_digest = digest;
    bad_digest[0] ^= 0x01;
    expect(!crypto::falcon512::verify_digest32(bad_digest, expanded.public_key, sig_default),
           "default verifier rejects wrong digest");
    expect(!crypto::falcon512::verify_digest32_clean(bad_digest, expanded.public_key, sig_clean),
           "CLEAN verifier rejects wrong digest");
}

void test_canonical_encoding_and_negative_vectors() {
    const bytes seed = make_seed(0x44);
    const Hash256 digest = make_digest(0x55);

    crypto::falcon512::ExpandedKeyPair expanded;
    expect(crypto::falcon512::expand_keypair_from_seed32(seed, expanded),
           "expand keypair for negative canonical tests");

    bytes raw_sig;
    expect(crypto::falcon512::sign_digest32_with_expanded(digest, expanded, raw_sig),
           "produce valid canonical raw signature");
    expect(raw_sig.size() < kFalcon512MaxSignatureSize,
           "compressed signature is strictly shorter than 666-byte padded maximum");

    // 1. Zero-padded 666-byte 0x39 signature: rejected by default (require_canonical=true),
    //    accepted ONLY in explicit pre-activation mode (require_canonical=false).
    bytes padded_sig = raw_sig;
    padded_sig.resize(kFalcon512MaxSignatureSize, 0x00);
    expect(!crypto::falcon512::is_canonical_signature_encoding(padded_sig),
           "zero-padded 666-byte signature is non-canonical");
    expect(!crypto::falcon512::verify_digest32(digest, expanded.public_key, padded_sig),
           "default verify_digest32 rejects zero-padded signature");
    expect(!crypto::falcon512::verify_digest32_clean(digest, expanded.public_key, padded_sig),
           "default verify_digest32_clean rejects zero-padded signature");
    expect(crypto::falcon512::verify_digest32(digest, expanded.public_key, padded_sig, false),
           "legacy verify_digest32(require_canonical=false) still accepts zero-padded signature");
    expect(crypto::falcon512::verify_digest32_clean(digest, expanded.public_key, padded_sig, false),
           "legacy verify_digest32_clean(require_canonical=false) accepts zero-padded signature");

    // 2. Nonzero unused trailing bits / extra nonzero trailing byte.
    bytes extra_byte = raw_sig;
    extra_byte.push_back(0x01);
    expect(!crypto::falcon512::is_canonical_signature_encoding(extra_byte),
           "signature with nonzero trailing byte is non-canonical");
    expect(!crypto::falcon512::verify_digest32(digest, expanded.public_key, extra_byte),
           "verify_digest32 rejects signature with trailing garbage byte");

    // Synthetic -0 coefficient encoding rejected as non-canonical.
    expect(!crypto::falcon512::is_canonical_signature_encoding(build_minus_zero_compressed_signature()),
           "synthetic -0 coefficient signature is rejected as non-canonical");
    expect(!crypto::falcon512::verify_digest32(
               digest, expanded.public_key, build_minus_zero_compressed_signature()),
           "verify_digest32 rejects -0 coefficient signature");

    // 3. Invalid header byte, truncated, oversized.
    bytes bad_header = raw_sig;
    bad_header[0] = 0x30;
    expect(!crypto::falcon512::is_canonical_signature_encoding(bad_header),
           "header 0x30 is non-canonical");
    expect(!crypto::falcon512::verify_digest32(digest, expanded.public_key, bad_header),
           "verify_digest32 rejects header 0x30");

    bytes truncated(raw_sig.begin(), raw_sig.begin() + 40);
    expect(!crypto::falcon512::is_canonical_signature_encoding(truncated),
           "40-byte truncated signature is non-canonical");
    expect(!crypto::falcon512::verify_digest32(digest, expanded.public_key, truncated),
           "verify_digest32 rejects 40-byte truncated signature");

    bytes oversized = padded_sig;
    oversized.push_back(0x00);
    expect(!crypto::falcon512::is_canonical_signature_encoding(oversized),
           "667-byte oversized signature is non-canonical");
    expect(!crypto::falcon512::verify_digest32(digest, expanded.public_key, oversized),
           "verify_digest32 rejects 667-byte oversized signature");

    // 4. Packed ("F512") recoverable signature rejects padding by default.
    const Signature packed = crypto::sign_recoverable_message(digest, expanded);
    expect(crypto::verify_signed_message(digest, packed),
           "packed recoverable signature from ExpandedKeyPair verifies");
    Address recovered;
    expect(crypto::recover_signer_address_from_signed_message(digest, packed, recovered),
           "recover_signer_address_from_signed_message succeeds");
    Address expected_addr;
    expect(crypto::address_from_public_key(expanded.public_key, expected_addr), "expected address");
    expect(recovered == expected_addr, "recovered address matches ExpandedKeyPair");

    Signature padded_packed = packed;
    const size_t pub_len = (static_cast<size_t>(padded_packed[4]) << 8) | padded_packed[5];
    padded_packed.resize(8 + pub_len + kFalcon512MaxSignatureSize, 0x00);
    padded_packed[6] = static_cast<byte>(kFalcon512MaxSignatureSize >> 8);
    padded_packed[7] = static_cast<byte>(kFalcon512MaxSignatureSize & 0xFF);
    expect(!crypto::verify_signed_message(digest, padded_packed),
           "default verify_signed_message rejects zero-padded packed signature");
    expect(!crypto::recover_signer_address_from_signed_message(digest, padded_packed, recovered),
           "default recover_signer_address rejects zero-padded packed signature");
    expect(crypto::verify_signed_message(digest, padded_packed, false),
           "legacy verify_signed_message(require_canonical=false) accepts zero-padded packed signature");
}

void test_expanded_keypair_reuse_in_tx_wallet_and_p2p_auth() {
    const bytes seed = make_seed(0x66);
    auto expanded = std::make_shared<crypto::falcon512::ExpandedKeyPair>();
    expect(crypto::falcon512::expand_keypair_from_seed32(seed, *expanded),
           "expand keypair for multi-input tx, wallet, and P2P auth");
    Address signer_addr;
    expect(crypto::address_from_public_key(expanded->public_key, signer_addr),
           "derive signer address");

    // Multi-input transaction signing with ExpandedKeyPair.
    core::Transaction tx;
    tx.version = 2;
    tx.type = core::TransactionType::STANDARD;
    tx.timestamp = 1700000100;
    for (uint32_t i = 0; i < 4; ++i) {
        tx.inputs.push_back({make_digest(static_cast<uint8_t>(0x70 + i)), i});
    }
    tx.outputs.push_back({5 * COIN, signer_addr, {}});
    tx.sign(*expanded);
    expect(tx.verify(), "4-input tx signed via ExpandedKeyPair verifies strictly");
    expect(consensus::has_canonical_signature_encodings(tx),
           "all 4 inputs carry canonical Falcon-512 signatures");

    // Wallet signing uses RAM-only expanded cache and wipes it on lock().
    auto chain_state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
    const auto cb1 = core::Transaction::create_coinbase(1, signer_addr, 20 * COIN);
    const auto cb2 = core::Transaction::create_coinbase(2, signer_addr, 20 * COIN);
    expect(chain_state->apply_transaction(cb1, 1, true), "seed mature UTXO 1");
    expect(chain_state->apply_transaction(cb2, 2, true), "seed mature UTXO 2");
    expect(chain_state->set_height(200), "advance height past maturity");

    wallet::Wallet w;
    expect(w.import_private_key(seed, "cache-test"), "wallet imports private key");
    expect(w.enable_vault("test-wallet-pass-123!"), "wallet enables vault protection");
    expect(w.unlock("test-wallet-pass-123!", 60), "wallet unlocks vault");

    core::Transaction wallet_tx1;
    expect(w.create_transaction(signer_addr, 30 * COIN, consensus::params::MIN_TX_FEE, chain_state, wallet_tx1),
           "wallet builds & signs multi-input tx using cached ExpandedKeyPair");
    expect(wallet_tx1.inputs.size() == 2 && wallet_tx1.verify(),
           "wallet-signed multi-input tx verifies strictly");

    w.lock();
    expect(w.is_locked(), "wallet is locked");
    core::Transaction locked_tx;
    expect(!w.create_transaction(signer_addr, 5 * COIN, consensus::params::MIN_TX_FEE, chain_state, locked_tx),
           "locked wallet refuses to sign after expanded-key cache wipe");

    expect(w.unlock("test-wallet-pass-123!", 60), "wallet unlocks again");
    core::Transaction wallet_tx2;
    expect(w.create_transaction(signer_addr, 5 * COIN, consensus::params::MIN_TX_FEE, chain_state, wallet_tx2) &&
               wallet_tx2.verify(),
           "re-unlocked wallet transparently re-expands and signs");

    // P2P 3-round FalconAuthenticator using shared ExpandedKeyPair.
    network::FalconAuthenticator auth;
    const Hash256 binding = make_digest(0x88);
    std::shared_ptr<network::AuthSession> verifier;
    std::shared_ptr<network::AuthSession> prover;
    expect(auth.start_as_verifier(signer_addr, binding, verifier), "start verifier session");
    expect(auth.start_as_prover(expanded, binding, prover),
           "start prover session from shared ExpandedKeyPair");
    for (int round = 0; round < 3; ++round) {
        crypto::ChallengeData chal;
        crypto::ChallengeResponse resp;
        expect(auth.get_next_challenge(verifier, chal), "verifier generates challenge");
        expect(auth.handle_challenge(prover, chal, resp), "prover signs challenge with ExpandedKeyPair");
        expect(auth.verify_response(verifier, resp), "verifier accepts canonical response");
    }
    expect(auth.is_authenticated(verifier), "3-round P2P auth completed with cached ExpandedKeyPair");
}

} // namespace

int main() {
    try {
        consensus::SelectParams(consensus::Network::MAIN);
        test_golden_vectors_and_keygen_determinism();
        test_clean_and_avx2_cross_verification();
        test_canonical_encoding_and_negative_vectors();
        test_expanded_keypair_reuse_in_tx_wallet_and_p2p_auth();
        std::cout << "test_falcon512_security: " << checks << " checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_falcon512_security failed: " << e.what() << "\n";
        return 1;
    }
}
