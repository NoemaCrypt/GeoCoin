#include "chain_test_fixture.hpp"
#include "rpc_test_utils.hpp"
#include "sidechain_registry_fixture.hpp"
#include "tcp_test_client.hpp"
#include "wallet_state_fixture.hpp"
#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/proof_of_work.hpp"
#include "geocoin/consensus/sidechain_checkpoint.hpp"
#include "geocoin/consensus/sidechain_fee.hpp"
#include "geocoin/core/block.hpp"
#include "geocoin/core/blockchain.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/encryption.hpp"
#include "geocoin/crypto/falcon512.hpp"
#include "geocoin/crypto/geo_area.hpp"
#include "geocoin/crypto/signatures.hpp"
#include "geocoin/nft/nft_types.hpp"
#include "geocoin/network/mempool.hpp"
#include "geocoin/network/mempool_policy.hpp"
#include "geocoin/network/peer_manager.hpp"
#include "geocoin/network/peer_manager_internal.hpp"
#include "geocoin/rpc/rpc_blockchain_format.hpp"
#include "geocoin/rpc/rpc_security.hpp"
#include "geocoin/rpc/rpc_server.hpp"
#include "geocoin/state/records.hpp"
#include "geocoin/state/sidechain_projection.hpp"
#include "geocoin/state/state.hpp"
#include "geocoin/storage/block_storage.hpp"
#include "geocoin/storage/read_status.hpp"
#include "geocoin/storage/state_records.hpp"
#include "geocoin/utils/base64.hpp"
#include "geocoin/utils/bytes.hpp"
#include "geocoin/wallet/multisig.hpp"
#include "geocoin/wallet/multisig_service.hpp"
#include "geocoin/wallet/multisig_verifier.hpp"
#include "geocoin/wallet/wallet.hpp"
#include "geocoin/wallet/wallet_application_service.hpp"
#include "geocoin/network/messages.hpp"
#include "nlohmann_json.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace geocoin::rpc {
struct RPCServerTestAccess {
    static void configure_credentials(RPCServer& server) {
        server.rpc_user_ = "admin";
        server.rpc_password_ = "admin-pass";
        server.in_warmup_.store(false, std::memory_order_relaxed);
        server.warmup_status_.clear();
    }
    static json handle_call(RPCServer& server, const json& request, RPCAuthRole role) {
        return server.handle_rpc_call(request, role);
    }
};
} // namespace geocoin::rpc

namespace geocoin::network {
struct PeerManagerTestAccess {
    static std::unique_ptr<SecureChannel> activate_test_secure_channel(
        PeerManager& manager, const std::string& address) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto it = manager.peers_.find(address);
        if (it == manager.peers_.end() || !it->second.peer) return nullptr;
        const Hash256 binding = crypto::sha256(bytes(address.begin(), address.end()));
        SecureChannelKeyMaterial c{}, m{};
        std::fill(c.send_key.begin(), c.send_key.end(), 0x41);
        std::fill(c.receive_key.begin(), c.receive_key.end(), 0x42);
        std::fill(m.send_key.begin(), m.send_key.end(), 0x42);
        std::fill(m.receive_key.begin(), m.receive_key.end(), 0x41);
        std::fill(c.send_nonce_prefix.begin(), c.send_nonce_prefix.end(), 0x43);
        std::fill(c.receive_nonce_prefix.begin(), c.receive_nonce_prefix.end(), 0x44);
        std::fill(m.send_nonce_prefix.begin(), m.send_nonce_prefix.end(), 0x44);
        std::fill(m.receive_nonce_prefix.begin(), m.receive_nonce_prefix.end(), 0x43);
        c.channel_binding = binding;
        m.channel_binding = binding;
        auto client = std::make_unique<SecureChannel>(std::move(c));
        if (!it->second.peer->activate_secure_channel(std::move(m))) return nullptr;
        it->second.channel_binding = binding;
        it->second.secure_established = true;
        it->second.peer->set_state(PeerState::READY);
        return client;
    }

    static bool age_useful_message(
        PeerManager& manager, const std::string& address, std::chrono::seconds age) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto it = manager.peers_.find(address);
        if (it == manager.peers_.end() || !it->second.peer) return false;
        it->second.peer->set_state(PeerState::READY);
        it->second.last_useful_message_at = std::chrono::steady_clock::now() - age;
        return true;
    }

    static bool is_banned(PeerManager& manager, const std::string& endpoint) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        return manager.is_peer_banned_unlocked(endpoint);
    }
};
} // namespace geocoin::network

namespace {
using namespace geocoin;
using core::Transaction;
using core::TransactionType;
using test::expect;

int checks = 0;

void check(bool condition, const std::string& message) {
    ++checks;
    if (!condition) {
        throw std::runtime_error("FAIL: " + message);
    }
}

struct LocalSocketPair {
    int first = -1;
    int second = -1;
    LocalSocketPair() {
        int fds[2] = {-1, -1};
        if (test::make_test_socket_pair(fds)) {
            first = fds[0];
            second = fds[1];
        }
    }
    ~LocalSocketPair() {
        if (first >= 0) test::close_test_socket(first);
        if (second >= 0) test::close_test_socket(second);
    }
    int release_first() {
        const int fd = first;
        first = -1;
        return fd;
    }
    bool send_second(const bytes& data) const {
        if (second < 0) return false;
        return test::send_test_fd(second, data.data(), data.size(), 0) ==
            static_cast<ssize_t>(data.size());
    }
    explicit operator bool() const { return first >= 0 && second >= 0; }
};

// CRIT-1: Non-hierarchical MULTISIG_SPEND duplicate inputs & value conservation.
void test_crit1_multisig_spend_duplicate_input_and_inflation() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain chain;
    chain.state->set_activation_manifest(
        utils::ActivationManifest::fully_enabled_for_tests(consensus::Params().network_id()));

    const bytes key = test::make_key(42);
    const Address signer = test::address_from_seed(42);
    const auto ms = multisig::create_multisig_address(1, 1, {signer});
    const Address ms_addr(ms.address);

    // Mature coinbase at height 1 -> spend to multisig address at height 101.
    Transaction funding_cb;
    for (Height h = 1; h <= 100; ++h) {
        auto blk = chain.make_block();
        if (h == 1) funding_cb = blk.transactions.front();
        chain.append(blk);
    }
    constexpr Amount fee = 100000;
    Transaction to_ms;
    to_ms.version = 2;
    to_ms.type = TransactionType::STANDARD;
    to_ms.timestamp = chain.chain->get_tip()->get_block_time() + 1;
    to_ms.inputs = {{funding_cb.get_hash(), 0}};
    to_ms.outputs = {{10 * COIN, ms_addr, {}},
                     {funding_cb.outputs[0].value - 10 * COIN - fee, signer, {}}};
    to_ms.sign(key);
    {
        auto blk = chain.make_block();
        const Height h = chain.chain->get_tip()->height + 1;
        blk.transactions[0] = Transaction::create_coinbase(
            h, signer, consensus::ProofOfWork::calculate_block_reward(h), fee,
            chain.state->get_foundation_address());
        blk.transactions.push_back(to_ms);
        test::TestChain::seal(blk, chain.chain->get_tip());
        chain.append(blk);
    }

    // Attempt 1: Duplicate the 10 GC UTXO twice to spend 19 GC out of 10 GC.
    Transaction dup_spend = Transaction::create_multisig_spend(
        {{to_ms.get_hash(), 0}, {to_ms.get_hash(), 0}},
        {{19 * COIN, test::address_from_seed(77), {}}},
        {}, 1, 1);
    dup_spend.spend_participants = {signer};
    const auto dup_angle = Transaction::create_angle_commitment(
        ms_addr, dup_spend.get_hash_without_commitments(), key, signer,
        consensus::Params().network_id());
    dup_spend.angle_commitment_hashes = {dup_angle.get_hash()};

    consensus::ValidationState vs;
    check(!consensus::check_transaction(dup_spend, vs) &&
              vs.get_reject_reason() == "bad-txns-inputs-duplicate",
          "CRIT-1 consensus::check_transaction rejects duplicate MULTISIG_SPEND inputs");
    check(chain.state->calculate_transaction_fee(dup_spend) == 0,
          "CRIT-1 calculate_transaction_fee returns 0 for duplicate inputs");

    network::Mempool pool(chain.state);
    check(pool.add_transaction(dup_angle), "CRIT-1 commitment admitted");
    check(!chain.state->validate_transaction(dup_spend),
          "CRIT-1 ChainState::validate_transaction rejects duplicate MULTISIG_SPEND inputs");
    check(!pool.add_transaction(dup_spend),
          "CRIT-1 Mempool rejects duplicate MULTISIG_SPEND inputs");

    // Attempt 2: Single 10 GC input, output 50 GC (output > input inflation).
    Transaction inflate_spend = Transaction::create_multisig_spend(
        {{to_ms.get_hash(), 0}},
        {{50 * COIN, test::address_from_seed(78), {}}},
        {}, 1, 1);
    inflate_spend.spend_participants = {signer};
    const auto inf_angle = Transaction::create_angle_commitment(
        ms_addr, inflate_spend.get_hash_without_commitments(), key, signer,
        consensus::Params().network_id());
    inflate_spend.angle_commitment_hashes = {inf_angle.get_hash()};
    check(pool.add_transaction(inf_angle), "CRIT-1 inflation test commitment admitted");
    check(!chain.state->validate_transaction(inflate_spend),
          "CRIT-1 ChainState::validate_transaction rejects MULTISIG_SPEND with outputs > inputs");
    check(!pool.add_transaction(inflate_spend),
          "CRIT-1 Mempool rejects MULTISIG_SPEND with outputs > inputs");

    // HIGH-D: MULTISIG_SPEND with dummy witness.public_key rejected by hardening/mempool
    // and writes 0 wpk: records even if applied directly.
    Transaction valid_spend = Transaction::create_multisig_spend(
        {{to_ms.get_hash(), 0}},
        {{10 * COIN - fee, test::address_from_seed(79), {}}},
        {}, 1, 1);
    valid_spend.spend_participants = {signer};
    const auto ok_angle = Transaction::create_angle_commitment(
        ms_addr, valid_spend.get_hash_without_commitments(), key, signer,
        consensus::Params().network_id());
    valid_spend.angle_commitment_hashes = {ok_angle.get_hash()};
    core::TxWitness dummy_w;
    dummy_w.public_key.assign(consensus::params::WITNESS_PUBKEY_SIZE, 0x5A);
    dummy_w.public_key_hash = crypto::sha256(dummy_w.public_key);
    valid_spend.witnesses = {dummy_w};

    network::MempoolPolicyConfig policy_cfg;
    std::string policy_reason;
    check(!network::MempoolPolicy::check(valid_spend, *chain.state, fee, policy_cfg, &policy_reason) &&
              policy_reason == "unexpected-witness",
          "HIGH-D MempoolPolicy rejects MULTISIG_SPEND carrying non-empty witnesses");

    core::Block dummy_blk;
    dummy_blk.transactions = {
        Transaction::create_coinbase(10, signer, COIN),
        valid_spend
    };
    consensus::ValidationState h_state;
    check(!consensus::check_block_transaction_hardening(dummy_blk, 10, h_state) &&
              h_state.get_reject_reason() == "bad-txns-unexpected-witness",
          "HIGH-D check_block_transaction_hardening rejects MULTISIG_SPEND witness post-activation");

    // Pre-activation block applying valid_spend still MUST NOT pollute wpk: cache.
    consensus::SelectParams(consensus::Network::MAIN);
    const Height pre_act = consensus::Params().transaction_hardening_activation_height() - 1;
    check(consensus::check_block_transaction_hardening(dummy_blk, pre_act, h_state),
          "HIGH-D pre-activation block stays soft-fork compatible");
    check(!chain.state->has_witness_pubkey(dummy_w.public_key_hash),
          "HIGH-D wpk cache does not contain dummy witness pubkey");
    consensus::SelectParams(consensus::Network::LOADNET);
}

// CRIT-2: Sidechain mempool quotas, no-op committee rotation, and full-mempool eviction defense.
void test_crit2_sidechain_mempool_quotas_and_eviction() {
    consensus::SelectParams(consensus::Network::MAIN);
    const Height act = consensus::Params().transaction_hardening_activation_height();
    test::SidechainRegistryFixture f;
    f.registry.fee_bps = 0;
    f.registry.issuance_limit = 1000 * COIN;
    f.registry.total_issued = 0;
    f.deposit.amount = 10 * COIN; // Deposit backs one full-deposit checkpoint fee, not two.

    auto db = std::make_unique<state::MemoryStorage>();
    expect(db->put_metadata("chainstate_height", utils::encode_u64_le(act - 5)), "seed height");
    expect(db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo count");
    expect(db->put_metadata("idx_epoch", bytes(32, '1')), "seed idx_epoch");
    for (const auto& [k, v] : f.records("valid")) {
        expect(db->put_metadata(k, v), "seed sidechain");
    }
    auto st = std::make_shared<state::ChainState>(std::move(db));
    st->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));

    // Seed mature UTXOs for honest paying standard transactions.
    const Address payer = test::address_from_seed(120);
    const bytes payer_key = test::make_key(120);
    std::vector<Transaction> fundings;
    for (int i = 0; i < 4; ++i) {
        auto cb = Transaction::create_coinbase(static_cast<Height>(i + 1), payer, 10 * COIN);
        expect(st->apply_transaction(cb, static_cast<Height>(i + 1), true), "seed payer coinbase");
        fundings.push_back(cb);
    }

    auto make_mint = [&](Timestamp ts, Amount amt) {
        Transaction tx;
        tx.type = TransactionType::MINT_SIDECHAIN;
        tx.timestamp = ts;
        tx.sidechain_id = f.id;
        tx.sidechain_owner = f.deposit.owner;
        tx.sidechain_amount = amt;
        tx.sidechain_committee_id = f.registry.committee_id;
        tx.sidechain_committee_signatures = {crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(tx)), test::make_key(111))};
        return tx;
    };

    // 1. No-op UPDATE_SIDECHAIN_COMMITTEE (C -> C) rejected in relay/hardening, allowed pre-activation.
    Transaction noop_cu;
    noop_cu.type = TransactionType::UPDATE_SIDECHAIN_COMMITTEE;
    noop_cu.timestamp = 1700001000;
    noop_cu.sidechain_id = f.id;
    noop_cu.sidechain_owner = f.deposit.owner;
    noop_cu.sidechain_committee_m = f.registry.committee_m;
    noop_cu.sidechain_committee_n = f.registry.committee_n;
    noop_cu.sidechain_committee_members = f.registry.committee_members;
    noop_cu.sidechain_committee_id = f.registry.committee_id;
    noop_cu.sidechain_committee_signatures = {crypto::sign_recoverable_message(
        crypto::sha256(core::build_sidechain_payload_for_signing(noop_cu)), test::make_key(111))};
    check(!st->validate_transaction(noop_cu),
          "CRIT-2 relay rejects no-op UPDATE_SIDECHAIN_COMMITTEE (C -> C)");
    check(st->apply_transaction(noop_cu, act - 4, false),
          "CRIT-2 pre-activation block validation preserves soft-fork compatibility for C -> C");

    // 2. Per-sidechain cap (kMaxPendingSidechainTxsPerSidechain = 8) & committee update cap (1).
    network::Mempool pool(st);
    for (size_t i = 0; i < network::Mempool::kMaxPendingSidechainTxsPerSidechain; ++i) {
        check(pool.add_transaction(make_mint(1700002000 + i, COIN)),
              "CRIT-2 admits sidechain tx within per-sidechain quota");
    }
    check(!pool.add_transaction(make_mint(1700002999, COIN)),
          "CRIT-2 rejects sidechain tx beyond kMaxPendingSidechainTxsPerSidechain");

    pool.clear();
    auto make_committee_update = [&](uint8_t new_member_seed, Timestamp ts) {
        Transaction tx;
        tx.type = TransactionType::UPDATE_SIDECHAIN_COMMITTEE;
        tx.timestamp = ts;
        tx.sidechain_id = f.id;
        tx.sidechain_owner = f.deposit.owner;
        tx.sidechain_committee_m = 1;
        tx.sidechain_committee_n = 1;
        tx.sidechain_committee_members = {test::address_from_seed(new_member_seed)};
        tx.sidechain_committee_id = consensus::compute_sidechain_committee_id(
            1, 1, tx.sidechain_committee_members);
        tx.sidechain_committee_signatures = {crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(tx)), test::make_key(111))};
        return tx;
    };
    check(pool.add_transaction(make_committee_update(121, 1700003000)),
          "CRIT-2 admits first committee update");
    check(!pool.add_transaction(make_committee_update(122, 1700003001)),
          "CRIT-2 rejects second pending committee update for same sidechain");

    // 3. Conflicting deposit-backed sidechain tx cannot evict paying STANDARD tx from full mempool.
    pool.clear();
    Transaction pay1;
    pay1.version = 2;
    pay1.type = TransactionType::STANDARD;
    pay1.timestamp = 1700004000;
    pay1.inputs = {{fundings[0].get_hash(), 0}};
    pay1.outputs = {{fundings[0].outputs[0].value - 100000, test::address_from_seed(123), {}}};
    pay1.sign(payer_key);

    // High-fee checkpoint taking entire deposit (2 * MIN_TX_FEE) once.
    auto make_cp = [&](Height cp_h, Amount cp_fee) {
        core::BatchCheckpointItem item;
        item.sidechain_id = f.id;
        item.checkpoint_height = cp_h;
        item.version = consensus::params::FINANCIAL_CHECKPOINT_VERSION;
        item.committee_id = f.registry.committee_id;
        item.fee = cp_fee;
        const auto root = consensus::sidechain_checkpoint::build_financial_supply_leaf_v2(
            f.id, cp_h, 0);
        item.checkpoint = consensus::sidechain_checkpoint::build_financial_commitment_v2(
            f.id, root, cp_h, 0);
        item.proof = consensus::sidechain_checkpoint::build_financial_proof_v2(root, cp_h, 0, 0, {});
        item.committee_signatures = {crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_batch_checkpoint_payload_for_signing(item)),
            test::make_key(111))};
        Transaction tx;
        tx.type = TransactionType::BATCH_SIDECHAIN_CHECKPOINT;
        tx.sidechain_batch_checkpoints = {item};
        return tx;
    };
    const auto cp1 = make_cp(121, f.deposit.amount);
    const auto cp2 = make_cp(122, f.deposit.amount);
    const size_t exact_cap = pay1.serialize().size() + cp1.serialize().size();
    pool.set_max_size(exact_cap);
    check(pool.add_transaction(pay1), "CRIT-2 honest standard tx enters pool");
    check(pool.add_transaction(cp1), "CRIT-2 first deposit-backed checkpoint fills pool");
    check(!pool.add_transaction(cp2),
          "CRIT-2 conflicting second checkpoint over same deposit cannot evict honest standard tx");
    check(pool.has_transaction(pay1.get_hash()),
          "CRIT-2 honest standard tx survives full-mempool sidechain conflict attack");
}

// CRIT-3: Failed multi-block reorg longer than undo_retention_depth rolls back cleanly.
void test_crit3_failed_deep_reorg_preserves_undo() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain chain;
    chain.state->set_undo_retention_depth(2);

    // Build active chain A: genesis -> A1 -> A2 -> A3.
    const auto a1 = chain.make_block();
    chain.append(a1);
    const auto a2 = chain.make_block();
    chain.append(a2);
    const auto a3 = chain.make_block();
    chain.append(a3);
    const Hash256 old_tip = a3.get_hash();

    // Build competing fork B from genesis with 4 blocks (more work than A3),
    // where B4 passes check_block/accept_block (valid PoW/header) but fails
    // apply_block due to spending a nonexistent UTXO!
    const auto* gen_idx = chain.chain->get_active_chain()[0];
    expect(gen_idx != nullptr, "genesis index exists");

    auto make_fork_block = [&](const chain::BlockIndex* prev, uint32_t ts_bump,
                               const std::vector<Transaction>& extra) {
        core::Block blk;
        blk.header.version = 1;
        blk.header.prev_block_hash = prev->get_block_hash();
        blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME + ts_bump;
        blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
        blk.transactions.push_back(Transaction::create_coinbase(
            prev->height + 1, test::address_from_seed(99),
            consensus::ProofOfWork::calculate_block_reward(prev->height + 1),
            0, chain.state->get_foundation_address()));
        blk.transactions.front().timestamp = blk.header.timestamp;
        for (const auto& tx : extra) blk.transactions.push_back(tx);
        test::TestChain::seal(blk, prev);
        return blk;
    };

    const auto b1 = make_fork_block(gen_idx, 1, {});
    const auto* b1_idx = chain.accept(b1);
    const auto b2 = make_fork_block(b1_idx, 1, {});
    const auto* b2_idx = chain.accept(b2);
    const auto b3 = make_fork_block(b2_idx, 1, {});
    const auto* b3_idx = chain.accept(b3);

    // B4 includes a signed tx referencing a nonexistent input UTXO so check_block
    // passes, accept_block stores it, and apply_block fails on B4 (height 4 > depth 2).
    Transaction bad_tx;
    bad_tx.version = 2;
    bad_tx.type = TransactionType::STANDARD;
    bad_tx.timestamp = b3.header.timestamp + 10;
    bad_tx.inputs = {{test::hash_from_seed(201), 0}};
    bad_tx.outputs = {{COIN, test::address_from_seed(98), {}}};
    bad_tx.sign(test::make_key(99));
    const auto b4 = make_fork_block(b3_idx, 1, {bad_tx});

    consensus::ValidationState vs;
    const bool accepted = chain.chain->process_new_block(b4, vs);
    check(!accepted, "CRIT-3 competing fork with invalid B4 fails activation");
    check(chain.chain->get_tip()->get_block_hash() == old_tip,
          "CRIT-3 active chain cleanly rolled back to old tip A3");
    check(chain.state->get_tip_hash() == old_tip && chain.state->get_height() == 3,
          "CRIT-3 ChainState cleanly rolled back to A3");
    state::BlockUndo undo;
    check(chain.state->load_block_undo(old_tip, undo),
          "CRIT-3 active tip undo record survived failed deep reorg");
}

// HIGH-A: Base58 embedded NUL byte rejection.
void test_highA_base58_embedded_nul() {
    const Address valid = test::address_from_seed(51);
    check(crypto::verify_address(valid), "HIGH-A valid address passes");

    std::string with_nul = valid.str();
    with_nul.push_back('\0');
    check(!crypto::verify_address(Address(with_nul)),
          "HIGH-A address with trailing NUL byte is rejected");

    std::string mid_nul = valid.str();
    mid_nul[5] = '\0';
    check(!crypto::verify_address(Address(mid_nul)),
          "HIGH-A address with embedded NUL byte is rejected");

    std::string b58_nul = "123";
    b58_nul.push_back('\0');
    b58_nul += "45";
    check(crypto::base58_decode(b58_nul).empty(),
          "HIGH-A base58_decode rejects string containing embedded NUL byte");

    // F-CORE-07 & F-TOOLS-02: Oversized address strings rejected in O(1) before Base58 decode.
    check(!crypto::verify_address(Address("GEO" + std::string(100000, '1'))),
          "F-CORE-07 verify_address rejects 100KB GEO address without O(N^2) work");
    check(!crypto::verify_address(Address("GEOM" + std::string(100000, '1'))),
          "F-CORE-07 verify_address rejects 100KB GEOM address without O(N^2) work");
    check(!crypto::verify_address(Address("GEO" + std::string(36, '1'))),
          "F-CORE-07 verify_address rejects 36-char Base58 payload for GEO");
    check(!crypto::verify_address(Address("GEOM")),
          "F-CORE-07 verify_address rejects empty Base58 payload for GEOM");
    const auto valid_ms = multisig::create_multisig_address(1, 1, {valid});
    check(crypto::verify_address(Address(valid_ms.address)),
          "F-CORE-07 valid GEOM multisig address remains accepted");

    // F-NODE-05: Strict RFC 4648 base64_decode (no OOB write on unpadded/malformed input)
    // and base64_encoded_size overflow protection.
    {
        std::array<uint8_t, 16> guard{};
        guard.fill(0xA5);
        for (const std::string bad : {
                 "A", "AB", "ABC", "AAAAAB",
                 "====", "A===", "AA=A", "AA==AAAA", "AAA=AAAA",
                 "AB==", "AAB="}) {
            auto res = utils::base64_decode(guard.data(), bad.data(), bad.size());
            check(res.first == 0 && res.second == 0,
                  "F-NODE-05 base64_decode rejects malformed input: " + bad);
        }
        // Zero-length output buffer canary: "AB" has base64_decoded_size(2) == 0 and must NOT write.
        uint8_t canary = 0x5A;
        auto unpadded = utils::base64_decode(&canary, "AB", 2);
        check(unpadded.first == 0 && unpadded.second == 0 && canary == 0x5A,
              "F-NODE-05 base64_decode does not write OOB on 2-byte unpadded input");

        uint8_t out[16]{};
        auto r1 = utils::base64_decode(out, "AA==", 4);
        check(r1.first == 1 && r1.second == 4 && out[0] == 0x00,
              "F-NODE-05 base64_decode accepts canonical == padded quartet");
        auto r2 = utils::base64_decode(out, "AAA=", 4);
        check(r2.first == 2 && r2.second == 4 && out[0] == 0x00 && out[1] == 0x00,
              "F-NODE-05 base64_decode accepts canonical = padded quartet");
        auto r3 = utils::base64_decode(out, "Zm9vYmFy", 8);
        check(r3.first == 6 && r3.second == 8 && std::string(reinterpret_cast<char*>(out), 6) == "foobar",
              "F-NODE-05 base64_decode decodes canonical RFC 4648 vector");

        constexpr size_t kMaxRaw = ((std::numeric_limits<size_t>::max)() / 4) * 3;
        check(utils::base64_encoded_size(kMaxRaw) == (std::numeric_limits<size_t>::max)() - 3,
              "F-NODE-05 base64_encoded_size handles exact max non-overflowing input");
        bool threw_boundary = false;
        try {
            (void)utils::base64_encoded_size(kMaxRaw + 1);
        } catch (const std::length_error&) {
            threw_boundary = true;
        }
        check(threw_boundary, "F-NODE-05 base64_encoded_size throws length_error on overflow");
        bool threw_max = false;
        try {
            (void)utils::base64_encoded_size((std::numeric_limits<size_t>::max)());
        } catch (const std::length_error&) {
            threw_max = true;
        }
        check(threw_max, "F-NODE-05 base64_encoded_size throws length_error on SIZE_MAX");
    }
}

// HIGH-B & HIGH-C: ChainState::apply_block hardening/empty checks, owner-signed sidechain
// tx verification in validate_transaction, and Block::verify() hardening.
void test_highBC_apply_block_and_sidechain_signature_and_block_verify() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain chain;

    // Empty block rejected by both Block::verify() and ChainState::apply_block().
    core::Block empty_blk;
    check(!empty_blk.verify(), "HIGH-C Block::verify rejects empty block");
    consensus::ValidationState empty_vs;
    check(!chain.state->apply_block(empty_blk, empty_vs) &&
              empty_vs.get_reject_reason() == "bad-blk-length",
          "HIGH-B ChainState::apply_block rejects empty block with bad-blk-length");

    // Block::verify() rejects dangling ANGLE_COMMITMENT violating angle package rules.
    const Address signer = test::address_from_seed(42);
    const auto ms = multisig::create_multisig_address(1, 1, {signer});
    core::Block bad_pkg_blk = chain.make_block();
    bad_pkg_blk.transactions.push_back(Transaction::create_angle_commitment(
        Address(ms.address), test::hash_from_seed(88), test::make_key(42), signer,
        consensus::Params().network_id()));
    test::TestChain::seal(bad_pkg_blk, chain.chain->get_tip());
    check(!bad_pkg_blk.verify(),
          "HIGH-C Block::verify rejects unconsumed ANGLE_COMMITMENT via check_block_angle_package");

    // ChainState::apply_block rejects non-canonical padded signature at activation height.
    Transaction funding_cb;
    for (Height h = 1; h <= 100; ++h) {
        auto blk = chain.make_block();
        if (h == 1) funding_cb = blk.transactions.front();
        chain.append(blk);
    }
    Transaction padded_tx;
    padded_tx.version = 2;
    padded_tx.type = TransactionType::STANDARD;
    padded_tx.timestamp = chain.chain->get_tip()->get_block_time() + 1;
    padded_tx.inputs = {{funding_cb.get_hash(), 0}};
    padded_tx.outputs = {{funding_cb.outputs[0].value - 100000, test::address_from_seed(43), {}}};
    padded_tx.sign(test::make_key(42));
    padded_tx.witnesses[0].signature.resize(666, 0x00);
    padded_tx.inputs[0].signature_hash = crypto::sha256(padded_tx.witnesses[0].signature);
    core::Block padded_blk = chain.make_block();
    const Height h = chain.chain->get_tip()->height + 1;
    padded_blk.transactions[0] = Transaction::create_coinbase(
        h, signer, consensus::ProofOfWork::calculate_block_reward(h), 100000,
        chain.state->get_foundation_address());
    padded_blk.transactions.push_back(padded_tx);
    test::TestChain::seal(padded_blk, chain.chain->get_tip());
    consensus::ValidationState pad_vs;
    check(!chain.state->apply_block(padded_blk, pad_vs, /*already_verified=*/true) &&
              pad_vs.get_reject_reason() == "bad-txns-noncanonical-signature",
          "HIGH-B ChainState::apply_block enforces transaction hardening even when already_verified=true");

    // HIGH-C: Unsigned/forged input-free owner-signed sidechain transactions rejected by validate_transaction.
    consensus::SelectParams(consensus::Network::MAIN);
    test::SidechainRegistryFixture sf;
    auto db = std::make_unique<state::MemoryStorage>();
    expect(db->put_metadata("chainstate_height", utils::encode_u64_le(100)), "seed height");
    expect(db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo");
    expect(db->put_metadata("idx_epoch", bytes(32, '1')), "seed epoch");
    for (const auto& [k, v] : sf.records("unregistered")) {
        expect(db->put_metadata(k, v), "seed deposit");
    }
    auto st = std::make_shared<state::ChainState>(std::move(db));
    st->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));

    Transaction unsigned_spend_dep;
    unsigned_spend_dep.type = TransactionType::SPEND_DEPOSIT;
    unsigned_spend_dep.timestamp = 1700000000;
    unsigned_spend_dep.sidechain_id = sf.id;
    unsigned_spend_dep.sidechain_owner = sf.deposit.owner;
    unsigned_spend_dep.sidechain_amount = COIN;
    unsigned_spend_dep.outputs = {{COIN, test::address_from_seed(115), {}}};
    // Deliberately omit sidechain_signature!
    check(!st->validate_transaction(unsigned_spend_dep),
          "HIGH-C ChainState::validate_transaction rejects unsigned SPEND_DEPOSIT");

    Transaction unsigned_issue;
    unsigned_issue.type = TransactionType::ISSUE_SIDECHAIN;
    unsigned_issue.timestamp = 1700000001;
    unsigned_issue.sidechain_id = sf.id;
    unsigned_issue.sidechain_owner = sf.deposit.owner;
    unsigned_issue.sidechain_checkpoint = sf.id;
    unsigned_issue.sidechain_token_symbol = "TST";
    unsigned_issue.sidechain_multiplier = consensus::params::MIN_SIDECHAIN_MULTIPLIER;
    unsigned_issue.sidechain_max_multiplier = consensus::params::MIN_SIDECHAIN_MULTIPLIER;
    unsigned_issue.sidechain_fee_bps = 0;
    unsigned_issue.sidechain_committee_m = 1;
    unsigned_issue.sidechain_committee_n = 1;
    unsigned_issue.sidechain_committee_members = {sf.deposit.owner};
    unsigned_issue.sidechain_committee_id = consensus::compute_sidechain_committee_id(
        1, 1, unsigned_issue.sidechain_committee_members);
    check(!st->validate_transaction(unsigned_issue),
          "HIGH-C ChainState::validate_transaction rejects unsigned ISSUE_SIDECHAIN");
}

// HIGH-E: Empty Blockchain::prune_history() does not underflow Height.
void test_highE_empty_blockchain_prune_no_underflow() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-empty-prune");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};
    auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
    auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
    core::Blockchain empty_bc(state, blocks); // Deliberately NOT initialized!
    check(empty_bc.get_tip() == nullptr, "HIGH-E uninitialized blockchain has null tip");
    check(empty_bc.prune_history(10, true),
          "HIGH-E prune_history on empty blockchain returns true without UINT64_MAX underflow");
}

// HIGH-F: project_block_transaction_fees handles intra-block STANDARD -> LOCK_DEPOSIT -> ISSUE -> MINT.
void test_highF_project_block_fees_same_block_lock_deposit() {
    consensus::SelectParams(consensus::Network::MAIN);
    const Height height = 200;
    const bytes owner_key = test::make_key(161);
    const Address owner_addr = test::address_from_seed(161);
    const Hash256 sid = test::hash_from_seed(162);

    auto db = std::make_unique<state::MemoryStorage>();
    expect(db->put_metadata("chainstate_height", utils::encode_u64_le(height - 1)), "seed height");
    expect(db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo");
    expect(db->put_metadata("idx_epoch", bytes(32, '1')), "seed epoch");
    auto st = std::make_shared<state::ChainState>(std::move(db));
    expect(st->set_height(height - 1), "set height");

    const auto funding = Transaction::create_coinbase(1, owner_addr, 50 * COIN);
    expect(st->apply_transaction(funding, 1, true), "seed mature funding");

    // Tx0: STANDARD splits funding into 20 GC output for LOCK_DEPOSIT.
    constexpr Amount std_fee = 50000;
    Transaction split_tx;
    split_tx.version = 2;
    split_tx.type = TransactionType::STANDARD;
    split_tx.timestamp = 1700000001;
    split_tx.inputs = {{funding.get_hash(), 0}};
    split_tx.outputs = {{20 * COIN, owner_addr, {}},
                        {funding.outputs[0].value - 20 * COIN - std_fee, owner_addr, {}}};
    split_tx.sign(owner_key);

    // Tx1: LOCK_DEPOSIT spends split_tx:0 (created earlier in the SAME block!).
    constexpr Amount lock_fee = 20000;
    constexpr Amount dep_amt = 10 * COIN;
    Transaction lock_tx;
    lock_tx.type = TransactionType::LOCK_DEPOSIT;
    lock_tx.timestamp = 1700000002;
    lock_tx.sidechain_id = sid;
    lock_tx.sidechain_owner = owner_addr;
    lock_tx.sidechain_amount = dep_amt;
    lock_tx.sidechain_unlock_height = 1000;
    lock_tx.inputs = {{split_tx.get_hash(), 0}};
    lock_tx.outputs = {{20 * COIN - dep_amt - lock_fee, owner_addr, {}}};
    lock_tx.sidechain_signature = crypto::sign_recoverable_message(
        crypto::sha256(core::build_sidechain_payload_for_signing(lock_tx)), owner_key);
    lock_tx.sign(owner_key);

    // Tx2: ISSUE_SIDECHAIN on the same-block deposit.
    const std::vector<Address> members = {owner_addr};
    const Hash256 cid = consensus::compute_sidechain_committee_id(1, 1, members);
    Transaction issue_tx;
    issue_tx.type = TransactionType::ISSUE_SIDECHAIN;
    issue_tx.timestamp = 1700000003;
    issue_tx.sidechain_id = sid;
    issue_tx.sidechain_owner = owner_addr;
    issue_tx.sidechain_checkpoint = sid;
    issue_tx.sidechain_token_symbol = "SBF";
    issue_tx.sidechain_multiplier = consensus::params::MIN_SIDECHAIN_MULTIPLIER;
    issue_tx.sidechain_max_multiplier = consensus::params::MIN_SIDECHAIN_MULTIPLIER;
    issue_tx.sidechain_fee_bps = 50;
    issue_tx.sidechain_committee_m = 1;
    issue_tx.sidechain_committee_n = 1;
    issue_tx.sidechain_committee_members = members;
    issue_tx.sidechain_committee_id = cid;
    issue_tx.sidechain_signature = crypto::sign_recoverable_message(
        crypto::sha256(core::build_sidechain_payload_for_signing(issue_tx)), owner_key);

    // Tx3: MINT_SIDECHAIN priced at the newly created 50 bps registry.
    constexpr Amount mint_amt = 5 * COIN;
    Transaction mint_tx;
    mint_tx.type = TransactionType::MINT_SIDECHAIN;
    mint_tx.timestamp = 1700000004;
    mint_tx.sidechain_id = sid;
    mint_tx.sidechain_owner = owner_addr;
    mint_tx.sidechain_amount = mint_amt;
    mint_tx.sidechain_committee_id = cid;
    mint_tx.sidechain_committee_signatures = {crypto::sign_recoverable_message(
        crypto::sha256(core::build_sidechain_payload_for_signing(mint_tx)), owner_key)};

    const std::vector<Transaction> txs{split_tx, lock_tx, issue_tx, mint_tx};
    const auto fees = st->project_block_transaction_fees(txs, 0, height);
    check(fees.size() == 4, "HIGH-F projected fee vector size is 4");
    check(fees[0] == std_fee, "HIGH-F split tx fee matches");
    check(fees[1] == lock_fee, "HIGH-F same-block LOCK_DEPOSIT fee matches");
    check(fees[2] == consensus::calc_sidechain_fee(0, 50), "HIGH-F ISSUE_SIDECHAIN fee matches");
    check(fees[3] == consensus::calc_sidechain_fee(mint_amt, 50),
          "HIGH-F MINT_SIDECHAIN fee uses same-block registry built on same-block LOCK_DEPOSIT");
}

// HIGH-K: P2P GETHEADERS/GETBLOCKS rate limits, misbehaving_peer temp-ban, and
// idle/crowded authenticated inbound eviction.
void test_highK_p2p_rate_limit_ban_and_eviction() {
    consensus::SelectParams(consensus::Network::MAIN);
    const bytes node_key = test::make_key(170);

    // 1. GETHEADERS rate limit triggers policy disconnect.
    {
        network::PeerManager pm;
        LocalSocketPair sp;
        expect(static_cast<bool>(sp), "socketpair available");
        const std::string addr = "127.0.10.1:3030";
        expect(pm.add_inbound_peer(sp.release_first(), addr, node_key), "add inbound peer");
        auto ch = network::PeerManagerTestAccess::activate_test_secure_channel(pm, addr);
        expect(ch != nullptr, "activate test secure channel");

        network::GetBlocksMessage gh;
        gh.version = 1;
        const bytes frame = network::create_message(network::MessageType::GETHEADERS, gh.serialize());
        for (size_t i = 0; i <= network::detail::kPolicyMaxGetHeadersMsgsPerWindow; ++i) {
            bytes rec;
            expect(ch->protect(frame, rec), "protect getheaders");
            (void)sp.send_second(rec);
        }
        pm.update();
        const auto rejects = pm.get_policy_reject_counters();
        check(rejects.count("getheaders-rate-limit") > 0 && rejects.at("getheaders-rate-limit") >= 1,
              "HIGH-K GETHEADERS flood triggers getheaders-rate-limit");
        check(pm.get_peer(addr) == nullptr, "HIGH-K GETHEADERS flooder is disconnected");
    }

    // 2. misbehaving_peer(peer, 100, ...) temp-bans IP and rejects immediate reconnect.
    {
        network::PeerManager pm;
        LocalSocketPair sp1, sp2;
        const std::string addr1 = "127.0.10.2:3031";
        const std::string addr2 = "127.0.10.2:3032";
        expect(pm.add_inbound_peer(sp1.release_first(), addr1, node_key), "add peer to penalize");
        auto peer = pm.get_peer(addr1);
        expect(peer != nullptr, "peer handle exists");
        check(pm.misbehaving_peer(peer, 100, "sync-invalid-blocks"),
              "HIGH-K misbehaving_peer accepts valid peer");
        check(pm.get_peer(addr1) == nullptr, "HIGH-K penalized peer disconnected");
        check(network::PeerManagerTestAccess::is_banned(pm, addr1),
              "HIGH-K misbehaving_peer temp-bans peer IP");
        check(!pm.add_inbound_peer(sp2.release_first(), addr2, node_key),
              "HIGH-K temp-banned IP cannot immediately reconnect on another port");
    }

    // 3. Full inbound pool evicts long-idle authenticated inbound peer.
    {
        network::PeerManager pm;
        pm.set_max_peers(1, 0);
        LocalSocketPair sp1, sp2;
        const std::string idle_addr = "127.0.11.1:3030";
        const std::string fresh_addr = "127.0.12.1:3030";
        expect(pm.add_inbound_peer(sp1.release_first(), idle_addr, node_key), "add first peer");
        expect(network::PeerManagerTestAccess::age_useful_message(
                   pm, idle_addr, std::chrono::minutes(10)),
               "mark first peer READY and idle > 5 min");
        check(pm.add_inbound_peer(sp2.release_first(), fresh_addr, node_key),
              "HIGH-K full inbound pool evicts long-idle authenticated peer");
        check(pm.get_peer(idle_addr) == nullptr && pm.get_peer(fresh_addr) != nullptr,
              "HIGH-K idle authenticated peer replaced by fresh inbound peer");
    }
}

// HIGH-L & HIGH-M: RPC constant-time equals, >10 GC fee cap, delegation_proof_to_json
// revocation flag, and Mempool NFT_CREATE duplicate conflict + non-destructive commitment rejection.
void test_highLM_rpc_and_mempool_guards() {
    consensus::SelectParams(consensus::Network::LOADNET);

    // 1. Keyed HMAC-SHA256 secure_string_equals.
    check(rpc::secure_string_equals("", ""), "HIGH-L empty strings equal");
    check(rpc::secure_string_equals("s3cr3t-pass", "s3cr3t-pass"), "HIGH-L matching strings equal");
    check(!rpc::secure_string_equals("s3cr3t-pass", "s3cr3t-pas"), "HIGH-L different lengths unequal");
    check(!rpc::secure_string_equals("s3cr3t-pass", "s3cr3t-pasS"), "HIGH-L 1-bit diff unequal");

    // 2. sendtoaddress rejects accidental > 10 GC fee (GC vs angles guard).
    test::TestChain chain;
    auto wallet = std::make_shared<wallet::Wallet>();
    expect(wallet->import_private_key(test::make_key(42), "rpc-fee-test"), "import key");
    auto mempool = std::make_shared<network::Mempool>(chain.state);
    rpc::RPCServer server;
    rpc::RPCServerContext ctx;
    ctx.blockchain = chain.chain;
    ctx.chain_state = chain.state;
    ctx.mempool = mempool;
    ctx.wallet = wallet;
    expect(server.set_context(std::move(ctx)), "set RPC context");
    rpc::RPCServerTestAccess::configure_credentials(server);

    const rpc::json bad_fee_req = {
        {"jsonrpc", "2.0"},
        {"id", 1},
        {"method", "sendtoaddress"},
        {"params", {test::address_from_seed(43).str(), 1.0, 1000.0}}
    };
    const rpc::json resp = rpc::RPCServerTestAccess::handle_call(server, bad_fee_req, rpc::RPCAuthRole::ADMIN);
    check(resp.contains("error") && !resp["error"].is_null() &&
              resp["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
          "HIGH-L sendtoaddress rejects fee > 10 GC with RPC_INVALID_PARAMETER");

    // 3. delegation_proof_to_json reports is_revoked=true and is_valid=false when revoked.
    Transaction dp;
    dp.type = TransactionType::DELEGATION_PROOF;
    dp.valid_from = 0;
    dp.valid_until = 0;
    const Hash256 dp_id = dp.get_hash();
    const std::string dp_hex = utils::hash256_to_hex(dp_id);
    const rpc::json before_revoke = rpc::delegation_proof_to_json(dp, dp_id, dp_hex, *chain.state);
    check(before_revoke["is_revoked"].get<bool>() == false &&
              before_revoke["is_valid"].get<bool>() == true,
          "HIGH-L unrevoked delegation proof reports is_revoked=false, is_valid=true");

    // Seed revocation metadata directly into MemoryStorage-backed ChainState.
    auto revoke_db = std::make_unique<state::MemoryStorage>();
    expect(revoke_db->put_metadata("chainstate_height", utils::encode_u64_le(1)), "seed height");
    expect(revoke_db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo");
    const std::string epoch_str(32, '1');
    expect(revoke_db->put_metadata("idx_epoch", bytes(epoch_str.begin(), epoch_str.end())), "seed epoch");
    expect(revoke_db->put_metadata("idx:" + epoch_str + ":rd:" + dp_hex, bytes{1}),
           "seed revoked delegation marker");
    state::ChainState revoked_state(std::move(revoke_db));
    check(revoked_state.is_delegation_revoked(dp_id), "fixture marks delegation revoked");
    const rpc::json after_revoke = rpc::delegation_proof_to_json(dp, dp_id, dp_hex, revoked_state);
    check(after_revoke["is_revoked"].get<bool>() == true &&
              after_revoke["is_valid"].get<bool>() == false,
          "HIGH-L revoked delegation proof reports is_revoked=true and is_valid=false");

    // 4. Mempool ANGLE_COMMITMENT rejection on full max_size must NOT evict existing commitment.
    const Address signer = test::address_from_seed(42);
    const auto ms = multisig::create_multisig_address(1, 1, {signer});
    const auto ac1 = Transaction::create_angle_commitment(
        Address(ms.address), test::hash_from_seed(210), test::make_key(42), signer,
        consensus::Params().network_id());
    const auto ac2 = Transaction::create_angle_commitment(
        Address(ms.address), test::hash_from_seed(211), test::make_key(42), signer,
        consensus::Params().network_id());
    network::Mempool tight_pool(chain.state);
    tight_pool.set_max_size(ac1.serialize().size());
    check(tight_pool.add_transaction(ac1), "HIGH-M first angle commitment enters tight pool");
    check(!tight_pool.add_transaction(ac2), "HIGH-M second angle commitment rejected by tight max_size");
    check(tight_pool.has_transaction(ac1.get_hash()),
          "HIGH-M rejected angle commitment did not evict existing valid commitment");
}

// Phase 2 (C-4, H-3, H-5): Wallet expanded key cache concurrency, GEOV meta_mac
// tamper detection, dangling-symlink backup rejection, and non-wallet chmod safety.
void test_phase2_wallet_race_mac_and_backup() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-p2-wallet");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};

    const std::string wallet_path = (dir / "vault.dat").string();
    wallet::Wallet w;
    expect(w.initialize(test::make_key(220)), "init primary key");
    expect(w.import_private_key(test::make_key(221), "secondary"), "import secondary key");
    expect(w.save_to_file(wallet_path, ""), "save initial wallet");
    expect(w.enable_vault("vault-secret-pass"), "enable vault");
    expect(w.unlock("vault-secret-pass", 60), "unlock vault");

    // 1. Concurrent signing vs lock/unlock must not race/UAF on ExpandedKeyPair cache (C-4).
    const Address primary_addr = w.get_address();
    const Address secondary_addr = test::address_from_seed(221);
    std::atomic<bool> stop{false};
    std::atomic<int> race_errors{0};
    std::thread locker([&]() {
        for (int i = 0; i < 6 && !stop.load(std::memory_order_relaxed); ++i) {
            w.lock();
            if (!w.unlock("vault-secret-pass", 60)) {
                race_errors.fetch_add(1, std::memory_order_relaxed);
                break;
            }
        }
        stop.store(true, std::memory_order_relaxed);
    });
    while (!stop.load(std::memory_order_relaxed)) {
        bytes pk;
        if (w.get_private_key(primary_addr, pk) && pk.size() == 32) {
            const Hash256 msg = test::hash_from_seed(222);
            const auto sig = crypto::sign_recoverable_message(msg, pk);
            if (sig.empty()) {
                race_errors.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    locker.join();
    check(race_errors.load() == 0, "P2-C4 concurrent lock/unlock + signing produces zero errors");
    expect(w.unlock("vault-secret-pass", 60), "re-unlock vault after concurrency test");
    expect(w.save(""), "persist vault with meta_mac");
    w.lock();

    // 2. Tampering primary address + recomputing outer SHA-256 must fail GEOV meta_mac (H-3).
    {
        std::ifstream in(wallet_path, std::ios::binary);
        bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        expect(raw.size() > 40, "vault file non-empty");
        auto doc = nlohmann::json::parse(raw.begin() + 8, raw.end() - 32);
        check(doc.contains("meta_mac"), "P2-H3 saved GEOV vault carries meta_mac");
        doc["primary"] = secondary_addr.str();
        const std::string dumped = doc.dump();
        bytes tampered{'G', 'E', 'O', 'V'};
        const uint32_t len = static_cast<uint32_t>(dumped.size());
        for (unsigned i = 0; i < 4; ++i) {
            tampered.push_back(static_cast<byte>((len >> (8 * i)) & 0xFF));
        }
        tampered.insert(tampered.end(), dumped.begin(), dumped.end());
        const Hash256 new_sha = crypto::sha256(tampered);
        tampered.insert(tampered.end(), new_sha.begin(), new_sha.end());

        const std::string tampered_path = (dir / "tampered-vault.dat").string();
        {
            std::ofstream out(tampered_path, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(tampered.data()), static_cast<std::streamsize>(tampered.size()));
        }
        wallet::Wallet auth_check;
        const auto res = auth_check.load_from_file_result(tampered_path, "vault-secret-pass", false);
        check(!res.ok() && res.error == wallet::WalletLoadError::AUTHENTICATION_FAILED,
              "P2-H3 password-authenticated GEOV load rejects tampered primary despite valid SHA-256");

        wallet::Wallet unlock_check;
        const auto pub_res = unlock_check.load_from_file_result(tampered_path, "", false);
        check(pub_res.ok(), "public locked metadata load opens tampered file before unlock");
        check(!unlock_check.unlock("vault-secret-pass", 60),
              "P2-H3 unlock() rejects GEOV vault with tampered primary address");
    }

    // 3. Wallet::backup rejects traversal and dangling symlinks; non-wallet files keep permissions (H-5).
    check(!w.backup((dir / ".." / "escaped-backup.dat").string()),
          "P2-H5 Wallet::backup rejects parent-directory traversal");
#ifndef _WIN32
    {
        const auto symlink_dest = dir / "dangling-link.dat";
        std::error_code ec;
        std::filesystem::create_symlink(dir / "nonexistent-target.dat", symlink_dest, ec);
        expect(!ec, "create dangling symlink fixture");
        check(!w.backup(symlink_dest.string()),
              "P2-H5 Wallet::backup refuses to follow/overwrite a dangling symlink");

        const auto plain_file = dir / "unrelated-0644.txt";
        {
            std::ofstream out(plain_file, std::ios::binary | std::ios::trunc);
            out << "NOT_A_WALLET_FILE_CONTENT";
        }
        expect(::chmod(plain_file.c_str(), 0644) == 0, "set 0644 on unrelated file");
        wallet::Wallet probe;
        const auto load_res = probe.load_from_file_result(plain_file.string(), "", false);
        check(!load_res.ok(), "non-wallet file fails to load");
        struct stat st {};
        expect(::stat(plain_file.c_str(), &st) == 0, "stat unrelated file");
        check((st.st_mode & 0777) == 0644,
              "P2-H5 loading an unrelated non-wallet file does not chmod it to 0600");
    }
#endif
}

// Phase 2 (C-1, C-3, H-2): Sidechain effective collateral cap after REDEEM_SIDECHAIN,
// CARD_PROGRAM_DEFINE corporate v1 issuer authentication, and Foundation no-op rejection.
void test_phase2_sidechain_collateral_card_issuer_and_foundation_noop() {
    consensus::SelectParams(consensus::Network::MAIN);

    // 1. C-1: After REDEEM_SIDECHAIN drains L1 deposit, unbacked MINT_SIDECHAIN is rejected under hardening.
    {
        const Height height = 200;
        const bytes owner_key = test::make_key(230);
        const Address owner_addr = test::address_from_seed(230);
        const Hash256 sid = test::hash_from_seed(231);

        auto db = std::make_unique<state::MemoryStorage>();
        expect(db->put_metadata("chainstate_height", utils::encode_u64_le(height)), "seed height");
        expect(db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo");
        expect(db->put_metadata("idx_epoch", bytes(32, '1')), "seed epoch");
        state::ChainState st(std::move(db));
        expect(st.set_height(height), "set height");

        const auto funding = Transaction::create_coinbase(1, owner_addr, 50 * COIN);
        expect(st.apply_transaction(funding, 1, true), "seed mature funding");

        const Amount dep_amt = 10 * COIN;
        Transaction lock_tx;
        lock_tx.type = TransactionType::LOCK_DEPOSIT;
        lock_tx.timestamp = 1700000100;
        lock_tx.sidechain_id = sid;
        lock_tx.sidechain_owner = owner_addr;
        lock_tx.sidechain_amount = dep_amt;
        lock_tx.sidechain_unlock_height = 1000;
        lock_tx.inputs = {{funding.get_hash(), 0}};
        lock_tx.outputs = {{funding.outputs[0].value - dep_amt - 50000, owner_addr, {}}};
        lock_tx.sidechain_signature = crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(lock_tx)), owner_key);
        lock_tx.sign(owner_key);
        expect(st.apply_transaction(lock_tx, height, false), "apply LOCK_DEPOSIT");

        const std::vector<Address> members = {owner_addr};
        const Hash256 cid = consensus::compute_sidechain_committee_id(1, 1, members);
        Transaction issue_tx;
        issue_tx.type = TransactionType::ISSUE_SIDECHAIN;
        issue_tx.timestamp = 1700000101;
        issue_tx.sidechain_id = sid;
        issue_tx.sidechain_owner = owner_addr;
        issue_tx.sidechain_checkpoint = sid;
        const uint32_t mult = consensus::params::MIN_SIDECHAIN_MULTIPLIER;
        issue_tx.sidechain_token_symbol = "COL";
        issue_tx.sidechain_multiplier = mult;
        issue_tx.sidechain_max_multiplier = mult;
        issue_tx.sidechain_fee_bps = 0;
        issue_tx.sidechain_committee_m = 1;
        issue_tx.sidechain_committee_n = 1;
        issue_tx.sidechain_committee_members = members;
        issue_tx.sidechain_committee_id = cid;
        issue_tx.sidechain_signature = crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(issue_tx)), owner_key);
        expect(st.apply_transaction(issue_tx, height + 1, false), "apply ISSUE_SIDECHAIN");

        const Amount mint_amt = 9 * COIN;
        Transaction mint_tx;
        mint_tx.type = TransactionType::MINT_SIDECHAIN;
        mint_tx.timestamp = 1700000102;
        mint_tx.sidechain_id = sid;
        mint_tx.sidechain_owner = owner_addr;
        mint_tx.sidechain_amount = mint_amt;
        mint_tx.sidechain_committee_id = cid;
        mint_tx.sidechain_committee_signatures = {crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(mint_tx)), owner_key)};
        expect(st.apply_transaction(mint_tx, height + 2, false), "apply first MINT_SIDECHAIN");

        Transaction redeem_tx;
        redeem_tx.type = TransactionType::REDEEM_SIDECHAIN;
        redeem_tx.timestamp = 1700000103;
        redeem_tx.sidechain_id = sid;
        redeem_tx.sidechain_owner = owner_addr;
        redeem_tx.sidechain_amount = mint_amt;
        redeem_tx.outputs = {{mint_amt, owner_addr, {}}};
        redeem_tx.sidechain_committee_id = cid;
        redeem_tx.sidechain_committee_signatures = {crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(redeem_tx)), owner_key)};
        expect(st.apply_transaction(redeem_tx, height + 3, false), "apply REDEEM_SIDECHAIN");

        // Now deposit.amount < 1 COIN (collateral cap < 100 COIN), while stale issuance_limit is ~1000 COIN.
        Transaction unbacked_mint = mint_tx;
        unbacked_mint.timestamp = 1700000104;
        unbacked_mint.sidechain_amount = 500 * COIN;
        unbacked_mint.sidechain_committee_signatures = {crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(unbacked_mint)), owner_key)};
        check(!st.validate_transaction(unbacked_mint),
              "P2-C1 unbacked MINT_SIDECHAIN after REDEEM_SIDECHAIN is rejected under hardening");
        // Historical pre-activation replay (height < 6000) stays compatible.
        check(st.apply_transaction(unbacked_mint, height + 4, false),
              "P2-C1 pre-activation height remains soft-fork compatible");
    }

    // 2. C-3: CARD_PROGRAM_DEFINE corporate policy v1 cannot impersonate another card_issuer.
    {
        const Height height = 200;
        const bytes victim_key = test::make_key(235);
        const Address victim_addr = test::address_from_seed(235);
        const bytes attacker_key = test::make_key(236);
        const Address attacker_addr = test::address_from_seed(236);

        auto db = std::make_unique<state::MemoryStorage>();
        expect(db->put_metadata("chainstate_height", utils::encode_u64_le(height)), "seed height");
        expect(db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo");
        expect(db->put_metadata("idx_epoch", bytes(32, '1')), "seed epoch");
        state::ChainState st(std::move(db));
        expect(st.set_height(height), "set height");

        const auto attacker_cb = Transaction::create_coinbase(1, attacker_addr, 50 * COIN);
        const auto victim_cb = Transaction::create_coinbase(2, victim_addr, 50 * COIN);
        expect(st.apply_transaction(attacker_cb, 1, true), "seed attacker UTXO");
        expect(st.apply_transaction(victim_cb, 2, true), "seed victim UTXO");

        Transaction spoofed;
        spoofed.version = 2;
        spoofed.type = TransactionType::CARD_PROGRAM_DEFINE;
        spoofed.timestamp = 1700000200;
        spoofed.card_program_id = test::hash_from_seed(237);
        spoofed.card_issuer = victim_addr; // Victim impersonated!
        spoofed.card_policy_id = 1;
        spoofed.card_chip_vendor = "AcmeChip";
        spoofed.card_chip_os = "JCOS-3";
        spoofed.card_applet_aid = "A0000001";
        spoofed.card_applet_version = 1;
        spoofed.card_applet_package_hash = test::hash_from_seed(238);
        spoofed.card_scope_id = test::hash_from_seed(239);
        spoofed.card_corporate_policy.version = 1;
        spoofed.card_corporate_policy.mint = {1, {attacker_addr}};
        spoofed.card_corporate_policy.freeze = {1, {attacker_addr}};
        spoofed.card_corporate_policy.operations = {1, {attacker_addr}};
        spoofed.card_corporate_policy.recovery = {1, {attacker_addr}};
        spoofed.card_corporate_policy.compliance_policy_hash = test::hash_from_seed(240);
        spoofed.card_corporate_policy.max_active_cards = 10;
        spoofed.inputs = {{attacker_cb.get_hash(), 0}};
        spoofed.outputs = {{attacker_cb.outputs[0].value - 50000, attacker_addr, {}}};
        spoofed.sign_input(0, attacker_key);

        check(!st.validate_transaction(spoofed),
              "P2-C3 spoofed CARD_PROGRAM_DEFINE v1 without card_issuer input is rejected under hardening");

        // Adding a genuine input signed by victim_addr authorizes the program definition.
        Transaction legitimate = spoofed;
        legitimate.inputs = {{attacker_cb.get_hash(), 0}, {victim_cb.get_hash(), 0}};
        legitimate.outputs = {{attacker_cb.outputs[0].value + victim_cb.outputs[0].value - 50000, victim_addr, {}}};
        legitimate.sign_input(0, attacker_key);
        legitimate.sign_input(1, victim_key);
        check(st.validate_transaction(legitimate),
              "P2-C3 CARD_PROGRAM_DEFINE v1 with card_issuer + recovery inputs passes under hardening");
    }
}

// Phase 2 (M-1, M-2, M-3): Pre-bounds deserializer guards, truncated SLASH_DEPOSIT throw,
// and saturating calculate_chainwork().
void test_phase2_deserializers_and_chainwork_saturation() {
    auto expect_throws = [](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        check(threw, msg);
    };

    // 1. Pre-bounds guards reject truncated huge-count network messages immediately (M-1).
    {
        bytes huge_headers{0xd0, 0x07, 0x00, 0x00}; // count = 2000, 0 payload bytes
        expect_throws([&]() { (void)network::HeadersMessage::deserialize(huge_headers); },
                      "P2-M1 truncated HeadersMessage(count=2000) throws before huge reserve");

        bytes huge_getblocks{1, 0, 0, 0, 0xd0, 0x07, 0x00, 0x00}; // ver=1, count=2000
        expect_throws([&]() { (void)network::GetBlocksMessage::deserialize(huge_getblocks); },
                      "P2-M1 truncated GetBlocksMessage(count=2000) throws before huge reserve");

        bytes huge_inv{0x50, 0xc3, 0x00, 0x00}; // count = 50000
        expect_throws([&]() { (void)network::InvMessage::deserialize(huge_inv); },
                      "P2-M1 truncated InvMessage(count=50000) throws before huge reserve");

        bytes huge_addr{0xe8, 0x03, 0x00, 0x00}; // count = 1000
        expect_throws([&]() { (void)network::AddrMessage::deserialize(huge_addr); },
                      "P2-M1 truncated AddrMessage(count=1000) throws before huge reserve");
    }

    // 2. Non-canonical legacy SLASH_DEPOSIT missing its 4-byte index suffix is rejected by deserialize_canonical() (M-2).
    {
        Transaction slash;
        slash.version = 2;
        slash.type = TransactionType::SLASH_DEPOSIT;
        slash.timestamp = 1700000400;
        slash.sidechain_id = test::hash_from_seed(250);
        slash.sidechain_owner = test::address_from_seed(250);
        slash.sidechain_amount = COIN;
        slash.sidechain_committee_id = test::hash_from_seed(251);
        slash.sidechain_fraud_checkpoint_a = test::hash_from_seed(252);
        slash.sidechain_fraud_checkpoint_b = test::hash_from_seed(253);
        slash.sidechain_fraud_checkpoint_index_a = 0;
        slash.sidechain_fraud_checkpoint_index_b = 1;
        bytes ser = slash.serialize_without_witness();
        expect(ser.size() > 4, "slash tx serialized");
        ser.resize(ser.size() - 4); // drop the 4-byte index suffix
        ser.push_back(consensus::params::WITNESS_FORMAT_VERSION_CURRENT);
        ser.push_back(0);
        expect_throws([&]() {
            (void)Transaction::deserialize_canonical(ser);
        }, "P2-M2 non-canonical truncated SLASH_DEPOSIT is rejected by deserialize_canonical()");
    }

    // 3. calculate_chainwork saturates on 256-bit overflow instead of wrapping to 0 (M-3).
    {
        core::BlockHeader h1{};
        h1.bits = consensus::ProofOfWork::target_to_bits(uint256(1)); // target=1 -> block work=2^255
        chain::BlockIndex idx1(h1);
        idx1.chain_work = consensus::calculate_chainwork(nullptr, h1.bits);
        check(idx1.chain_work != uint256{}, "P2-M3 canonical min-target bits yields non-zero work");
        const uint256 combined = consensus::calculate_chainwork(&idx1, h1.bits);
        check(combined >= idx1.chain_work && combined != uint256{},
              "P2-M3 calculate_chainwork saturates on uint256 overflow instead of wrapping to 0");
    }
}

// F-STATE-01: Coinbase maturity & future-height checks across verify_owned_utxo_inputs_,
// validate_multisig_spend_ (standard + hierarchical), sum_existing_input_values /
// SidechainProjection::try_apply, plus exact ValidationState reject-reason propagation.
void test_f_state_01_maturity_future_height_and_reject_reasons() {
    consensus::SelectParams(consensus::Network::MAIN);
    const Height maturity = consensus::Params().coinbase_maturity();
    const bytes owner_key = test::make_key(181);
    const Address owner = test::address_from_seed(181);
    const bytes delegate_key = test::make_key(182);
    const Address delegate_member = test::address_from_seed(182);
    const Address recipient = test::address_from_seed(183);

    const auto primary_ms = multisig::create_multisig_address(1, 1, {owner});
    const auto delegate_ms = multisig::create_multisig_address(1, 1, {delegate_member});
    const Address primary_addr(primary_ms.address);
    const Address delegate_addr(delegate_ms.address);

    auto db = std::make_unique<state::MemoryStorage>();
    expect(db->put_metadata("chainstate_height", utils::encode_u64_le(0)), "seed height");
    expect(db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo");
    expect(db->put_metadata("idx_epoch", bytes(32, '1')), "seed epoch");
    state::ChainState st(std::move(db));
    st.set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));

    // Seed coinbases: mature (height 1), immature (height 50 at eval 110), future (height 200 at eval 110).
    const auto mature_owner_cb = Transaction::create_coinbase(1, owner, 20 * COIN);
    const auto immature_owner_cb = Transaction::create_coinbase(50, owner, 20 * COIN);
    const auto future_owner_cb = Transaction::create_coinbase(200, owner, 20 * COIN);
    const auto mature_ms_cb = Transaction::create_coinbase(2, primary_addr, 20 * COIN);
    const auto immature_ms_cb = Transaction::create_coinbase(50, primary_addr, 20 * COIN);
    const auto future_ms_cb = Transaction::create_coinbase(200, primary_addr, 20 * COIN);
    expect(st.apply_transaction(mature_owner_cb, 1, true), "seed mature owner cb");
    expect(st.apply_transaction(immature_owner_cb, 50, true), "seed immature owner cb");
    expect(st.apply_transaction(future_owner_cb, 200, true), "seed future owner cb");
    expect(st.apply_transaction(mature_ms_cb, 2, true), "seed mature ms cb");
    expect(st.apply_transaction(immature_ms_cb, 50, true), "seed immature ms cb");
    expect(st.apply_transaction(future_ms_cb, 200, true), "seed future ms cb");

    const Height eval_height = maturity + 10; // 110: height 1 & 2 mature, 50 immature, 200 future.
    expect(st.set_height(eval_height - 1), "set height to eval_height - 1");

    // 1. STANDARD: immature coinbase & future-height UTXO rejected in validate_transaction & apply_transaction.
    auto make_std_spend = [&](const Transaction& src) {
        Transaction tx;
        tx.version = 2;
        tx.type = TransactionType::STANDARD;
        tx.timestamp = 1700001000;
        tx.inputs = {{src.get_hash(), 0}};
        tx.outputs = {{src.outputs[0].value - 50000, recipient, {}}};
        tx.sign(owner_key);
        return tx;
    };
    const auto std_immature = make_std_spend(immature_owner_cb);
    const auto std_future = make_std_spend(future_owner_cb);
    check(!st.validate_transaction(std_immature),
          "F-STATE-01 validate_transaction rejects STANDARD spending immature coinbase");
    check(!st.validate_transaction(std_future),
          "F-STATE-01 validate_transaction rejects STANDARD spending future-height UTXO");
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(std_immature, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-premature-spend-of-coinbase",
              "F-STATE-01 apply_transaction records bad-txns-premature-spend-of-coinbase for STANDARD");
    }
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(std_future, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-inputs-from-future",
              "F-STATE-01 apply_transaction records bad-txns-inputs-from-future for STANDARD");
    }

    // 2. Non-hierarchical MULTISIG_SPEND: immature & future rejected with exact reject reasons.
    auto make_plain_ms = [&](const Transaction& src) {
        Transaction spend = Transaction::create_multisig_spend(
            {{src.get_hash(), 0}},
            {{src.outputs[0].value - 50000, recipient, {}}},
            {}, 1, 1);
        spend.timestamp = 1700001005;
        spend.spend_participants = {owner};
        auto angle = Transaction::create_angle_commitment(
            primary_addr, spend.get_hash_without_commitments(), owner_key, owner,
            consensus::Params().network_id());
        spend.angle_commitment_hashes = {angle.get_hash()};
        st.add_angle_commitment_to_store(angle);
        return spend;
    };
    const auto ms_immature = make_plain_ms(immature_ms_cb);
    const auto ms_future = make_plain_ms(future_ms_cb);
    check(!st.validate_transaction(ms_immature),
          "F-STATE-01 validate_transaction rejects plain MULTISIG_SPEND spending immature coinbase");
    check(!st.validate_transaction(ms_future),
          "F-STATE-01 validate_transaction rejects plain MULTISIG_SPEND spending future-height UTXO");
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(ms_immature, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-premature-spend-of-coinbase",
              "F-STATE-01 apply_transaction records bad-txns-premature-spend-of-coinbase for plain MULTISIG_SPEND");
    }
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(ms_future, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-inputs-from-future",
              "F-STATE-01 apply_transaction records bad-txns-inputs-from-future for plain MULTISIG_SPEND");
    }

    // 3. Hierarchical MULTISIG_SPEND: immature & future rejected with exact reject reasons.
    Transaction dp;
    dp.version = 2;
    dp.type = TransactionType::DELEGATION_PROOF;
    dp.timestamp = 1700001010;
    dp.inputs = {{mature_ms_cb.get_hash(), 0}};
    dp.outputs = {{mature_ms_cb.outputs[0].value - consensus::params::MIN_TX_FEE, primary_addr, {}}};
    dp.primary_multisig_address = primary_addr;
    dp.primary_m = 1;
    dp.primary_n = 1;
    dp.primary_participants = {owner};
    dp.delegated_multisig_address = delegate_addr;
    dp.delegated_m = 1;
    dp.delegated_n = 1;
    dp.delegated_participants = {delegate_member};
    dp.nonce = 1;
    dp.max_per_transaction = 10 * COIN;
    dp.max_total_delegated = 50 * COIN;
    const auto dp_angle = Transaction::create_angle_commitment(
        primary_addr, dp.get_delegation_proof_hash(), owner_key, owner,
        consensus::Params().network_id());
    dp.angle_commitment_hashes = {dp_angle.get_hash()};
    expect(st.apply_transaction(dp_angle, eval_height, false), "apply dp angle");
    expect(st.apply_transaction(dp, eval_height, false), "apply dp");

    auto make_hier_ms = [&](const Transaction& src) {
        Transaction spend = Transaction::create_multisig_spend(
            {{src.get_hash(), 0}},
            {{5 * COIN, recipient, {}},
             {src.outputs[0].value - 5 * COIN - 50000, primary_addr, {}}},
            {}, 1, 1);
        spend.timestamp = 1700001015;
        spend.delegation_proof_txid = dp.get_hash();
        auto angle = Transaction::create_angle_commitment(
            delegate_addr, spend.get_hierarchical_spend_hash(), delegate_key, delegate_member,
            consensus::Params().network_id());
        spend.angle_commitment_hashes = {angle.get_hash()};
        st.add_angle_commitment_to_store(angle);
        return spend;
    };
    const auto hms_immature = make_hier_ms(immature_ms_cb);
    const auto hms_future = make_hier_ms(future_ms_cb);
    check(!st.validate_transaction(hms_immature),
          "F-STATE-01 validate_transaction rejects hierarchical MULTISIG_SPEND spending immature coinbase");
    check(!st.validate_transaction(hms_future),
          "F-STATE-01 validate_transaction rejects hierarchical MULTISIG_SPEND spending future-height UTXO");
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(hms_immature, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-premature-spend-of-coinbase",
              "F-STATE-01 apply_transaction records bad-txns-premature-spend-of-coinbase for hierarchical MULTISIG_SPEND");
    }
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(hms_future, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-inputs-from-future",
              "F-STATE-01 apply_transaction records bad-txns-inputs-from-future for hierarchical MULTISIG_SPEND");
    }

    // 4. LOCK_DEPOSIT + SidechainProjection::try_apply(): immature & future rejected with exact reject reasons.
    auto make_lock = [&](const Transaction& src, uint8_t sid_seed) {
        Transaction lock;
        lock.type = TransactionType::LOCK_DEPOSIT;
        lock.timestamp = 1700001020;
        lock.sidechain_id = test::hash_from_seed(sid_seed);
        lock.sidechain_owner = owner;
        lock.sidechain_amount = 5 * COIN;
        lock.sidechain_unlock_height = eval_height + 100;
        lock.inputs = {{src.get_hash(), 0}};
        lock.outputs = {{src.outputs[0].value - 5 * COIN - 50000, owner, {}}};
        lock.sidechain_signature = crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(lock)), owner_key);
        lock.sign(owner_key);
        return lock;
    };
    const auto lock_immature = make_lock(immature_owner_cb, 184);
    const auto lock_future = make_lock(future_owner_cb, 185);
    const auto lock_mature = make_lock(mature_owner_cb, 186);
    check(!st.validate_transaction(lock_immature),
          "F-STATE-01 validate_transaction rejects LOCK_DEPOSIT spending immature coinbase");
    check(!st.validate_transaction(lock_future),
          "F-STATE-01 validate_transaction rejects LOCK_DEPOSIT spending future-height UTXO");
    {
        state::SidechainProjection proj(st, eval_height);
        check(!proj.try_apply(lock_immature),
              "F-STATE-01 SidechainProjection::try_apply rejects LOCK_DEPOSIT with immature coinbase");
        check(!proj.try_apply(lock_future),
              "F-STATE-01 SidechainProjection::try_apply rejects LOCK_DEPOSIT with future-height UTXO");
        check(proj.try_apply(lock_mature),
              "F-STATE-01 SidechainProjection::try_apply accepts LOCK_DEPOSIT with mature UTXO");
    }
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(lock_immature, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-premature-spend-of-coinbase",
              "F-STATE-01 apply_transaction records bad-txns-premature-spend-of-coinbase for LOCK_DEPOSIT");
    }
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(lock_future, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-inputs-from-future",
              "F-STATE-01 apply_transaction records bad-txns-inputs-from-future for LOCK_DEPOSIT");
    }

    // 5. Fallback reject reason stays bad-txns-state-validation for ordinary signature failure.
    Transaction bad_sig = make_std_spend(mature_owner_cb);
    bad_sig.witnesses[0].signature.back() ^= 0xFF;
    {
        consensus::ValidationState vs;
        check(!st.apply_transaction(bad_sig, eval_height, false, &vs) &&
                  vs.is_invalid() && vs.get_reject_reason() == "bad-txns-state-validation",
              "F-STATE-01 ordinary validation failure preserves bad-txns-state-validation fallback");
    }
}

// F-STATE-02: rebuild_active_tx_index_from_active_chain() tracks active_tx_index_valid_
// separately from derived_state_storage_valid_ so crash recovery can revalidate cleanly.
void test_f_state_02_active_tx_index_revalidation() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-fstate02");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};

    Hash256 tip_hash{};
    Hash256 h1_hash{};
    core::Block b2_block;
    core::Block b3_block;
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "open BlockStorage");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "open state db");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        auto chain = std::make_shared<core::Blockchain>(state, blocks);
        expect(chain->initialize(), "initialize blockchain for F-STATE-02");

        auto make_empty_on_tip = [&]() {
            const auto* prev = chain->get_tip();
            core::Block blk;
            blk.header.version = 1;
            blk.header.prev_block_hash = prev->get_block_hash();
            blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME;
            blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
            blk.transactions.push_back(Transaction::create_coinbase(
                prev->height + 1, test::address_from_seed(42),
                consensus::ProofOfWork::calculate_block_reward(prev->height + 1),
                0, state->get_foundation_address()));
            test::TestChain::seal(blk, prev);
            return blk;
        };
        auto append_empty = [&]() {
            auto blk = make_empty_on_tip();
            consensus::ValidationState vs;
            expect(chain->process_new_block(blk, vs), "append block for F-STATE-02");
            return blk;
        };
        const auto b1 = append_empty();
        b2_block = append_empty();
        b3_block = make_empty_on_tip();
        h1_hash = b1.get_hash();
        tip_hash = b2_block.get_hash();

        // Simulate crash between ChainState committing height 2 and BlockStorage updating active tip.
        expect(blocks->truncate_active_chain_and_set_tip(2, h1_hash, 1),
               "simulate lagging active index in BlockStorage");
    }

    // Reopen ChainState + BlockStorage: active_tx_index_valid_ is false, NOT derived_state_storage_valid_.
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "reopen BlockStorage");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "reopen state db");
        state::ChainState reopened(std::move(state_db));
        reopened.set_block_storage(blocks);

        check(!reopened.has_derived_state_snapshot(),
              "F-STATE-02 lagging BlockStorage active index marks snapshot temporarily invalid");
        check(!reopened.apply_block(b3_block, /*already_verified=*/true) &&
                  reopened.get_height() == 2 && reopened.get_tip_hash() == tip_hash,
              "F-STATE-02 apply_block refuses while active_tx_index_valid_ is false");
        check(!reopened.revert_block(b2_block) &&
                  reopened.get_height() == 2 && reopened.get_tip_hash() == tip_hash,
              "F-STATE-02 revert_block refuses while active_tx_index_valid_ is false");

        // Fail-closed: if BlockStorage throws ReadError during revalidate_active_tx_index()
        // while active_tx_index_valid_ is false, it MUST stay false (never fail-open).
        blocks->close();
        bool threw_read_error_while_invalid = false;
        try {
            (void)reopened.revalidate_active_tx_index();
        } catch (const storage::ReadError&) {
            threw_read_error_while_invalid = true;
        }
        check(threw_read_error_while_invalid,
              "F-STATE-02 revalidate_active_tx_index propagates ReadError from closed BlockStorage");
        check(!reopened.has_derived_state_snapshot(),
              "F-STATE-02 ReadError during revalidation fails closed (active_tx_index_valid_ stays false)");
        check(!reopened.apply_block(b3_block, /*already_verified=*/true),
              "F-STATE-02 apply_block still refuses after ReadError during revalidation");
        check(!reopened.revert_block(b2_block),
              "F-STATE-02 revert_block still refuses after ReadError during revalidation");

        // Reopen BlockStorage, repair active tip, and verify revalidation + block transitions succeed.
        reopened.set_block_storage(nullptr);
        blocks.reset();
        blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "reopen BlockStorage after close test");
        reopened.set_block_storage(blocks);
        check(!reopened.has_derived_state_snapshot(),
              "F-STATE-02 reattached lagging BlockStorage keeps active_tx_index_valid_ false");

        // Repair BlockStorage active index (as recover_interrupted_active_chain_transition does).
        expect(blocks->set_active_block_and_tip(2, tip_hash), "repair BlockStorage active tip");
        check(reopened.revalidate_active_tx_index(),
              "F-STATE-02 revalidate_active_tx_index returns true once BlockStorage matches ChainState");
        check(reopened.has_derived_state_snapshot(),
              "F-STATE-02 has_derived_state_snapshot recovers without poisoning derived_state_storage_valid_");

        check(reopened.apply_block(b3_block, /*already_verified=*/true) &&
                  reopened.get_height() == 3 && reopened.get_tip_hash() == b3_block.get_hash(),
              "F-STATE-02 apply_block succeeds after revalidate_active_tx_index repairs index");
        check(reopened.revert_block(b3_block) &&
                  reopened.get_height() == 2 && reopened.get_tip_hash() == tip_hash,
              "F-STATE-02 revert_block succeeds on newly applied block after revalidation");
        check(reopened.revert_block(b2_block) &&
                  reopened.get_height() == 1 && reopened.get_tip_hash() == h1_hash,
              "F-STATE-02 revert_block succeeds on reopened tip block after revalidation");
        check(reopened.apply_block(b2_block, /*already_verified=*/true) &&
                  reopened.get_height() == 2 && reopened.get_tip_hash() == tip_hash,
              "F-STATE-02 apply_block reapplies b2 cleanly to restore height 2");

        // Fail-closed from valid state too: a ReadError during revalidation invalidates snapshot.
        blocks->close();
        bool threw_read_error_from_valid = false;
        try {
            (void)reopened.revalidate_active_tx_index();
        } catch (const storage::ReadError&) {
            threw_read_error_from_valid = true;
        }
        check(threw_read_error_from_valid,
              "F-STATE-02 revalidate_active_tx_index throws ReadError when BlockStorage closes");
        check(!reopened.has_derived_state_snapshot(),
              "F-STATE-02 ReadError invalidates previously valid active_tx_index_valid_ (fail-closed)");
        check(!reopened.apply_block(b3_block, /*already_verified=*/true),
              "F-STATE-02 apply_block refuses after ReadError invalidates active_tx_index_valid_");
        check(!reopened.revert_block(b2_block),
              "F-STATE-02 revert_block refuses after ReadError invalidates active_tx_index_valid_");
    }

    // Genuine derived_state_storage_valid_ == false must NOT be cleared by revalidate_active_tx_index().
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "reopen BlockStorage for corrupt UTXO count check");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "reopen state db");
        expect(state_db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(999999)),
               "corrupt chainstate_utxo_count");
        state::ChainState corrupt(std::move(state_db));
        corrupt.set_block_storage(blocks);
        check(corrupt.revalidate_active_tx_index(),
              "F-STATE-02 active tx index itself matches BlockStorage");
        check(!corrupt.has_derived_state_snapshot(),
              "F-STATE-02 genuine derived_state_storage_valid_ failure stays invalid after revalidation");
    }

    // Full reopened Blockchain::initialize() recovery of an interrupted ActiveChainTransitionRecord
    // (including pruned-anchor compatibility where from-genesis rebuild is impossible!).
    {
        const auto dir2 = test::make_temp_dir("geocoin-fstate02-init-recovery");
        struct Cleanup2 {
            std::filesystem::path p;
            ~Cleanup2() { std::error_code ec; std::filesystem::remove_all(p, ec); }
        } cleanup2{dir2};

        Hash256 h_before_crash{};
        Hash256 h_committed{};
        Height committed_height = 0;
        {
            auto blocks = std::make_shared<storage::BlockStorage>((dir2 / "blocks").string());
            expect(blocks->is_open(), "open BlockStorage for full initialize recovery");
            auto state_db = std::make_unique<state::RocksDBStorage>((dir2 / "state").string());
            expect(state_db->open(), "open state db for full initialize recovery");
            auto state = std::make_shared<state::ChainState>(std::move(state_db));
            state->set_block_storage(blocks);
            auto chain = std::make_shared<core::Blockchain>(state, blocks);
            expect(chain->initialize(), "initialize pruned-transition fixture");

            auto append_blk = [&]() {
                const auto* prev = chain->get_tip();
                core::Block blk;
                blk.header.version = 1;
                blk.header.prev_block_hash = prev->get_block_hash();
                blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME;
                blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
                blk.transactions.push_back(Transaction::create_coinbase(
                    prev->height + 1, test::address_from_seed(43),
                    consensus::ProofOfWork::calculate_block_reward(prev->height + 1),
                    0, state->get_foundation_address()));
                test::TestChain::seal(blk, prev);
                consensus::ValidationState vs;
                expect(chain->process_new_block(blk, vs), "append block for initialize recovery");
                return blk;
            };

            // Build 4 blocks, prune indexes below height 3 (anchor at height 2 > 0), then append height 5.
            // Any from-genesis rebuild during initialize() would fail because pruned_anchor.height > 0!
            for (int i = 0; i < 4; ++i) (void)append_blk();
            expect(chain->prune_history(2, true), "prune history creating non-zero pruned anchor");
            h_before_crash = chain->get_tip()->get_block_hash();
            const auto committed = append_blk();
            h_committed = committed.get_hash();
            committed_height = chain->get_height();
            expect(committed_height == 5, "fixture reached height 5");

            // Simulate crash right after ChainState committed height 5, before BlockStorage active tip updated.
            expect(blocks->truncate_active_chain_and_set_tip(committed_height, h_before_crash, committed_height - 1),
                   "simulate lagging active index before crash");
            storage::ActiveChainTransitionRecord transition;
            transition.kind = storage::ActiveChainTransitionKind::CONNECT;
            transition.old_tip_exists = true;
            transition.old_height = committed_height - 1;
            transition.old_tip_hash = h_before_crash;
            transition.new_height = committed_height;
            transition.new_tip_hash = h_committed;
            expect(blocks->begin_active_chain_transition(transition),
                   "persist interrupted active-chain transition journal");
        }

        // Reopen and run full Blockchain::initialize().
        {
            auto blocks = std::make_shared<storage::BlockStorage>((dir2 / "blocks").string());
            expect(blocks->is_open(), "reopen BlockStorage for pruned transition recovery");
            auto state_db = std::make_unique<state::RocksDBStorage>((dir2 / "state").string());
            expect(state_db->open(), "reopen state db for pruned transition recovery");
            auto state = std::make_shared<state::ChainState>(std::move(state_db));
            state->set_block_storage(blocks);
            check(!state->has_derived_state_snapshot(),
                  "F-STATE-02 before Blockchain::initialize(), lagging active tip makes snapshot invalid");

            core::Blockchain chain(state, blocks);
            check(chain.initialize(),
                  "F-STATE-02 Blockchain::initialize() recovers interrupted transition on pruned node without rebuild");
            check(state->has_derived_state_snapshot(),
                  "F-STATE-02 has_derived_state_snapshot() is true after Blockchain::initialize() recovery");
            check(chain.get_height() == committed_height &&
                      chain.get_tip()->get_block_hash() == h_committed &&
                      state->get_height() == committed_height &&
                      state->get_tip_hash() == h_committed,
                  "F-STATE-02 chain and state agree on recovered tip height 5");
        }
    }

    // Fresh zero-tip state with a stale atx: record must fail active_tx_index_valid_ (valid && counts.empty()),
    // and journal_recovery_required_ must keep active_tx_index_valid_ false.
    {
        const auto dir3 = test::make_temp_dir("geocoin-fstate02-zero-tip");
        struct Cleanup3 {
            std::filesystem::path p;
            ~Cleanup3() { std::error_code ec; std::filesystem::remove_all(p, ec); }
        } cleanup3{dir3};

        auto blocks = std::make_shared<storage::BlockStorage>((dir3 / "blocks").string());
        expect(blocks->is_open(), "open empty BlockStorage");
        expect(blocks->set_active_block_and_tip(0, test::hash_from_seed(77)), "seed active height 0");

        auto mem = std::make_unique<state::MemoryStorage>();
        auto* raw_mem = mem.get();
        // Put a stale atx: marker referencing height 0 while current_tip_hash_ is still zero.
        const Hash256 fake_txid = test::hash_from_seed(88);
        storage::ActiveTransactionRecord rec{0, test::hash_from_seed(77), 1};
        expect(raw_mem->put_metadata("atx:" + utils::hash256_to_hex(fake_txid), rec.serialize()),
               "seed stale atx marker on zero-tip state");
        state::ChainState fresh_state(std::move(mem));
        fresh_state.set_block_storage(blocks);
        check(!fresh_state.revalidate_active_tx_index() && !fresh_state.has_derived_state_snapshot(),
              "F-STATE-02 zero-tip state rejects stale atx: records via counts.empty()");

        // With pending chainstate_journal, journal_recovery_required_ keeps active_tx_index_valid_ false.
        auto journal_mem = std::make_unique<state::MemoryStorage>();
        expect(journal_mem->put_metadata("chainstate_journal", bytes{1, 2, 3}),
               "seed pending chainstate journal");
        state::ChainState journal_state(std::move(journal_mem));
        journal_state.set_block_storage(blocks);
        check(!journal_state.revalidate_active_tx_index() && !journal_state.has_derived_state_snapshot(),
              "F-STATE-02 journal_recovery_required_ keeps active_tx_index_valid_ false");
    }
}

// F-STATE-03 & F-STATE-07:
// - F-STATE-03: const validation never mutates shared angle_store_.
// - F-STATE-07: block_storage_ == nullptr hides applying-block txids from get_transaction()/
//   has_active_transaction() during apply_block() to match live mainnet (block_storage_ != nullptr).
void test_f_state_03_and_07_angle_store_const_and_same_block_delegation() {
    consensus::SelectParams(consensus::Network::LOADNET);

    const bytes primary_key = test::make_key(191);
    const Address primary_member = test::address_from_seed(191);
    const bytes delegate_key = test::make_key(192);
    const Address delegate_member = test::address_from_seed(192);
    const Address recipient = test::address_from_seed(193);
    const auto primary_ms = multisig::create_multisig_address(1, 1, {primary_member});
    const auto delegate_ms = multisig::create_multisig_address(1, 1, {delegate_member});
    const Address primary_addr(primary_ms.address);
    const Address delegate_addr(delegate_ms.address);

    // Part A (F-STATE-03): Confirm an ANGLE_COMMITMENT in a block (which removes it from
    // angle_store_ upon commit), then call const validate_transaction() referencing it.
    {
        test::TestChain chain;
        chain.state->set_activation_manifest(
            utils::ActivationManifest::fully_enabled_for_tests(consensus::Params().network_id()));

        Transaction fund_cb;
        for (Height h = 1; h <= 101; ++h) {
            auto blk = chain.make_block();
            if (h == 1) fund_cb = blk.transactions.front();
            chain.append(blk);
        }
        // Fund primary_addr.
        Transaction fund_ms;
        fund_ms.version = 2;
        fund_ms.type = TransactionType::STANDARD;
        fund_ms.timestamp = chain.chain->get_tip()->get_block_time() + 1;
        fund_ms.inputs = {{fund_cb.get_hash(), 0}};
        fund_ms.outputs = {{10 * COIN, primary_addr, {}},
                           {10 * COIN, primary_addr, {}},
                           {fund_cb.outputs[0].value - 20 * COIN - 50000, primary_member, {}}};
        // Fund with the TestChain miner key (seed 42).
        fund_ms.sign(test::make_key(42));
        {
            auto blk = chain.make_block();
            const Height h = chain.chain->get_tip()->height + 1;
            blk.transactions[0] = Transaction::create_coinbase(
                h, test::address_from_seed(42),
                consensus::ProofOfWork::calculate_block_reward(h), 50000,
                chain.state->get_foundation_address());
            blk.transactions.push_back(fund_ms);
            test::TestChain::seal(blk, chain.chain->get_tip());
            chain.append(blk);
        }

        // Confirm a DELEGATION_PROOF + its ANGLE_COMMITMENT in one block.
        Transaction dp;
        dp.version = 2;
        dp.type = TransactionType::DELEGATION_PROOF;
        dp.timestamp = chain.chain->get_tip()->get_block_time() + 1;
        dp.inputs = {{fund_ms.get_hash(), 0}};
        dp.outputs = {{10 * COIN - consensus::params::MIN_TX_FEE, primary_addr, {}}};
        dp.primary_multisig_address = primary_addr;
        dp.primary_m = 1;
        dp.primary_n = 1;
        dp.primary_participants = {primary_member};
        dp.delegated_multisig_address = delegate_addr;
        dp.delegated_m = 1;
        dp.delegated_n = 1;
        dp.delegated_participants = {delegate_member};
        dp.nonce = 5;
        dp.max_per_transaction = 10 * COIN;
        dp.max_total_delegated = 50 * COIN;
        const auto dp_angle = Transaction::create_angle_commitment(
            primary_addr, dp.get_delegation_proof_hash(), primary_key, primary_member,
            consensus::Params().network_id());
        dp.angle_commitment_hashes = {dp_angle.get_hash()};
        {
            auto blk = chain.make_block();
            const Height h = chain.chain->get_tip()->height + 1;
            blk.transactions[0] = Transaction::create_coinbase(
                h, test::address_from_seed(42),
                consensus::ProofOfWork::calculate_block_reward(h),
                consensus::params::MIN_TX_FEE,
                chain.state->get_foundation_address());
            blk.transactions.push_back(dp_angle);
            blk.transactions.push_back(dp);
            test::TestChain::seal(blk, chain.chain->get_tip());
            chain.append(blk);
        }

        // apply_block() evicts confirmed ANGLE_COMMITMENTs from angle_store_.
        check(chain.state->get_angle_store()->size() == 0,
              "F-STATE-03 angle_store_ is empty after committing delegation proof block");

        // Now validate a REVOKE_DELEGATION whose verification resolves dp_angle from get_transaction().
        Transaction revoke;
        revoke.version = 2;
        revoke.type = TransactionType::REVOKE_DELEGATION;
        revoke.timestamp = chain.chain->get_tip()->get_block_time() + 1;
        revoke.revoked_delegation_proof_txid = dp.get_hash();
        revoke.inputs = {{dp.get_hash(), 0}};
        revoke.outputs = {{dp.outputs[0].value - consensus::params::MIN_TX_FEE, primary_addr, {}}};
        const auto rev_angle = Transaction::create_angle_commitment(
            primary_addr, revoke.get_revoke_delegation_hash(), primary_key, primary_member,
            consensus::Params().network_id());
        revoke.angle_commitment_hashes = {rev_angle.get_hash()};
        chain.state->add_angle_commitment_to_store(rev_angle);
        check(chain.state->get_angle_store()->size() == 1,
              "F-STATE-03 angle_store_ holds only the pending revoke commitment before validation");

        check(chain.state->validate_transaction(revoke),
              "F-STATE-03 REVOKE_DELEGATION validates by resolving confirmed dp_angle locally");
        check(chain.state->get_angle_store()->size() == 1 &&
                  !chain.state->get_angle_store()->has_commitment(dp_angle.get_hash()),
              "F-STATE-03 const validate_transaction did NOT mutate shared angle_store_");
    }

    // Part B (F-STATE-07): Standalone ChainState (block_storage_ == nullptr) rejects
    // same-block DELEGATION_PROOF consumption, matching live mainnet (block_storage_ != nullptr).
    {
        auto db = std::make_unique<state::MemoryStorage>();
        expect(db->put_metadata("chainstate_height", utils::encode_u64_le(0)), "seed height");
        expect(db->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo");
        expect(db->put_metadata("idx_epoch", bytes(32, '1')), "seed epoch");
        state::ChainState standalone(std::move(db));
        standalone.set_activation_manifest(
            utils::ActivationManifest::fully_enabled_for_tests(consensus::Params().network_id()));

        const auto cb1 = Transaction::create_coinbase(1, primary_addr, 20 * COIN);
        const auto cb2 = Transaction::create_coinbase(2, primary_addr, 20 * COIN);
        expect(standalone.apply_transaction(cb1, 1, true), "seed cb1");
        expect(standalone.apply_transaction(cb2, 2, true), "seed cb2");
        const Height h = consensus::Params().coinbase_maturity() + 5;
        expect(standalone.set_height(h - 1), "set height");
        expect(standalone.set_tip_hash(test::hash_from_seed(194)), "set tip");

        Transaction dp;
        dp.version = 2;
        dp.type = TransactionType::DELEGATION_PROOF;
        dp.timestamp = 1700002000;
        dp.inputs = {{cb1.get_hash(), 0}};
        dp.outputs = {{cb1.outputs[0].value - consensus::params::MIN_TX_FEE, primary_addr, {}}};
        dp.primary_multisig_address = primary_addr;
        dp.primary_m = 1;
        dp.primary_n = 1;
        dp.primary_participants = {primary_member};
        dp.delegated_multisig_address = delegate_addr;
        dp.delegated_m = 1;
        dp.delegated_n = 1;
        dp.delegated_participants = {delegate_member};
        dp.nonce = 9;
        dp.max_per_transaction = 10 * COIN;
        dp.max_total_delegated = 50 * COIN;
        const auto dp_angle = Transaction::create_angle_commitment(
            primary_addr, dp.get_delegation_proof_hash(), primary_key, primary_member,
            consensus::Params().network_id());
        dp.angle_commitment_hashes = {dp_angle.get_hash()};

        Transaction hspend = Transaction::create_multisig_spend(
            {{cb2.get_hash(), 0}},
            {{5 * COIN, recipient, {}},
             {cb2.outputs[0].value - 5 * COIN - consensus::params::MIN_TX_FEE, primary_addr, {}}},
            {}, 1, 1);
        hspend.timestamp = 1700002001;
        hspend.delegation_proof_txid = dp.get_hash();
        const auto hs_angle = Transaction::create_angle_commitment(
            delegate_addr, hspend.get_hierarchical_spend_hash(), delegate_key, delegate_member,
            consensus::Params().network_id());
        hspend.angle_commitment_hashes = {hs_angle.get_hash()};

        core::Block same_block;
        same_block.header.version = 1;
        same_block.header.prev_block_hash = standalone.get_tip_hash();
        same_block.header.timestamp = 1700002010;
        same_block.header.bits = 0x207fffff;
        same_block.transactions = {
            Transaction::create_coinbase(
                h, test::address_from_seed(195),
                consensus::ProofOfWork::calculate_block_reward(h),
                2 * consensus::params::MIN_TX_FEE,
                standalone.get_foundation_address()),
            dp_angle, dp, hs_angle, hspend
        };
        same_block.header.merkle_root = same_block.calculate_merkle_root();
        same_block.header.witness_commitment = same_block.calculate_witness_commitment();

        check(!standalone.apply_block(same_block, true),
              "F-STATE-07 standalone ChainState (block_storage_==nullptr) rejects same-block DELEGATION_PROOF consumption");
        check(standalone.has_utxo(cb1.get_hash(), 0) && standalone.has_utxo(cb2.get_hash(), 0),
              "F-STATE-07 rejected same-block delegation rolls back all UTXOs cleanly");

        // Confirm dp in block h, then hspend in block h+1 -> succeeds cleanly!
        core::Block dp_block;
        dp_block.header.version = 1;
        dp_block.header.prev_block_hash = standalone.get_tip_hash();
        dp_block.header.timestamp = 1700002010;
        dp_block.header.bits = 0x207fffff;
        dp_block.transactions = {
            Transaction::create_coinbase(
                h, test::address_from_seed(195),
                consensus::ProofOfWork::calculate_block_reward(h),
                consensus::params::MIN_TX_FEE,
                standalone.get_foundation_address()),
            dp_angle, dp
        };
        dp_block.header.merkle_root = dp_block.calculate_merkle_root();
        dp_block.header.witness_commitment = dp_block.calculate_witness_commitment();
        check(standalone.apply_block(dp_block, true),
              "F-STATE-07 standalone ChainState accepts DELEGATION_PROOF in block h");

        core::Block spend_block;
        spend_block.header.version = 1;
        spend_block.header.prev_block_hash = dp_block.get_hash();
        spend_block.header.timestamp = 1700002020;
        spend_block.header.bits = 0x207fffff;
        spend_block.transactions = {
            Transaction::create_coinbase(
                h + 1, test::address_from_seed(195),
                consensus::ProofOfWork::calculate_block_reward(h + 1),
                consensus::params::MIN_TX_FEE,
                standalone.get_foundation_address()),
            hs_angle, hspend
        };
        spend_block.header.merkle_root = spend_block.calculate_merkle_root();
        spend_block.header.witness_commitment = spend_block.calculate_witness_commitment();
        check(standalone.apply_block(spend_block, true),
              "F-STATE-07 standalone ChainState accepts hierarchical spend in next block h+1");
    }
}

// F-STATE-09, F-STATE-12, F-STATE-13:
// - F-STATE-09: parse_utxo_storage_key() rejects leading zeros and uint32 wraparound.
// - F-STATE-12: get_utxos_for_address_page(addr, 0, 0, &total) populates *total.
// - F-STATE-13: has_archive_witness() checks CARD_*, LOCK_DEPOSIT, TOP_UP_SIDECHAIN_DEPOSIT.
void test_f_state_09_12_13_utxo_paging_key_parsing_and_archive_witness() {
    consensus::SelectParams(consensus::Network::LOADNET);

    // 1. F-STATE-12: get_utxos_for_address_page with limit == 0 populates *total
    //    on BOTH storage-backed and memory-only ChainState.
    const Address target = test::address_from_seed(201);
    {
        state::ChainState mem_only(nullptr);
        for (Height h = 1; h <= 3; ++h) {
            expect(mem_only.apply_transaction(Transaction::create_coinbase(h, target, COIN), h, true),
                   "seed mem-only UTXO");
        }
        size_t total = 999;
        const auto empty_page = mem_only.get_utxos_for_address_page(target, 0, 0, &total);
        check(empty_page.empty() && total == 3,
              "F-STATE-12 memory-only get_utxos_for_address_page(limit=0, &total) populates total=3");
        check(mem_only.get_utxos_for_address_page(target, 0, 0, nullptr).empty(),
              "F-STATE-12 memory-only get_utxos_for_address_page(limit=0, nullptr) returns empty");
    }
    {
        auto db = std::make_unique<state::MemoryStorage>();
        state::ChainState stored(std::move(db));
        for (Height h = 1; h <= 3; ++h) {
            expect(stored.apply_transaction(Transaction::create_coinbase(h, target, COIN), h, true),
                   "seed stored UTXO");
        }
        size_t total = 999;
        const auto empty_page = stored.get_utxos_for_address_page(target, 0, 0, &total);
        check(empty_page.empty() && total == 3,
              "F-STATE-12 storage-backed get_utxos_for_address_page(limit=0, &total) populates total=3");

        // 2. F-STATE-09: Leading zeros and uint32 overflow in address index vout must throw CORRUPT.
        const std::string addr_prefix = state::UTXO::address_index_prefix(target);
        const std::string tx_hex = utils::hash256_to_hex(test::hash_from_seed(202));
        for (const std::string bad_vout : {"00", "01", "4294967296", "5000000000"}) {
            const std::string bad_key = addr_prefix + "utxo:" + tx_hex + ":" + bad_vout;
            expect(stored.get_storage()->put_metadata(bad_key, {}), "inject malformed vout key");
            bool threw_corrupt = false;
            try {
                (void)stored.get_utxos_for_address_page(target, 0, 100);
            } catch (const storage::ReadError& err) {
                threw_corrupt = (err.status() == storage::ReadStatus::CORRUPT);
            }
            check(threw_corrupt,
                  "F-STATE-09 parse_utxo_storage_key rejects malformed/overflow vout: " + bad_vout);
            expect(stored.get_storage()->delete_metadata(bad_key), "clean malformed vout key");
        }
    }

    // 3. F-STATE-13: has_archive_witness enforces input witnesses on CARD_*,
    //    LOCK_DEPOSIT, and TOP_UP_SIDECHAIN_DEPOSIT before body pruning.
    {
        test::TestChain chain;
        chain.state->set_activation_manifest(
            utils::ActivationManifest::fully_enabled_for_tests(consensus::Params().network_id()));

        const bytes miner_key = test::make_key(42);
        const Address miner_addr = test::address_from_seed(42);
        std::vector<Transaction> mature_cbs;
        for (Height h = 1; h <= 105; ++h) {
            auto blk = chain.make_block();
            if (h <= 3) mature_cbs.push_back(blk.transactions.front());
            chain.append(blk);
        }

        const Hash256 sid = test::hash_from_seed(205);
        constexpr Amount fee = 50000;

        Transaction card_tx;
        card_tx.version = 2;
        card_tx.type = TransactionType::CARD_PROGRAM_DEFINE;
        card_tx.timestamp = chain.chain->get_tip()->get_block_time() + 1;
        card_tx.card_program_id = test::hash_from_seed(206);
        card_tx.card_issuer = miner_addr;
        card_tx.card_chip_vendor = "NXP";
        card_tx.card_chip_os = "JCOP4";
        card_tx.card_applet_aid = "A0000001";
        card_tx.card_applet_version = 1;
        card_tx.card_applet_package_hash = test::hash_from_seed(207);
        card_tx.card_policy_id = 1;
        card_tx.card_scope_id = test::hash_from_seed(208);
        card_tx.inputs = {{mature_cbs[0].get_hash(), 0}};
        card_tx.outputs = {{mature_cbs[0].outputs[0].value - fee, miner_addr, {}}};
        card_tx.sign(miner_key);

        Transaction lock_tx;
        lock_tx.type = TransactionType::LOCK_DEPOSIT;
        lock_tx.timestamp = chain.chain->get_tip()->get_block_time() + 2;
        lock_tx.sidechain_id = sid;
        lock_tx.sidechain_owner = miner_addr;
        lock_tx.sidechain_amount = 5 * COIN;
        lock_tx.sidechain_unlock_height = 500;
        lock_tx.inputs = {{mature_cbs[1].get_hash(), 0}};
        lock_tx.outputs = {{mature_cbs[1].outputs[0].value - 5 * COIN - fee, miner_addr, {}}};
        lock_tx.sidechain_signature = crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(lock_tx)), miner_key);
        lock_tx.sign(miner_key);

        Transaction top_up_tx;
        top_up_tx.type = TransactionType::TOP_UP_SIDECHAIN_DEPOSIT;
        top_up_tx.timestamp = chain.chain->get_tip()->get_block_time() + 3;
        top_up_tx.sidechain_id = sid;
        top_up_tx.sidechain_owner = miner_addr;
        top_up_tx.sidechain_amount = 2 * COIN;
        top_up_tx.inputs = {{mature_cbs[2].get_hash(), 0}};
        top_up_tx.outputs = {{mature_cbs[2].outputs[0].value - 2 * COIN - fee, miner_addr, {}}};
        top_up_tx.sidechain_signature = crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(top_up_tx)), miner_key);
        top_up_tx.sign(miner_key);

        const Height target_h = chain.chain->get_tip()->height + 1;
        auto blk = chain.make_block();
        blk.transactions[0] = Transaction::create_coinbase(
            target_h, miner_addr,
            consensus::ProofOfWork::calculate_block_reward(target_h),
            3 * fee,
            chain.state->get_foundation_address());
        blk.transactions.push_back(card_tx);
        blk.transactions.push_back(lock_tx);
        blk.transactions.push_back(top_up_tx);
        test::TestChain::seal(blk, chain.chain->get_tip());
        chain.append(blk);

        // For each of CARD_PROGRAM_DEFINE, LOCK_DEPOSIT, TOP_UP_SIDECHAIN_DEPOSIT:
        // a witness-stripped archived copy must block body pruning.
        for (const auto& [label, tx] : std::vector<std::pair<std::string, Transaction>>{
                 {"CARD_PROGRAM_DEFINE", card_tx},
                 {"LOCK_DEPOSIT", lock_tx},
                 {"TOP_UP_SIDECHAIN_DEPOSIT", top_up_tx}}) {
            Transaction stripped = tx;
            stripped.witnesses.clear();
            expect(stripped.get_hash() == tx.get_hash(), "stripped tx preserves txid");
            expect(chain.state->get_storage()->put_transaction(tx.get_hash(), stripped),
                   "seed witness-stripped archive copy");
            check(!chain.blocks->prune_block_body_at_height(target_h),
                  "F-STATE-13 archive guard refuses body prune when " + label + " archive lacks witness");
            check(chain.blocks->has_block(blk.get_hash()),
                  "F-STATE-13 refused prune preserves block body for " + label);
            expect(chain.state->get_storage()->delete_transaction(tx.get_hash()),
                   "remove stripped archive copy");
        }

        // With no stripped archive copies, body pruning archives the witnessed txs and succeeds.
        check(chain.blocks->prune_block_body_at_height(target_h),
              "F-STATE-13 body pruning succeeds when CARD_*, LOCK_DEPOSIT, TOP_UP_SIDECHAIN_DEPOSIT carry witnesses");
        check(!chain.blocks->has_block(blk.get_hash()),
              "F-STATE-13 block body removed after archiving witnessed transactions");
    }
}

// F-CONS-01: SignatureVerifyPool::run_batch() uses heap BatchState (no stack UAF)
// under concurrent multi-threaded batch verification.
void test_f_cons_01_signature_verify_pool_concurrent_batches() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const bytes priv = test::make_key(211);
    const Address addr = test::address_from_seed(211);

    // Build a mix of signed LOCK_DEPOSIT transactions that exercise verify_basic_signatures()
    // through SignatureVerifyPool::run_batch() with real Falcon-512 verification.
    std::vector<Transaction> batch_txs;
    batch_txs.reserve(16);
    for (int i = 0; i < 16; ++i) {
        Transaction tx;
        tx.version = 2;
        tx.type = TransactionType::LOCK_DEPOSIT;
        tx.timestamp = static_cast<uint32_t>(1'700'000'000 + i);
        tx.sidechain_id = test::hash_from_seed(static_cast<byte>(50 + i));
        tx.sidechain_owner = addr;
        tx.sidechain_amount = 10 * COIN;
        tx.inputs = {{test::hash_from_seed(static_cast<byte>(10 + i)), 0, {}, 0}};
        tx.outputs = {{10 * COIN, addr, {}}};
        tx.sidechain_signature = crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(tx)), priv);
        tx.sign(priv);
        if (i % 4 == 3 && !tx.sidechain_signature.empty()) {
            // Corrupt every 4th signature so both true and false paths are exercised.
            tx.sidechain_signature[0] ^= 0xFF;
        }
        batch_txs.push_back(std::move(tx));
    }

    std::atomic<int> mismatches{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 6; ++t) {
        threads.emplace_back([&]() {
            for (int iter = 0; iter < 15; ++iter) {
                std::vector<uint8_t> verified;
                consensus::verify_basic_signatures(batch_txs, verified, /*require_canonical=*/false);
                if (verified.size() != batch_txs.size()) {
                    mismatches.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                for (size_t i = 0; i < batch_txs.size(); ++i) {
                    const uint8_t expected = (i % 4 == 3) ? 0 : 1;
                    if (verified[i] != expected) {
                        mismatches.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    check(mismatches.load() == 0,
          "F-CONS-01 concurrent verify_basic_signatures batches complete cleanly without UAF or mismatches");
}

// F-CONS-05: Deep reorg across policy checkpoint rebases and persists the checkpoint
// so restart succeeds instead of failing load_policy_checkpoint().
void test_f_cons_05_policy_checkpoint_rebase_after_deep_reorg() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-fcons05-cp-rebase");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};

    Hash256 fork_hash{};
    Hash256 winning_tip_hash{};
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "open BlockStorage for F-CONS-05");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "open state db for F-CONS-05");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        core::Blockchain chain(state, blocks);
        // Set aggressive policy checkpoint interval=1, confirmations=1 with allow_deep_reorg=true.
        chain.set_policy_checkpoint_options(1, 1, true);
        expect(chain.initialize(), "initialize blockchain for F-CONS-05");

        auto make_on = [&](const chain::BlockIndex* prev, uint32_t ts_bump) {
            core::Block blk;
            blk.header.version = 1;
            blk.header.prev_block_hash = prev->get_block_hash();
            blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME + ts_bump;
            blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
            blk.transactions.push_back(Transaction::create_coinbase(
                prev->height + 1, test::address_from_seed(61 + static_cast<byte>(ts_bump)),
                consensus::ProofOfWork::calculate_block_reward(prev->height + 1),
                0, state->get_foundation_address()));
            test::TestChain::seal(blk, prev);
            return blk;
        };

        // Main branch: 0 -> 1 (fork point) -> 2 -> 3 (policy checkpoint advances to height 2).
        consensus::ValidationState vs;
        const auto b1 = make_on(chain.get_tip(), 0);
        expect(chain.process_new_block(b1, vs), "append b1");
        const auto* fork_idx = chain.get_tip();
        fork_hash = fork_idx->get_block_hash();

        const auto b2 = make_on(chain.get_tip(), 0);
        expect(chain.process_new_block(b2, vs), "append b2");
        const auto b3 = make_on(chain.get_tip(), 0);
        expect(chain.process_new_block(b3, vs), "append b3");

        const auto cp_before = chain.get_policy_checkpoint_info();
        check(cp_before.has_checkpoint && cp_before.height == 2 && cp_before.hash == b2.get_hash(),
              "F-CONS-05 policy checkpoint initially sits on old branch at height 2");

        // Now build a heavier competing fork from height 1: f2 -> f3 -> f4 (height 4).
        // Set interval=100 so maybe_update_policy_checkpoint() does not hide the rebase.
        chain.set_policy_checkpoint_options(100, 100, true);
        const auto f2 = make_on(fork_idx, 5);
        chain::BlockIndex* f2_idx = nullptr;
        expect(chain.accept_block(f2, vs, &f2_idx), "accept f2");
        const auto f3 = make_on(f2_idx, 5);
        chain::BlockIndex* f3_idx = nullptr;
        expect(chain.accept_block(f3, vs, &f3_idx), "accept f3");
        const auto f4 = make_on(f3_idx, 5);
        expect(chain.process_new_block(f4, vs), "deep reorg onto competing branch succeeds");
        winning_tip_hash = f4.get_hash();

        const auto cp_after = chain.get_policy_checkpoint_info();
        check(cp_after.has_checkpoint && cp_after.height == 1 && cp_after.hash == fork_hash,
              "F-CONS-05 policy checkpoint rebased in memory to fork point height 1");

        Hash256 persisted_hash{};
        Height persisted_height = 0;
        check(blocks->get_policy_checkpoint(persisted_hash, persisted_height) &&
                  persisted_height == 1 && persisted_hash == fork_hash,
              "F-CONS-05 rebased policy checkpoint persisted to BlockStorage");
    }

    // Restart with allow_deep_reorg=false (default): initialize() MUST succeed!
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "reopen BlockStorage for F-CONS-05");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "reopen state db for F-CONS-05");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        core::Blockchain chain(state, blocks);
        check(chain.initialize(),
              "F-CONS-05 restarted Blockchain::initialize() succeeds with rebased policy checkpoint");
        check(chain.get_tip()->get_block_hash() == winning_tip_hash,
              "F-CONS-05 restart preserves new active tip");
        const auto cp_reloaded = chain.get_policy_checkpoint_info();
        check(cp_reloaded.has_checkpoint && cp_reloaded.height == 1 && cp_reloaded.hash == fork_hash,
              "F-CONS-05 reloaded policy checkpoint matches rebased fork point");
    }
}

// F-CONS-06: Unresolved ActiveChainTransitionRecord causes connect_tip() and disconnect_tip()
// to fail closed immediately without mutating active chain or overwriting the journal.
void test_f_cons_06_unresolved_transition_journal_fail_closed() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain fixture;
    const auto b1 = fixture.make_block();
    fixture.append(b1);
    const auto b2 = fixture.make_block();
    auto* b2_idx = fixture.accept(b2);
    expect(fixture.chain->get_height() == 1, "active tip at height 1 before journal injection");

    // Seed a sentinel unresolved transition journal record.
    storage::ActiveChainTransitionRecord sentinel;
    sentinel.kind = storage::ActiveChainTransitionKind::CONNECT;
    sentinel.old_tip_exists = true;
    sentinel.old_height = 1;
    sentinel.old_tip_hash = b1.get_hash();
    sentinel.new_height = 2;
    sentinel.new_tip_hash = test::hash_from_seed(0xAA);
    expect(fixture.blocks->begin_active_chain_transition(sentinel), "seed sentinel transition journal");

    // connect_tip() must fail closed without touching chain or overwriting sentinel journal.
    consensus::ValidationState connect_vs;
    check(!fixture.chain->connect_tip(connect_vs, b2_idx) && connect_vs.is_error(),
          "F-CONS-06 connect_tip fails closed with error when transition journal is unresolved");
    check(fixture.chain->get_height() == 1 && fixture.state->get_height() == 1,
          "F-CONS-06 connect_tip leaves active chain and ChainState untouched");

    storage::ActiveChainTransitionRecord loaded;
    check(fixture.blocks->get_active_chain_transition(loaded) ==
                  storage::ActiveChainTransitionReadResult::VALID &&
              loaded.new_height == 2 && loaded.new_tip_hash == sentinel.new_tip_hash,
          "F-CONS-06 connect_tip preserves existing transition journal without overwriting it");

    // disconnect_tip() must also fail closed without touching chain or overwriting sentinel journal.
    consensus::ValidationState disconnect_vs;
    check(!fixture.chain->disconnect_tip(disconnect_vs) && disconnect_vs.is_error(),
          "F-CONS-06 disconnect_tip fails closed with error when transition journal is unresolved");
    check(fixture.chain->get_height() == 1 && fixture.state->get_height() == 1,
          "F-CONS-06 disconnect_tip leaves active chain and ChainState untouched");
    check(fixture.blocks->get_active_chain_transition(loaded) ==
                  storage::ActiveChainTransitionReadResult::VALID &&
              loaded.new_height == 2 && loaded.new_tip_hash == sentinel.new_tip_hash,
          "F-CONS-06 disconnect_tip preserves existing transition journal without overwriting it");

    // switch_to_tip() / transition_to_tip() must also fail closed without running rollback loops.
    consensus::ValidationState switch_vs;
    check(!fixture.chain->switch_to_tip(b2.get_hash(), switch_vs) && switch_vs.is_error(),
          "F-CONS-06 switch_to_tip fails closed while transition journal is unresolved");
    check(fixture.blocks->get_active_chain_transition(loaded) ==
                  storage::ActiveChainTransitionReadResult::VALID &&
              loaded.new_height == 2 && loaded.new_tip_hash == sentinel.new_tip_hash,
          "F-CONS-06 transition_to_tip preserves sentinel transition journal");

    // Once journal is cleared, connect_tip succeeds normally.
    expect(fixture.blocks->clear_active_chain_transition(), "clear sentinel journal");
    consensus::ValidationState retry_vs;
    check(fixture.chain->connect_tip(retry_vs, b2_idx) && fixture.chain->get_height() == 2,
          "F-CONS-06 connect_tip succeeds after unresolved transition journal is cleared");
}

// F-CONS-10: process_new_block() short-circuits known-failed blocks immediately (duplicate-invalid)
// and skips redundant contextual header/body checks for already-stored blocks (without preverified shortcut).
void test_f_cons_10_process_new_block_duplicate_shortcuts() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain fixture;

    // Part 1: Known invalid block rejects immediately with duplicate-invalid even if body is mutated
    // (preserving header hash), proving check_block() was skipped!
    const auto bad = fixture.make_block(nullptr, COIN); // excess coinbase reward
    consensus::ValidationState first_vs;
    expect(!fixture.chain->process_new_block(bad, first_vs) && first_vs.is_invalid(),
           "excess reward block marked failed");
    const auto* bad_idx = fixture.chain->find_block_index(bad.get_hash());
    expect(bad_idx && bad_idx->is_failed(), "bad block index is marked failed");

    core::Block mutated_bad = bad;
    mutated_bad.transactions.clear(); // Would trigger bad-blk-length if check_block() ran!
    consensus::ValidationState dup_bad_vs;
    check(!fixture.chain->process_new_block(mutated_bad, dup_bad_vs) &&
              dup_bad_vs.get_reject_reason() == "duplicate-invalid",
          "F-CONS-10 known failed block rejects immediately as duplicate-invalid before check_block()");

    // Part 2: Already-stored valid block (has_data() == true) skips redundant check_block()
    // without overwriting disk or setting preverified_block_hash_, and still activates from disk!
    const auto good = fixture.make_block();
    auto* good_idx = fixture.accept(good);
    expect(good_idx && good_idx->has_data() && fixture.chain->get_height() == 0,
           "good block saved on disk but not yet active");

    core::Block mutated_good = good;
    mutated_good.transactions.clear(); // Same header hash, empty body -> would fail check_block() if run!
    consensus::ValidationState dup_good_vs;
    check(fixture.chain->process_new_block(mutated_good, dup_good_vs),
          "F-CONS-10 already-stored block skips redundant check_block() and activates from stored disk body");
    check(fixture.chain->get_height() == 1 &&
              fixture.chain->get_tip()->get_block_hash() == good.get_hash(),
          "F-CONS-10 activation connects verified stored block from disk");

    // Part 3: Prune genesis body so HAVE_DATA is cleared, then submit a forged/empty-body copy
    // of genesis -> must NOT bypass check_block() or write a forged body on disk.
    const auto genesis_blk = consensus::Params().get_genesis_block();
    const auto b2 = fixture.make_block();
    fixture.append(b2);
    expect(fixture.chain->prune_history(2, /*prune_indexes=*/false), "prune genesis body");
    expect(!fixture.chain->find_block_index(genesis_blk.get_hash())->has_data(),
           "genesis HAVE_DATA cleared after body pruning");
    core::Block forged_genesis = genesis_blk;
    forged_genesis.transactions.clear();
    consensus::ValidationState forged_gen_vs;
    check(!fixture.chain->process_new_block(forged_genesis, forged_gen_vs),
          "F-CONS-10 forged body for body-pruned genesis is rejected");
    check(!fixture.blocks->has_block(genesis_blk.get_hash()),
          "F-CONS-10 rejected forged genesis does not write body to disk");
}

// F-CONS-11: Body-only pruning (prune_history(retention, /*prune_indexes=*/false))
// updates in-memory HAVE_DATA/block_pos/candidates/valid_ancestry_ AND advances + persists policy_checkpoint.
void test_f_cons_11_body_only_pruning_updates_index_and_checkpoint() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-fcons11-body-prune");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};

    Hash256 expected_cp_hash{};
    constexpr Height kTipHeight = 6;
    constexpr Height kRetention = 3; // keep_from = 4, checkpoint = 3
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "open BlockStorage for F-CONS-11");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "open state db for F-CONS-11");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        core::Blockchain chain(state, blocks);
        expect(chain.initialize(), "initialize blockchain for F-CONS-11");

        auto make_on = [&](const chain::BlockIndex* prev, uint32_t ts_bump, byte miner_seed) {
            core::Block blk;
            blk.header.version = 1;
            blk.header.prev_block_hash = prev->get_block_hash();
            blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME + ts_bump;
            blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
            blk.transactions.push_back(Transaction::create_coinbase(
                prev->height + 1, test::address_from_seed(miner_seed),
                consensus::ProofOfWork::calculate_block_reward(prev->height + 1),
                0, state->get_foundation_address()));
            test::TestChain::seal(blk, prev);
            return blk;
        };

        std::vector<Hash256> hashes{chain.get_tip()->get_block_hash()};
        for (Height h = 1; h <= kTipHeight; ++h) {
            const auto blk = make_on(chain.get_tip(), 0, 70);
            consensus::ValidationState vs;
            expect(chain.process_new_block(blk, vs), "append block for F-CONS-11");
            hashes.push_back(blk.get_hash());
        }
        expected_cp_hash = hashes[3];

        uint64_t bodies = 0;
        uint64_t indexes = 0;
        check(chain.prune_history(kRetention, /*prune_indexes=*/false, &bodies, &indexes),
              "F-CONS-11 body-only prune_history succeeds");
        check(bodies == 4 && indexes == 0,
              "F-CONS-11 body-only pruning removes 4 bodies (heights 0..3) and 0 indexes");

        for (Height h = 0; h <= 3; ++h) {
            const auto* idx = chain.find_block_index(hashes[h]);
            check(idx && !idx->has_data() && idx->block_pos.is_null(),
                  "F-CONS-11 pruned height " + std::to_string(h) + " clears HAVE_DATA and block_pos in memory");
        }
        for (Height h = 4; h <= kTipHeight; ++h) {
            const auto* idx = chain.find_block_index(hashes[h]);
            check(idx && idx->has_data(),
                  "F-CONS-11 retained height " + std::to_string(h) + " keeps HAVE_DATA in memory");
        }

        const auto cp = chain.get_policy_checkpoint_info();
        check(cp.has_checkpoint && cp.height == 3 && cp.hash == expected_cp_hash,
              "F-CONS-11 body-only pruning advances in-memory policy checkpoint to keep_from - 1");

        Hash256 stored_cp_hash{};
        Height stored_cp_height = 0;
        check(blocks->get_policy_checkpoint(stored_cp_hash, stored_cp_height) &&
                  stored_cp_height == 3 && stored_cp_hash == expected_cp_hash,
              "F-CONS-11 body-only pruning persists policy checkpoint to BlockStorage");

        // (a) A valid-data competing branch diverging below keep_from - 1 (fork at height 2,
        // extending to height 7 > active tip 6) must be blocked specifically with
        // policy-checkpoint-mismatch and must not reorg the active tip.
        const auto* fork_base = chain.find_block_index(hashes[2]);
        expect(fork_base != nullptr, "fork base at height 2 exists in index");
        const chain::BlockIndex* fork_cursor = fork_base;
        core::Block fork_tip;
        for (Height fh = 3; fh <= kTipHeight + 1; ++fh) {
            fork_tip = make_on(fork_cursor, 7, 71);
            consensus::ValidationState acc_vs;
            chain::BlockIndex* next_idx = nullptr;
            expect(chain.accept_block(fork_tip, acc_vs, &next_idx) && next_idx && next_idx->has_data(),
                   "accept valid-data competing fork block at height " + std::to_string(fh));
            fork_cursor = next_idx;
        }
        consensus::ValidationState switch_vs;
        check(!chain.switch_to_tip(fork_tip.get_hash(), switch_vs) &&
                  switch_vs.get_reject_code() == consensus::RejectCode::CHECKPOINT &&
                  switch_vs.get_reject_reason() == "policy-checkpoint-mismatch",
              "F-CONS-11 competing valid-data branch diverging below keep_from - 1 rejects with policy-checkpoint-mismatch");
        check(chain.get_tip()->get_block_hash() == hashes[kTipHeight],
              "F-CONS-11 active tip stays intact after rejected competing branch");
    }

    // Restart verifies persisted policy checkpoint survives reload.
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "reopen BlockStorage for F-CONS-11");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "reopen state db for F-CONS-11");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        core::Blockchain chain(state, blocks);
        check(chain.initialize(), "F-CONS-11 body-only pruned chain restarts cleanly");
        const auto cp = chain.get_policy_checkpoint_info();
        check(cp.has_checkpoint && cp.height == 3 && cp.hash == expected_cp_hash,
              "F-CONS-11 persisted policy checkpoint survives restart");
    }

    // (b) Partial body-prune failure (witness-stripped archive refusal at height k = 101):
    // prune_history() returns false, reconciles heights 0..k-1 in memory (!has_data()),
    // keeps heights >= k intact, and advances + persists policy_checkpoint to k - 1!
    const auto partial_dir = test::make_temp_dir("geocoin-fcons11-partial-prune");
    struct PartialCleanup {
        std::filesystem::path p;
        ~PartialCleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } partial_cleanup{partial_dir};

    constexpr Height kFailHeight = 101;
    constexpr Height kPartialTip = 105;
    constexpr Height kPartialRetention = 3; // keep_from = 103 (> kFailHeight)
    Hash256 expected_partial_cp_hash{};
    {
        auto blocks = std::make_shared<storage::BlockStorage>((partial_dir / "blocks").string());
        expect(blocks->is_open(), "open BlockStorage for F-CONS-11 partial failure");
        auto state_db = std::make_unique<state::RocksDBStorage>((partial_dir / "state").string());
        expect(state_db->open(), "open state db for F-CONS-11 partial failure");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        core::Blockchain chain(state, blocks);
        expect(chain.initialize(), "initialize blockchain for F-CONS-11 partial failure");

        const bytes miner_key = test::make_key(75);
        const Address miner_addr = test::address_from_seed(75);
        std::vector<Hash256> hashes{chain.get_tip()->get_block_hash()};
        Transaction funding_cb;
        for (Height h = 1; h < kFailHeight; ++h) {
            const auto* prev = chain.get_tip();
            core::Block blk;
            blk.header.version = 1;
            blk.header.prev_block_hash = prev->get_block_hash();
            blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME;
            blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
            blk.transactions.push_back(Transaction::create_coinbase(
                h, miner_addr,
                consensus::ProofOfWork::calculate_block_reward(h),
                0, state->get_foundation_address()));
            if (h == 1) funding_cb = blk.transactions.front();
            test::TestChain::seal(blk, prev);
            consensus::ValidationState vs;
            expect(chain.process_new_block(blk, vs), "append funding chain block");
            hashes.push_back(blk.get_hash());
        }
        expected_partial_cp_hash = hashes[kFailHeight - 1];

        // Height k = 101 includes a signed STANDARD tx spending height-1 coinbase.
        constexpr Amount tx_fee = 50000;
        Transaction spend_tx;
        spend_tx.version = 2;
        spend_tx.type = TransactionType::STANDARD;
        spend_tx.timestamp = chain.get_tip()->get_block_time() + 1;
        spend_tx.inputs = {{funding_cb.get_hash(), 0}};
        spend_tx.outputs = {{funding_cb.outputs[0].value - tx_fee, test::address_from_seed(76), {}}};
        spend_tx.sign(miner_key);

        {
            const auto* prev = chain.get_tip();
            core::Block blk;
            blk.header.version = 1;
            blk.header.prev_block_hash = prev->get_block_hash();
            blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME;
            blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
            blk.transactions.push_back(Transaction::create_coinbase(
                kFailHeight, miner_addr,
                consensus::ProofOfWork::calculate_block_reward(kFailHeight),
                tx_fee, state->get_foundation_address()));
            blk.transactions.push_back(spend_tx);
            test::TestChain::seal(blk, prev);
            consensus::ValidationState vs;
            expect(chain.process_new_block(blk, vs), "append block at kFailHeight with signed tx");
            hashes.push_back(blk.get_hash());
        }
        for (Height h = kFailHeight + 1; h <= kPartialTip; ++h) {
            const auto* prev = chain.get_tip();
            core::Block blk;
            blk.header.version = 1;
            blk.header.prev_block_hash = prev->get_block_hash();
            blk.header.timestamp = prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME;
            blk.header.bits = consensus::calculate_next_difficulty(prev, blk.header.timestamp);
            blk.transactions.push_back(Transaction::create_coinbase(
                h, miner_addr,
                consensus::ProofOfWork::calculate_block_reward(h),
                0, state->get_foundation_address()));
            test::TestChain::seal(blk, prev);
            consensus::ValidationState vs;
            expect(chain.process_new_block(blk, vs), "append post-fail block");
            hashes.push_back(blk.get_hash());
        }

        // Seed a witness-stripped copy of spend_tx so the archiver refuses body pruning at k = 101
        // AFTER heights 0..100 have already been pruned on disk!
        Transaction stripped_tx = spend_tx;
        stripped_tx.witnesses.clear();
        expect(state->get_storage()->put_transaction(spend_tx.get_hash(), stripped_tx),
               "seed witness-stripped archive copy for partial prune failure");

        check(!chain.prune_history(kPartialRetention, /*prune_indexes=*/false),
              "F-CONS-11 partial body-prune returns false when height k archive fails");

        for (Height h = 0; h < kFailHeight; ++h) {
            const auto* idx = chain.find_block_index(hashes[h]);
            check(idx && !idx->has_data() && idx->block_pos.is_null(),
                  "F-CONS-11 partial failure reconciles pruned height " + std::to_string(h) + " in memory");
        }
        for (Height h = kFailHeight; h <= kPartialTip; ++h) {
            const auto* idx = chain.find_block_index(hashes[h]);
            check(idx && idx->has_data() && blocks->has_block(hashes[h]),
                  "F-CONS-11 partial failure retains unpruned height " + std::to_string(h));
        }

        const auto cp = chain.get_policy_checkpoint_info();
        check(cp.has_checkpoint && cp.height == kFailHeight - 1 && cp.hash == expected_partial_cp_hash,
              "F-CONS-11 partial body-prune advances in-memory policy checkpoint to k - 1");

        Hash256 stored_cp_hash{};
        Height stored_cp_height = 0;
        check(blocks->get_policy_checkpoint(stored_cp_hash, stored_cp_height) &&
                  stored_cp_height == kFailHeight - 1 && stored_cp_hash == expected_partial_cp_hash,
              "F-CONS-11 partial body-prune persists policy checkpoint k - 1 to BlockStorage");
    }

    // Restart verifies persisted partial policy checkpoint survives reload.
    {
        auto blocks = std::make_shared<storage::BlockStorage>((partial_dir / "blocks").string());
        expect(blocks->is_open(), "reopen BlockStorage for F-CONS-11 partial restart");
        auto state_db = std::make_unique<state::RocksDBStorage>((partial_dir / "state").string());
        expect(state_db->open(), "reopen state db for F-CONS-11 partial restart");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        core::Blockchain chain(state, blocks);
        check(chain.initialize(), "F-CONS-11 partially pruned chain restarts cleanly");
        const auto cp = chain.get_policy_checkpoint_info();
        check(cp.has_checkpoint && cp.height == kFailHeight - 1 && cp.hash == expected_partial_cp_hash,
              "F-CONS-11 partially pruned persisted policy checkpoint survives restart");
    }
}

// F-STATE-13 Blockchain Hook: Blockchain::initialize() rebuild guard rejects blocks
// whose LOCK_DEPOSIT / CARD_* / TOP_UP_SIDECHAIN_DEPOSIT transactions lack witnesses
// BEFORE calling prepare_rebuild(), preserving the existing saved state untouched.
void test_f_state_13_blockchain_rebuild_requires_witness_for_all_input_witness_types() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-fstate13-rebuild-hook");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};

    const bytes miner_key = test::make_key(221);
    const Address miner_addr = test::address_from_seed(221);
    const Hash256 sc_id = test::hash_from_seed(222);

    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "open BlockStorage for F-STATE-13 hook");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "open state db for F-STATE-13 hook");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        core::Blockchain chain(state, blocks);
        expect(chain.initialize(), "initialize blockchain for F-STATE-13 hook");

        // Append normal block 1 so saved state has height 1 and UTXOs > 0.
        const auto* genesis = chain.get_tip();
        core::Block b1;
        b1.header.version = 1;
        b1.header.prev_block_hash = genesis->get_block_hash();
        b1.header.timestamp = genesis->get_block_time() + 1;
        b1.header.bits = consensus::calculate_next_difficulty(genesis, b1.header.timestamp);
        b1.transactions.push_back(Transaction::create_coinbase(
            1, miner_addr,
            consensus::ProofOfWork::calculate_block_reward(1),
            0, state->get_foundation_address()));
        test::TestChain::seal(b1, genesis);
        consensus::ValidationState vs;
        expect(chain.process_new_block(b1, vs), "append block 1 for F-STATE-13 hook");

        // Persist a block 2 whose LOCK_DEPOSIT transaction carries no input witness
        // (simulating a witness-stripped replay source on disk with active tip advanced to 2,
        // so ChainState height 1 != active height 2 triggers Blockchain::initialize() rebuild).
        Transaction stripped_lock;
        stripped_lock.version = 2;
        stripped_lock.type = TransactionType::LOCK_DEPOSIT;
        stripped_lock.timestamp = b1.header.timestamp + 1;
        stripped_lock.sidechain_id = sc_id;
        stripped_lock.sidechain_owner = miner_addr;
        stripped_lock.sidechain_amount = 5 * COIN;
        stripped_lock.sidechain_unlock_height = 500;
        stripped_lock.inputs = {{b1.transactions[0].get_hash(), 0}};
        stripped_lock.outputs = {{b1.transactions[0].outputs[0].value - 5 * COIN - 50000, miner_addr, {}}};
        stripped_lock.sidechain_signature = crypto::sign_recoverable_message(
            crypto::sha256(core::build_sidechain_payload_for_signing(stripped_lock)), miner_key);
        stripped_lock.witnesses.clear();

        core::Block b2;
        b2.header.version = 1;
        b2.header.prev_block_hash = b1.get_hash();
        b2.header.timestamp = b1.header.timestamp + 1;
        b2.header.bits = consensus::calculate_next_difficulty(chain.get_tip(), b2.header.timestamp);
        b2.transactions.push_back(Transaction::create_coinbase(
            2, miner_addr,
            consensus::ProofOfWork::calculate_block_reward(2),
            50000, state->get_foundation_address()));
        b2.transactions.push_back(stripped_lock);
        test::TestChain::seal(b2, chain.get_tip());

        expect(blocks->save_block(b2, 2, false), "save witness-stripped LOCK_DEPOSIT block 2");
        expect(blocks->set_active_block_and_tip(2, b2.get_hash()), "advance active tip to block 2");
    }

    // Reopen: Blockchain::initialize() must see height mismatch (state=1 vs active=2),
    // detect missing input witness on LOCK_DEPOSIT in the pre-check loop BEFORE prepare_rebuild(),
    // return false, and keep saved height-1 state intact!
    {
        auto blocks = std::make_shared<storage::BlockStorage>((dir / "blocks").string());
        expect(blocks->is_open(), "reopen BlockStorage for F-STATE-13 hook");
        auto state_db = std::make_unique<state::RocksDBStorage>((dir / "state").string());
        expect(state_db->open(), "reopen state db for F-STATE-13 hook");
        auto state = std::make_shared<state::ChainState>(std::move(state_db));
        state->set_block_storage(blocks);
        const Height saved_height_before = state->get_height();
        const size_t saved_utxos_before = state->get_utxo_count();
        expect(saved_height_before == 1 && saved_utxos_before > 0, "saved state at height 1");
        core::Blockchain chain(state, blocks);

        check(!chain.initialize(),
              "F-STATE-13 Blockchain::initialize() refuses rebuild when LOCK_DEPOSIT lacks witness");
        check(state->get_height() == saved_height_before && state->get_utxo_count() == saved_utxos_before,
              "F-STATE-13 refused rebuild preserves existing saved state untouched");
    }
}

// ============================================================================
// Wave 5a Regressions: F-WALLET-01 .. F-WALLET-16, F-RPC-03 (Wallet), F-RPC-05 (Wallet)
// ============================================================================

void test_f_wallet_01_coinbase_and_synthetic_inputs_no_false_conflicts() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain fixture;

    wallet::Wallet w;
    expect(w.initialize(test::make_key(42)), "F-WALLET-01 init wallet");
    const Address own = w.get_address();
    const Address other = test::address_from_seed(43);

    // Mine 3 blocks paying coinbase to our wallet (each has coinbase input {Hash256{}, 0xFFFFFFFF}).
    core::Block b1 = fixture.make_block();
    fixture.append(b1);
    core::Block b2 = fixture.make_block();
    fixture.append(b2);
    core::Block b3 = fixture.make_block();
    fixture.append(b3);

    // Also store a synthetic ANGLE_COMMITMENT (vout == 0xFFFFFFFE) in wallet history.
    const auto ms = wallet::create_multisig_address(1, 2, {own, other});
    auto commit_tx = core::Transaction::create_angle_commitment(
        Address(ms.address), test::hash_from_seed(77), test::make_key(42), Address(""), consensus::Params().network_id());
    wallet::WalletTransaction commit_wtx;
    commit_wtx.tx = commit_tx;
    commit_wtx.tx_hash = commit_tx.get_hash();
    commit_wtx.block_height = 0;
    w.add_transaction(commit_wtx);

    // First scan seeds transactions_ with the 3 coinbase txs; second scan seeds watched_inputs
    // from transactions_ and scans all 3 blocks again.
    expect(w.scan_blockchain(fixture.state, 0).complete(), "F-WALLET-01 initial scan");
    expect(w.scan_blockchain(fixture.state, 0).complete(), "F-WALLET-01 rescan with seeded coinbase history");

    // Syncing another ANGLE_COMMITMENT with the same synthetic vout marker must not conflict.
    auto commit_tx2 = core::Transaction::create_angle_commitment(
        Address(ms.address), test::hash_from_seed(78), test::make_key(42), Address(""), consensus::Params().network_id());
    w.sync_transaction(commit_tx2, 3, b3.header.timestamp, fixture.state, b3.get_hash(), 1);

    const auto txs = w.get_transactions();
    size_t coinbase_count = 0;
    for (const auto& wtx : txs) {
        if (wtx.is_coinbase) ++coinbase_count;
        check(wtx.conflicts.empty(),
              "F-WALLET-01 coinbase/synthetic zero-hash inputs do not create false conflicts");
    }
    check(coinbase_count == 3, "F-WALLET-01 discovered all 3 coinbase transactions");

    // Also confirm a real conflicting UTXO spend IS still detected cleanly.
    const Hash256 cb1_hash = b1.transactions.front().get_hash();
    core::Transaction local_unconfirmed;
    local_unconfirmed.version = 2;
    local_unconfirmed.type = core::TransactionType::STANDARD;
    local_unconfirmed.timestamp = b3.header.timestamp + 1;
    local_unconfirmed.inputs.push_back({cb1_hash, 0, {}, 0xFFFFFFFFu, {}, {}});
    local_unconfirmed.outputs.push_back({COIN, other, {}});
    wallet::WalletTransaction pending_wtx;
    pending_wtx.tx = local_unconfirmed;
    pending_wtx.tx_hash = local_unconfirmed.get_hash();
    pending_wtx.block_height = 0;
    w.add_transaction(pending_wtx);

    core::Transaction conflicting_spend = local_unconfirmed;
    conflicting_spend.timestamp += 5;
    conflicting_spend.outputs[0].value = 2 * COIN;
    w.sync_transaction(conflicting_spend, 4, conflicting_spend.timestamp, fixture.state, test::hash_from_seed(99), 1);

    wallet::WalletTransaction reloaded_pending;
    check(w.get_transaction(local_unconfirmed.get_hash(), reloaded_pending) &&
          reloaded_pending.conflicts.size() == 1 &&
          reloaded_pending.conflicts[0].first == conflicting_spend.get_hash(),
          "F-WALLET-01 genuine UTXO input conflict is still detected");
}

void test_f_wallet_02_03_04_06_07_14_vault_mac_rekey_rollback_repair() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-f-wallet-vault");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};

    // F-WALLET-06: import_private_key without initialize() must resolve primary and produce reloadable GEOV.
    const std::string path = (dir / "vault.dat").string();
    wallet::Wallet w;
    const bytes seed1 = test::make_key(101);
    expect(w.import_private_key(seed1, "imported-only"), "F-WALLET-06 import without initialize");
    expect(w.save_to_file(path, ""), "F-WALLET-06 save initial plaintext file");
    check(w.enable_vault("pass-one"), "F-WALLET-06 enable_vault succeeds with imported-only key");
    check(w.is_vault() && w.is_locked() && w.has_password_protection(),
          "F-WALLET-06 vault enabled and locked");

    {
        wallet::Wallet reload_check;
        const auto lr = reload_check.load_from_file_result(path, "pass-one", false);
        check(lr.ok() && lr.format == wallet::WalletFileFormat::VAULT_GEOV &&
              lr.encrypted && lr.authenticated,
              "F-WALLET-06 GEOV vault written from import-only wallet reloads and authenticates");
    }

    // F-WALLET-06 rollback: enable_vault failure cleanses vault_master_key_ and restores non-vault state.
    {
        wallet::Wallet failing;
        expect(failing.initialize(test::make_key(102)), "F-WALLET-06 init failing rollback fixture");
        const auto unwritable_dir = dir / "cannot-replace-dir";
        std::filesystem::create_directories(unwritable_dir);
        const auto old_default = wallet::Wallet::get_default_wallet_path();
        struct DefaultGuard { std::string p; ~DefaultGuard() { wallet::Wallet::set_default_wallet_path(p); } } dg{old_default};
        wallet::Wallet::set_default_wallet_path(unwritable_dir.string());
        check(!failing.enable_vault("fail-pass"),
              "F-WALLET-06 enable_vault fails when target path is a directory");
        check(failing.last_save_status() == wallet::Wallet::SaveStatus::FAILED &&
              !failing.is_vault() && !failing.is_locked() && failing.unlocked_until() == 0,
              "F-WALLET-06 failed enable_vault rolls back vault_mode_ and lock state");
        bytes recovered_pk;
        check(failing.get_private_key(failing.get_address(), recovered_pk) && recovered_pk == test::make_key(102),
              "F-WALLET-06 failed enable_vault leaves private key accessible");
    }

    // F-WALLET-02: stripping meta_mac or truncating it must fail closed on BOTH public & authenticated load.
    auto read_vault_json = [](const std::string& p) {
        std::ifstream in(p, std::ios::binary);
        bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        expect(raw.size() > 40, "read GEOV vault bytes");
        return nlohmann::json::parse(raw.begin() + 8, raw.end() - 32);
    };
    auto write_vault_json = [](const std::string& p, const nlohmann::json& doc) {
        const std::string dumped = doc.dump();
        bytes out{'G', 'E', 'O', 'V'};
        const uint32_t len = static_cast<uint32_t>(dumped.size());
        for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<byte>((len >> (8 * i)) & 0xFF));
        out.insert(out.end(), dumped.begin(), dumped.end());
        const Hash256 sha = crypto::sha256(out);
        out.insert(out.end(), sha.begin(), sha.end());
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
    };
    {
        auto stripped_doc = read_vault_json(path);
        expect(stripped_doc.contains("meta_mac"), "F-WALLET-02 saved vault contains meta_mac");
        stripped_doc.erase("meta_mac");
        const std::string stripped_path = (dir / "no-mac.dat").string();
        write_vault_json(stripped_path, stripped_doc);

        wallet::Wallet probe1, probe2;
        const auto r1 = probe1.load_from_file_result(stripped_path, "", false);
        const auto r2 = probe2.load_from_file_result(stripped_path, "pass-one", false);
        check(!r1.ok() && r1.error == wallet::WalletLoadError::CORRUPT_DATA,
              "F-WALLET-02 public load rejects GEOV vault missing meta_mac");
        check(!r2.ok() && r2.error == wallet::WalletLoadError::CORRUPT_DATA,
              "F-WALLET-02 password load rejects GEOV vault missing meta_mac");

        auto short_mac_doc = read_vault_json(path);
        short_mac_doc["meta_mac"] = std::string(62, 'a'); // 31 bytes instead of 32
        const std::string short_mac_path = (dir / "short-mac.dat").string();
        write_vault_json(short_mac_path, short_mac_doc);
        wallet::Wallet probe3;
        check(!probe3.load_from_file_result(short_mac_path, "pass-one", false).ok(),
              "F-WALLET-02 rejects GEOV vault with non-32-byte meta_mac");
    }

    // F-WALLET-03 & F-WALLET-04: change_password rotates master key & re-encrypts key_vault,
    // preserves lock state (locked stays locked; unlocked+dirty stays unlocked), and rolls back cleanly on failure.
    const auto doc_before = read_vault_json(path);
    bytes wrapped_before, old_master_plain;
    expect(utils::hex_to_bytes_checked(doc_before.at("wrapped_master").get<std::string>(), wrapped_before),
           "F-WALLET-03 decode wrapped_master before rekey");
    expect(crypto::decrypt_aes256(wrapped_before, "pass-one", old_master_plain) && old_master_plain.size() == 32,
           "F-WALLET-03 decrypt old master key");

    check(w.change_password(path, "pass-one", "pass-two"),
          "F-WALLET-03 change_password while locked succeeds");
    check(w.is_locked() && !w.verify_password("pass-one") && w.verify_password("pass-two"),
          "F-WALLET-03/04 locked change_password preserves locked state and retires old password");

    const auto doc_after = read_vault_json(path);
    bytes wrapped_after, key_vault_after, new_master_plain;
    expect(utils::hex_to_bytes_checked(doc_after.at("wrapped_master").get<std::string>(), wrapped_after),
           "F-WALLET-03 decode wrapped_master after rekey");
    expect(utils::hex_to_bytes_checked(doc_after.at("key_vault").get<std::string>(), key_vault_after),
           "F-WALLET-03 decode key_vault after rekey");
    expect(crypto::decrypt_aes256(wrapped_after, "pass-two", new_master_plain) && new_master_plain.size() == 32,
           "F-WALLET-03 decrypt new master key");
    check(new_master_plain != old_master_plain,
          "F-WALLET-03 change_password generates a fresh 256-bit vault master key");
    {
        std::string old_secret(reinterpret_cast<const char*>(old_master_plain.data()), old_master_plain.size());
        secure_bytes probe_material;
        check(!crypto::decrypt_aes256(key_vault_after, old_secret, probe_material, 1),
              "F-WALLET-03 old master key can no longer decrypt re-encrypted key_vault");
    }

    // Unlocked + dirty keys: change_password must serialize dirty keys, stay unlocked, and persist all keys.
    expect(w.unlock("pass-two", 60), "F-WALLET-04 unlock before dirty change_password");
    const Address dirty_addr = w.create_new_key("dirty-before-rekey");
    expect(!dirty_addr.empty(), "F-WALLET-04 create dirty key while unlocked");
    check(w.change_password(path, "pass-two", "pass-three"),
          "F-WALLET-04 change_password while unlocked+dirty succeeds");
    check(!w.is_locked(), "F-WALLET-04 change_password while unlocked preserves unlocked state");
    bytes dirty_pk;
    check(w.get_private_key(dirty_addr, dirty_pk) && dirty_pk.size() == 32,
          "F-WALLET-04 dirty key remains unlocked and accessible after change_password");

    // Failed change_password commit must leave in-memory password & dirty keys completely untouched.
    const Address dirty_addr2 = w.create_new_key("dirty-after-failed-rekey");
    expect(!dirty_addr2.empty(), "F-WALLET-04 create second dirty key");
    const auto bad_target = dir / "blocked-dir";
    std::filesystem::create_directories(bad_target);
    check(!w.change_password(bad_target.string(), "pass-three", "pass-four"),
          "F-WALLET-04 change_password to directory fails commit");
    check(!w.is_locked() && w.verify_password("pass-three") && !w.verify_password("pass-four"),
          "F-WALLET-04 failed change_password leaves password and unlocked state untouched");
    bytes dirty_pk2;
    check(w.get_private_key(dirty_addr2, dirty_pk2) && dirty_pk2.size() == 32,
          "F-WALLET-04 failed change_password preserves live dirty key in memory");
    expect(w.save(""), "F-WALLET-04 save persists second dirty key under pass-three");
    w.lock();

    // F-WALLET-03/04 rework: empty and NUL-containing paths fail upfront with SaveStatus::FAILED
    // without running PBKDF2, mutating state, or creating stray temp files in CWD.
    {
        auto snapshot_cwd = []() {
            std::set<std::string> names;
            std::error_code ec;
            for (const auto& entry : std::filesystem::directory_iterator(std::filesystem::current_path(ec), ec)) {
                names.insert(entry.path().filename().string());
            }
            return names;
        };
        const auto cwd_before = snapshot_cwd();
        const std::string nul_path = std::string("bad\0wallet.dat", 14);
        check(!w.change_password("", "pass-three", "pass-should-not-apply") &&
              w.last_save_status() == wallet::Wallet::SaveStatus::FAILED,
              "F-WALLET-03/04 vault change_password rejects empty filename upfront");
        check(!w.change_password(nul_path, "pass-three", "pass-should-not-apply") &&
              w.last_save_status() == wallet::Wallet::SaveStatus::FAILED,
              "F-WALLET-03/04 vault change_password rejects NUL-containing filename upfront");
        check(w.verify_password("pass-three") && !w.verify_password("pass-should-not-apply"),
              "F-WALLET-03/04 rejected vault change_password paths leave password untouched");
        check(snapshot_cwd() == cwd_before && !std::filesystem::exists("bad"),
              "F-WALLET-03/04 rejected vault change_password creates no stray files in CWD");

        // Also check non-vault password-protected wallet upfront rejection.
        const std::string plain_pw_path = (dir / "plain-pw.dat").string();
        wallet::Wallet plain_pw;
        expect(plain_pw.initialize(test::make_key(103)) && plain_pw.save_to_file(plain_pw_path, "plain-old"),
               "F-WALLET-03/04 create non-vault password wallet");
        check(!plain_pw.change_password("", "plain-old", "plain-new") &&
              plain_pw.last_save_status() == wallet::Wallet::SaveStatus::FAILED,
              "F-WALLET-03/04 non-vault change_password rejects empty filename upfront");
        check(!plain_pw.change_password(nul_path, "plain-old", "plain-new") &&
              plain_pw.last_save_status() == wallet::Wallet::SaveStatus::FAILED,
              "F-WALLET-03/04 non-vault change_password rejects NUL-containing filename upfront");
        check(plain_pw.verify_password("plain-old") && !plain_pw.verify_password("plain-new"),
              "F-WALLET-03/04 rejected non-vault change_password leaves password untouched");
        check(snapshot_cwd() == cwd_before,
              "F-WALLET-03/04 rejected non-vault change_password creates no stray files in CWD");
    }

    // Verify full reload under pass-three has all 3 keys.
    {
        wallet::Wallet reopened;
        const auto lr = reopened.load_from_file_result(path, "pass-three", false);
        check(lr.ok() && lr.authenticated && reopened.get_key_count() == 3,
              "F-WALLET-04 reloaded vault has all 3 keys authenticated under pass-three");
    }

    // F-WALLET-07: .bak recovery invalidates saved checksum/revision, repairs corrupt primary on save(""),
    // and does NOT overwrite the healthy .bak with the corrupt primary bytes.
    expect(w.unlock("pass-three", 60), "F-WALLET-07 unlock to create backup");
    const Address k4 = w.create_new_key("trigger-backup");
    expect(!k4.empty() && w.save(""), "F-WALLET-07 save creates healthy .bak");
    w.lock();
    const std::string bak_path = path + ".bak";
    expect(std::filesystem::exists(bak_path), "F-WALLET-07 healthy .bak exists");
    {
        std::fstream corrupt(path, std::ios::binary | std::ios::in | std::ios::out);
        expect(static_cast<bool>(corrupt), "F-WALLET-07 open primary to corrupt body");
        corrupt.seekp(20);
        corrupt.put('!');
    }
    wallet::Wallet recovered;
    const auto rec_res = recovered.load_from_file_result(path, "", /*allow_backup=*/true);
    check(rec_res.ok() && rec_res.recovered_from_backup && recovered.is_vault(),
          "F-WALLET-07 load falls back to healthy .bak when primary is corrupt");
    // Without mutating wallet_revision_, save("") MUST repair primary instead of short-circuiting,
    // and MUST NOT overwrite .bak with the corrupt primary!
    check(recovered.save("") && recovered.last_save_status() == wallet::Wallet::SaveStatus::DURABLE,
          "F-WALLET-07 save() after .bak recovery repairs primary without short-circuiting");
    {
        wallet::Wallet primary_recheck;
        const auto pr = primary_recheck.load_from_file_result(path, "pass-three", /*allow_backup=*/false);
        check(pr.ok() && pr.authenticated && primary_recheck.get_key_count() == 3,
              "F-WALLET-07 repaired primary reloads cleanly without backup fallback");
        wallet::Wallet bak_recheck;
        const auto br = bak_recheck.load_from_file_result(bak_path, "pass-three", /*allow_backup=*/false);
        check(br.ok() && br.authenticated,
              "F-WALLET-07 healthy .bak was preserved intact during primary repair");
    }
}

void test_f_wallet_05_and_rpc_03_05_unlock_scoped_access_and_removals() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-f-wallet-scoped");
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); }
    } cleanup{dir};

    // Non-vault wallet: acquire_vault_access returns valid no-op guard.
    {
        wallet::Wallet plain;
        expect(plain.initialize(test::make_key(110)), "F-RPC-03 init plain wallet");
        auto guard = plain.acquire_vault_access("");
        check(static_cast<bool>(guard), "F-RPC-03 non-vault acquire_vault_access returns valid no-op");
        guard.release();
        check(!static_cast<bool>(guard), "F-RPC-03 release() clears guard validity");
    }

    const std::string path = (dir / "vault.dat").string();
    wallet::Wallet w;
    expect(w.initialize(test::make_key(111)), "F-WALLET-05 init vault wallet");
    const Address primary = w.get_address();
    expect(w.save_to_file(path, "") && w.enable_vault("vault-pw"), "F-WALLET-05 enable vault");

    // F-WALLET-05: repeated unlock() while unlocked with dirty keys seals & preserves live keys.
    expect(w.unlock("vault-pw", 60), "F-WALLET-05 initial unlock");
    const Address live_dirty = w.create_new_key("unsaved-live-key");
    expect(!live_dirty.empty(), "F-WALLET-05 create dirty key");
    bytes live_pk_before;
    expect(w.get_private_key(live_dirty, live_pk_before) && live_pk_before.size() == 32,
           "F-WALLET-05 read live dirty private key");
    check(!w.unlock("wrong-pw", 60), "F-WALLET-05 wrong password while unlocked fails");
    check(w.unlock("vault-pw", 120), "F-WALLET-05 repeated unlock with dirty keys succeeds");
    bytes live_pk_after;
    check(w.get_private_key(live_dirty, live_pk_after) && live_pk_after == live_pk_before,
          "F-WALLET-05 repeated unlock preserves live in-memory dirty keys without clobbering");
    w.lock();

    // F-RPC-03: ScopedVaultAccess when locked (no 60s timeout, ref-counted, move-only, re-locks on last release).
    check(w.is_locked(), "F-RPC-03 starts locked");
    check(!static_cast<bool>(w.acquire_vault_access("")), "F-RPC-03 empty password rejected while locked");
    check(!static_cast<bool>(w.acquire_vault_access("wrong-pw")), "F-RPC-03 wrong password rejected while locked");
    {
        auto g1 = w.acquire_vault_access("vault-pw");
        check(static_cast<bool>(g1) && !w.is_locked() && w.unlocked_until() == 0,
              "F-RPC-03 scoped access decrypts keys without setting an explicit unlock_deadline_");
        bytes pk;
        check(w.get_private_key(primary, pk) && pk == test::make_key(111),
              "F-RPC-03 private key accessible under ScopedVaultAccess");

        auto g2 = w.acquire_vault_access("vault-pw");
        check(static_cast<bool>(g2), "F-RPC-03 nested ScopedVaultAccess increments refcount");
        auto g3 = std::move(g1);
        check(!static_cast<bool>(g1) && static_cast<bool>(g3), "F-RPC-03 ScopedVaultAccess move transfers ownership");
        g3.release();
        check(!w.is_locked(), "F-RPC-03 releasing first guard keeps vault unlocked while second guard lives");
        g2.release();
        check(w.is_locked() && !w.get_private_key(primary, pk),
              "F-RPC-03 releasing last guard immediately re-locks and cleanses keys");
    }

    // F-RPC-03: ScopedVaultAccess while explicitly unlocked does NOT shorten deadline and prevents auto-lock.
    expect(w.unlock("vault-pw", 60), "F-RPC-03 explicit 60s unlock");
    const uint64_t long_deadline = w.unlocked_until();
    {
        check(!static_cast<bool>(w.acquire_vault_access("wrong-pw")),
              "F-RPC-03 wrong password rejected even when explicitly unlocked");
        auto g = w.acquire_vault_access("vault-pw");
        check(static_cast<bool>(g) && w.unlocked_until() == long_deadline,
              "F-RPC-03 scoped access while explicitly unlocked does not shorten deadline");
    }
    check(!w.is_locked() && w.unlocked_until() == long_deadline,
          "F-RPC-03 releasing guard while explicit deadline active keeps wallet unlocked");

    // Auto-lock timer MUST NOT auto-lock while temp_unlock_refs_ > 0; locks immediately on release after expiry.
    expect(w.unlock("vault-pw", 1), "F-RPC-03 set 1s explicit unlock");
    {
        auto g = w.acquire_vault_access("");
        check(static_cast<bool>(g), "F-RPC-03 acquire guard on active explicit session");
        std::this_thread::sleep_for(std::chrono::milliseconds(1300));
        bytes pk;
        check(!w.is_locked() && w.get_private_key(primary, pk) && pk == test::make_key(111),
              "F-RPC-03 background timer does not auto-lock while ScopedVaultAccess is held");
    }
    check(w.is_locked(), "F-RPC-03 releasing guard after deadline expiry immediately re-locks");

    // F-RPC-03 (Wallet) rework: lock() AND clear_password_cache() while ScopedVaultAccess is held
    // clear unlocked_until(), keep keys accessible until release, and immediately re-lock on release,
    // plus move-assignment and self-move-assignment safety.
    {
        expect(w.unlock("vault-pw", 60), "F-RPC-03 rework unlock before lock() under ScopedVaultAccess");
        auto g = w.acquire_vault_access("");
        expect(static_cast<bool>(g) && w.unlocked_until() > 0, "F-RPC-03 rework guard active with explicit deadline");
        w.lock();
        bytes pk;
        check(w.unlocked_until() == 0 && !w.is_locked() &&
              w.get_private_key(primary, pk) && pk == test::make_key(111),
              "F-RPC-03 rework lock() under ScopedVaultAccess clears unlocked_until() but keeps keys live");
        g.release();
        check(w.is_locked() && !w.get_private_key(primary, pk),
              "F-RPC-03 rework releasing guard after lock() immediately re-locks");
    }
    {
        expect(w.unlock("vault-pw", 60), "F-RPC-03 rework unlock before clear_password_cache() under guard");
        auto g = w.acquire_vault_access("");
        expect(static_cast<bool>(g) && w.unlocked_until() > 0, "F-RPC-03 rework guard active");
        w.clear_password_cache();
        bytes pk;
        check(w.unlocked_until() == 0 && !w.is_locked() &&
              w.get_private_key(primary, pk) && pk == test::make_key(111),
              "F-RPC-03 rework clear_password_cache() under ScopedVaultAccess clears unlocked_until() and keeps keys live");

        // Move-assignment and self-move-assignment
        wallet::Wallet::ScopedVaultAccess g_dst;
        g_dst = std::move(g);
        check(!static_cast<bool>(g) && static_cast<bool>(g_dst) && !w.is_locked(),
              "F-RPC-03 rework move-assignment transfers ownership without premature relock");
        auto& g_alias = g_dst;
        g_dst = std::move(g_alias);
        check(static_cast<bool>(g_dst) && !w.is_locked() &&
              w.get_private_key(primary, pk) && pk == test::make_key(111),
              "F-RPC-03 rework self-move-assignment is a safe no-op");
        g_dst.release();
        check(w.is_locked() && !w.get_private_key(primary, pk),
              "F-RPC-03 rework releasing moved guard after clear_password_cache() immediately re-locks");
    }

    // F-RPC-05: remove_key, remove_multisig_address, restore_multisig_address.
    check(!w.remove_key(primary), "F-RPC-05 remove_key fails while vault is locked");
    {
        auto g = w.acquire_vault_access("vault-pw");
        expect(static_cast<bool>(g), "F-RPC-05 unlock via ScopedVaultAccess for remove_key");
        check(w.remove_key(primary), "F-RPC-05 remove_key succeeds while unlocked");
        check(!w.has_key(primary) && w.get_address() == live_dirty,
              "F-RPC-05 removing primary key promotes remaining key cleanly");
        check(!w.remove_key(primary), "F-RPC-05 removing already-deleted key returns false");
        // F-RPC-05 (Wallet) rework: removing the last remaining key in vault mode must fail.
        check(!w.remove_key(live_dirty) && w.get_key_count() == 1 && w.has_key(live_dirty),
              "F-RPC-05 rework remove_key refuses removing last remaining key in vault mode");
        check(w.save(""), "F-RPC-05 vault saves cleanly after remove_key");
    }
    {
        wallet::Wallet non_vault_single;
        expect(non_vault_single.initialize(test::make_key(114)), "F-RPC-05 rework init 1-key non-vault wallet");
        const Address only_addr = non_vault_single.get_address();
        check(non_vault_single.remove_key(only_addr) && non_vault_single.get_key_count() == 0,
              "F-RPC-05 rework remove_key still succeeds on a 1-key non-vault wallet");
    }
    {
        wallet::Wallet reloaded;
        check(reloaded.load_from_file_result(path, "vault-pw", false).ok() &&
              reloaded.get_key_count() == 1 && reloaded.get_address() == live_dirty,
              "F-RPC-05 reloaded vault reflects removed key and updated primary address");
    }

    const Address p1 = test::address_from_seed(112);
    const Address p2 = test::address_from_seed(113);
    const auto ms_created = wallet::create_multisig_address(1, 2, {p1, p2});
    wallet::MultisigConfig cfg1 = ms_created.config;
    cfg1.address = Address(ms_created.address);
    cfg1.participants = {wallet::MultisigParticipant(p1), wallet::MultisigParticipant(p2)};
    expect(w.add_multisig_address(cfg1), "F-RPC-05 add multisig config");
    check(w.get_multisig_addresses().size() == 1, "F-RPC-05 multisig config stored");
    w.restore_multisig_address(ms_created.address, std::nullopt);
    check(w.get_multisig_addresses().empty(),
          "F-RPC-05 restore_multisig_address(nullopt) rolls back newly inserted config");
    w.restore_multisig_address(ms_created.address, cfg1);
    check(w.get_multisig_addresses().size() == 1 &&
          w.get_multisig_addresses()[0].address.str() == ms_created.address,
          "F-RPC-05 restore_multisig_address(previous) restores prior config");
    check(w.remove_multisig_address(ms_created.address) &&
          !w.remove_multisig_address(ms_created.address),
          "F-RPC-05 remove_multisig_address removes config once");
}

void test_f_wallet_08_reconcile_blockchain_cursor_and_fork_safety() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain fixture;

    wallet::Wallet w;
    expect(w.initialize(test::make_key(42)), "F-WALLET-08 init wallet");
    const Address alt_own = w.create_new_key("fork-branch");

    const auto b1 = fixture.make_block();
    fixture.append(b1);
    const auto b2 = fixture.make_block();
    fixture.append(b2);
    const auto b3 = fixture.make_block();
    fixture.append(b3);

    // 1. Fresh wallet (cursor 0, zero hash): reconcile_blockchain(state, 3) MUST NOT jump past blocks 1..2!
    const auto r1 = w.reconcile_blockchain(fixture.state, 3);
    check(r1.complete() && w.get_last_scanned_height() == 3 && w.get_transactions().size() == 3,
          "F-WALLET-08 fresh wallet reconcile_blockchain(3) scans from base_height without skipping 1..2");

    // 2. Partially scanned wallet (cursor at height 1): reconcile_blockchain(state, 3) MUST clamp to height 2!
    wallet::Wallet partial;
    expect(partial.initialize(test::make_key(42)), "F-WALLET-08 init partial wallet");
    expect(fixture.state->set_height(1), "F-WALLET-08 temporarily cap height to 1");
    expect(partial.scan_blockchain(fixture.state, 0).complete() && partial.get_last_scanned_height() == 1,
           "F-WALLET-08 scan partial wallet to height 1");
    expect(fixture.state->set_height(3), "F-WALLET-08 restore chain height to 3");
    const auto r2 = partial.reconcile_blockchain(fixture.state, 3);
    check(r2.complete() && partial.get_last_scanned_height() == 3 && partial.get_transactions().size() == 3,
          "F-WALLET-08 partial wallet reconcile_blockchain(3) clamps to height 2 and does not skip block 2");

    // 3. Diverged fork: wallet anchored on Fork A at height 3, chain reorgs at height 1 to Fork B (height 4).
    // Calling reconcile_blockchain(state, 3) MUST detect divergence and rescan from base_height,
    // demoting Fork A's height-2 transaction and discovering Fork B's height-2 transaction!
    auto* fork_point = fixture.chain->get_tip()->prev->prev; // height 1
    auto fb2 = fixture.make_block(fork_point);
    fb2.transactions.front().outputs.front().address = alt_own;
    ++fb2.transactions.front().timestamp;
    test::TestChain::seal(fb2, fork_point);
    auto* fb2_idx = fixture.accept(fb2);
    auto fb3 = fixture.make_block(fb2_idx);
    auto* fb3_idx = fixture.accept(fb3);
    auto fb4 = fixture.make_block(fb3_idx);
    auto* fb4_idx = fixture.accept(fb4);
    consensus::ValidationState vs;
    expect(fixture.chain->switch_to_tip(fb4_idx->get_block_hash(), vs), "F-WALLET-08 switch to Fork B");

    const auto r3 = w.reconcile_blockchain(fixture.state, 3);
    check(r3.complete() && w.get_last_scanned_height() == 4 &&
          w.get_last_scanned_block_hash() == fb4.get_hash(),
          "F-WALLET-08 diverged-fork reconcile_blockchain(3) rescans and anchors on Fork B");
    wallet::WalletTransaction old_b2_tx, new_fb2_tx;
    check(w.get_transaction(b2.transactions.front().get_hash(), old_b2_tx) && old_b2_tx.block_height == 0,
          "F-WALLET-08 Fork A height-2 transaction was demoted despite from_height=3");
    check(w.get_transaction(fb2.transactions.front().get_hash(), new_fb2_tx) && new_fb2_tx.block_height == 2,
          "F-WALLET-08 Fork B height-2 transaction was discovered despite from_height=3");

    // 4. Unavailable storage: reconcile_blockchain MUST NOT clobber cursor with zero hash.
    const Height cursor_before = w.get_last_scanned_height();
    const Hash256 hash_before = w.get_last_scanned_block_hash();
    fixture.blocks->close();
    const auto r4 = w.reconcile_blockchain(fixture.state, 2);
    check(!r4.complete() && w.get_last_scanned_height() == cursor_before &&
          w.get_last_scanned_block_hash() == hash_before,
          "F-WALLET-08 unreadable block storage does not clobber wallet scan cursor");
}

void test_f_wallet_10_11_12_tx_nft_and_service_guards() {
    consensus::SelectParams(consensus::Network::LOADNET);
    auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
    state->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));
    state->set_height(200);

    auto w = std::make_shared<wallet::Wallet>();
    expect(w->initialize(test::make_key(120)), "F-WALLET-10 init wallet");
    const Address own = w->get_address();
    const Address external = test::address_from_seed(121);
    const Amount fee = consensus::params::MIN_TX_FEE;
    const Amount dust_extra = static_cast<Amount>(consensus::params::DUST_LIMIT) - 1;

    // Seed UTXO for self-send + dust-absorption test (F-WALLET-12).
    {
        Transaction funding;
        funding.version = 2;
        funding.type = TransactionType::STANDARD;
        funding.timestamp = 120;
        funding.outputs.push_back({10 * COIN + fee + dust_extra, own, {}});
        state::ChainStateTestAccess::seed_funding(*state, funding, 1);

        // F-WALLET-10 guards
        Transaction bad_tx;
        check(!w->create_transaction(Address("NOT_A_VALID_ADDR"), COIN, fee, state, bad_tx),
              "F-WALLET-10 create_transaction rejects invalid recipient address");
        check(!w->create_transaction_with_change(external, COIN, fee, Address("BAD_CHANGE"), state, bad_tx),
              "F-WALLET-10 create_transaction_with_change rejects invalid change address");
        check(!w->create_transaction(external, static_cast<Amount>(consensus::params::DUST_LIMIT) - 1, fee, state, bad_tx),
              "F-WALLET-10 create_transaction rejects sub-dust amount");
        check(!w->move_funds(own, Address("BAD_DEST"), fee, state, bad_tx),
              "F-WALLET-10 move_funds rejects invalid recipient address");

        // F-WALLET-12: self-send with sub-dust remainder absorbs dust into wtx.fee & wtx.amount!
        Transaction self_tx;
        check(w->create_transaction(own, 10 * COIN, fee, state, self_tx),
              "F-WALLET-12 self-send with sub-dust remainder succeeds");
        wallet::WalletTransaction self_wtx;
        check(w->get_transaction(self_tx.get_hash(), self_wtx) &&
              self_wtx.fee == static_cast<uint64_t>(fee + dust_extra) &&
              self_wtx.amount == -(fee + dust_extra),
              "F-WALLET-12 self-send accounts for self-output and absorbed dust fee accurately");

        // External send with sub-dust remainder
        Transaction ext_tx;
        check(w->create_transaction(external, 10 * COIN, fee, state, ext_tx),
              "F-WALLET-12 external send with sub-dust remainder succeeds");
        wallet::WalletTransaction ext_wtx;
        check(w->get_transaction(ext_tx.get_hash(), ext_wtx) &&
              ext_wtx.fee == static_cast<uint64_t>(fee + dust_extra) &&
              ext_wtx.amount == -(10 * COIN + fee + dust_extra),
              "F-WALLET-12 external send absorbs dropped dust into wtx.fee and wtx.amount");
    }

    // F-WALLET-11: WalletApplicationService::submit discards rejected tx and marks broadcast on acceptance.
    {
        struct MockMutations final : public services::ChainMutationService {
            bool accept = false;
            services::BlockSubmissionResult process_block(const core::Block&) override { return {}; }
            services::ChainTipActivationResult activate_tip(const Hash256&) override { return {}; }
            services::TransactionSubmissionResult admit_transaction(const core::Transaction& tx) override {
                services::TransactionSubmissionResult r;
                r.txid = tx.get_hash();
                r.outcome = accept ? services::SubmissionOutcome::ACCEPTED : services::SubmissionOutcome::REJECTED;
                if (!accept) r.reject_reason = "mock-reject";
                return r;
            }
        };
        auto mutations = std::make_shared<MockMutations>();
        wallet::WalletApplicationService svc(w, state, mutations);

        // F-WALLET-10 via WalletApplicationService
        check(svc.create_payment(Address("INVALID"), COIN, fee).error == wallet::WalletUseCaseError::INVALID_ARGUMENT,
              "F-WALLET-10 WalletApplicationService::create_payment rejects invalid address");
        check(svc.create_payment(external, static_cast<Amount>(consensus::params::DUST_LIMIT) - 1, fee).error ==
                  wallet::WalletUseCaseError::INVALID_ARGUMENT,
              "F-WALLET-10 WalletApplicationService::create_payment rejects sub-dust amount");
        check(svc.transfer_nft(test::hash_from_seed(5), Address("INVALID"), fee).error ==
                  wallet::WalletUseCaseError::INVALID_ARGUMENT,
              "F-WALLET-10 WalletApplicationService::transfer_nft rejects invalid recipient");

        // Rejected submit discards unconfirmed history entry.
        auto created1 = svc.create_payment(external, COIN, fee);
        expect(created1.succeeded(), "F-WALLET-11 create payment for rejection test");
        wallet::WalletTransaction probe;
        expect(w->get_transaction(created1.txid, probe), "F-WALLET-11 created tx is in wallet before submit");
        mutations->accept = false;
        auto sub_rej = svc.submit(created1.transaction);
        check(!sub_rej.succeeded() && !w->get_transaction(created1.txid, probe),
              "F-WALLET-11 rejected submit discards unconfirmed tx from wallet history");

        // Accepted submit marks broadcast = true.
        auto created2 = svc.create_payment(external, COIN, fee);
        expect(created2.succeeded(), "F-WALLET-11 create payment for acceptance test");
        mutations->accept = true;
        auto sub_acc = svc.submit(created2.transaction);
        check(sub_acc.succeeded() && w->get_transaction(created2.txid, probe) && probe.broadcast,
              "F-WALLET-11 accepted submit marks wallet transaction as broadcast");
    }

    // F-WALLET-10 & F-WALLET-12 for NFT create / transfer / burn.
    {
        auto nft_state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        nft_state->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));
        nft_state->set_height(200);
        wallet::Wallet nft_w;
        expect(nft_w.initialize(test::make_key(122)), "F-WALLET-12 init NFT wallet");
        const Address nft_owner = nft_w.get_address();

        // Two UTXOs: one small (fee + 100, below fee + DUST_LIMIT) and one larger (fee + DUST_LIMIT + 5000).
        // Previously select_utxos_for_address(..., 0, fee) picked only the largest OR if both were small
        // picked one that failed change < DUST_LIMIT; here test two small UTXOs each = fee + 100 where
        // together they exceed fee + DUST_LIMIT!
        for (uint64_t ts = 1; ts <= 3; ++ts) {
            Transaction f;
            f.version = 2;
            f.type = TransactionType::STANDARD;
            f.timestamp = ts;
            f.outputs.push_back({fee + 200, nft_owner, {}});
            state::ChainStateTestAccess::seed_funding(*nft_state, f, ts);
        }

        nft::NFTMetadata meta;
        meta.name = "Wave5a NFT";
        meta.description = "Dust selection regression";
        meta.image_uri = "ipfs://wave5a";
        meta.content_hash = std::string(64, 'b');
        meta.geometry.polygons.front().exterior = {
            {55750000000LL, 37610000000LL},
            {55750100000LL, 37610100000LL},
            {55749900000LL, 37610200000LL},
        };
        meta.created_at = 1700000000;
        meta.location_name = "test";
        meta.creator = nft_owner.str();

        Transaction bad_royalty_tx;
        check(!nft_w.create_nft_create(meta, 10001, fee, nft_state, bad_royalty_tx),
              "F-WALLET-10 create_nft_create rejects royalty_percent > 10000");

        Transaction oversized_nft_tx;
        nft::NFTMetadata huge_meta = meta;
        huge_meta.description.assign(consensus::params::MAX_TX_SIZE + 1024, 'x');
        check(!nft_w.create_nft_create(huge_meta, 100, fee, nft_state, oversized_nft_tx),
              "F-WALLET-10 create_nft_create rejects oversized transaction exceeding MAX_TX_SIZE");

        Transaction create_tx;
        check(nft_w.create_nft_create(meta, 500, fee, nft_state, create_tx),
              "F-WALLET-12 create_nft_create selects enough UTXOs to cover fee + DUST_LIMIT");
        expect(nft_state->apply_transaction(create_tx, 201, false), "F-WALLET-12 apply NFT_CREATE");
        nft_state->set_height(201);
        const Hash256 nft_id = create_tx.nft_create->nft_id;

        Transaction bad_xfer;
        check(!nft_w.create_nft_transfer(nft_id, Address("INVALID_NFT_DEST"), fee, nft_state, bad_xfer),
              "F-WALLET-10 create_nft_transfer rejects invalid recipient address");

        // Exact-fee burn test (F-WALLET-12): transfer to a fresh owner holding ONLY a UTXO of value == fee.
        wallet::Wallet burn_owner;
        expect(burn_owner.initialize(test::make_key(123)), "F-WALLET-12 init exact-fee burn wallet");
        const Address burn_addr = burn_owner.get_address();
        {
            Transaction exact_funding;
            exact_funding.version = 2;
            exact_funding.type = TransactionType::STANDARD;
            exact_funding.timestamp = 99;
            exact_funding.outputs.push_back({fee, burn_addr, {}});
            state::ChainStateTestAccess::seed_funding(*nft_state, exact_funding, 2);
        }
        Transaction xfer_tx;
        // Fund nft_owner with two small UTXOs again so transfer also exercises DUST_LIMIT coin selection.
        for (uint64_t ts = 10; ts <= 12; ++ts) {
            Transaction f;
            f.version = 2;
            f.type = TransactionType::STANDARD;
            f.timestamp = ts;
            f.outputs.push_back({fee + 200, nft_owner, {}});
            state::ChainStateTestAccess::seed_funding(*nft_state, f, ts);
        }
        check(nft_w.create_nft_transfer(nft_id, burn_addr, fee, nft_state, xfer_tx),
              "F-WALLET-12 create_nft_transfer succeeds with small UTXOs covering fee + DUST_LIMIT");
        expect(nft_state->apply_transaction(xfer_tx, 202, false), "F-WALLET-12 apply NFT_TRANSFER");
        nft_state->set_height(202);

        Transaction burn_tx;
        check(burn_owner.create_nft_burn(nft_id, fee, nft_state, burn_tx),
              "F-WALLET-12 create_nft_burn allows exact total_input == fee with 0 outputs");
        check(burn_tx.outputs.empty() && nft_state->validate_transaction(burn_tx),
              "F-WALLET-12 exact-fee NFT_BURN has 0 outputs and validates in ChainState");
    }
}

void test_f_wallet_13_and_16_multisig_service_and_verifier() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const bytes k1 = test::make_key(130);
    const bytes k2 = test::make_key(131);
    const bytes k3 = test::make_key(132);
    const Address a1 = test::address_from_seed(130);
    const Address a2 = test::address_from_seed(131);
    const Address a3 = test::address_from_seed(132);
    const Address recipient = test::address_from_seed(133);

    const auto primary_ms = wallet::create_multisig_address(2, 3, {a1, a2, a3});
    wallet::MultisigConfig primary_cfg = primary_ms.config;
    primary_cfg.address = Address(primary_ms.address);
    primary_cfg.participants = {
        wallet::MultisigParticipant(a1),
        wallet::MultisigParticipant(a2),
        wallet::MultisigParticipant(a3),
    };
    const auto delegated_ms = wallet::create_multisig_address(1, 2, {a1, a2});
    wallet::MultisigConfig delegated_cfg = delegated_ms.config;
    delegated_cfg.address = Address(delegated_ms.address);
    delegated_cfg.participants = {
        wallet::MultisigParticipant(a1),
        wallet::MultisigParticipant(a2),
    };

    auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
    state->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));
    state->set_height(200);

    // Seed 60 small UTXOs so creating a 100,000-angle spend requires ~45+ inputs and triggers
    // the iterative UTXO-selection / fee-convergence loop in F-WALLET-13.
    for (uint64_t i = 1; i <= 60; ++i) {
        Transaction f;
        f.version = 2;
        f.type = TransactionType::STANDARD;
        f.timestamp = i;
        f.outputs.push_back({3000, primary_cfg.address, {}});
        state::ChainStateTestAccess::seed_funding(*state, f, i);
    }

    wallet::MultisigDraftResult draft;
    std::string err;

    // F-WALLET-13 input validation guards
    wallet::MultisigConfig tampered_cfg = primary_cfg;
    tampered_cfg.address = delegated_cfg.address; // mismatched participants vs address
    check(!wallet::create_multisig_draft(tampered_cfg, recipient, 10000, 0, state, draft, err),
          "F-WALLET-13 create_multisig_draft validates multisig config address match");
    check(!wallet::create_multisig_draft(primary_cfg, Address("BAD_RECIPIENT"), 10000, 0, state, draft, err),
          "F-WALLET-13/10 create_multisig_draft rejects invalid recipient address");
    check(!wallet::create_multisig_draft(primary_cfg, recipient, static_cast<Amount>(consensus::params::DUST_LIMIT) - 1, 0, state, draft, err),
          "F-WALLET-13 create_multisig_draft rejects sub-dust amount");
    check(!wallet::create_multisig_draft(primary_cfg, recipient, 10000, -1, state, draft, err),
          "F-WALLET-13 create_multisig_draft rejects negative fee");

    // Iterative fee convergence check
    check(wallet::create_multisig_draft(primary_cfg, recipient, 100000, 0, state, draft, err),
          "F-WALLET-13 create_multisig_draft converges fee across many UTXOs");
    Amount actual_required_fee = 0;
    expect(wallet::estimate_commitment_package_fee(
               draft.transaction, primary_cfg.n, 0, actual_required_fee, err),
           "F-WALLET-13 estimate package fee on actual draft");
    check(draft.transaction.inputs.size() >= 35 && draft.fee_used >= actual_required_fee,
          "F-WALLET-13 converged draft fee covers actual serialized input count and commitments");

    // create_delegation_proof rejects negative fee
    wallet::DelegationProofRequest del_req;
    del_req.primary_config = primary_cfg;
    del_req.delegated_config = delegated_cfg;
    del_req.max_total = 50000;
    del_req.max_per_transaction = 25000;
    del_req.max_percent_of_balance = 50;
    del_req.fee = -5;
    del_req.timestamp = 1710000000;
    wallet::DelegationProofResult del_res;
    check(!wallet::create_delegation_proof(del_req, state, del_res, err),
          "F-WALLET-13 create_delegation_proof rejects negative fee");
    del_req.fee = 0;
    expect(wallet::create_delegation_proof(del_req, state, del_res, err),
           "F-WALLET-13 valid create_delegation_proof succeeds");

    // validate_unsigned_root_envelope & derive_commitment_signing_intent hardening
    wallet::CommitmentSigningIntent intent;
    {
        Transaction zero_out = draft.transaction;
        zero_out.outputs.push_back({0, recipient, {}});
        check(!wallet::derive_commitment_signing_intent(zero_out, nullptr, intent, err),
              "F-WALLET-13 rejects zero-value output in multisig draft");

        Transaction scripted_out = draft.transaction;
        scripted_out.outputs[0].script_pubkey = {0x6a, 0x01};
        check(!wallet::derive_commitment_signing_intent(scripted_out, nullptr, intent, err),
              "F-WALLET-13 rejects non-empty script_pubkey in multisig draft");

        Transaction bad_addr_out = draft.transaction;
        bad_addr_out.outputs[0].address = Address("GARBAGE_ADDR");
        check(!wallet::derive_commitment_signing_intent(bad_addr_out, nullptr, intent, err),
              "F-WALLET-13 rejects invalid output address in multisig draft");

        Transaction good_del_change = del_res.transaction;
        good_del_change.outputs = {{2000, primary_cfg.address, {}}};
        check(wallet::derive_commitment_signing_intent(good_del_change, nullptr, intent, err),
              "F-WALLET-13 accepts DELEGATION_PROOF whose change output returns to primary address");

        Transaction bad_del_change = del_res.transaction;
        bad_del_change.outputs = {{2000, recipient, {}}}; // attacker stealing change!
        check(!wallet::derive_commitment_signing_intent(bad_del_change, nullptr, intent, err),
              "F-WALLET-13 rejects DELEGATION_PROOF whose change output goes to non-primary address");

        Transaction bad_del_policy = del_res.transaction;
        bad_del_policy.max_total_delegated = 0;
        check(!wallet::derive_commitment_signing_intent(bad_del_policy, nullptr, intent, err),
              "F-WALLET-13 rejects DELEGATION_PROOF with invalid max_total_delegated");

        Transaction bad_del_delegated = del_res.transaction;
        bad_del_delegated.delegated_multisig_address = primary_cfg.address;
        check(!wallet::derive_commitment_signing_intent(bad_del_delegated, nullptr, intent, err),
              "F-WALLET-13 rejects DELEGATION_PROOF with mismatched delegated multisig policy");

        // REVOKE_DELEGATION with stolen change output must be rejected
        Transaction revoke_draft;
        revoke_draft.version = 2;
        revoke_draft.type = TransactionType::REVOKE_DELEGATION;
        revoke_draft.timestamp = 1710000010;
        revoke_draft.revoked_delegation_proof_txid = del_res.transaction.get_hash();
        revoke_draft.inputs = del_res.transaction.inputs;
        revoke_draft.outputs = {{2000, recipient, {}}}; // non-primary!
        check(!wallet::derive_commitment_signing_intent(revoke_draft, &del_res.transaction, intent, err),
              "F-WALLET-13 rejects REVOKE_DELEGATION whose change output goes to non-primary address");

        // HIERARCHICAL_SPEND with empty outputs must be rejected
        Transaction empty_hier;
        empty_hier.version = 2;
        empty_hier.type = TransactionType::MULTISIG_SPEND;
        empty_hier.timestamp = 1710000020;
        empty_hier.delegation_proof_txid = del_res.transaction.get_hash();
        empty_hier.m = delegated_cfg.m;
        empty_hier.n = delegated_cfg.n;
        empty_hier.inputs = del_res.transaction.inputs;
        empty_hier.outputs.clear();
        check(!wallet::derive_commitment_signing_intent(empty_hier, &del_res.transaction, intent, err),
              "F-WALLET-13 rejects HIERARCHICAL_SPEND with empty outputs");
    }

    // F-WALLET-16: null angle_store_ guard in all 5 MultisigVerifier methods, AND
    // participant verify_address() gated STRICTLY on require_canonical in verify_delegation_proof().
    {
        multisig::MultisigVerifier null_verifier(nullptr);
        check(!null_verifier.verify_multisig_spend(draft.transaction, primary_cfg, true),
              "F-WALLET-16 null angle_store_ fails closed in verify_multisig_spend(config)");
        check(!null_verifier.verify_multisig_spend(draft.transaction, true),
              "F-WALLET-16 null angle_store_ fails closed in verify_multisig_spend()");
        check(!null_verifier.verify_delegation_proof(del_res.transaction, true),
              "F-WALLET-16 null angle_store_ fails closed in verify_delegation_proof()");
        check(!null_verifier.verify_revoke_delegation(del_res.transaction, del_res.transaction, true),
              "F-WALLET-16 null angle_store_ fails closed in verify_revoke_delegation()");
        check(!null_verifier.verify_hierarchical_spend(draft.transaction, del_res.transaction, true),
              "F-WALLET-16 null angle_store_ fails closed in verify_hierarchical_spend()");

        // Build a valid DELEGATION_PROOF whose delegated participant list contains a non-canonical
        // pre-hardening address string (properly hashed into delegated_multisig_address).
        const Address legacy_non_canonical("LEGACY_PRE6000_ADDR");
        const auto legacy_del_ms = multisig::create_multisig_address(1, 2, {a1, legacy_non_canonical});
        Transaction legacy_proof = del_res.transaction;
        legacy_proof.delegated_m = 1;
        legacy_proof.delegated_n = 2;
        legacy_proof.delegated_participants = {a1, legacy_non_canonical};
        legacy_proof.delegated_multisig_address = Address(legacy_del_ms.address);
        legacy_proof.angle_commitment_hashes.clear();
        const Hash256 proof_hash = legacy_proof.get_delegation_proof_hash();

        auto angle_store = std::make_shared<multisig::AngleCommitmentStore>();
        wallet::CommitmentResult c1, c2;
        expect(wallet::sign_angle_commitment(primary_cfg.address, proof_hash, k1, c1, err) &&
               wallet::sign_angle_commitment(primary_cfg.address, proof_hash, k2, c2, err),
               "F-WALLET-16 sign delegation proof commitments");
        angle_store->add_commitment(c1.commitment_tx);
        angle_store->add_commitment(c2.commitment_tx);
        legacy_proof.angle_commitment_hashes = {c1.commitment_hash, c2.commitment_hash};

        multisig::MultisigVerifier verifier(angle_store);
        check(!verifier.verify_delegation_proof(legacy_proof, /*require_canonical=*/true),
              "F-WALLET-16 verify_delegation_proof(require_canonical=true) rejects invalid participant address");
        check(verifier.verify_delegation_proof(legacy_proof, /*require_canonical=*/false),
              "F-WALLET-16 verify_delegation_proof(require_canonical=false) preserves pre-6000 historical compatibility");
    }
}

void test_f_wallet_15_history_debit_sync_and_removed_blocks() {
    consensus::SelectParams(consensus::Network::LOADNET);
    test::TestChain fixture;

    wallet::Wallet w;
    expect(w.initialize(test::make_key(42)), "F-WALLET-15 init wallet");
    const Address own = w.get_address();
    const Address external = test::address_from_seed(140);

    // Fund own via block 1 coinbase, mature to height 101, then spend ALL of it (sweep, no change back to own!).
    core::Block b1 = fixture.make_block();
    fixture.append(b1);
    for (int i = 0; i < 100; ++i) {
        fixture.append(fixture.make_block(nullptr, 0));
    }
    const Amount cb_val = b1.transactions.front().outputs.front().value;
    const Amount fee = 10000;
    Transaction sweep;
    sweep.version = 2;
    sweep.type = TransactionType::STANDARD;
    sweep.timestamp = fixture.chain->get_tip()->get_block_time() + 1;
    sweep.inputs.push_back({b1.transactions.front().get_hash(), 0, {}, 0xFFFFFFFFu, {}, {}});
    sweep.outputs.push_back({cb_val - fee, external, {}});
    sweep.sign(test::make_key(42));

    auto* fork_tip = fixture.chain->get_tip();
    core::Block b_spend = fixture.make_block(fork_tip, fee);
    b_spend.transactions.push_back(sweep);
    test::TestChain::seal(b_spend, fork_tip);
    fixture.append(b_spend);

    // 1. get_debit fallback to chain_state->get_transaction() AFTER UTXO is spent,
    // AND calling get_debit(wtx, nullptr) must NOT poison debit_cached!
    {
        wallet::Wallet fresh_debit_wallet;
        expect(fresh_debit_wallet.initialize(test::make_key(42)), "F-WALLET-15 init fresh debit wallet");
        wallet::WalletTransaction wtx;
        wtx.tx = sweep;
        wtx.tx_hash = sweep.get_hash();
        check(fresh_debit_wallet.get_debit(wtx, nullptr) == 0 && !wtx.debit_cached,
              "F-WALLET-15 unresolved get_debit(nullptr) does not cache debit_cached=true");
        check(fresh_debit_wallet.get_debit(wtx, fixture.state) == cb_val && wtx.debit_cached,
              "F-WALLET-15 get_debit resolves spent input via chain_state->get_transaction()");
    }

    // 2. sync_transaction first confirmation with block_hash calls mark_dirty() and recomputes amount.
    {
        wallet::Wallet sync_w;
        expect(sync_w.initialize(test::make_key(42)), "F-WALLET-15 init sync wallet");
        wallet::WalletTransaction stale_mempool;
        stale_mempool.tx = sweep;
        stale_mempool.tx_hash = sweep.get_hash();
        stale_mempool.block_height = 0;
        stale_mempool.debit_cache = 0;
        stale_mempool.debit_cached = true;
        stale_mempool.amount = 0;
        sync_w.add_transaction(stale_mempool);

        sync_w.sync_transaction(
            sweep,
            fixture.state->get_height(),
            b_spend.header.timestamp,
            fixture.state,
            b_spend.get_hash(),
            1
        );
        wallet::WalletTransaction updated;
        check(sync_w.get_transaction(sweep.get_hash(), updated) && updated.amount == -cb_val,
              "F-WALLET-15 first confirmation with block_hash marks debit cache dirty and updates amount");
    }

    // 3. get_transactions(own) includes outgoing sweep (no output back to own).
    expect(w.scan_blockchain(fixture.state, 0).complete(), "F-WALLET-15 scan chain");
    const auto by_addr = w.get_transactions(own);
    const bool found_sweep = std::any_of(by_addr.begin(), by_addr.end(), [&](const auto& wt) {
        return wt.tx_hash == sweep.get_hash();
    });
    check(found_sweep, "F-WALLET-15 get_transactions(address) includes outgoing input spends without change");

    // 4. merge_batch removed_blocks maintenance:
    //    (a) Re-confirming in the same block on rescan does NOT leave that active block in removed_blocks.
    expect(w.reconcile_blockchain(fixture.state, 0).complete(), "F-WALLET-15 rescan same active chain");
    wallet::WalletTransaction after_rescan;
    check(w.get_transaction(sweep.get_hash(), after_rescan) &&
          after_rescan.block_hash == b_spend.get_hash() &&
          after_rescan.removed_blocks.empty(),
          "F-WALLET-15 re-confirmation in same block clears active block hash from removed_blocks");

    //    (b) Direct scan across a same-height reorg (block_hash changed from H1 -> H2) records H1 in removed_blocks!
    core::Block alt_spend = fixture.make_block(fork_tip, fee);
    alt_spend.transactions.push_back(sweep);
    ++alt_spend.header.timestamp;
    test::TestChain::seal(alt_spend, fork_tip);
    auto* alt_idx = fixture.accept(alt_spend);
    consensus::ValidationState vs;
    expect(fixture.chain->switch_to_tip(alt_idx->get_block_hash(), vs), "F-WALLET-15 switch to alt spend block");
    // Reset scan cursor only (without disconnecting transactions_) to exercise merge_batch's changed block_hash path.
    expect(w.scan_blockchain(fixture.state, 0).complete(), "F-WALLET-15 scan new branch directly");
    wallet::WalletTransaction moved;
    check(w.get_transaction(sweep.get_hash(), moved) &&
          moved.block_hash == alt_spend.get_hash() &&
          moved.removed_blocks.size() == 1 &&
          moved.removed_blocks[0].hash == b_spend.get_hash(),
          "F-WALLET-15 merge_batch records replaced block_hash in removed_blocks");
}

// F-RPC-01, F-RPC-02, F-RPC-04, F-RPC-09:
// - F-RPC-01: Non-blocking listen_fd + wake pipe shutdown; rapid start/stop with active clients.
// - F-RPC-02: Global atomic in-flight HTTP body byte budget (503 before body buffering, RAII release
//             on completion/disconnect/error/abandonment) + role-aware Content-Length cap (413).
// - F-RPC-04: Non-UTF-8 bytes in JSON responses use replacement char instead of throwing HTTP 500.
// - F-RPC-09: GatePermitGuard prevents concurrency permit leaks on throwing dispatch() in BOTH
//             serve_http_client() and HTTPClientReader::advance(); secrets cleansed on abandon/reject.
void test_f_rpc_01_02_04_09_http_server_budget_utf8_and_guards() {
    // 1. F-RPC-01: Repeated rapid start/stop cycles under concurrent connection attempts.
    {
        for (int cycle = 0; cycle < 12; ++cycle) {
            const uint16_t port = test::find_free_port();
            rpc::HTTPServer srv("127.0.0.1", port);
            srv.set_handler([](const rpc::HTTPRequest&) {
                return rpc::create_json_response(nlohmann::json{{"ok", true}});
            });
            expect(srv.start(), "F-RPC-01 HTTPServer start cycle");
            test::TcpStream probe;
            bool timed_out = false;
            if (probe.connect_within("127.0.0.1", port, 500, timed_out)) {
                probe.write_all("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n");
            }
            const auto t0 = std::chrono::steady_clock::now();
            srv.stop();
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            probe.close();
            check(!srv.is_running() && elapsed_ms < 2000,
                  "F-RPC-01 HTTPServer stops promptly and cleanly via accept wake pipe");
        }
    }

    // 2. F-RPC-02 (Part A): HTTPBodyBudget unit + live HTTPServer in-flight body byte cap.
    {
        auto budget = rpc::HTTPBodyBudget::create(1024);
        auto r0 = budget->try_reserve(0);
        check(static_cast<bool>(r0) && budget->reserved_bytes() == 0,
              "F-RPC-02 zero-byte reservation succeeds with 0 bytes reserved");
        auto r_over = budget->try_reserve(1025);
        check(!static_cast<bool>(r_over) && budget->reserved_bytes() == 0,
              "F-RPC-02 reservation above max_bytes fails cleanly");
        auto r1 = budget->try_reserve(700);
        check(static_cast<bool>(r1) && budget->reserved_bytes() == 700,
              "F-RPC-02 reservation charges atomic budget");
        auto r2 = budget->try_reserve(400);
        check(!static_cast<bool>(r2) && budget->reserved_bytes() == 700,
              "F-RPC-02 reservation exceeding remaining budget fails without mutating budget");
        rpc::HTTPBodyReservation r_moved;
        r_moved = std::move(r1);
        check(!static_cast<bool>(r1) && static_cast<bool>(r_moved) && budget->reserved_bytes() == 700,
              "F-RPC-02 move-assign transfers reservation ownership");
        auto& r_alias = r_moved;
        r_moved = std::move(r_alias);
        check(static_cast<bool>(r_moved) && budget->reserved_bytes() == 700,
              "F-RPC-02 self-move-assign preserves reservation");
        r_moved.release();
        check(!static_cast<bool>(r_moved) && budget->reserved_bytes() == 0,
              "F-RPC-02 release returns full reserved bytes to budget");
    }
    {
        const uint16_t port = test::find_free_port();
        rpc::HTTPServer srv("127.0.0.1", port);
        srv.set_max_inflight_body_bytes(16 * 1024);

        std::mutex latch_mu;
        std::condition_variable latch_cv;
        bool hold_handler = false;
        bool entered_handler = false;
        srv.set_handler([&](const rpc::HTTPRequest&) {
            {
                std::unique_lock<std::mutex> lk(latch_mu);
                entered_handler = true;
                latch_cv.notify_all();
                latch_cv.wait(lk, [&]() { return !hold_handler; });
            }
            return rpc::create_json_response(nlohmann::json{{"ok", true}});
        });
        expect(srv.start(), "F-RPC-02 start budgeted HTTPServer");
        std::this_thread::sleep_for(std::chrono::milliseconds(30));

        // Client 1 stalls mid-body while holding 12 KiB of the 16 KiB budget.
        test::TcpStream stall_client;
        stall_client.connect("127.0.0.1", port);
        stall_client.write_all(
            "POST / HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 12288\r\n"
            "Connection: close\r\n\r\n"
            "{\"partial\":");
        for (int i = 0; i < 40 && srv.reserved_body_bytes() != 12288; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        check(srv.reserved_body_bytes() == 12288,
              "F-RPC-02 live stalled reader reserves declared Content-Length bytes");

        // Client 2 requests 8 KiB (12 KiB + 8 KiB > 16 KiB) -> immediate 503 BEFORE sending body!
        const auto rejected = test::send_raw_http(
            port,
            "POST / HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 8192\r\n"
            "Connection: close\r\n\r\n");
        check(rejected.status == 503 && rejected.raw.find("Retry-After:") != std::string::npos,
              "F-RPC-02 budget exhaustion returns HTTP 503 with Retry-After before body buffering");

        // Disconnect Client 1 -> reservation releases back to 0 automatically.
        stall_client.close();
        for (int i = 0; i < 40 && srv.reserved_body_bytes() != 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        check(srv.reserved_body_bytes() == 0,
              "F-RPC-02 disconnected reader releases reserved body bytes back to 0");

        // Now verify reservation transfers into HandlerJob and holds until handler completes.
        {
            std::lock_guard<std::mutex> lk(latch_mu);
            hold_handler = true;
            entered_handler = false;
        }
        const std::string body_12k(12288, ' ');
        test::RpcHttpResponse held_resp;
        std::thread worker_client([&]() {
            held_resp = test::send_raw_http(
                port,
                "POST / HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 12288\r\n"
                "Connection: close\r\n\r\n" + body_12k);
        });
        {
            std::unique_lock<std::mutex> lk(latch_mu);
            latch_cv.wait_for(lk, std::chrono::seconds(2), [&]() { return entered_handler; });
        }
        check(entered_handler && srv.reserved_body_bytes() == 12288,
              "F-RPC-02 HandlerJob retains body byte reservation during worker execution");

        const auto busy_during_handler = test::send_raw_http(
            port,
            "POST / HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 8192\r\n"
            "Connection: close\r\n\r\n");
        check(busy_during_handler.status == 503,
              "F-RPC-02 concurrent client gets 503 while HandlerJob holds body budget");

        {
            std::lock_guard<std::mutex> lk(latch_mu);
            hold_handler = false;
        }
        latch_cv.notify_all();
        worker_client.join();
        for (int i = 0; i < 40 && srv.reserved_body_bytes() != 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        check(held_resp.status == 200 && srv.reserved_body_bytes() == 0,
              "F-RPC-02 HandlerJob releases body budget upon completion");
        srv.stop();
    }

    // 3. F-RPC-02 (Part B) + F-RPC-04: Role-aware Content-Length cap + non-UTF-8 JSON serialization.
    {
        check(rpc::max_http_body_bytes_for_role(rpc::RPCAuthRole::READONLY) < rpc::max_http_body_bytes() &&
              rpc::max_http_body_bytes_for_role(rpc::RPCAuthRole::MINER) == rpc::max_http_body_bytes() &&
              rpc::max_http_body_bytes_for_role(rpc::RPCAuthRole::ADMIN) == rpc::max_http_body_bytes(),
              "F-RPC-02 role body caps tighten READONLY while preserving MINER/ADMIN block cap");

        // Direct F-RPC-04 unit checks for invalid UTF-8 bytes.
        const std::string raw_non_utf8 = std::string("prefix-") + "\xff\xfe\x80" + "-suffix";
        const auto json_resp = rpc::create_json_response(nlohmann::json{{"result", raw_non_utf8}});
        check(json_resp.status_code == 200 &&
              nlohmann::json::parse(json_resp.body)["result"].get<std::string>().find("\xef\xbf\xbd") != std::string::npos,
              "F-RPC-04 create_json_response replaces invalid UTF-8 bytes instead of throwing");
        const auto err_resp = rpc::create_error_response(raw_non_utf8);
        check(err_resp.status_code == 500 &&
              nlohmann::json::parse(err_resp.body)["error"]["message"].get<std::string>().find("\xef\xbf\xbd") != std::string::npos,
              "F-RPC-04 create_error_response replaces invalid UTF-8 bytes instead of throwing");

        rpc::RPCServer server;
        rpc::RPCCommand non_utf8_cmd;
        non_utf8_cmd.name = "test_non_utf8_bytes";
        non_utf8_cmd.category = "test";
        non_utf8_cmd.help = "test_non_utf8_bytes";
        non_utf8_cmd.required_role = rpc::RPCAuthRole::READONLY;
        non_utf8_cmd.method = [raw_non_utf8](const nlohmann::json&) {
            return nlohmann::json{{"raw", raw_non_utf8}};
        };
        server.register_method(non_utf8_cmd);

        const uint16_t port = test::find_free_port();
        expect(server.start(
                   "127.0.0.1", port,
                   "admin", "admin-pass",
                   "miner", "miner-pass",
                   "readonly", "readonly-pass"),
               "F-RPC-02/04 start RPCServer");
        std::this_thread::sleep_for(std::chrono::milliseconds(40));

        // Live F-RPC-04 check over HTTP.
        const auto live_non_utf8 = test::send_rpc(port, "readonly", "readonly-pass", "test_non_utf8_bytes");
        check(live_non_utf8.status == 200 &&
              !live_non_utf8.body.contains("error") &&
              live_non_utf8.body["result"]["raw"].get<std::string>().find("\xef\xbf\xbd") != std::string::npos,
              "F-RPC-04 live RPC endpoint serializes non-UTF-8 payload as HTTP 200 with U+FFFD replacement");

        // Live F-RPC-02 role-aware Content-Length cap check.
        const size_t over_readonly_cap = rpc::max_http_body_bytes_for_role(rpc::RPCAuthRole::READONLY) + 1;
        std::ostringstream readonly_oversized;
        readonly_oversized << "POST / HTTP/1.1\r\n"
                           << "Host: 127.0.0.1\r\n"
                           << "Authorization: Basic " << test::base64_encode("readonly:readonly-pass") << "\r\n"
                           << "Content-Type: application/json\r\n"
                           << "Content-Length: " << over_readonly_cap << "\r\n"
                           << "Connection: close\r\n\r\n";
        const auto ro_rejected = test::send_raw_http(port, readonly_oversized.str());
        check(ro_rejected.status == 413,
              "F-RPC-02 READONLY Content-Length above role cap is rejected pre-body with HTTP 413");

        // ADMIN can still send a valid body larger than the READONLY cap.
        std::string large_admin_body = test::json_rpc_body("help");
        large_admin_body.resize(over_readonly_cap + 63, ' ');
        const auto admin_large = test::send_raw_rpc(port, "admin", "admin-pass", large_admin_body);
        check(admin_large.status == 200 && !admin_large.body.contains("error"),
              "F-RPC-02 ADMIN payload above READONLY cap remains accepted");

        server.stop();
    }

    // 4. F-RPC-09: GatePermitGuard prevents permit leaks on throwing dispatch() in BOTH
    //    serve_http_client() and HTTPClientReader::advance(), plus secret cleansing.
    {
        auto gate = std::make_shared<rpc::HTTPRequestGate>(1);
        auto budget = rpc::HTTPBodyBudget::create(4096);
        const std::string sample_req =
            "POST / HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Authorization: Basic " + test::base64_encode("admin:secret-pass") + "\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 2\r\n"
            "Connection: close\r\n\r\n{}";
        auto throwing_dispatch = [](std::intptr_t, rpc::HTTPRequest, rpc::HTTPBodyReservation) -> bool {
            throw std::runtime_error("simulated enqueue_handler throw");
        };

        // (a) serve_http_client() with throwing dispatch.
        {
            LocalSocketPair pair;
            expect(static_cast<bool>(pair), "F-RPC-09 socket pair for serve_http_client");
            expect(pair.send_second(bytes(sample_req.begin(), sample_req.end())), "F-RPC-09 write req");
            const bool caller_owns = rpc::serve_http_client(
                pair.first, "127.0.0.1:1111", {}, gate, {}, throwing_dispatch, budget);
            check(caller_owns && gate->pending() == 0 && budget->reserved_bytes() == 0,
                  "F-RPC-09 serve_http_client releases gate permit & body budget when dispatch throws");
        }

        // (b) HTTPClientReader::advance() with throwing dispatch.
        {
            LocalSocketPair pair;
            expect(static_cast<bool>(pair), "F-RPC-09 socket pair for HTTPClientReader");
#ifndef _WIN32
            const int fl = ::fcntl(pair.first, F_GETFL, 0);
            expect(fl >= 0 && ::fcntl(pair.first, F_SETFL, fl | O_NONBLOCK) == 0, "F-RPC-09 set nonblocking");
#endif
            expect(pair.send_second(bytes(sample_req.begin(), sample_req.end())), "F-RPC-09 write req");
            rpc::HTTPClientReader reader(pair.first, "127.0.0.1:2222");
            rpc::HTTPReadStepResult step = rpc::HTTPReadStepResult::NeedMoreData;
            for (int iter = 0; iter < 16 && step == rpc::HTTPReadStepResult::NeedMoreData; ++iter) {
                step = reader.advance(gate, {}, throwing_dispatch, budget);
            }
            check(step == rpc::HTTPReadStepResult::Closed &&
                  gate->pending() == 0 && budget->reserved_bytes() == 0,
                  "F-RPC-09 HTTPClientReader::advance releases gate permit & body budget when dispatch throws");
        }

        // Verify gate still has full capacity (1 permit) after both throwing calls.
        check(gate->try_acquire(), "F-RPC-09 gate retains full capacity after throwing dispatch calls");
        gate->release();

        // (c) cleanse_http_request_secrets scrubs auth_password, body, and authorization header.
        rpc::HTTPRequest req;
        req.auth_password = "super-secret-password";
        req.body = "{\"params\":[\"wallet-passphrase\"]}";
        req.headers["authorization"] = "Basic YWRtaW46c2VjcmV0";
        rpc::cleanse_http_request_secrets(req);
        check(req.auth_password.empty() && req.body.empty() &&
              req.headers.find("authorization") == req.headers.end(),
              "F-RPC-09 cleanse_http_request_secrets scrubs credentials and request body");
    }
}

// F-RPC-03, F-RPC-05, F-RPC-07, F-RPC-08:
// - F-RPC-03: require_wallet_password() uses ScopedVaultAccess (no 60s lingering unlock),
//             validates cheap params before PBKDF2, and keeps Wallet alive for guard duration.
// - F-RPC-05: wallet_lifecycle_mutex_ serializes concurrent createwallet/restorewallet;
//             save rollback runs ONLY on SaveStatus::FAILED; registermultisig persists & rolls back.
// - F-RPC-07: getbalance matches getwalletinfo.balance (spendable available only).
// - F-RPC-08: listunspent computes confirmations for height-0 genesis UTXOs.
void test_f_rpc_03_05_07_08_wallet_rpc_security_and_consistency() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-frpc-03-05-07-08");
    struct Cleanup {
        std::filesystem::path p;
        std::string old_default;
        ~Cleanup() {
            wallet::Wallet::set_default_wallet_path(old_default);
            std::error_code ec;
            std::filesystem::remove_all(p, ec);
        }
    } cleanup{dir, wallet::Wallet::get_default_wallet_path()};

    // 1. F-RPC-03: Vault RPC calls use ScopedVaultAccess (re-lock immediately; never 60s unlock)
    //    and reject malformed params BEFORE running PBKDF2.
    {
        const std::string vault_path = (dir / "vault-frpc03.dat").string();
        wallet::Wallet::set_default_wallet_path(vault_path);
        auto w = std::make_shared<wallet::Wallet>();
        expect(w->initialize(test::make_key(151)), "F-RPC-03 init vault wallet");
        const Address primary = w->get_address();
        expect(w->save_to_file(vault_path, "") && w->enable_vault("vault-secret"),
               "F-RPC-03 enable vault");
        expect(w->is_locked() && w->unlocked_until() == 0, "F-RPC-03 starts locked");

        auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        auto mempool = std::make_shared<network::Mempool>(state);
        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{
                   .wallet = w,
                   .chain_state = state,
                   .mempool = mempool,
               }),
               "F-RPC-03 install context");
        rpc::RPCServerTestAccess::configure_credentials(server);

        const auto call = [&](const std::string& method, const nlohmann::json& params) {
            return rpc::RPCServerTestAccess::handle_call(
                server,
                nlohmann::json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}},
                rpc::RPCAuthRole::ADMIN);
        };

        // Call signmessage with password while locked -> succeeds AND immediately re-locks!
        const auto sig_resp = call("signmessage", nlohmann::json::array({primary.str(), "hello", "vault-secret"}));
        check(!sig_resp.contains("error") && sig_resp["result"]["crypto"] == "FALCON-512",
              "F-RPC-03 signmessage with vault password succeeds while wallet is locked");
        check(w->is_locked() && w->unlocked_until() == 0,
              "F-RPC-03 signmessage immediately re-locks vault (never leaves 60s unlock window)");

        // Call dumpprivkey with password while locked -> succeeds AND immediately re-locks!
        const auto dump_resp = call("dumpprivkey", nlohmann::json::array({primary.str(), "vault-secret"}));
        check(!dump_resp.contains("error") && dump_resp["result"].get<std::string>().size() == 64,
              "F-RPC-03 dumpprivkey with vault password succeeds");
        check(w->is_locked() && w->unlocked_until() == 0,
              "F-RPC-03 dumpprivkey immediately re-locks vault");

        // Call getnewaddress with password while locked -> succeeds, persists, AND immediately re-locks!
        const auto new_addr_resp = call("getnewaddress", nlohmann::json::array({"scoped-label", "vault-secret"}));
        check(!new_addr_resp.contains("error") && new_addr_resp["result"].is_string(),
              "F-RPC-03 getnewaddress with vault password succeeds");
        check(w->is_locked() && w->unlocked_until() == 0,
              "F-RPC-03 getnewaddress immediately re-locks vault");

        // Cheap parameter validation runs BEFORE require_wallet_password (wrong password -> INVALID_PARAMETER, not PASSPHRASE_INCORRECT).
        const auto bad_import = call("importprivkey", nlohmann::json::array({"not-64-hex", "lbl", "wrong-pw"}));
        check(bad_import["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-03 importprivkey validates hex length before PBKDF2 password check");
        const auto bad_send = call("sendtoaddress", nlohmann::json::array({test::address_from_seed(152).str(), 0.00000001, 0.0001, "wrong-pw"}));
        check(bad_send["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-03 sendtoaddress validates dust limit before PBKDF2 password check");
        const auto bad_raw = call("signrawtransactionwithwallet", nlohmann::json::array({"00", "wrong-pw"}));
        check(bad_raw["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-03 signrawtransactionwithwallet deserializes raw tx before PBKDF2 password check");
        const auto bad_nft = call("createnft", nlohmann::json::array({nlohmann::json{{"metadata", nlohmann::json{{"name", "x"}}}, {"password", "wrong-pw"}}}));
        check(bad_nft["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-03 createnft validates metadata before PBKDF2 password check");

        // Explicit walletpassphrase session deadline is preserved across scoped RPC calls.
        const auto unlock_resp = call("walletpassphrase", nlohmann::json::array({"vault-secret", 60}));
        expect(!unlock_resp.contains("error"), "F-RPC-03 explicit walletpassphrase succeeds");
        const uint64_t explicit_until = w->unlocked_until();
        expect(explicit_until > 0, "F-RPC-03 explicit deadline set");
        const auto sig_during = call("signmessage", nlohmann::json::array({primary.str(), "session", ""}));
        check(!sig_during.contains("error") && !w->is_locked() && w->unlocked_until() == explicit_until,
              "F-RPC-03 scoped RPC during explicit unlock preserves deadline");
        w->lock();

        // 2. F-RPC-05: registermultisig persists to disk AND rolls back on SaveStatus::FAILED;
        //    getnewaddress & importprivkey roll back newly inserted RAM keys on SaveStatus::FAILED.
        const Address mp1 = test::address_from_seed(153);
        const Address mp2 = test::address_from_seed(154);
        const auto ms = wallet::create_multisig_address(1, 2, {mp1, mp2});
        const auto reg_ok = call("registermultisig", nlohmann::json::array({ms.address, 1, 2, mp1.str(), mp2.str()}));
        check(!reg_ok.contains("error") && reg_ok["result"]["registered"].get<bool>(),
              "F-RPC-05 registermultisig succeeds and persists on healthy vault");
        {
            wallet::Wallet reopened;
            check(reopened.load_from_file_result(vault_path, "", false).ok() &&
                  reopened.get_multisig_addresses().size() == 1 &&
                  reopened.get_multisig_addresses()[0].address.str() == ms.address,
                  "F-RPC-05 registermultisig persists multisig config durably to wallet file");
        }

        // Block writes to vault_path by replacing the file with a directory -> SaveStatus::FAILED.
        std::filesystem::remove(vault_path);
        std::filesystem::create_directories(vault_path);
        const size_t keys_before = w->get_key_count();
        const auto failed_new = call("getnewaddress", nlohmann::json::array({"must-rollback", "vault-secret"}));
        check(failed_new.contains("error") && failed_new["error"]["code"].get<int>() == rpc::RPC_WALLET_ERROR &&
              w->last_save_status() == wallet::Wallet::SaveStatus::FAILED &&
              w->get_key_count() == keys_before,
              "F-RPC-05 failed getnewaddress save rolls back newly generated key on SaveStatus::FAILED");

        const bytes import_pk = test::make_key(155);
        const Address import_addr = test::address_from_seed(155);
        const auto failed_import = call("importprivkey", nlohmann::json::array({
            utils::bytes_to_hex(import_pk), "must-rollback-import", "vault-secret", false
        }));
        check(failed_import.contains("error") && failed_import["error"]["code"].get<int>() == rpc::RPC_WALLET_ERROR &&
              w->last_save_status() == wallet::Wallet::SaveStatus::FAILED &&
              !w->has_key(import_addr) && w->get_key_count() == keys_before,
              "F-RPC-05 failed importprivkey save rolls back newly imported key on SaveStatus::FAILED");

        const Address mp3 = test::address_from_seed(156);
        const auto ms2 = wallet::create_multisig_address(1, 2, {mp1, mp3});
        const auto failed_reg = call("registermultisig", nlohmann::json::array({ms2.address, 1, 2, mp1.str(), mp3.str()}));
        check(failed_reg.contains("error") && failed_reg["error"]["code"].get<int>() == rpc::RPC_WALLET_ERROR &&
              w->last_save_status() == wallet::Wallet::SaveStatus::FAILED &&
              w->get_multisig_addresses().size() == 1 &&
              w->get_multisig_addresses()[0].address.str() == ms.address,
              "F-RPC-05 failed registermultisig save rolls back RAM multisig config on SaveStatus::FAILED");
    }

    // 3. F-RPC-05: Concurrent createwallet / restorewallet race serialized by wallet_lifecycle_mutex_.
    {
        const std::string backup_src = (dir / "race-backup.dat").string();
        {
            wallet::Wallet donor;
            expect(donor.initialize(test::make_key(157)) &&
                   donor.save_to_file((dir / "donor.dat").string(), "") &&
                   donor.enable_vault("donor-pw") &&
                   donor.backup(backup_src),
                   "F-RPC-05 prepare vault backup for concurrency race test");
        }
        const std::string target_wallet_path = (dir / "race-live.dat").string();
        wallet::Wallet::set_default_wallet_path(target_wallet_path);

        test::TestChain race_chain;
        auto empty_wallet = std::make_shared<wallet::Wallet>();
        auto mempool = std::make_shared<network::Mempool>(race_chain.state);
        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{
                   .blockchain = race_chain.chain,
                   .wallet = empty_wallet,
                   .chain_state = race_chain.state,
                   .mempool = mempool,
               }),
               "F-RPC-05 install empty wallet context");
        rpc::RPCServerTestAccess::configure_credentials(server);

        std::atomic<int> successes{0};
        std::atomic<int> wallet_errors{0};
        std::vector<std::thread> racers;
        for (int i = 0; i < 4; ++i) {
            racers.emplace_back([&, i]() {
                const nlohmann::json req = (i % 2 == 0)
                    ? nlohmann::json{{"jsonrpc", "2.0"}, {"id", i}, {"method", "createwallet"}, {"params", nlohmann::json::array({"race-pw-" + std::to_string(i)})}}
                    : nlohmann::json{{"jsonrpc", "2.0"}, {"id", i}, {"method", "restorewallet"}, {"params", nlohmann::json::array({backup_src})}};
                const auto resp = rpc::RPCServerTestAccess::handle_call(server, req, rpc::RPCAuthRole::ADMIN);
                if (!resp.contains("error")) {
                    successes.fetch_add(1, std::memory_order_relaxed);
                } else if (resp["error"]["code"].get<int>() == rpc::RPC_WALLET_ERROR) {
                    wallet_errors.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        for (auto& t : racers) t.join();
        check(successes.load() == 1 && wallet_errors.load() == 3 &&
              empty_wallet->get_key_count() == 1 && std::filesystem::exists(target_wallet_path),
              "F-RPC-05 wallet_lifecycle_mutex_ allows exactly 1 winner among concurrent createwallet/restorewallet");
    }

    // 4. F-RPC-07 & F-RPC-08: getbalance aligns with getwalletinfo.balance (spendable available only)
    //    and listunspent reports confirmations for genesis height-0 UTXOs.
    {
        auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        const Height chain_h = consensus::params::COINBASE_MATURITY + 10;
        state->set_height(chain_h);
        auto mempool = std::make_shared<network::Mempool>(state);
        auto w = std::make_shared<wallet::Wallet>();
        expect(w->initialize(test::make_key(158)), "F-RPC-07/08 init wallet");
        const Address own = w->get_address();
        const Address external = test::address_from_seed(159);

        // Register a watch-only multisig address and fund it with 20 GC (must NOT be counted in getbalance!).
        const auto watch_ms = wallet::create_multisig_address(1, 2, {own, external});
        wallet::MultisigConfig ms_cfg = watch_ms.config;
        ms_cfg.address = Address(watch_ms.address);
        ms_cfg.participants = {wallet::MultisigParticipant(own), wallet::MultisigParticipant(external)};
        expect(w->add_multisig_address(ms_cfg), "F-RPC-07 add watch-only multisig");

        // (a) Genesis height-0 UTXO = 5 GC (confirmations at height chain_h must be chain_h + 1!).
        Transaction genesis_tx;
        genesis_tx.version = 2;
        genesis_tx.type = TransactionType::STANDARD;
        genesis_tx.timestamp = 1;
        genesis_tx.outputs.push_back({5 * COIN, own, {}});
        state::ChainStateTestAccess::seed_funding(*state, genesis_tx, 0);

        // (b) Mature spendable UTXO = 3 GC at height 2, spent in mempool (pending!).
        Transaction pending_src;
        pending_src.version = 2;
        pending_src.type = TransactionType::STANDARD;
        pending_src.timestamp = 2;
        pending_src.outputs.push_back({3 * COIN, own, {}});
        state::ChainStateTestAccess::seed_funding(*state, pending_src, 2);

        Transaction pending_spend;
        pending_spend.version = 2;
        pending_spend.type = TransactionType::STANDARD;
        pending_spend.timestamp = 3;
        pending_spend.inputs.push_back({pending_src.get_hash(), 0});
        pending_spend.outputs.push_back({3 * COIN - 50000, external, {}});
        pending_spend.sign(test::make_key(158));
        expect(mempool->add_transaction(pending_spend), "F-RPC-07 add pending spend to mempool");

        // (c) Immature coinbase UTXO = 50 GC at height chain_h - 1 (must NOT be counted in getbalance!).
        const auto immature_cb = Transaction::create_coinbase(chain_h - 1, own, 50 * COIN);
        expect(state->apply_transaction(immature_cb, chain_h - 1, true), "F-RPC-07 seed immature coinbase");

        // (d) Funded watch-only multisig UTXO = 20 GC at height 3 (must NOT be counted in getbalance!).
        Transaction watch_fund;
        watch_fund.version = 2;
        watch_fund.type = TransactionType::STANDARD;
        watch_fund.timestamp = 4;
        watch_fund.outputs.push_back({20 * COIN, Address(watch_ms.address), {}});
        state::ChainStateTestAccess::seed_funding(*state, watch_fund, 3);

        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{
                   .wallet = w,
                   .chain_state = state,
                   .mempool = mempool,
               }),
               "F-RPC-07/08 install context");
        rpc::RPCServerTestAccess::configure_credentials(server);

        const auto call = [&](const std::string& method, const nlohmann::json& params) {
            return rpc::RPCServerTestAccess::handle_call(
                server,
                nlohmann::json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}},
                rpc::RPCAuthRole::ADMIN);
        };

        const auto bal_resp = call("getbalance", nlohmann::json::array());
        const auto info_resp = call("getwalletinfo", nlohmann::json::array());
        check(!bal_resp.contains("error") && !info_resp.contains("error"),
              "F-RPC-07 getbalance and getwalletinfo succeed");
        check(bal_resp["result"].get<double>() == 5.0 &&
              bal_resp["result"].get<double>() == info_resp["result"]["balance"].get<double>(),
              "F-RPC-07 getbalance matches getwalletinfo.balance (excludes watch-only, immature, and mempool-spent UTXOs)");

        // F-RPC-08: listunspent with default minconf=1 includes genesis height-0 UTXO with chain_h + 1 confirmations!
        const auto unspent_resp = call("listunspent", nlohmann::json::array());
        const auto txout_resp = call("gettxout", nlohmann::json::array({utils::hash256_to_hex(genesis_tx.get_hash()), 0}));
        expect(!unspent_resp.contains("error") && !txout_resp.contains("error"),
               "F-RPC-08 listunspent and gettxout succeed");
        bool found_genesis_utxo = false;
        for (const auto& entry : unspent_resp["result"]) {
            if (entry["txid"] == utils::hash256_to_hex(genesis_tx.get_hash()) && entry["vout"] == 0) {
                found_genesis_utxo = true;
                check(entry["confirmations"].get<uint64_t>() == static_cast<uint64_t>(chain_h + 1) &&
                      entry["confirmations"] == txout_resp["result"]["confirmations"] &&
                      entry["spendable"].get<bool>(),
                      "F-RPC-08 genesis height-0 UTXO reports chain_h+1 confirmations (matching gettxout) and spendable=true");
            }
        }
        check(found_genesis_utxo, "F-RPC-08 listunspent(minconf=1) includes height-0 genesis UTXO");
    }
}

// F-RPC-06 & F-RPC-10:
// - F-RPC-06: select_primary_inputs() uses utxo_is_spendable() and PendingSpendIndex(pending);
//             parse_multisig_outputs_from_rpc() validates verify_address() & >= DUST_LIMIT on ALL outputs.
// - F-RPC-10: createsidechaincheckpointpayload rejects mismatched committee_id when validate=true
//             instead of silently overwriting it.
void test_f_rpc_06_10_multisig_delegation_and_sidechain_checkpoint() {
    consensus::SelectParams(consensus::Network::LOADNET);

    // 1. F-RPC-06: Delegation input selection & output validation.
    {
        auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        state->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));
        const Height tip_h = consensus::params::COINBASE_MATURITY; // height 100
        state->set_height(tip_h);
        auto mempool = std::make_shared<network::Mempool>(state);

        const bytes k1 = test::make_key(160);
        const bytes k2 = test::make_key(161);
        const bytes funder_key = test::make_key(163);
        const Address a1 = test::address_from_seed(160);
        const Address a2 = test::address_from_seed(161);
        const Address dest = test::address_from_seed(162);
        const Address funder_addr = test::address_from_seed(163);
        const auto primary = wallet::create_multisig_address(1, 2, {a1, a2});
        const auto delegated = wallet::create_multisig_address(1, 1, {a2});
        const Address primary_addr(primary.address);
        const Address delegated_addr(delegated.address);

        // (a) Height 0 mature UTXO #1 (sorted FIRST by height), already spent by a pending tx in mempool!
        Transaction utxo1_src;
        utxo1_src.version = 2;
        utxo1_src.type = TransactionType::STANDARD;
        utxo1_src.timestamp = 10;
        utxo1_src.outputs.push_back({10 * COIN, primary_addr, {}});
        state::ChainStateTestAccess::seed_funding(*state, utxo1_src, 0);

        Transaction pending_ms = Transaction::create_multisig_spend(
            {{utxo1_src.get_hash(), 0}},
            {{10 * COIN - 50000, dest, {}}},
            {}, 1, 2);
        pending_ms.timestamp = 11;
        pending_ms.spend_participants = {a1, a2};
        const auto pending_angle = Transaction::create_angle_commitment(
            primary_addr, pending_ms.get_hash_without_commitments(), k1, a1, consensus::Params().network_id());
        pending_ms.angle_commitment_hashes = {pending_angle.get_hash()};
        state->add_angle_commitment_to_store(pending_angle);
        expect(mempool->add_transaction(pending_angle) && mempool->add_transaction(pending_ms),
               "F-RPC-06 add pending spend of utxo1_src to mempool");

        // (b) Height 2 coinbase: at tip_h=100 it has 99 confirmations (off-by-one trap: old code
        //     computed tip_h+1-2+1 = 100 and wrongly treated it as mature!). At tip_h=101 it matures (100 confs).
        const auto off_by_one_cb = Transaction::create_coinbase(2, primary_addr, 20 * COIN);
        expect(state->apply_transaction(off_by_one_cb, 2, true), "F-RPC-06 seed 99-conf coinbase at height 2");

        // (c) Height 3 coinbase: at tip_h=100 (98 confs) and tip_h=101 (99 confs) it remains immature!
        const auto still_immature_cb = Transaction::create_coinbase(3, primary_addr, 20 * COIN);
        expect(state->apply_transaction(still_immature_cb, 3, true), "F-RPC-06 seed immature coinbase at height 3");

        // (d) Height 100 non-coinbase FREE spendable UTXO #2 (sorted AFTER height 0, 2, 3!).
        Transaction funder_cb;
        funder_cb.version = 2;
        funder_cb.type = TransactionType::STANDARD;
        funder_cb.timestamp = 1;
        funder_cb.outputs.push_back({20 * COIN, funder_addr, {}});
        state::ChainStateTestAccess::seed_funding(*state, funder_cb, 0);

        Transaction utxo2_src;
        utxo2_src.version = 2;
        utxo2_src.type = TransactionType::STANDARD;
        utxo2_src.timestamp = 12;
        utxo2_src.inputs.push_back({funder_cb.get_hash(), 0});
        utxo2_src.outputs.push_back({15 * COIN, primary_addr, {}});
        utxo2_src.sign(funder_key);
        expect(state->apply_transaction(utxo2_src, tip_h, false), "F-RPC-06 apply non-coinbase UTXO at tip_h");

        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{
                   .chain_state = state,
                   .mempool = mempool,
               }),
               "F-RPC-06 install context");
        rpc::RPCServerTestAccess::configure_credentials(server);

        const auto call = [&](const std::string& method, const nlohmann::json& params) {
            return rpc::RPCServerTestAccess::handle_call(
                server,
                nlohmann::json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}},
                rpc::RPCAuthRole::ADMIN);
        };

        const auto draft_resp = call("createdelegationproofdraft", nlohmann::json::array({nlohmann::json{
            {"primary_multisig_address", primary.address},
            {"delegated_multisig_address", delegated.address},
            {"primary_m", 1},
            {"delegated_m", 1},
            {"primary_participants", nlohmann::json::array({a1.str(), a2.str()})},
            {"delegated_participants", nlohmann::json::array({a2.str()})},
            {"max_total_delegated", 10 * COIN},
            {"max_per_transaction", 5 * COIN},
            {"nonce", 42},
        }}));
        expect(!draft_resp.contains("error"), "F-RPC-06 createdelegationproofdraft succeeds");
        const auto draft_tx = test::decode_raw_tx_or_throw(draft_resp["result"]["tx_hex"].get<std::string>());
        check(draft_tx.inputs.size() == 1 && draft_tx.inputs[0].prev_tx_hash == utxo2_src.get_hash(),
              "F-RPC-06 select_primary_inputs skips mempool-spent height-0 UTXO and 99-conf coinbase at height 2");

        // Apply confirmed DELEGATION_PROOF at height 101 so we can test createhierarchicalspenddraft.
        Transaction confirmed_proof = draft_tx;
        const auto dp_angle = Transaction::create_angle_commitment(
            primary_addr, confirmed_proof.get_delegation_proof_hash(), k1, a1, consensus::Params().network_id());
        confirmed_proof.angle_commitment_hashes = {dp_angle.get_hash()};
        expect(state->apply_transaction(dp_angle, tip_h + 1, false) &&
               state->apply_transaction(confirmed_proof, tip_h + 1, false),
               "F-RPC-06 apply confirmed delegation proof");
        state->set_height(tip_h + 1);
        const std::string proof_txid_hex = utils::hash256_to_hex(confirmed_proof.get_hash());

        // Invalid to_address must be rejected.
        const auto bad_addr = call("createhierarchicalspenddraft", nlohmann::json::array({nlohmann::json{
            {"delegation_proof_txid", proof_txid_hex},
            {"delegated_m", 1},
            {"delegated_participants", nlohmann::json::array({a2.str()})},
            {"to_address", "NOT_A_VALID_GEO_ADDR"},
            {"amount", COIN},
        }}));
        check(bad_addr.contains("error") && bad_addr["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-06 createhierarchicalspenddraft rejects invalid to_address");

        // Sub-dust single amount must be rejected.
        const auto sub_dust_single = call("createhierarchicalspenddraft", nlohmann::json::array({nlohmann::json{
            {"delegation_proof_txid", proof_txid_hex},
            {"delegated_m", 1},
            {"delegated_participants", nlohmann::json::array({a2.str()})},
            {"to_address", dest.str()},
            {"amount", static_cast<Amount>(consensus::params::DUST_LIMIT) - 1},
        }}));
        check(sub_dust_single.contains("error") && sub_dust_single["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-06 createhierarchicalspenddraft rejects sub-dust amount");

        // Sub-dust entry in outputs array must be rejected.
        const auto sub_dust_array = call("createhierarchicalspenddraft", nlohmann::json::array({nlohmann::json{
            {"delegation_proof_txid", proof_txid_hex},
            {"delegated_m", 1},
            {"delegated_participants", nlohmann::json::array({a2.str()})},
            {"outputs", nlohmann::json::array({
                nlohmann::json{{"address", dest.str()}, {"value", COIN}},
                nlohmann::json{{"address", a1.str()}, {"value", static_cast<Amount>(consensus::params::DUST_LIMIT) - 1}},
            })},
        }}));
        check(sub_dust_array.contains("error") && sub_dust_array["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-06 createhierarchicalspenddraft rejects sub-dust output inside outputs array");

        // At height 101: utxo1_src (height 0) is STILL mempool-spent, off_by_one_cb (height 2) has NOW
        // reached 100 confirmations (mature!), and still_immature_cb (height 3) is still immature (99 confs).
        const auto ok_hier = call("createhierarchicalspenddraft", nlohmann::json::array({nlohmann::json{
            {"delegation_proof_txid", proof_txid_hex},
            {"delegated_m", 1},
            {"delegated_participants", nlohmann::json::array({a2.str()})},
            {"to_address", dest.str()},
            {"amount", COIN},
        }}));
        expect(!ok_hier.contains("error"), "F-RPC-06 valid createhierarchicalspenddraft succeeds");
        const auto hier_tx = test::decode_raw_tx_or_throw(ok_hier["result"]["tx_hex"].get<std::string>());
        check(hier_tx.inputs.size() == 1 && hier_tx.inputs[0].prev_tx_hash == off_by_one_cb.get_hash(),
              "F-RPC-06 createhierarchicalspenddraft skips height-0 mempool spend and selects height-2 UTXO once mature at 100 confs");
    }

    // 2. F-RPC-10: createsidechaincheckpointpayload rejects mismatched committee_id when validate=true.
    {
        auto storage = std::make_unique<state::MemoryStorage>();
        auto* raw_storage = storage.get();
        expect(raw_storage->put_metadata("chainstate_height", utils::encode_u64_le(100)), "F-RPC-10 seed height");
        expect(raw_storage->put_metadata("chainstate_utxo_count", bytes(8, 0)), "F-RPC-10 seed utxo count");
        expect(raw_storage->put_metadata("idx_epoch", bytes(32, '1')), "F-RPC-10 seed epoch");

        const Hash256 sc_id = test::hash_from_seed(170);
        const Address owner = test::address_from_seed(171);
        state::SidechainRegistryEntry reg{};
        reg.owner = owner;
        reg.issuance_limit = 1000000;
        reg.total_issued = 1000;
        reg.multiplier = consensus::params::MIN_SIDECHAIN_MULTIPLIER;
        reg.fee_bps = 25;
        reg.max_multiplier = consensus::params::MIN_SIDECHAIN_MULTIPLIER;
        reg.token_symbol = "CHK";
        reg.committee_m = 1;
        reg.committee_n = 1;
        reg.committee_members = {owner};
        reg.committee_id = consensus::compute_sidechain_committee_id(1, 1, reg.committee_members);
        reg.checkpoint_policy_id = 2;
        reg.checkpoint_version = 2;
        expect(raw_storage->put_metadata(
                   "sc:reg:" + utils::hash256_to_hex(sc_id),
                   state::records::serialize_sidechain_registry(reg)),
               "F-RPC-10 store registry");

        state::SidechainDeposit dep{};
        dep.owner = owner;
        dep.amount = 10 * COIN;
        dep.unlock_height = 500;
        dep.checkpoint = test::hash_from_seed(172);
        dep.last_checkpoint_height = 1;
        dep.last_sidechain_checkpoint_height = 1;
        expect(raw_storage->put_metadata(
                   "scd:" + utils::hash256_to_hex(sc_id),
                   state::records::serialize_sidechain_deposit(dep)),
               "F-RPC-10 store deposit");

        auto state = std::make_shared<state::ChainState>(std::move(storage));
        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{.chain_state = state}), "F-RPC-10 install context");
        rpc::RPCServerTestAccess::configure_credentials(server);

        const auto call = [&](const nlohmann::json& req_obj) {
            return rpc::RPCServerTestAccess::handle_call(
                server,
                nlohmann::json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "createsidechaincheckpointpayload"}, {"params", nlohmann::json::array({req_obj})}},
                rpc::RPCAuthRole::ADMIN);
        };

        const Amount min_fee = consensus::calculate_sidechain_checkpoint_min_fee(101, dep.last_checkpoint_height);
        const nlohmann::json base_req{
            {"sidechain_id", utils::hash256_to_hex(sc_id)},
            {"owner_address", owner.str()},
            {"checkpoint", utils::hash256_to_hex(test::hash_from_seed(173))},
            {"checkpoint_height", 2},
            {"fee", std::max<Amount>(min_fee, 1000)},
            {"validate", true},
        };

        // Omitted committee_id fills active committee_id.
        const auto omitted = call(base_req);
        check(!omitted.contains("error") &&
              omitted["result"]["committee_id"] == utils::hash256_to_hex(reg.committee_id),
              "F-RPC-10 omitted committee_id fills active committee_id");

        // Matching committee_id succeeds.
        auto matching_req = base_req;
        matching_req["committee_id"] = utils::hash256_to_hex(reg.committee_id);
        const auto matched = call(matching_req);
        check(!matched.contains("error") &&
              matched["result"]["committee_id"] == utils::hash256_to_hex(reg.committee_id),
              "F-RPC-10 matching committee_id succeeds");

        // Mismatched committee_id MUST be rejected instead of silently overwritten!
        auto wrong_req = base_req;
        wrong_req["committee_id"] = utils::hash256_to_hex(test::hash_from_seed(174));
        const auto wrong = call(wrong_req);
        check(wrong.contains("error") && wrong["error"]["code"].get<int>() == rpc::RPC_INVALID_PARAMETER,
              "F-RPC-10 mismatched committee_id with validate=true is rejected with RPC_INVALID_PARAMETER");
    }
}

} // namespace

int main() {
    try {
        test_crit1_multisig_spend_duplicate_input_and_inflation();
        test_crit2_sidechain_mempool_quotas_and_eviction();
        test_crit3_failed_deep_reorg_preserves_undo();
        test_highA_base58_embedded_nul();
        test_highBC_apply_block_and_sidechain_signature_and_block_verify();
        test_highE_empty_blockchain_prune_no_underflow();
        test_highF_project_block_fees_same_block_lock_deposit();
        test_highK_p2p_rate_limit_ban_and_eviction();
        test_highLM_rpc_and_mempool_guards();
        test_phase2_wallet_race_mac_and_backup();
        test_phase2_sidechain_collateral_card_issuer_and_foundation_noop();
        test_phase2_deserializers_and_chainwork_saturation();
        test_f_state_01_maturity_future_height_and_reject_reasons();
        test_f_state_02_active_tx_index_revalidation();
        test_f_state_03_and_07_angle_store_const_and_same_block_delegation();
        test_f_state_09_12_13_utxo_paging_key_parsing_and_archive_witness();
        test_f_cons_01_signature_verify_pool_concurrent_batches();
        test_f_cons_05_policy_checkpoint_rebase_after_deep_reorg();
        test_f_cons_06_unresolved_transition_journal_fail_closed();
        test_f_cons_10_process_new_block_duplicate_shortcuts();
        test_f_cons_11_body_only_pruning_updates_index_and_checkpoint();
        test_f_state_13_blockchain_rebuild_requires_witness_for_all_input_witness_types();
        test_f_wallet_01_coinbase_and_synthetic_inputs_no_false_conflicts();
        test_f_wallet_02_03_04_06_07_14_vault_mac_rekey_rollback_repair();
        test_f_wallet_05_and_rpc_03_05_unlock_scoped_access_and_removals();
        test_f_wallet_08_reconcile_blockchain_cursor_and_fork_safety();
        test_f_wallet_10_11_12_tx_nft_and_service_guards();
        test_f_wallet_13_and_16_multisig_service_and_verifier();
        test_f_wallet_15_history_debit_sync_and_removed_blocks();
        test_f_rpc_01_02_04_09_http_server_budget_utf8_and_guards();
        test_f_rpc_03_05_07_08_wallet_rpc_security_and_consistency();
        test_f_rpc_06_10_multisig_delegation_and_sidechain_checkpoint();
        std::cout << "test_security_audit_regressions: " << checks << " checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_security_audit_regressions failed: " << e.what() << "\n";
        return 1;
    }
}
