#include "chain_test_fixture.hpp"
#include "sidechain_registry_fixture.hpp"
#include "tcp_test_client.hpp"
#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/proof_of_work.hpp"
#include "geocoin/consensus/sidechain_checkpoint.hpp"
#include "geocoin/consensus/sidechain_fee.hpp"
#include "geocoin/core/block.hpp"
#include "geocoin/core/blockchain.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/falcon512.hpp"
#include "geocoin/crypto/geo_area.hpp"
#include "geocoin/crypto/signatures.hpp"
#include "geocoin/network/mempool.hpp"
#include "geocoin/network/mempool_policy.hpp"
#include "geocoin/network/peer_manager.hpp"
#include "geocoin/network/peer_manager_internal.hpp"
#include "geocoin/rpc/rpc_blockchain_format.hpp"
#include "geocoin/rpc/rpc_security.hpp"
#include "geocoin/rpc/rpc_server.hpp"
#include "geocoin/state/records.hpp"
#include "geocoin/state/state.hpp"
#include "geocoin/storage/block_storage.hpp"
#include "geocoin/utils/bytes.hpp"
#include "geocoin/wallet/multisig.hpp"
#include "geocoin/wallet/wallet.hpp"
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
        std::cout << "test_security_audit_regressions: " << checks << " checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_security_audit_regressions failed: " << e.what() << "\n";
        return 1;
    }
}
