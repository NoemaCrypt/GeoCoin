#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/optimized_miner.hpp"
#include "geocoin/consensus/proof_of_work.hpp"
#include "geocoin/core/blockchain.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/signatures.hpp"
#include "geocoin/network/addrman.hpp"
#include "geocoin/network/mempool.hpp"
#include "geocoin/network/messages.hpp"
#include "geocoin/network/network_utils.hpp"
#include "geocoin/network/peer_manager.hpp"
#include "geocoin/network/peer_manager_internal.hpp"
#include "geocoin/node/chain_coordinator.hpp"
#include "geocoin/node/node.hpp"
#include "geocoin/rpc/rpc_encoding.hpp"
#include "geocoin/rpc/rpc_mining_helpers.hpp"
#include "geocoin/rpc/rpc_protocol.hpp"
#include "geocoin/rpc/rpc_server.hpp"
#include "geocoin/state/records.hpp"
#include "geocoin/storage/block_storage.hpp"
#include "geocoin/utils/activation_manifest.hpp"
#include "geocoin/utils/bytes.hpp"
#include "geocoin/utils/metrics.hpp"
#include "geocoin/wallet/multisig.hpp"
#include "geocoin/wallet/wallet.hpp"
#include "rpc_test_utils.hpp"
#include "secure_channel_test_fixture.hpp"
#include "test_utils.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#endif

namespace geocoin::rpc {
struct RPCServerTestAccess {
    static json call(
        RPCServer& server,
        const std::string& method,
        const json& params = json::array(),
        RPCAuthRole role = RPCAuthRole::ADMIN
    ) {
        return server.handle_rpc_call(
            json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}},
            role
        );
    }

    static bool is_priority_http_request(const HTTPRequest& request) noexcept {
        return RPCServer::is_priority_http_request(request);
    }

    static uint64_t gbt_cache_hits(const RPCServer& server) noexcept {
        return server.gbt_cache_hits_.load(std::memory_order_relaxed);
    }

    static uint64_t gbt_cache_misses(const RPCServer& server) noexcept {
        return server.gbt_cache_misses_.load(std::memory_order_relaxed);
    }

    static void set_longpoll_timeout_ms(RPCServer& server, uint32_t timeout_ms) {
        std::lock_guard<std::mutex> lock(server.longpoll_mutex_);
        server.longpoll_timeout_ms_ = timeout_ms;
    }

    static size_t active_longpoll_waiters(const RPCServer& server) {
        std::lock_guard<std::mutex> lock(server.longpoll_mutex_);
        return server.active_longpoll_waiters_;
    }

    static std::optional<HTTPResponse> preflight_http_request(
        RPCServer& server,
        const HTTPRequest& request
    ) {
        return server.preflight_http_request(request);
    }

    static size_t reserved_body_bytes(const RPCServer& server) {
        std::lock_guard<std::mutex> lock(server.mutex_);
        return server.http_server_ ? server.http_server_->reserved_body_bytes() : 0;
    }
};
} // namespace geocoin::rpc

namespace geocoin::core {
struct BlockchainTestAccess {
    static Hash256 set_synthetic_tip(
        Blockchain& chain,
        Height height,
        Timestamp timestamp,
        const Hash256* prev_override = nullptr
    ) {
        std::lock_guard<std::recursive_mutex> lock(chain.mutex_);
        auto* prev = chain.chain_active_.tip();
        Block block;
        block.header.version = 1;
        block.header.prev_block_hash = prev_override
            ? *prev_override
            : (prev ? prev->get_block_hash() : Hash256{});
        block.header.timestamp = static_cast<uint32_t>(timestamp);
        block.header.bits = prev ? prev->get_bits() : consensus::ProofOfWork::get_initial_bits();
        block.header.nonce = height + timestamp;

        auto index = std::make_unique<chain::BlockIndex>(block.header);
        index->hash = block.get_hash();
        index->prev = prev;
        index->height = height;
        index->status = chain::BlockStatus::VALID_SCRIPTS;
        index->chain_work = prev ? prev->chain_work + uint256(1) : uint256(1);
        index->build_skip();

        const Hash256 hash = index->hash;
        auto* ptr = index.get();
        chain.block_index_[hash] = std::move(index);
        chain.chain_active_.set_tip(ptr);
        return hash;
    }

    static void clear_have_data(Blockchain& chain, const Hash256& hash) {
        std::lock_guard<std::recursive_mutex> lock(chain.mutex_);
        auto it = chain.block_index_.find(hash);
        if (it != chain.block_index_.end() && it->second) {
            it->second->status = static_cast<chain::BlockStatus>(
                static_cast<uint32_t>(it->second->status.load()) &
                ~static_cast<uint32_t>(chain::BlockStatus::HAVE_DATA)
            );
        }
    }
};
} // namespace geocoin::core

namespace geocoin::state {
struct ChainStateTestAccess {
    static void seed_interest_pool(ChainState& state, Amount amount, const Address& holder) {
        std::lock_guard<std::recursive_mutex> lock(state.mutex_);
        state.interest_pool_balance_ = amount;

        UTXO utxo;
        utxo.tx_hash = {};
        utxo.tx_hash[0] = 0xd4;
        utxo.tx_hash[1] = 0x19;
        utxo.vout = 0;
        utxo.value = 250 * COIN;
        utxo.address = holder;
        utxo.height = 1;
        utxo.is_coinbase = false;
        state.add_utxo(utxo);
    }
};
} // namespace geocoin::state

namespace geocoin::network {
struct MempoolTestAccess {
    static void seed_entry(
        Mempool& pool,
        const core::Transaction& tx,
        size_t size,
        uint64_t fee_per_byte,
        uint64_t fee = 0
    ) {
        std::lock_guard<std::mutex> lock(pool.mutex_);
        const Hash256 hash = tx.get_hash();
        MempoolEntry entry;
        entry.tx = tx;
        entry.size = size;
        entry.fee = fee;
        entry.fee_per_byte = fee_per_byte;
        entry.added_at = std::chrono::steady_clock::now();
        pool.transactions_[hash] = entry;
        pool.fee_index_.insert({fee_per_byte, hash});
        pool.current_size_ += size;
        pool.mutation_sequence_.fetch_add(1, std::memory_order_acq_rel);
    }
};

struct PeerManagerTestAccess {
    static std::shared_ptr<Peer> insert_peer(
        PeerManager& manager,
        const std::string& address,
        std::unique_ptr<PeerTransport> transport,
        bool is_inbound = false
    ) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        PeerManager::PeerContext ctx;
        ctx.peer = std::make_shared<Peer>(address, std::move(transport));
        ctx.is_inbound = is_inbound;
        const auto now = std::chrono::steady_clock::now();
        ctx.connected_at = now;
        ctx.last_message_at = now;
        ctx.last_useful_message_at = now;
        ctx.last_ping = now;
        auto result = ctx.peer;
        manager.peers_[address] = std::move(ctx);
        return result;
    }

    static std::unique_ptr<SecureChannel> mark_ready(
        PeerManager& manager,
        const std::string& address,
        byte discriminator = 0
    ) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto& ctx = manager.peers_.at(address);
        auto fixture = test::make_secure_channel_fixture(discriminator);
        if (!ctx.peer->activate_secure_channel(std::move(fixture.peer_keys))) {
            throw std::runtime_error("secure channel fixture activation failed");
        }
        ctx.secure_established = true;
        ctx.channel_binding = fixture.channel_binding;
        ctx.auth_session = std::make_shared<AuthSession>();
        ctx.auth_session->status = AuthStatus::COMPLETED;
        ctx.auth_session->current_round = 3;
        ctx.auth_session->channel_binding = fixture.channel_binding;
        ctx.peer->set_state(PeerState::READY);
        return std::move(fixture.remote_channel);
    }

    static void mark_outbound_in_progress(PeerManager& manager, const std::string& address) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        manager.outbound_attempts_[address].in_progress = true;
    }

    static size_t pending_tx_count(const PeerManager& manager, const std::string& address) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto it = manager.peers_.find(address);
        return it == manager.peers_.end() ? 0 : it->second.pending_tx_payloads.size();
    }

    static size_t pending_tx_bytes(const PeerManager& manager, const std::string& address) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto it = manager.peers_.find(address);
        return it == manager.peers_.end() ? 0 : it->second.pending_tx_bytes;
    }

    static void seed_pending_tx_payload(
        PeerManager& manager,
        const std::string& address,
        bytes payload
    ) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto& ctx = manager.peers_.at(address);
        ctx.pending_tx_bytes += payload.size();
        ctx.pending_tx_payloads.push_back(std::move(payload));
    }

    static uint32_t policy_score(const PeerManager& manager, const std::string& address) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto it = manager.peers_.find(address);
        return it == manager.peers_.end() ? 0 : it->second.policy_score;
    }

    static void disconnect_peer_unlocked(
        PeerManager& manager,
        const std::string& address,
        const std::string& reason
    ) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto& ctx = manager.peers_.at(address);
        manager.disconnect_peer_unlocked(ctx, reason);
    }
};
} // namespace geocoin::network

namespace geocoin::node {
struct ChainCoordinatorTestAccess {
    static void push_block_task(ChainCoordinator& coord, std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lock(coord.queue_mutex_);
            coord.block_queue_.push_back(std::move(fn));
        }
        coord.queue_cv_.notify_one();
    }

    static void push_tx_task(ChainCoordinator& coord, std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lock(coord.queue_mutex_);
            coord.tx_queue_.push_back(std::move(fn));
        }
        coord.queue_cv_.notify_one();
    }

    static size_t tx_queue_size(const ChainCoordinator& coord) {
        std::lock_guard<std::mutex> lock(coord.queue_mutex_);
        return coord.tx_queue_.size();
    }

    static size_t block_queue_size(const ChainCoordinator& coord) {
        std::lock_guard<std::mutex> lock(coord.queue_mutex_);
        return coord.block_queue_.size();
    }
};

struct NodeTestAccess {
    static void set_block_notify_timeout(Node& node, std::chrono::milliseconds timeout) {
        std::lock_guard<std::mutex> lock(node.block_notify_mutex_);
        node.block_notify_timeout_ = timeout;
    }
};
} // namespace geocoin::node

namespace {

using namespace geocoin;
using json = rpc::json;
using test::expect;

Timestamp now_unix() {
    return static_cast<Timestamp>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );
}

struct MockNodeInfo final : public node::NodeInfoService {
    mutable std::mutex mutex;
    node::NodeStatus status{};
    node::NodeConfig config{};
    bool ibd{false};
    std::function<bool(const Hash256&)> mempool_synced_fn;

    void set_authenticated_peers(size_t peers) {
        std::lock_guard<std::mutex> lock(mutex);
        status.authenticated_peers = peers;
    }

    bool is_running() const override { return true; }
    node::NodeStatus get_status() const override {
        std::lock_guard<std::mutex> lock(mutex);
        return status;
    }
    node::NodeConfig get_config() const override {
        std::lock_guard<std::mutex> lock(mutex);
        return config;
    }
    bool is_initial_block_download() const override {
        std::lock_guard<std::mutex> lock(mutex);
        return ibd;
    }
    bool is_mempool_synced_to_tip(const Hash256& tip_hash) const override {
        return mempool_synced_fn ? mempool_synced_fn(tip_hash) : true;
    }
    bool is_pruned_mode() const override { return false; }
    Height get_pruned_block_retention() const override { return 0; }
    node::PrunedDataInfo get_pruned_data_info() const override { return {}; }
    bool is_height_pruned_for_api(Height) const override { return false; }
    bool is_block_pruned_for_api(const Hash256&, Height*) const override { return false; }
    std::string describe_pruned_api_error(Height) const override { return {}; }
};

void expect_rpc_error(const json& response, rpc::RPCErrorCode code, const char* msg) {
    if (!response.contains("error") || response["error"].is_null()) {
        throw std::runtime_error(std::string(msg) + " (expected error, got: " + response.dump() + ")");
    }
    const int actual = response["error"]["code"].get<int>();
    if (actual != static_cast<int>(code)) {
        throw std::runtime_error(
            std::string(msg) + " (expected code " + std::to_string(static_cast<int>(code)) +
            ", got " + std::to_string(actual) + ": " + response["error"].dump() + ")"
        );
    }
}

json expect_rpc_result(const json& response, const char* msg) {
    if (response.contains("error") && !response["error"].is_null()) {
        throw std::runtime_error(std::string(msg) + " (unexpected error: " + response["error"].dump() + ")");
    }
    return response["result"];
}

bool mine_block_on_parent(core::Block& block, const chain::BlockIndex& parent) {
    std::atomic<bool> running{true};
    std::atomic<uint64_t> hashes{0};
    consensus::OptimizedMiner miner;
    return miner.mine_block_optimized(
        block,
        block.header.bits,
        static_cast<uint32_t>(parent.get_median_time_past()),
        parent.get_block_hash(),
        parent.height + 1,
        65536,
        &running,
        -1,
        &hashes
    );
}

void test_pool01_gbt_sync_and_peer_guards() {
    consensus::SelectParams(consensus::Network::MAIN);
    const auto dir = test::make_temp_dir("geocoin-pool01-guards");
    std::error_code ec;
    try {
        auto storage = std::make_shared<storage::BlockStorage>(dir.string());
        expect(storage->is_open(), "POOL-01 block storage opens");
        auto chain_state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        chain_state->set_block_storage(storage);
        auto blockchain = std::make_shared<core::Blockchain>(chain_state, storage);
        expect(blockchain->initialize(), "POOL-01 blockchain initializes");
        auto mempool = std::make_shared<network::Mempool>(chain_state);

        auto mock_info = std::make_shared<MockNodeInfo>();
        mock_info->status.running = true;
        mock_info->status.initial_sync_complete = true;
        mock_info->status.mining_blocked_by_sync = false;
        mock_info->status.authenticated_peers = 0;
        mock_info->config.network = "degree";
        mock_info->config.enable_auto_connect = true;
        mock_info->config.allow_offline_mining = false;
        mock_info->ibd = false;

        rpc::RPCServer server;
        node::NodeServiceHandle services;
        services.info = mock_info;
        expect(server.set_context(rpc::RPCServerContext{
            .blockchain = blockchain,
            .chain_state = chain_state,
            .mempool = mempool,
            .node_services = services,
        }), "POOL-01 RPC context installs");

        const Address miner_addr = test::address_from_seed(101);
        const json req = json::array({json{{"address", miner_addr.str()}}});

        // 1. Networked mode with 0 authenticated peers -> RPC_CLIENT_NOT_CONNECTED (-9).
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(server, "getblocktemplate", req, rpc::RPCAuthRole::MINER),
            rpc::RPC_CLIENT_NOT_CONNECTED,
            "POOL-01: networked mode with 0 peers must reject with RPC_CLIENT_NOT_CONNECTED"
        );

        // 2. Networked mode with 1 peer, but IBD active -> RPC_CLIENT_IN_INITIAL_DOWNLOAD (-10).
        mock_info->status.authenticated_peers = 1;
        mock_info->ibd = true;
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(server, "getblocktemplate", req, rpc::RPCAuthRole::MINER),
            rpc::RPC_CLIENT_IN_INITIAL_DOWNLOAD,
            "POOL-01: networked mode during IBD must reject with RPC_CLIENT_IN_INITIAL_DOWNLOAD"
        );

        // 3. Networked mode with 1 peer, ibd=false, syncing=false, but tip > 24h old -> RPC_CLIENT_IN_INITIAL_DOWNLOAD.
        const Timestamp now = now_unix();
        const Hash256 stale_tip = core::BlockchainTestAccess::set_synthetic_tip(
            *blockchain, 5, now - 25 * 3600
        );
        chain_state->set_height(5);
        chain_state->set_tip_hash(stale_tip);
        mock_info->ibd = false;
        mock_info->status.current_height = 5;
        mock_info->status.target_height = 5;
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(server, "getblocktemplate", req, rpc::RPCAuthRole::MINER),
            rpc::RPC_CLIENT_IN_INITIAL_DOWNLOAD,
            "POOL-01: networked mode with stale (>24h) tip must reject with RPC_CLIENT_IN_INITIAL_DOWNLOAD"
        );

        // 4. Fresh tip + 1 peer + untrusted VERSION.startingheight far ahead -> MUST NOT block mining.
        const Hash256 fresh_tip = core::BlockchainTestAccess::set_synthetic_tip(
            *blockchain, 6, now - 60
        );
        chain_state->set_height(6);
        chain_state->set_tip_hash(fresh_tip);
        mock_info->status.current_height = 6;
        mock_info->status.target_height = 6;
        mock_info->status.best_peer_height = 999999; // self-reported untrusted peer height
        const json ok_networked = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "getblocktemplate", req, rpc::RPCAuthRole::MINER),
            "POOL-01: networked mode with fresh tip, 1 peer, and untrusted peer VERSION height must succeed"
        );
        expect(ok_networked["height"] == 7, "POOL-01: template height matches next height");

        // 5. --no-auto-connect (enable_auto_connect=false, no connect_nodes) with 0 peers & stale tip -> succeeds.
        const Hash256 stale_tip2 = core::BlockchainTestAccess::set_synthetic_tip(
            *blockchain, 7, now - 30 * 3600
        );
        chain_state->set_height(7);
        chain_state->set_tip_hash(stale_tip2);
        mock_info->status.authenticated_peers = 0;
        mock_info->config.enable_auto_connect = false;
        mock_info->config.seed_nodes = {"seed.example:3030"}; // auto-seeded mainnet geocoin.conf must not break --no-auto-connect
        mock_info->config.connect_nodes.clear();
        const json ok_no_auto = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "getblocktemplate", req, rpc::RPCAuthRole::MINER),
            "POOL-01: --no-auto-connect with 0 peers must succeed"
        );
        expect(ok_no_auto["height"] == 8, "POOL-01: --no-auto-connect template builds");

        // 6. Explicit --connect without allow_offline_mining -> networked=true -> rejects with 0 peers.
        mock_info->config.connect_nodes = {"10.0.0.1:3030"};
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(server, "getblocktemplate", req, rpc::RPCAuthRole::MINER),
            rpc::RPC_CLIENT_NOT_CONNECTED,
            "POOL-01: explicit connect_nodes with 0 peers must reject with RPC_CLIENT_NOT_CONNECTED"
        );

        // 7. --allow-offline-mining overrides networked guard even with enable_auto_connect=true and 0 peers.
        mock_info->config.enable_auto_connect = true;
        mock_info->config.allow_offline_mining = true;
        mock_info->ibd = true;
        const json ok_offline = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "getblocktemplate", req, rpc::RPCAuthRole::MINER),
            "POOL-01: allow_offline_mining=true must allow template with 0 peers"
        );
        expect(ok_offline["height"] == 8, "POOL-01: allow_offline_mining template builds");

        storage->close();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool04_and_pool17_template_validity_and_tx_cap() {
    consensus::SelectParams(consensus::Network::MAIN);
    const Timestamp now = now_unix();

    // A. Competing DELEGATION_PROOF same (primary, nonce) different fee-UTXOs + pre-reconcile replay closure.
    {
        auto storage = std::make_unique<state::MemoryStorage>();
        state::FoundationConfig foundation;
        foundation.m = 2;
        foundation.n = 2;
        foundation.participants = {test::address_from_seed(111), test::address_from_seed(112)};
        foundation.address = Address(
            multisig::create_multisig_address(foundation.m, foundation.n, foundation.participants).address
        );
        expect(storage->put_metadata("idx_epoch", bytes(32, '4')), "seed epoch");
        expect(storage->put_metadata("chainstate_utxo_count", utils::encode_u64_le(0)), "seed utxo count");
        expect(storage->put_metadata("foundation_cfg", state::records::serialize_foundation_config(foundation)),
               "seed foundation");
        expect(storage->put_metadata("interest_pool_balance", utils::encode_u64_le(0)), "seed pool");

        auto state = std::make_shared<state::ChainState>(std::move(storage));
        state->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));

        const bytes primary_key = test::make_key(121);
        const Address primary_member = test::address_from_seed(121);
        const Address primary = Address(multisig::create_multisig_address(1, 1, {primary_member}).address);
        const Address delegate_a = Address(
            multisig::create_multisig_address(1, 1, {test::address_from_seed(122)}).address
        );
        const Address delegate_b = Address(
            multisig::create_multisig_address(1, 1, {test::address_from_seed(123)}).address
        );

        const auto fund1 = core::Transaction::create_coinbase(1, primary, 50 * COIN, 0, foundation.address);
        const auto fund2 = core::Transaction::create_coinbase(2, primary, 50 * COIN, 0, foundation.address);
        const auto fund3 = core::Transaction::create_coinbase(3, primary, 50 * COIN, 0, foundation.address);
        expect(state->apply_transaction(fund1, 1, true), "seed primary UTXO 1");
        expect(state->apply_transaction(fund2, 2, true), "seed primary UTXO 2");
        expect(state->apply_transaction(fund3, 3, true), "seed primary UTXO 3");
        expect(state->set_height(150) && state->set_tip_hash(test::hash_from_seed(124)), "set mature height");

        const Amount fee = 25000;
        auto make_dp = [&](const core::Transaction& fund, const Address& delegate, uint32_t nonce, Timestamp ts) {
            core::Transaction dp;
            dp.type = core::TransactionType::DELEGATION_PROOF;
            dp.timestamp = ts;
            dp.inputs = {{fund.get_hash(), 0}};
            dp.outputs = {{fund.outputs[0].value - fee, primary, {}}};
            dp.primary_multisig_address = primary;
            dp.primary_m = dp.primary_n = 1;
            dp.primary_participants = {primary_member};
            dp.delegated_multisig_address = delegate;
            dp.delegated_m = dp.delegated_n = 1;
            dp.delegated_participants = {delegate == delegate_a ? test::address_from_seed(122) : test::address_from_seed(123)};
            dp.valid_from = 0;
            dp.valid_until = 0;
            dp.nonce = nonce;
            dp.max_total_delegated = 10 * COIN;
            auto ac = core::Transaction::create_angle_commitment(
                primary, dp.get_delegation_proof_hash(), primary_key, {}, "degree"
            );
            dp.angle_commitment_hashes = {ac.get_hash()};
            return std::make_pair(ac, dp);
        };

        const auto [ac1, dp1] = make_dp(fund1, delegate_a, 42, now - 10);
        const auto [ac2, dp2] = make_dp(fund2, delegate_b, 42, now - 9); // same (primary, nonce), different UTXO!

        network::Mempool pool(state);
        expect(pool.add_transaction(ac1) && pool.add_transaction(dp1), "admit first DELEGATION_PROOF package");
        // Seed competing same-(primary, nonce) package spending a different UTXO to test template defense-in-depth.
        network::MempoolTestAccess::seed_entry(pool, ac2, ac2.serialize().size(), 0, 0);
        network::MempoolTestAccess::seed_entry(pool, dp2, dp2.serialize().size(), 1, fee);

        const auto selected = pool.get_transactions_for_mining(1'000'000, now);
        size_t dp_count = 0;
        for (const auto& tx : selected) {
            if (tx.type == core::TransactionType::DELEGATION_PROOF) ++dp_count;
        }
        expect(dp_count == 1 && selected.size() == 2,
               "POOL-04: competing same-(primary, nonce) DELEGATION_PROOFs produce only 1 package in template");

        // Build and apply the block to confirm the template is consensus-valid.
        core::Block block;
        block.header.prev_block_hash = state->get_tip_hash();
        block.header.timestamp = static_cast<uint32_t>(now);
        block.header.bits = 0x207fffff;
        block.transactions.push_back(core::Transaction::create_coinbase(
            151, test::address_from_seed(125),
            consensus::ProofOfWork::calculate_block_reward(151), fee, foundation.address
        ));
        block.transactions.insert(block.transactions.end(), selected.begin(), selected.end());
        block.header.merkle_root = block.calculate_merkle_root();
        block.header.witness_commitment = block.calculate_witness_commitment();
        consensus::ValidationState vs;
        expect(consensus::check_block(block, vs) && state->apply_block(block, vs, true),
               "POOL-04: template with competing DELEGATION_PROOFs applies cleanly");

        // Pre-reconcile window: pool STILL holds both dp1 (confirmed) and dp2 (same nonce, unspent UTXO fund2).
        // Neither may enter the next template!
        expect(pool.get_transactions_for_mining(1'000'000, now).empty(),
               "POOL-04: pre-reconcile confirmed DELEGATION_PROOF and used-nonce competitor are excluded");

        // Pre-reconcile policy-exempt UPDATE_FOUNDATION_ADDRESS (no-op a -> a):
        auto make_noop_foundation = [&](Timestamp ts, bool reverse_sigs = false) {
            core::Transaction tx;
            tx.type = core::TransactionType::UPDATE_FOUNDATION_ADDRESS;
            tx.timestamp = ts;
            tx.foundation_old_address = foundation.address;
            tx.foundation_m = foundation.m;
            tx.foundation_n = foundation.n;
            tx.foundation_participants = foundation.participants;
            tx.foundation_new_address = foundation.address;
            tx.foundation_new_m = foundation.m;
            tx.foundation_new_n = foundation.n;
            tx.foundation_new_participants = foundation.participants;
            const Hash256 msg = crypto::sha256(core::build_foundation_update_payload_for_signing(tx));
            const auto sig1 = crypto::sign_recoverable_message(msg, test::make_key(111));
            const auto sig2 = crypto::sign_recoverable_message(msg, test::make_key(112));
            tx.foundation_signatures = reverse_sigs ? std::vector<bytes>{sig2, sig1} : std::vector<bytes>{sig1, sig2};
            return tx;
        };

        const auto confirmed_noop = make_noop_foundation(now - 5);
        network::Mempool pool2(state);
        expect(pool2.add_transaction(confirmed_noop), "admit policy-exempt foundation noop");
        expect(state->apply_transaction(confirmed_noop, 152, false), "confirm foundation noop on chain state");
        expect(pool2.get_transactions_for_mining(1'000'000, now).empty(),
               "POOL-04: already-confirmed policy-exempt UPDATE_FOUNDATION_ADDRESS is excluded before reconcile");

        // Duplicate protocol authorization hash (same payload, reversed signatures -> different txid) in mempool:
        const auto fresh_noop_a = make_noop_foundation(now - 4, false);
        const auto fresh_noop_b = make_noop_foundation(now - 4, true);
        expect(fresh_noop_a.get_hash() != fresh_noop_b.get_hash(), "reversed signatures change txid");
        network::Mempool pool3(state);
        expect(pool3.add_transaction(fresh_noop_a), "admit fresh foundation noop");
        network::MempoolTestAccess::seed_entry(pool3, fresh_noop_b, fresh_noop_b.serialize().size(), 100, 0);
        expect(pool3.get_transactions_for_mining(1'000'000, now).size() == 1,
               "POOL-04: duplicate protocol authorization key allows at most 1 tx in template");
    }

    // B. Post-commit / pre-reconcile guard & elimination of silent stale last_template fallback.
    {
        const auto dir = test::make_temp_dir("geocoin-pool04-reconcile-guard");
        std::error_code ec;
        try {
            auto storage = std::make_shared<storage::BlockStorage>(dir.string());
            auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
            state->set_block_storage(storage);
            auto chain = std::make_shared<core::Blockchain>(state, storage);
            expect(chain->initialize(), "reconcile-guard chain initializes");
            auto pool = std::make_shared<network::Mempool>(state);
            const Address miner = test::address_from_seed(126);

            // Case 1: mempool reconciles asynchronously after 25ms -> build_block_template_detailed waits and succeeds.
            MockNodeInfo delayed_info;
            std::atomic<bool> synced{false};
            delayed_info.mempool_synced_fn = [&](const Hash256&) { return synced.load(); };
            std::thread reconciler([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
                synced.store(true);
            });
            const auto built = rpc::build_block_template_detailed(
                chain.get(), state.get(), pool.get(), miner, std::nullopt, &delayed_info
            );
            reconciler.join();
            expect(synced.load() && built.height == 1,
                   "POOL-04: build_block_template_detailed waits for mempool sync and succeeds");

            // Case 2: mempool stays unsynced past wait budget -> throws retryable RPC_MISC_ERROR.
            MockNodeInfo stuck_info;
            stuck_info.mempool_synced_fn = [](const Hash256&) { return false; };
            bool threw_unsynced = false;
            try {
                (void)rpc::build_block_template_detailed(
                    chain.get(), state.get(), pool.get(), miner, std::nullopt, &stuck_info
                );
            } catch (const rpc::RPCException& e) {
                threw_unsynced = (e.code() == rpc::RPC_MISC_ERROR);
            }
            expect(threw_unsynced, "POOL-04: unsynced mempool throws retryable RPC_MISC_ERROR instead of returning stale template");

            // Case 3: tip keeps changing on every attempt -> throws RPC_MISC_ERROR (no silent last_template fallback).
            MockNodeInfo moving_tip_info;
            std::atomic<Height> next_tip_height{1};
            std::atomic<int> calls{0};
            moving_tip_info.mempool_synced_fn = [&](const Hash256&) {
                // Pre-build sync check runs once per attempt; mutate tip immediately so post-build
                // is_active_tip(tip_snapshot.hash) fails on every attempt until retry exhaustion.
                calls.fetch_add(1);
                const Height h = next_tip_height.fetch_add(1);
                core::BlockchainTestAccess::set_synthetic_tip(*chain, h, now + h);
                return true;
            };
            bool threw_tip_changed = false;
            try {
                (void)rpc::build_block_template_detailed(
                    chain.get(), state.get(), pool.get(), miner, std::nullopt, &moving_tip_info
                );
            } catch (const rpc::RPCException& e) {
                threw_tip_changed = (e.code() == rpc::RPC_MISC_ERROR);
            }
            expect(threw_tip_changed && calls.load() == 5,
                   "POOL-04: constantly changing tip throws RPC_MISC_ERROR instead of returning stale last_template");

            storage->close();
            std::filesystem::remove_all(dir, ec);
        } catch (...) {
            std::filesystem::remove_all(dir, ec);
            throw;
        }
    }

    // C. POOL-17: MAX_BLOCK_TRANSACTIONS defense-in-depth cap in get_transactions_for_mining().
    {
        network::Mempool pool(nullptr);
        const size_t seed_count = consensus::params::MAX_BLOCK_TRANSACTIONS + 5;
        const Address recipient = test::address_from_seed(127);
        for (size_t i = 0; i < seed_count; ++i) {
            core::Transaction tx;
            tx.version = 2;
            tx.type = core::TransactionType::STANDARD;
            tx.timestamp = static_cast<Timestamp>(1700000000 + i);
            Hash256 prev{};
            prev[0] = static_cast<byte>(i & 0xff);
            prev[1] = static_cast<byte>((i >> 8) & 0xff);
            prev[2] = static_cast<byte>((i >> 16) & 0xff);
            prev[3] = 0x77;
            tx.inputs.push_back({prev, 0, {}, 0xffffffff, {}, {}});
            tx.outputs.push_back({COIN, recipient, {}});
            network::MempoolTestAccess::seed_entry(pool, tx, 120, 10, 1200);
        }
        const auto selected = pool.get_transactions_for_mining(100 * 1000 * 1000, now);
        expect(selected.size() + 2 < consensus::params::MAX_BLOCK_TRANSACTIONS,
               "POOL-17: selected mempool transactions leave room for coinbase + interest distribution below MAX_BLOCK_TRANSACTIONS");
        expect(selected.size() == consensus::params::MAX_BLOCK_TRANSACTIONS - 3,
               "POOL-17: selection caps cleanly at MAX_BLOCK_TRANSACTIONS - 3");
    }
}

void test_pool08_and_pool05_gbt_metadata_and_delegation_margin() {
    consensus::SelectParams(consensus::Network::MAIN);
    const Timestamp now = now_unix();
    const auto dir = test::make_temp_dir("geocoin-pool08-pool05");
    std::error_code ec;
    try {
        auto storage = std::make_shared<storage::BlockStorage>(dir.string());
        auto state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        state->set_block_storage(storage);
        state->set_activation_manifest(utils::ActivationManifest::fully_enabled_for_tests("degree"));
        auto chain = std::make_shared<core::Blockchain>(state, storage);
        expect(chain->initialize(), "POOL-08 chain initializes");
        auto pool = std::make_shared<network::Mempool>(state);

        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{
            .blockchain = chain,
            .chain_state = state,
            .mempool = pool,
        }), "POOL-08 RPC context installs");

        const Address miner = test::address_from_seed(140);
        const Address recipient = test::address_from_seed(141);

        // 1. Pre-activation height 1: foundation_required=true, interest_distribution_required=false, mutable=[]
        const json pre_tpl = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server, "getblocktemplate", json::array({json{{"address", miner.str()}}}), rpc::RPCAuthRole::MINER
            ),
            "POOL-08 pre-activation GBT succeeds"
        );
        expect(pre_tpl["foundation_required"].get<bool>(), "POOL-08: foundation_required is true at height 1");
        expect(pre_tpl["foundation_address"].get<std::string>() == state->get_foundation_address().str(),
               "POOL-08: foundation_address matches chain_state");
        expect(pre_tpl["foundation_value"].get<int64_t>() > 0, "POOL-08: foundation_value is positive");
        expect(!pre_tpl["interest_distribution_required"].get<bool>(),
               "POOL-08: interest_distribution_required is false at height 1");
        expect(pre_tpl["mutable"].is_array() && pre_tpl["mutable"].empty(),
               "POOL-08: mutable is an empty JSON array");
        const uint64_t pre_curtime = pre_tpl["curtime"].get<uint64_t>();
        expect(pre_tpl["maxtime"].get<uint64_t>() == pre_curtime + consensus::params::MAX_FUTURE_BLOCK_TIME,
               "POOL-08: maxtime defaults to curtime + MAX_FUTURE_BLOCK_TIME");

        // Verify foundation_value matches coinbase.outputs[1].value inside blockhex.
        bytes raw_block;
        expect(rpc::hex_to_bytes_checked(pre_tpl["blockhex"].get<std::string>(), raw_block), "decode blockhex");
        const core::Block decoded_pre = core::Block::deserialize(raw_block);
        expect(decoded_pre.transactions.front().outputs.size() >= 2 &&
                   decoded_pre.transactions.front().outputs[1].value == pre_tpl["foundation_value"].get<Amount>(),
               "POOL-08: foundation_value matches coinbase output[1]");

        // 2. Hierarchical MULTISIG_SPEND tightening maxtime + POOL-05 safety margin.
        const bytes primary_key = test::make_key(142);
        const bytes delegated_key = test::make_key(143);
        const Address primary_member = test::address_from_seed(142);
        const Address delegated_member = test::address_from_seed(143);
        const Address primary = Address(multisig::create_multisig_address(1, 1, {primary_member}).address);
        const Address delegated = Address(multisig::create_multisig_address(1, 1, {delegated_member}).address);

        const auto fund_short = core::Transaction::create_coinbase(1, primary, 50 * COIN, 0, state->get_foundation_address());
        const auto fund_long = core::Transaction::create_coinbase(2, primary, 50 * COIN, 0, state->get_foundation_address());
        expect(state->apply_transaction(fund_short, 1, true), "seed short delegation funding");
        expect(state->apply_transaction(fund_long, 2, true), "seed long delegation funding");
        const Hash256 mature_tip = core::BlockchainTestAccess::set_synthetic_tip(*chain, 120, now - 1200);
        expect(state->set_height(120) && state->set_tip_hash(mature_tip), "set mature chain tip");

        const Amount fee = 20000;
        auto apply_proof = [&](const core::Transaction& fund, uint32_t nonce, Timestamp valid_until, Height h) {
            core::Transaction dp;
            dp.type = core::TransactionType::DELEGATION_PROOF;
            dp.timestamp = now - 600;
            dp.inputs = {{fund.get_hash(), 0}};
            dp.outputs = {{fund.outputs[0].value - fee, primary, {}}};
            dp.primary_multisig_address = primary;
            dp.primary_m = dp.primary_n = 1;
            dp.primary_participants = {primary_member};
            dp.delegated_multisig_address = delegated;
            dp.delegated_m = dp.delegated_n = 1;
            dp.delegated_participants = {delegated_member};
            dp.valid_from = 0;
            dp.valid_until = valid_until;
            dp.nonce = nonce;
            dp.max_total_delegated = 40 * COIN;
            const auto auth = core::Transaction::create_angle_commitment(
                primary, dp.get_delegation_proof_hash(), primary_key, {}, "degree"
            );
            dp.angle_commitment_hashes = {auth.get_hash()};

            core::Block b;
            b.header.prev_block_hash = state->get_tip_hash();
            b.header.timestamp = static_cast<uint32_t>(now - 600 + h);
            b.header.bits = 0x207fffff;
            b.transactions = {
                core::Transaction::create_coinbase(
                    h, miner, consensus::ProofOfWork::calculate_block_reward(h), fee, state->get_foundation_address()
                ),
                auth,
                dp
            };
            b.header.merkle_root = b.calculate_merkle_root();
            b.header.witness_commitment = b.calculate_witness_commitment();
            consensus::ValidationState vs;
            expect(consensus::check_block(b, vs) && state->apply_block(b, vs, true), "apply proof block");
            int32_t f = 0;
            uint32_t p = 0;
            expect(storage->save_block_with_pos(b, h, f, p, false), "save proof block to storage");
            core::BlockchainTestAccess::set_synthetic_tip(*chain, h, b.header.timestamp);
            expect(state->set_tip_hash(chain->get_active_tip_snapshot().hash), "align state tip");
            return dp;
        };

        const Timestamp tpl_time = now;
        const auto dp_short = apply_proof(fund_short, 1, tpl_time + 30, 121);
        const auto dp_long = apply_proof(fund_long, 2, tpl_time + 180, 122);

        auto make_spend = [&](const core::Transaction& dp, Timestamp spend_time) {
            auto sp = core::Transaction::create_multisig_spend(
                {{dp.get_hash(), 0}},
                {{COIN, recipient, {}}, {dp.outputs[0].value - COIN - fee, primary, {}}},
                {},
                1,
                1
            );
            sp.timestamp = spend_time;
            sp.delegation_proof_txid = dp.get_hash();
            auto cm = core::Transaction::create_angle_commitment(
                delegated, sp.get_hierarchical_spend_hash(), delegated_key, {}, "degree"
            );
            sp.angle_commitment_hashes = {cm.get_hash()};
            return std::make_pair(cm, sp);
        };

        const auto [cm_short, sp_short] = make_spend(dp_short, tpl_time);
        expect(pool->add_transaction(cm_short) && pool->add_transaction(sp_short), "admit short-expiry spend");

        // With default margin 0: short spend IS included and tightens maxtime to tpl_time + 30.
        const json tight_tpl = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "getblocktemplate",
                json::array({json{{"address", miner.str()}, {"timestamp", tpl_time}}}),
                rpc::RPCAuthRole::MINER
            ),
            "POOL-08 GBT with hierarchical spend succeeds"
        );
        expect(tight_tpl["transactions"].size() == 2, "POOL-08/05: default margin 0 includes short-expiry spend");
        expect(tight_tpl["maxtime"].get<uint64_t>() == tpl_time + 30,
               "POOL-08: maxtime tightens to hierarchical spend proof valid_until");
        expect(tight_tpl["transactions"][0]["type"] == static_cast<int>(core::TransactionType::ANGLE_COMMITMENT) &&
                   !tight_tpl["transactions"][0]["mandatory"].get<bool>(),
               "POOL-08: commitment entry reports type and mandatory=false");
        expect(tight_tpl["transactions"][1]["type"] == static_cast<int>(core::TransactionType::MULTISIG_SPEND) &&
                   !tight_tpl["transactions"][1]["mandatory"].get<bool>(),
               "POOL-08: multisig spend entry reports type and mandatory=false");

        // POOL-05: setting margin = 60 excludes the spend expiring in 30s, while including one expiring in 180s.
        const auto [cm_long, sp_long] = make_spend(dp_long, tpl_time);
        expect(pool->add_transaction(cm_long) && pool->add_transaction(sp_long), "admit long-expiry spend");
        pool->set_delegation_safety_margin_sec(60);
        const json margin_tpl = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "getblocktemplate",
                json::array({json{{"address", miner.str()}, {"timestamp", tpl_time}}}),
                rpc::RPCAuthRole::MINER
            ),
            "POOL-05 GBT with safety margin 60 succeeds"
        );
        expect(margin_tpl["transactions"].size() == 2,
               "POOL-05: safety margin 60 excludes 30s-remaining spend and retains 180s-remaining spend");
        expect(margin_tpl["transactions"][1]["txid"].get<std::string>() ==
                   rpc::hash256_to_hex_string(sp_long.get_hash()),
               "POOL-05: retained spend is the one valid across curtime + margin");
        expect(margin_tpl["maxtime"].get<uint64_t>() == tpl_time + 180,
               "POOL-08: maxtime reflects retained spend's valid_until");

        // 3. Due INTEREST_DISTRIBUTION height (>= INTEREST_POOL_ACTIVATION_HEIGHT):
        pool->clear();
        const Height due_height =
            consensus::params::INTEREST_POOL_ACTIVATION_HEIGHT +
            consensus::params::INTEREST_DISTRIBUTION_INTERVAL;
        const Hash256 due_parent = core::BlockchainTestAccess::set_synthetic_tip(
            *chain, due_height - 1, now - 600
        );
        state->set_height(due_height - 1);
        state->set_tip_hash(due_parent);
        state::ChainStateTestAccess::seed_interest_pool(*state, 100 * COIN, miner);

        // Also put one STANDARD tx in mempool so we verify both mandatory=true and mandatory=false entries.
        const bytes spender_key = test::make_key(145);
        const Address spender_addr = test::address_from_seed(145);
        const auto spender_cb = core::Transaction::create_coinbase(10, spender_addr, 20 * COIN);
        expect(state->apply_transaction(spender_cb, 10, true), "seed standard spender UTXO");
        const Amount spender_input = spender_cb.outputs.at(0).value;
        core::Transaction std_tx;
        std_tx.version = 2;
        std_tx.type = core::TransactionType::STANDARD;
        std_tx.timestamp = now;
        std_tx.inputs = {{spender_cb.get_hash(), 0}};
        std_tx.outputs = {{10 * COIN, recipient, {}}, {spender_input - 10 * COIN - 50000, spender_addr, {}}};
        std_tx.sign(spender_key);
        expect(pool->add_transaction(std_tx), "admit standard tx for interest due template");

        const json due_tpl = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "getblocktemplate",
                json::array({json{{"address", miner.str()}}}),
                rpc::RPCAuthRole::MINER
            ),
            "POOL-08 due interest GBT succeeds"
        );
        expect(!due_tpl["foundation_required"].get<bool>(),
               "POOL-08: foundation_required is false at/after INTEREST_POOL_ACTIVATION_HEIGHT");
        expect(due_tpl["foundation_address"].get<std::string>().empty(),
               "POOL-08: foundation_address is empty after pool activation");
        expect(due_tpl["foundation_value"].get<int64_t>() == 0,
               "POOL-08: foundation_value is 0 after pool activation");
        expect(due_tpl["interest_distribution_required"].get<bool>(),
               "POOL-08: interest_distribution_required is true at due height");
        expect(due_tpl["transactions"].size() == 2,
               "POOL-08: due template includes mandatory INTEREST_DISTRIBUTION plus standard mempool tx");
        expect(due_tpl["transactions"][0]["type"] == static_cast<int>(core::TransactionType::INTEREST_DISTRIBUTION) &&
                   due_tpl["transactions"][0]["mandatory"].get<bool>() &&
                   due_tpl["transactions"][0]["fee"].get<int64_t>() == 0,
               "POOL-08: transactions[0] marks INTEREST_DISTRIBUTION as mandatory with fee 0");
        expect(due_tpl["transactions"][1]["type"] == static_cast<int>(core::TransactionType::STANDARD) &&
                   !due_tpl["transactions"][1]["mandatory"].get<bool>() &&
                   due_tpl["transactions"][1]["fee"].get<int64_t>() == 50000,
               "POOL-08: transactions[1] marks standard mempool tx as mandatory=false with exact fee");

        storage->close();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool13_submitblock_status_codes() {
    const auto dir = test::make_temp_dir("geocoin-pool13-submitblock");
    std::error_code ec;
    try {
        node::NodeConfig config;
        config.data_dir = dir.string();
        config.network = "degree-load";
        config.enable_auto_connect = false;
        config.enable_p2p_listen = false;
        config.enable_mining = false;

        auto node = std::make_shared<node::Node>(config);
        expect(node->start(test::make_key(151)), "POOL-13 loadnet node starts");

        rpc::RPCServer server;
        const auto components = node->component_handle();
        expect(server.set_context(rpc::RPCServerContext{
            .blockchain = components.blockchain,
            .chain_state = components.chain_state,
            .mempool = components.mempool,
            .peer_manager = components.peer_manager,
            .chain_mutations = components.services.mutations,
            .node_services = components.services,
        }), "POOL-13 RPC context installs");

        const Address miner_a = test::address_from_seed(152);
        const Address miner_c = test::address_from_seed(153);
        const auto* genesis_index = components.blockchain->get_tip();
        expect(genesis_index != nullptr, "POOL-13 genesis index exists");

        // Build competing side-fork block C on genesis BEFORE advancing tip so we have a valid height-1 fork block.
        core::Block block_c = rpc::build_block_template(
            components.blockchain.get(),
            components.chain_state.get(),
            components.mempool.get(),
            miner_c,
            std::nullopt,
            components.services.info.get()
        );
        expect(mine_block_on_parent(block_c, *genesis_index), "POOL-13 mine side-fork block C");

        // Mine and submit block A at height 1 -> null (new active tip).
        const json tpl_a = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server, "getblocktemplate", json::array({json{{"address", miner_a.str()}}}), rpc::RPCAuthRole::MINER
            ),
            "POOL-13 GBT for block A"
        );
        bytes raw_a;
        expect(rpc::hex_to_bytes_checked(tpl_a["blockhex"].get<std::string>(), raw_a), "decode block A");
        core::Block block_a = core::Block::deserialize(raw_a);
        expect(mine_block_on_parent(block_a, *genesis_index), "POOL-13 mine block A");
        const std::string hex_a = rpc::bytes_to_hex_string(block_a.serialize());

        const json res_a = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "submitblock", json::array({hex_a}), rpc::RPCAuthRole::MINER),
            "POOL-13 submit block A"
        );
        expect(res_a.is_null(), "POOL-13: new active tip block returns null");
        expect(node->is_mempool_synced_to_tip(block_a.get_hash()),
               "POOL-04: ChainCoordinator marks mempool synced to committed tip A");
        expect(!node->is_mempool_synced_to_tip(genesis_index->get_block_hash()),
               "POOL-04: old genesis tip is no longer the reconciled tip");

        // Resubmit active block A -> "duplicate".
        const json dup_a = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "submitblock", json::array({hex_a}), rpc::RPCAuthRole::MINER),
            "POOL-13 resubmit block A"
        );
        expect(dup_a == "duplicate", "POOL-13: duplicate active block returns \"duplicate\"");

        // Mine and submit block B at height 2 on top of A -> null.
        const auto* index_a = components.blockchain->get_tip();
        expect(index_a != nullptr && index_a->get_block_hash() == block_a.get_hash(), "tip is A");
        core::Block block_b = rpc::build_block_template(
            components.blockchain.get(),
            components.chain_state.get(),
            components.mempool.get(),
            miner_a,
            std::nullopt,
            components.services.info.get()
        );
        expect(mine_block_on_parent(block_b, *index_a), "POOL-13 mine block B");
        const std::string hex_b = rpc::bytes_to_hex_string(block_b.serialize());
        const json res_b = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "submitblock", json::array({hex_b}), rpc::RPCAuthRole::MINER),
            "POOL-13 submit block B"
        );
        expect(res_b.is_null(), "POOL-13: new active block B returns null");

        // Submit lower-work valid side-fork block C -> "inconclusive".
        expect(block_c.get_hash() != block_a.get_hash(), "side-fork block C has distinct hash");
        const std::string hex_c = rpc::bytes_to_hex_string(block_c.serialize());
        const json res_c = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "submitblock", json::array({hex_c}), rpc::RPCAuthRole::MINER),
            "POOL-13 submit side-fork block C"
        );
        expect(res_c == "inconclusive", "POOL-13: valid lower-work side-fork block returns \"inconclusive\"");

        // Resubmit side-fork block C -> "duplicate-inconclusive".
        const json dup_c = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "submitblock", json::array({hex_c}), rpc::RPCAuthRole::MINER),
            "POOL-13 resubmit side-fork block C"
        );
        expect(dup_c == "duplicate-inconclusive",
               "POOL-13: duplicate side-fork block returns \"duplicate-inconclusive\"");

        // Invalid block (corrupted merkle root) -> rejection string (not null/duplicate/inconclusive).
        core::Block bad_block = rpc::build_block_template(
            components.blockchain.get(),
            components.chain_state.get(),
            components.mempool.get(),
            miner_a
        );
        const auto* index_b = components.blockchain->get_tip();
        expect(mine_block_on_parent(bad_block, *index_b), "mine block before corrupting merkle root");
        bad_block.header.merkle_root[0] ^= 0xff;
        const json res_bad = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "submitblock",
                json::array({rpc::bytes_to_hex_string(bad_block.serialize())}),
                rpc::RPCAuthRole::MINER
            ),
            "POOL-13 submit invalid block"
        );
        expect(res_bad.is_string() && !res_bad.get<std::string>().empty() &&
                   res_bad != "duplicate" && res_bad != "inconclusive" && res_bad != "duplicate-inconclusive",
               "POOL-13: invalid block preserves rejection reason string");

        node->stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool10_concurrent_sendtoaddress_serialization() {
    const auto dir = test::make_temp_dir("geocoin-pool10-sendtoaddress-race");
    std::error_code ec;
    try {
        node::NodeConfig config;
        config.data_dir = dir.string();
        config.network = "degree-load";
        config.enable_auto_connect = false;
        config.enable_p2p_listen = false;
        config.enable_mining = false;

        auto node = std::make_shared<node::Node>(config);
        expect(node->start(test::make_key(161)), "POOL-10 loadnet node starts");

        auto wallet = std::make_shared<wallet::Wallet>();
        expect(wallet->initialize(test::make_key(162)), "POOL-10 wallet initializes");
        const Address recipient = test::address_from_seed(163);

        constexpr size_t kConcurrentSpends = 8;
        auto chain_state = node->get_chain_state();
        for (size_t i = 0; i < kConcurrentSpends; ++i) {
            const auto cb = core::Transaction::create_coinbase(
                static_cast<Height>(i + 1),
                wallet->get_address(),
                10 * COIN
            );
            expect(chain_state->apply_transaction(cb, static_cast<Height>(i + 1), true),
                   "POOL-10 fund distinct UTXO");
        }
        chain_state->set_height(consensus::params::COINBASE_MATURITY + 20);

        rpc::RPCServer server;
        const auto components = node->component_handle();
        expect(server.set_context(rpc::RPCServerContext{
            .blockchain = components.blockchain,
            .wallet = wallet,
            .chain_state = components.chain_state,
            .mempool = components.mempool,
            .peer_manager = components.peer_manager,
            .chain_mutations = components.services.mutations,
            .node_services = components.services,
        }), "POOL-10 RPC context installs");

        std::atomic<size_t> ready{0};
        std::atomic<bool> go{false};
        std::mutex results_mutex;
        std::vector<std::string> txids;
        std::vector<std::string> errors;
        std::vector<std::thread> threads;
        threads.reserve(kConcurrentSpends);

        for (size_t i = 0; i < kConcurrentSpends; ++i) {
            threads.emplace_back([&, i]() {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                const double send_amount = 1.0 + 0.01 * static_cast<double>(i);
                const json resp = rpc::RPCServerTestAccess::call(
                    server,
                    "sendtoaddress",
                    json::array({recipient.str(), send_amount}),
                    rpc::RPCAuthRole::ADMIN
                );
                std::lock_guard<std::mutex> lock(results_mutex);
                if (resp.contains("error") && !resp["error"].is_null()) {
                    errors.push_back(resp["error"].dump());
                } else if (resp.contains("result") && resp["result"].is_string()) {
                    txids.push_back(resp["result"].get<std::string>());
                } else {
                    errors.push_back("unexpected response: " + resp.dump());
                }
            });
        }

        while (ready.load(std::memory_order_acquire) != kConcurrentSpends) {
            std::this_thread::yield();
        }
        go.store(true, std::memory_order_release);
        for (auto& t : threads) {
            t.join();
        }

        if (!errors.empty()) {
            throw std::runtime_error("POOL-10 concurrent sendtoaddress failed: " + errors.front());
        }
        expect(txids.size() == kConcurrentSpends, "POOL-10: all concurrent sendtoaddress calls succeeded");
        const std::set<std::string> unique_txids(txids.begin(), txids.end());
        expect(unique_txids.size() == kConcurrentSpends, "POOL-10: all concurrent txids are distinct");

        const auto mempool_txs = components.mempool->get_all_transactions();
        expect(mempool_txs.size() == kConcurrentSpends, "POOL-10: all concurrent spends entered mempool");
        std::set<std::pair<Hash256, uint32_t>> spent_outpoints;
        for (const auto& tx : mempool_txs) {
            expect(!tx.inputs.empty(), "POOL-10: tx has inputs");
            for (const auto& input : tx.inputs) {
                expect(spent_outpoints.emplace(input.prev_tx_hash, input.vout).second,
                       "POOL-10: concurrent spends never double-select the same UTXO");
            }
        }

        node->stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

class PoolReadinessTransport final : public network::PeerTransport {
public:
    mutable std::mutex mutex;
    bool open = true;
    std::string forced_remote_ip;
    bytes next_receive;
    std::function<void(const bytes&)> on_send_bytes;

    bool connect(std::chrono::milliseconds) override {
        std::lock_guard<std::mutex> lock(mutex);
        return open;
    }

    void close() noexcept override {
        std::lock_guard<std::mutex> lock(mutex);
        open = false;
    }

    bool is_open() const noexcept override {
        std::lock_guard<std::mutex> lock(mutex);
        return open;
    }

    std::string remote_ip() const override {
        std::lock_guard<std::mutex> lock(mutex);
        return forced_remote_ip;
    }

    std::ptrdiff_t send(const bytes& data) override {
        std::function<void(const bytes&)> callback;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (!open) {
                return -1;
            }
            callback = on_send_bytes;
        }
        if (callback) {
            callback(data);
        }
        return static_cast<std::ptrdiff_t>(data.size());
    }

    std::ptrdiff_t receive(bytes& data, size_t max_size) override {
        std::lock_guard<std::mutex> lock(mutex);
        if (!open) {
            return -1;
        }
        if (next_receive.empty()) {
            data.clear();
            return 0;
        }
        const size_t n = std::min(max_size, next_receive.size());
        data.assign(next_receive.begin(), next_receive.begin() + static_cast<std::ptrdiff_t>(n));
        next_receive.erase(next_receive.begin(), next_receive.begin() + static_cast<std::ptrdiff_t>(n));
        return static_cast<std::ptrdiff_t>(n);
    }

    void push_incoming(const bytes& wire_bytes) {
        std::lock_guard<std::mutex> lock(mutex);
        next_receive.insert(next_receive.end(), wire_bytes.begin(), wire_bytes.end());
    }
};

bytes make_protected_p2p_frame(
    network::SecureChannel& remote_channel,
    network::MessageType type,
    const bytes& payload
) {
    const bytes plaintext = network::create_message(type, payload);
    bytes wire;
    expect(remote_channel.protect(plaintext, wire), "secure frame protection succeeds");
    return wire;
}

void test_pool06_chain_coordinator_priority_and_backpressure() {
    consensus::SelectParams(consensus::Network::LOADNET);
    const auto dir = test::make_temp_dir("geocoin-pool06-coordinator");
    std::error_code ec;
    try {
        auto storage = std::make_shared<storage::BlockStorage>(dir.string());
        expect(storage->is_open(), "POOL-06 block storage opens");
        auto chain_state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        chain_state->set_block_storage(storage);
        auto blockchain = std::make_shared<core::Blockchain>(chain_state, storage);
        expect(blockchain->initialize(), "POOL-06 blockchain initializes");
        auto mempool = std::make_shared<network::Mempool>(chain_state);

        std::mutex order_mutex;
        std::condition_variable order_cv;
        std::vector<std::string> execution_order;
        bool barrier_entered = false;
        bool release_barrier = false;

        node::ChainCoordinator coordinator(
            blockchain,
            mempool,
            [&](services::ChainMutationEvent event) {
                if (event.kind == services::ChainMutationEventKind::ACTIVE_CHAIN_CHANGED) {
                    std::lock_guard<std::mutex> lock(order_mutex);
                    execution_order.push_back("block-commit");
                    order_cv.notify_all();
                }
                return true;
            }
        );
        expect(coordinator.start(), "POOL-06 ChainCoordinator starts");

        // Pre-mine a valid block on genesis before blocking the coordinator worker.
        const Address miner_addr = test::address_from_seed(171);
        core::Block block1 = rpc::build_block_template(blockchain.get(), chain_state.get(), mempool.get(), miner_addr);
        const auto* genesis_index = blockchain->get_tip();
        expect(genesis_index != nullptr, "POOL-06 genesis tip exists");
        expect(mine_block_on_parent(block1, *genesis_index), "POOL-06 mine block 1");

        // Pause the worker thread on a barrier task.
        node::ChainCoordinatorTestAccess::push_block_task(coordinator, [&]() {
            std::unique_lock<std::mutex> lock(order_mutex);
            barrier_entered = true;
            order_cv.notify_all();
            order_cv.wait(lock, [&]() { return release_barrier; });
        });
        {
            std::unique_lock<std::mutex> lock(order_mutex);
            expect(order_cv.wait_for(lock, std::chrono::seconds(2), [&]() { return barrier_entered; }),
                   "POOL-06 coordinator worker entered barrier");
        }

        // Fill tx_queue_ exactly to kMaxQueuedTxTasks (256).
        for (size_t i = 0; i < node::ChainCoordinator::kMaxQueuedTxTasks; ++i) {
            node::ChainCoordinatorTestAccess::push_tx_task(coordinator, [&, i]() {
                if (i < 3) {
                    std::lock_guard<std::mutex> lock(order_mutex);
                    execution_order.push_back("tx-" + std::to_string(i));
                    order_cv.notify_all();
                }
            });
        }
        expect(node::ChainCoordinatorTestAccess::tx_queue_size(coordinator) ==
                   node::ChainCoordinator::kMaxQueuedTxTasks,
               "POOL-06 tx_queue_ reached exact cap");

        // 257th admit_transaction must reject immediately with backpressure without growing tx_queue_.
        core::Transaction dummy_tx;
        dummy_tx.version = 2;
        dummy_tx.type = core::TransactionType::STANDARD;
        dummy_tx.timestamp = 123456;
        const auto reject_start = std::chrono::steady_clock::now();
        const auto overflow_res = coordinator.admit_transaction(dummy_tx);
        const auto reject_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - reject_start
        ).count();
        expect(overflow_res.outcome == services::SubmissionOutcome::REJECTED,
               "POOL-06: full tx_queue_ rejects admit_transaction immediately");
        expect(overflow_res.reject_reason == "coordinator-tx-queue-full",
               "POOL-06: full tx_queue_ reports coordinator-tx-queue-full reason");
        expect(reject_ms < 200, "POOL-06: tx backpressure returns immediately without blocking");
        expect(node::ChainCoordinatorTestAccess::tx_queue_size(coordinator) ==
                   node::ChainCoordinator::kMaxQueuedTxTasks,
               "POOL-06: rejected tx did not grow tx_queue_ beyond cap");

        // Enqueue a real process_block while all 256 tx tasks are waiting in tx_queue_.
        auto block_future = std::async(std::launch::async, [&]() {
            return coordinator.process_block(block1);
        });
        {
            const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (node::ChainCoordinatorTestAccess::block_queue_size(coordinator) == 0 &&
                   std::chrono::steady_clock::now() < wait_deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            expect(node::ChainCoordinatorTestAccess::block_queue_size(coordinator) == 1,
                   "POOL-06: process_block enqueued onto high-priority block_queue_");
        }

        // Release barrier: block_queue_ must drain BEFORE tx_queue_.
        {
            std::lock_guard<std::mutex> lock(order_mutex);
            release_barrier = true;
        }
        order_cv.notify_all();

        const auto block_res = block_future.get();
        expect(block_res.is_accepted() && block_res.active_tip_changed && !block_res.already_known,
               "POOL-06: block 1 accepted and activated");

        {
            std::unique_lock<std::mutex> lock(order_mutex);
            expect(order_cv.wait_for(lock, std::chrono::seconds(2), [&]() {
                return execution_order.size() >= 4;
            }), "POOL-06: queued tx tasks also drained after block");
            expect(execution_order.front() == "block-commit",
                   "POOL-06: process_block executed strictly ahead of queued tx_queue_ tasks");
            expect(execution_order[1] == "tx-0" && execution_order[2] == "tx-1" &&
                       execution_order[3] == "tx-2",
                   "POOL-06: queued tx tasks executed in FIFO order after block");
        }

        // POOL-13 pruned-history polish: clear HAVE_DATA on active block 1 (simulating pruned body)
        // and verify ChainCoordinator::process_block still reports already_known = true.
        core::BlockchainTestAccess::clear_have_data(*blockchain, block1.get_hash());
        const auto pos = blockchain->get_block_position(block1.get_hash());
        expect(!pos.has_data && pos.in_active_chain,
               "POOL-13 fixture: active block has pruned body (!has_data && in_active_chain)");
        const auto pruned_dup_res = coordinator.process_block(block1);
        expect(pruned_dup_res.already_known,
               "POOL-13: pruned active-chain block reports already_known = true");

        coordinator.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool06_peer_manager_tx_budget_and_non_tx_priority() {
    // 1. Frame budget + non-TX priority under >100 queued TX frames across 4 peers.
    {
        network::PeerManager pm;
        constexpr size_t kPeerCount = 4;
        constexpr size_t kTxPerPeer = 30;
        constexpr size_t kTotalTx = kPeerCount * kTxPerPeer;

        std::vector<std::string> events;
        std::set<uint32_t> seen_tx_ids;
        size_t tx_dispatched = 0;
        size_t block_dispatched = 0;
        size_t inv_dispatched = 0;

        pm.set_message_callback([&](std::shared_ptr<network::Peer>, network::MessageType type, const bytes& payload) {
            if (type == network::MessageType::BLOCK) {
                ++block_dispatched;
                events.push_back("BLOCK");
            } else if (type == network::MessageType::INV) {
                ++inv_dispatched;
                events.push_back("INV");
            } else if (type == network::MessageType::TX) {
                ++tx_dispatched;
                events.push_back("TX");
                expect(payload.size() == 8 && payload[0] == 0x54 && payload[1] == 0x58,
                       "POOL-06: buffered TX payload preserved without corruption");
                const uint32_t id =
                    (static_cast<uint32_t>(payload[4]) << 24) |
                    (static_cast<uint32_t>(payload[5]) << 16) |
                    (static_cast<uint32_t>(payload[6]) << 8) |
                    static_cast<uint32_t>(payload[7]);
                expect(seen_tx_ids.insert(id).second, "POOL-06: each buffered TX delivered exactly once");
            }
        });

        std::vector<std::string> peer_addrs;
        uint32_t next_tx_id = 1;
        for (size_t p = 0; p < kPeerCount; ++p) {
            const std::string addr = "127.0.10." + std::to_string(p + 1) + ":3030";
            peer_addrs.push_back(addr);
            auto transport = std::make_unique<PoolReadinessTransport>();
            auto* raw_transport = transport.get();
            (void)network::PeerManagerTestAccess::insert_peer(pm, addr, std::move(transport), false);
            auto remote = network::PeerManagerTestAccess::mark_ready(pm, addr, static_cast<byte>(p + 1));

            for (size_t t = 0; t < kTxPerPeer; ++t) {
                const uint32_t id = next_tx_id++;
                bytes tx_payload = {
                    0x54, 0x58, 0x00, 0x00,
                    static_cast<byte>((id >> 24) & 0xffU),
                    static_cast<byte>((id >> 16) & 0xffU),
                    static_cast<byte>((id >> 8) & 0xffU),
                    static_cast<byte>(id & 0xffU)
                };
                raw_transport->push_incoming(
                    make_protected_p2p_frame(*remote, network::MessageType::TX, tx_payload)
                );
            }

            if (p == kPeerCount - 1) {
                // Append BLOCK and INV *after* all 30 TX frames on peer 4.
                raw_transport->push_incoming(
                    make_protected_p2p_frame(*remote, network::MessageType::BLOCK, bytes{0x01, 0x02, 0x03})
                );
                network::InvMessage inv;
                Hash256 h{};
                h[0] = 0xab;
                inv.items.push_back({network::InvMessage::InvType::BLOCK, h});
                raw_transport->push_incoming(
                    make_protected_p2p_frame(*remote, network::MessageType::INV, inv.serialize())
                );
            }
        }

        // Single PeerManager::update() tick.
        pm.update();
        expect(block_dispatched == 1 && inv_dispatched == 1,
               "POOL-06: BLOCK and INV dispatched immediately in tick 1 despite 120 TX frames");
        expect(events.size() >= 2 && events[0] == "BLOCK" && events[1] == "INV",
               "POOL-06: non-TX frames (BLOCK/INV) dispatched strictly BEFORE any TX frame");
        expect(tx_dispatched >= 1 &&
                   tx_dispatched <= network::detail::kMaxTxFramesPerManagerUpdate,
               "POOL-06: single update() tick caps synchronous TX dispatch at kMaxTxFramesPerManagerUpdate");

        size_t buffered_after_tick1 = 0;
        for (const auto& addr : peer_addrs) {
            buffered_after_tick1 += network::PeerManagerTestAccess::pending_tx_count(pm, addr);
        }
        expect(buffered_after_tick1 == kTotalTx - tx_dispatched,
               "POOL-06: remaining TX frames safely buffered in pending_tx_payloads");

        // Drain all remaining TX frames across subsequent update() ticks.
        for (int tick = 0; tick < 20 && tx_dispatched < kTotalTx; ++tick) {
            pm.update();
        }
        expect(tx_dispatched == kTotalTx && seen_tx_ids.size() == kTotalTx,
               "POOL-06: all 120 TX frames drained across subsequent ticks with zero loss or corruption");
        expect(pm.get_connected_peers().size() == kPeerCount,
               "POOL-06: peers remain healthy and connected after TX flood drain");
    }

    // 2. Time-budget cap (20 ms) stops slow TX callbacks before exhausting the 24-frame limit.
    {
        network::PeerManager pm;
        const std::string addr = "127.0.11.1:3030";
        auto transport = std::make_unique<PoolReadinessTransport>();
        auto* raw_transport = transport.get();
        (void)network::PeerManagerTestAccess::insert_peer(pm, addr, std::move(transport), false);
        auto remote = network::PeerManagerTestAccess::mark_ready(pm, addr, 0x22);

        constexpr size_t kSlowTxCount = 24;
        for (size_t i = 0; i < kSlowTxCount; ++i) {
            raw_transport->push_incoming(
                make_protected_p2p_frame(*remote, network::MessageType::TX, bytes{static_cast<byte>(i)})
            );
        }

        size_t dispatched = 0;
        pm.set_message_callback([&](std::shared_ptr<network::Peer>, network::MessageType type, const bytes&) {
            if (type == network::MessageType::TX) {
                ++dispatched;
                std::this_thread::sleep_for(std::chrono::milliseconds(6));
            }
        });

        pm.update();
        expect(dispatched >= 1 && dispatched < kSlowTxCount,
               "POOL-06: 20 ms TX dispatch time budget stops slow TX callbacks early");
        expect(network::PeerManagerTestAccess::pending_tx_count(pm, addr) == kSlowTxCount - dispatched,
               "POOL-06: un-dispatched TX frames remain safely buffered after time budget expires");

        pm.set_message_callback([&](std::shared_ptr<network::Peer>, network::MessageType type, const bytes&) {
            if (type == network::MessageType::TX) {
                ++dispatched;
            }
        });
        for (int tick = 0; tick < 5 && dispatched < kSlowTxCount; ++tick) {
            pm.update();
        }
        expect(dispatched == kSlowTxCount,
               "POOL-06: remaining TX frames after time-budget stop drain cleanly");
    }

    // 3. Full pending_tx_payloads cap (128 frames) MUST NOT stall socket reads for BLOCK frames,
    //    sheds excess TX cleanly without corrupting AEAD or penalizing the peer, drains buffered TXs,
    //    and disconnect_peer_unlocked() frees pending_tx_payloads / pending_tx_bytes immediately.
    {
        network::PeerManager pm;
        const std::string addr = "127.0.12.1:3030";
        auto transport = std::make_unique<PoolReadinessTransport>();
        auto* raw_transport = transport.get();
        (void)network::PeerManagerTestAccess::insert_peer(pm, addr, std::move(transport), false);
        auto remote = network::PeerManagerTestAccess::mark_ready(pm, addr, 0x44);

        // Pre-fill pending_tx_payloads to exact per-peer cap (128 frames).
        constexpr size_t kCap = network::detail::kMaxPendingTxFramesPerPeer;
        for (uint32_t id = 1; id <= kCap; ++id) {
            bytes tx_payload = {
                0x54, 0x58, 0x00, 0x00,
                static_cast<byte>((id >> 24) & 0xffU),
                static_cast<byte>((id >> 16) & 0xffU),
                static_cast<byte>((id >> 8) & 0xffU),
                static_cast<byte>(id & 0xffU)
            };
            network::PeerManagerTestAccess::seed_pending_tx_payload(pm, addr, std::move(tx_payload));
        }
        expect(network::PeerManagerTestAccess::pending_tx_count(pm, addr) == kCap &&
                   network::PeerManagerTestAccess::pending_tx_bytes(pm, addr) == kCap * 8,
               "POOL-06: peer pending_tx_payloads seeded to exact 128-frame cap");

        // Push an excess TX (id=9999) followed immediately by a BLOCK over the real SecureChannel wire.
        const uint32_t excess_id = 9999;
        const bytes excess_tx_payload = {
            0x54, 0x58, 0x00, 0x00,
            static_cast<byte>((excess_id >> 24) & 0xffU),
            static_cast<byte>((excess_id >> 16) & 0xffU),
            static_cast<byte>((excess_id >> 8) & 0xffU),
            static_cast<byte>(excess_id & 0xffU)
        };
        const bytes block1_payload = {0xde, 0xad, 0xbe, 0xef};
        raw_transport->push_incoming(
            make_protected_p2p_frame(*remote, network::MessageType::TX, excess_tx_payload)
        );
        raw_transport->push_incoming(
            make_protected_p2p_frame(*remote, network::MessageType::BLOCK, block1_payload)
        );

        std::vector<bytes> seen_blocks;
        std::set<uint32_t> drained_tx_ids;
        pm.set_message_callback([&](std::shared_ptr<network::Peer>, network::MessageType type, const bytes& payload) {
            if (type == network::MessageType::BLOCK) {
                seen_blocks.push_back(payload);
            } else if (type == network::MessageType::TX) {
                expect(payload.size() == 8 && payload[0] == 0x54 && payload[1] == 0x58,
                       "POOL-06: drained TX payload preserved");
                const uint32_t id =
                    (static_cast<uint32_t>(payload[4]) << 24) |
                    (static_cast<uint32_t>(payload[5]) << 16) |
                    (static_cast<uint32_t>(payload[6]) << 8) |
                    static_cast<uint32_t>(payload[7]);
                expect(id != excess_id, "POOL-06: shed excess TX must never be delivered");
                expect(drained_tx_ids.insert(id).second, "POOL-06: each buffered TX delivered once");
            }
        });

        const int64_t drops_before = GEO_METRIC_COUNTER("peers.tx_queue_drop_total")->value();

        // Tick 1: BLOCK MUST be dispatched immediately without head-of-line stalling.
        pm.update();
        const int64_t drops_after = GEO_METRIC_COUNTER("peers.tx_queue_drop_total")->value();
        expect(seen_blocks.size() == 1 && seen_blocks[0] == block1_payload,
               "POOL-06: BLOCK dispatched immediately on tick 1 even when pending_tx_payloads is at full cap");
        expect(drops_after == drops_before + 1,
               "POOL-06: excess TX beyond cap increments peers.tx_queue_drop_total");
        expect(pm.get_connected_peers().size() == 1 &&
                   network::PeerManagerTestAccess::policy_score(pm, addr) == 0,
               "POOL-06: shedding excess TX neither disconnects nor penalizes peer");

        // Send a second BLOCK over the same SecureChannel to prove AEAD sequence state stayed intact.
        const bytes block2_payload = {0xca, 0xfe, 0xba, 0xbe};
        raw_transport->push_incoming(
            make_protected_p2p_frame(*remote, network::MessageType::BLOCK, block2_payload)
        );
        for (int tick = 0; tick < 16 && (drained_tx_ids.size() < kCap || seen_blocks.size() < 2); ++tick) {
            pm.update();
        }
        expect(seen_blocks.size() == 2 && seen_blocks[1] == block2_payload,
               "POOL-06: SecureChannel AEAD state remains intact after excess TX drop");
        expect(drained_tx_ids.size() == kCap,
               "POOL-06: all 128 buffered TX frames drain cleanly across subsequent ticks");
        expect(network::PeerManagerTestAccess::pending_tx_count(pm, addr) == 0 &&
                   network::PeerManagerTestAccess::pending_tx_bytes(pm, addr) == 0,
               "POOL-06: pending_tx_payloads and pending_tx_bytes return to zero after drain");

        // Disconnecting a peer clears pending_tx_payloads and pending_tx_bytes immediately.
        network::PeerManagerTestAccess::seed_pending_tx_payload(pm, addr, bytes(1024, 0x11));
        network::PeerManagerTestAccess::seed_pending_tx_payload(pm, addr, bytes(2048, 0x22));
        expect(network::PeerManagerTestAccess::pending_tx_count(pm, addr) == 2 &&
                   network::PeerManagerTestAccess::pending_tx_bytes(pm, addr) == 3072,
               "POOL-06: seeded pending TX payloads prior to disconnect");
        network::PeerManagerTestAccess::disconnect_peer_unlocked(pm, addr, "test-immediate-cleanup");
        expect(network::PeerManagerTestAccess::pending_tx_count(pm, addr) == 0 &&
                   network::PeerManagerTestAccess::pending_tx_bytes(pm, addr) == 0,
               "POOL-06: disconnect_peer_unlocked() clears pending_tx_payloads and pending_tx_bytes immediately");
    }
}

void test_pool03_instant_block_inv_relay_latency() {
    const auto dir = test::make_temp_dir("geocoin-pool03-instant-relay");
    std::error_code ec;
    try {
        node::NodeConfig config;
        config.data_dir = dir.string();
        config.network = "degree-load";
        config.enable_auto_connect = false;
        config.enable_p2p_listen = false;
        config.enable_mining = false;

        auto node = std::make_shared<node::Node>(config);
        expect(node->start(test::make_key(175)), "POOL-03 loadnet node starts");

        std::mutex relay_mutex;
        std::condition_variable relay_cv;
        std::vector<std::pair<Hash256, std::chrono::steady_clock::time_point>> observed_block_invs;

        auto pm = node->get_peer_manager();
        expect(pm != nullptr, "POOL-03 peer manager exists");
        const std::string peer_addr = "127.0.20.1:3030";
        auto transport = std::make_unique<PoolReadinessTransport>();
        auto* raw_transport = transport.get();
        (void)network::PeerManagerTestAccess::insert_peer(*pm, peer_addr, std::move(transport), false);
        auto remote_channel = network::PeerManagerTestAccess::mark_ready(*pm, peer_addr, 0x33);

        bytes wire_acc;
        raw_transport->on_send_bytes = [&](const bytes& chunk) {
            std::lock_guard<std::mutex> lock(relay_mutex);
            wire_acc.insert(wire_acc.end(), chunk.begin(), chunk.end());
            while (true) {
                size_t record_size = 0;
                const auto status = network::SecureChannel::inspect_record_size(
                    wire_acc.data(), wire_acc.size(), record_size
                );
                if (status != network::SecureRecordSizeStatus::READY) {
                    break;
                }
                bytes record(wire_acc.begin(), wire_acc.begin() + static_cast<std::ptrdiff_t>(record_size));
                wire_acc.erase(wire_acc.begin(), wire_acc.begin() + static_cast<std::ptrdiff_t>(record_size));
                bytes plaintext;
                if (!remote_channel->unprotect(record, plaintext)) {
                    continue;
                }
                network::MessageHeader header{};
                bytes payload;
                if (!network::parse_message(plaintext, header, payload)) {
                    continue;
                }
                if (header.type == network::MessageType::INV) {
                    const auto inv = network::InvMessage::deserialize(payload);
                    const auto now_tp = std::chrono::steady_clock::now();
                    for (const auto& item : inv.items) {
                        if (item.type == network::InvMessage::InvType::BLOCK) {
                            observed_block_invs.emplace_back(item.hash, now_tp);
                            relay_cv.notify_all();
                        }
                    }
                }
            }
        };

        rpc::RPCServer server;
        const auto components = node->component_handle();
        expect(server.set_context(rpc::RPCServerContext{
            .blockchain = components.blockchain,
            .chain_state = components.chain_state,
            .mempool = components.mempool,
            .peer_manager = components.peer_manager,
            .chain_mutations = components.services.mutations,
            .node_services = components.services,
        }), "POOL-03 RPC context installs");

        const Address miner_addr = test::address_from_seed(176);

        // Let update_loop enter its idle wait, then submit TWO blocks spaced 60 ms apart
        // (well inside the 500 ms TX relay cadence) and verify BOTH trigger INV(BLOCK) in < 150 ms.
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        for (int b = 0; b < 2; ++b) {
            const auto* tip = components.blockchain->get_tip();
            expect(tip != nullptr, "POOL-03 tip exists");
            core::Block blk = rpc::build_block_template(
                components.blockchain.get(),
                components.chain_state.get(),
                components.mempool.get(),
                miner_addr,
                std::nullopt,
                components.services.info.get()
            );
            expect(mine_block_on_parent(blk, *tip), "POOL-03 mine block");
            const Hash256 expected_hash = blk.get_hash();

            const json res = expect_rpc_result(
                rpc::RPCServerTestAccess::call(
                    server,
                    "submitblock",
                    json::array({rpc::bytes_to_hex_string(blk.serialize())}),
                    rpc::RPCAuthRole::MINER
                ),
                "POOL-03 submitblock"
            );
            const auto t_committed = std::chrono::steady_clock::now();
            expect(res.is_null(), "POOL-03 submitblock returns null");

            std::chrono::steady_clock::time_point relayed_at{};
            {
                std::unique_lock<std::mutex> lock(relay_mutex);
                const bool seen = relay_cv.wait_for(lock, std::chrono::milliseconds(400), [&]() {
                    for (const auto& [hash, tp] : observed_block_invs) {
                        if (hash == expected_hash) {
                            relayed_at = tp;
                            return true;
                        }
                    }
                    return false;
                });
                expect(seen, "POOL-03: INV(BLOCK) relayed to READY peer after submitblock");
            }
            const auto post_commit_ms = (relayed_at > t_committed)
                ? std::chrono::duration_cast<std::chrono::milliseconds>(
                      relayed_at - t_committed
                  ).count()
                : std::chrono::milliseconds::rep{0};
            expect(post_commit_ms < 150,
                   "POOL-03: INV(BLOCK) relays immediately (< 150 ms post-commit) without waiting 500 ms TX timer");

            if (b == 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(60));
            }
        }

        // Detach callback before stopping node so remote_channel outlives transport sends.
        {
            std::lock_guard<std::mutex> lock(raw_transport->mutex);
            raw_transport->on_send_bytes = {};
        }
        node->stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool07_gbt_cache_longpoll_http_priority_and_blocknotify() {
    const auto dir = test::make_temp_dir("geocoin-pool07-gbt-http-notify");
    std::error_code ec;
    try {
        // --- A. GBT short-lived cache & B. longpollid ---
        {
            node::NodeConfig config;
            config.data_dir = (dir / "node-gbt").string();
            config.network = "degree-load";
            config.enable_auto_connect = false;
            config.enable_p2p_listen = false;
            config.enable_mining = false;

            auto node = std::make_shared<node::Node>(config);
            expect(node->start(test::make_key(181)), "POOL-07 loadnet node starts");

            rpc::RPCServer server;
            const auto components = node->component_handle();
            expect(server.set_context(rpc::RPCServerContext{
                .blockchain = components.blockchain,
                .chain_state = components.chain_state,
                .mempool = components.mempool,
                .peer_manager = components.peer_manager,
                .chain_mutations = components.services.mutations,
                .node_services = components.services,
            }), "POOL-07 RPC context installs");

            const Address miner_a = test::address_from_seed(182);
            const Address miner_b = test::address_from_seed(183);

            // Unknown fields like {"mode":"proposal"} must still be rejected.
            expect_rpc_error(
                rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"mode", "proposal"}}}),
                    rpc::RPCAuthRole::MINER
                ),
                rpc::RPC_INVALID_PARAMETER,
                "POOL-07: getblocktemplate still rejects unknown field mode=proposal"
            );
            expect_rpc_error(
                rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"longpollid", 12345}}}),
                    rpc::RPCAuthRole::MINER
                ),
                rpc::RPC_INVALID_PARAMETER,
                "POOL-07: getblocktemplate rejects non-string longpollid"
            );

            // Rapid consecutive GBT calls in the same second must hit the cache.
            const json req_a = json::array({json{{"address", miner_a.str()}}});
            json tpl1;
            json tpl2;
            for (int attempt = 0; attempt < 3; ++attempt) {
                tpl1 = expect_rpc_result(
                    rpc::RPCServerTestAccess::call(server, "getblocktemplate", req_a, rpc::RPCAuthRole::MINER),
                    "POOL-07 GBT call 1"
                );
                tpl2 = expect_rpc_result(
                    rpc::RPCServerTestAccess::call(server, "getblocktemplate", req_a, rpc::RPCAuthRole::MINER),
                    "POOL-07 GBT call 2"
                );
                if (rpc::RPCServerTestAccess::gbt_cache_hits(server) >= 1) {
                    break;
                }
            }
            expect(rpc::RPCServerTestAccess::gbt_cache_hits(server) >= 1,
                   "POOL-07: repeated getblocktemplate within same second hits GBT cache");
            expect(tpl1 == tpl2, "POOL-07: cached getblocktemplate returns identical payload");
            const std::string expected_lp =
                rpc::hash256_to_hex_string(components.blockchain->get_tip()->get_block_hash()) +
                ":" + std::to_string(components.mempool->mutation_sequence());
            expect(tpl1.contains("longpollid") && tpl1["longpollid"].get<std::string>() == expected_lp,
                   "POOL-07: getblocktemplate exposes <tip_hash>:<mempool_seq> longpollid");

            // Distinct mining address misses cache.
            const uint64_t misses_before_addr = rpc::RPCServerTestAccess::gbt_cache_misses(server);
            const json tpl_b = expect_rpc_result(
                rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_b.str()}}}),
                    rpc::RPCAuthRole::MINER
                ),
                "POOL-07 GBT different address"
            );
            expect(rpc::RPCServerTestAccess::gbt_cache_misses(server) == misses_before_addr + 1,
                   "POOL-07: distinct mining address misses GBT cache");
            expect(tpl_b["blockhash"] != tpl1["blockhash"],
                   "POOL-07: distinct mining address builds distinct template");

            // Explicit timestamp bypasses cache.
            const uint64_t hits_before_ts = rpc::RPCServerTestAccess::gbt_cache_hits(server);
            const uint64_t misses_before_ts = rpc::RPCServerTestAccess::gbt_cache_misses(server);
            const Timestamp custom_ts = now_unix() + 10;
            const json tpl_ts = expect_rpc_result(
                rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"timestamp", custom_ts}}}),
                    rpc::RPCAuthRole::MINER
                ),
                "POOL-07 GBT explicit timestamp"
            );
            expect(rpc::RPCServerTestAccess::gbt_cache_hits(server) == hits_before_ts &&
                       rpc::RPCServerTestAccess::gbt_cache_misses(server) == misses_before_ts + 1,
                   "POOL-07: explicit timestamp bypasses GBT cache");
            expect(tpl_ts["curtime"].get<Timestamp>() == custom_ts,
                   "POOL-07: explicit timestamp honored");

            // Mempool mutation bumps mutation_sequence and invalidates GBT cache.
            const uint64_t seq_before = components.mempool->mutation_sequence();
            components.mempool->set_delegation_safety_margin_sec(90);
            expect(components.mempool->mutation_sequence() > seq_before,
                   "POOL-07: Mempool mutation increments mutation_sequence()");
            const uint64_t hits_before_mp = rpc::RPCServerTestAccess::gbt_cache_hits(server);
            const json tpl_after_mp = expect_rpc_result(
                rpc::RPCServerTestAccess::call(server, "getblocktemplate", req_a, rpc::RPCAuthRole::MINER),
                "POOL-07 GBT after mempool mutation"
            );
            expect(rpc::RPCServerTestAccess::gbt_cache_hits(server) == hits_before_mp,
                   "POOL-07: mempool mutation invalidates GBT cache");
            expect(tpl_after_mp["longpollid"] != tpl1["longpollid"],
                   "POOL-07: mempool mutation updates longpollid");

            // longpollid blocks while unchanged, then wakes immediately on mempool mutation.
            rpc::RPCServerTestAccess::set_longpoll_timeout_ms(server, 5000);
            const std::string lp_before = tpl_after_mp["longpollid"].get<std::string>();
            auto lp_future = std::async(std::launch::async, [&]() {
                return rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"longpollid", lp_before}}}),
                    rpc::RPCAuthRole::MINER
                );
            });
            {
                const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (rpc::RPCServerTestAccess::active_longpoll_waiters(server) < 1 &&
                       std::chrono::steady_clock::now() < wait_deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                expect(rpc::RPCServerTestAccess::active_longpoll_waiters(server) == 1,
                       "POOL-07: matching longpollid enters waiter state");
            }
            const auto t_mut = std::chrono::steady_clock::now();
            components.mempool->set_delegation_safety_margin_sec(45);
            const json lp_result = expect_rpc_result(lp_future.get(), "POOL-07 longpoll mempool wake");
            const auto wake_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_mut
            ).count();
            expect(wake_ms < 500, "POOL-07: longpollid wakes immediately on mempool mutation");
            expect(lp_result["longpollid"].get<std::string>() != lp_before,
                   "POOL-07: longpollid response carries updated longpollid");

            // Tip change via submitblock also wakes longpollid immediately and invalidates cache.
            const std::string lp_tip = lp_result["longpollid"].get<std::string>();
            bytes raw_blk;
            expect(rpc::hex_to_bytes_checked(lp_result["blockhex"].get<std::string>(), raw_blk),
                   "POOL-07 decode blockhex");
            core::Block block1 = core::Block::deserialize(raw_blk);
            expect(mine_block_on_parent(block1, *components.blockchain->get_tip()), "POOL-07 mine block 1");
            auto lp_tip_future = std::async(std::launch::async, [&]() {
                return rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"longpollid", lp_tip}}}),
                    rpc::RPCAuthRole::MINER
                );
            });
            {
                const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (rpc::RPCServerTestAccess::active_longpoll_waiters(server) < 1 &&
                       std::chrono::steady_clock::now() < wait_deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                expect(rpc::RPCServerTestAccess::active_longpoll_waiters(server) == 1,
                       "POOL-07: tip longpoll enters waiter state");
            }
            const auto t_tip = std::chrono::steady_clock::now();
            const json sub_res = expect_rpc_result(
                rpc::RPCServerTestAccess::call(
                    server,
                    "submitblock",
                    json::array({rpc::bytes_to_hex_string(block1.serialize())}),
                    rpc::RPCAuthRole::MINER
                ),
                "POOL-07 submitblock wakes longpoll"
            );
            expect(sub_res.is_null(), "POOL-07 submitblock accepted");
            const json lp_tip_result = expect_rpc_result(lp_tip_future.get(), "POOL-07 longpoll tip wake");
            const auto tip_wake_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_tip
            ).count();
            expect(tip_wake_ms < 500, "POOL-07: longpollid wakes immediately on tip change");
            expect(lp_tip_result["previousblockhash"].get<std::string>() ==
                       rpc::hash256_to_hex_string(block1.get_hash()),
                   "POOL-07: woken longpollid template builds on new tip");

            // Concurrent longpoll waiters are bounded (max 2) and unblock immediately on RPCServer::stop().
            const std::string lp_cap = lp_tip_result["longpollid"].get<std::string>();
            auto w1 = std::async(std::launch::async, [&]() {
                return rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"longpollid", lp_cap}}}),
                    rpc::RPCAuthRole::MINER
                );
            });
            auto w2 = std::async(std::launch::async, [&]() {
                return rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"longpollid", lp_cap}}}),
                    rpc::RPCAuthRole::MINER
                );
            });
            {
                const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (rpc::RPCServerTestAccess::active_longpoll_waiters(server) < 2 &&
                       std::chrono::steady_clock::now() < wait_deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                expect(rpc::RPCServerTestAccess::active_longpoll_waiters(server) == 2,
                       "POOL-07: two concurrent longpoll waiters active");
            }
            const auto t_third = std::chrono::steady_clock::now();
            (void)expect_rpc_result(
                rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_a.str()}, {"longpollid", lp_cap}}}),
                    rpc::RPCAuthRole::MINER
                ),
                "POOL-07 3rd concurrent longpoll returns immediately"
            );
            const auto third_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_third
            ).count();
            expect(third_ms < 200, "POOL-07: 3rd concurrent longpoll bypasses wait due to max-2 cap");

            const auto t_stop = std::chrono::steady_clock::now();
            server.stop();
            const json w1_res = w1.get();
            const json w2_res = w2.get();
            const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t_stop
            ).count();
            expect(stop_ms < 500, "POOL-07: RPCServer::stop() unblocks active longpoll waiters immediately");
            expect_rpc_error(
                w1_res,
                rpc::RPC_IN_WARMUP,
                "POOL-07: RPCServer::stop() during longpollid wait returns RPC_IN_WARMUP (waiter 1)"
            );
            expect_rpc_error(
                w2_res,
                rpc::RPC_IN_WARMUP,
                "POOL-07: RPCServer::stop() during longpollid wait returns RPC_IN_WARMUP (waiter 2)"
            );

            node->stop();
        }

        // --- B2. POOL-01 readiness guards re-checked after longpollid wait ---
        {
            consensus::SelectParams(consensus::Network::MAIN);
            const auto lp_guard_dir = dir / "longpoll-peer-drop";
            std::filesystem::create_directories(lp_guard_dir);
            auto storage = std::make_shared<storage::BlockStorage>(lp_guard_dir.string());
            expect(storage->is_open(), "POOL-07 longpoll guard storage opens");
            auto chain_state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
            chain_state->set_block_storage(storage);
            auto blockchain = std::make_shared<core::Blockchain>(chain_state, storage);
            expect(blockchain->initialize(), "POOL-07 longpoll guard blockchain initializes");
            const Timestamp now = now_unix();
            const Hash256 fresh_tip = core::BlockchainTestAccess::set_synthetic_tip(
                *blockchain, 6, now - 60
            );
            chain_state->set_height(6);
            chain_state->set_tip_hash(fresh_tip);
            auto mempool = std::make_shared<network::Mempool>(chain_state);

            auto mock_info = std::make_shared<MockNodeInfo>();
            mock_info->status.running = true;
            mock_info->status.initial_sync_complete = true;
            mock_info->status.mining_blocked_by_sync = false;
            mock_info->status.authenticated_peers = 1;
            mock_info->status.current_height = 6;
            mock_info->status.target_height = 6;
            mock_info->config.network = "degree";
            mock_info->config.enable_auto_connect = true;
            mock_info->config.allow_offline_mining = false;
            mock_info->ibd = false;

            rpc::RPCServer server;
            node::NodeServiceHandle services;
            services.info = mock_info;
            expect(server.set_context(rpc::RPCServerContext{
                .blockchain = blockchain,
                .chain_state = chain_state,
                .mempool = mempool,
                .node_services = services,
            }), "POOL-07 longpoll guard RPC context installs");
            rpc::RPCServerTestAccess::set_longpoll_timeout_ms(server, 5000);

            const Address miner_addr = test::address_from_seed(184);
            const json initial_tpl = expect_rpc_result(
                rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_addr.str()}}}),
                    rpc::RPCAuthRole::MINER
                ),
                "POOL-07 longpoll guard initial GBT"
            );
            const std::string lp_id = initial_tpl["longpollid"].get<std::string>();

            auto lp_peer_drop = std::async(std::launch::async, [&]() {
                return rpc::RPCServerTestAccess::call(
                    server,
                    "getblocktemplate",
                    json::array({json{{"address", miner_addr.str()}, {"longpollid", lp_id}}}),
                    rpc::RPCAuthRole::MINER
                );
            });
            {
                const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (rpc::RPCServerTestAccess::active_longpoll_waiters(server) < 1 &&
                       std::chrono::steady_clock::now() < wait_deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                expect(rpc::RPCServerTestAccess::active_longpoll_waiters(server) == 1,
                       "POOL-07: longpoll waiter entered before peer drop");
            }
            // Drop peers to 0 mid-wait and wake via mempool mutation -> must return RPC_CLIENT_NOT_CONNECTED (-9).
            mock_info->set_authenticated_peers(0);
            mempool->set_delegation_safety_margin_sec(30);
            expect_rpc_error(
                lp_peer_drop.get(),
                rpc::RPC_CLIENT_NOT_CONNECTED,
                "POOL-07: dropping peers to 0 during longpollid wait returns RPC_CLIENT_NOT_CONNECTED (-9)"
            );
            storage->close();
        }

        // --- C. HTTPServer high_priority_jobs_ & zero HTTPBodyBudget leak ---
        {
            // Verify O(1) priority classifier on small & large bodies.
            rpc::HTTPRequest req_submit;
            req_submit.method = "POST";
            req_submit.uri = "/";
            req_submit.body = R"({"jsonrpc":"2.0","id":1,"method":"submitblock","params":["00"]})";
            expect(rpc::RPCServerTestAccess::is_priority_http_request(req_submit),
                   "POOL-07: small submitblock classified as high-priority");

            rpc::HTTPRequest req_wrong_uri = req_submit;
            req_wrong_uri.uri = "/other";
            expect(!rpc::RPCServerTestAccess::is_priority_http_request(req_wrong_uri),
                   "POOL-07: non-root URI is not classified as high-priority");

            rpc::HTTPRequest req_large_tail;
            req_large_tail.method = "POST";
            req_large_tail.uri = "/";
            req_large_tail.body = std::string(R"({"params":[")") + std::string(16384, 'a') +
                                  R"("],"method":"submitblock","id":2})";
            expect(rpc::RPCServerTestAccess::is_priority_http_request(req_large_tail),
                   "POOL-07: large submitblock with method at tail classified as high-priority");

            rpc::HTTPRequest req_gbt;
            req_gbt.method = "POST";
            req_gbt.uri = "/";
            req_gbt.body = R"({"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[]})";
            expect(!rpc::RPCServerTestAccess::is_priority_http_request(req_gbt),
                   "POOL-07: getblocktemplate classified as normal priority");

            const uint16_t port = test::find_free_port();
            rpc::HTTPServer http_server("127.0.0.1", port);
            http_server.set_worker_count(1);
            http_server.set_priority_predicate([](const rpc::HTTPRequest& req) {
                return rpc::RPCServerTestAccess::is_priority_http_request(req);
            });

            std::mutex exec_mutex;
            std::condition_variable exec_cv;
            bool blocker_entered = false;
            bool release_blocker = false;
            std::vector<std::string> exec_order;

            http_server.set_handler([&](const rpc::HTTPRequest& req) {
                const json parsed = json::parse(req.body);
                const std::string method = parsed["method"].get<std::string>();
                const int id = parsed["id"].get<int>();
                if (method == "blocker") {
                    std::unique_lock<std::mutex> lock(exec_mutex);
                    blocker_entered = true;
                    exec_cv.notify_all();
                    exec_cv.wait(lock, [&]() { return release_blocker; });
                } else {
                    std::lock_guard<std::mutex> lock(exec_mutex);
                    exec_order.push_back(method + ":" + std::to_string(id));
                    exec_cv.notify_all();
                }
                rpc::HTTPResponse resp;
                resp.status_code = 200;
                resp.status_text = "OK";
                resp.headers["Content-Type"] = "application/json";
                resp.body = json{{"result", method}}.dump();
                return resp;
            });
            expect(http_server.start(), "POOL-07 HTTPServer starts with 1 worker");

            const std::string blocker_body = R"({"jsonrpc":"2.0","id":0,"method":"blocker","params":[]})";
            const std::string gbt1_body = R"({"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[]})";
            const std::string gbt2_body = R"({"jsonrpc":"2.0","id":2,"method":"getblocktemplate","params":[]})";
            const std::string submit_body = R"({"jsonrpc":"2.0","id":99,"method":"submitblock","params":["00"]})";

            auto f_blocker = std::async(std::launch::async, [&]() {
                return test::send_raw_http(port, test::make_post_request(blocker_body));
            });
            {
                std::unique_lock<std::mutex> lock(exec_mutex);
                expect(exec_cv.wait_for(lock, std::chrono::seconds(2), [&]() { return blocker_entered; }),
                       "POOL-07: blocker request occupied sole HTTP worker");
            }

            // Enqueue 2 normal getblocktemplate jobs BEFORE 1 high-priority submitblock job.
            auto f_gbt1 = std::async(std::launch::async, [&]() {
                return test::send_raw_http(port, test::make_post_request(gbt1_body));
            });
            auto f_gbt2 = std::async(std::launch::async, [&]() {
                return test::send_raw_http(port, test::make_post_request(gbt2_body));
            });
            const size_t two_gbt_bytes = gbt1_body.size() + gbt2_body.size();
            {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (http_server.reserved_body_bytes() < blocker_body.size() + two_gbt_bytes &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
            }
            auto f_submit = std::async(std::launch::async, [&]() {
                return test::send_raw_http(port, test::make_post_request(submit_body));
            });
            const size_t all_bytes = blocker_body.size() + two_gbt_bytes + submit_body.size();
            {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (http_server.reserved_body_bytes() < all_bytes &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                expect(http_server.reserved_body_bytes() >= all_bytes,
                       "POOL-07: all queued normal + high-priority bodies reserved in HTTPBodyBudget");
            }

            // Release worker -> submitblock must jump ahead of both queued getblocktemplate jobs.
            {
                std::lock_guard<std::mutex> lock(exec_mutex);
                release_blocker = true;
            }
            exec_cv.notify_all();

            expect(f_blocker.get().status == 200, "POOL-07 blocker returned 200");
            expect(f_submit.get().status == 200, "POOL-07 submitblock returned 200");
            expect(f_gbt1.get().status == 200, "POOL-07 gbt1 returned 200");
            expect(f_gbt2.get().status == 200, "POOL-07 gbt2 returned 200");

            {
                std::lock_guard<std::mutex> lock(exec_mutex);
                expect(exec_order.size() == 3 && exec_order[0] == "submitblock:99",
                       "POOL-07: HTTPServer popped submitblock from high_priority_jobs_ ahead of queued GBT jobs");
            }
            {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (http_server.reserved_body_bytes() != 0 &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                expect(http_server.reserved_body_bytes() == 0,
                       "POOL-07: HTTPBodyBudget returned to zero after normal + priority dispatch");
            }

            // Verify cleanup_locked() releases HTTPBodyBudget for abandoned jobs in BOTH queues on stop().
            {
                std::lock_guard<std::mutex> lock(exec_mutex);
                blocker_entered = false;
                release_blocker = false;
            }
            auto f_stop_blocker = std::async(std::launch::async, [&]() {
                try {
                    (void)test::send_raw_http(port, test::make_post_request(blocker_body));
                } catch (...) {
                }
            });
            {
                std::unique_lock<std::mutex> lock(exec_mutex);
                expect(exec_cv.wait_for(lock, std::chrono::seconds(2), [&]() { return blocker_entered; }),
                       "POOL-07: shutdown blocker occupied worker");
            }
            auto f_abandoned_gbt = std::async(std::launch::async, [&]() {
                try {
                    (void)test::send_raw_http(port, test::make_post_request(gbt1_body));
                } catch (...) {
                }
            });
            auto f_abandoned_submit = std::async(std::launch::async, [&]() {
                try {
                    (void)test::send_raw_http(port, test::make_post_request(submit_body));
                } catch (...) {
                }
            });
            {
                const size_t expected_stop_bytes = blocker_body.size() + gbt1_body.size() + submit_body.size();
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (http_server.reserved_body_bytes() < expected_stop_bytes &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
            }
            std::thread releaser([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                std::lock_guard<std::mutex> lock(exec_mutex);
                release_blocker = true;
                exec_cv.notify_all();
            });
            http_server.stop();
            releaser.join();
            f_stop_blocker.wait();
            f_abandoned_gbt.wait();
            f_abandoned_submit.wait();
            expect(http_server.reserved_body_bytes() == 0,
                   "POOL-07: HTTPServer::stop() leaks zero HTTPBodyBudget bytes across both queues");
        }

        // --- C2. RPCServer high_priority_jobs_ role gating (READONLY cannot spoof submitblock priority) ---
        {
            const uint16_t port = test::find_free_port();
            rpc::RPCServer rpc_server;

            std::mutex gate_mutex;
            std::condition_variable gate_cv;
            size_t blockers_entered = 0;
            size_t blockers_allowed_to_exit = 0;
            bool release_all_blockers = false;
            bool gate1_entered = false;
            bool release_gate1 = false;
            bool gate2_entered = false;
            bool release_gate2 = false;

            rpc_server.register_method({
                .name = "testblocker",
                .method = [&](const json&) -> json {
                    std::unique_lock<std::mutex> lock(gate_mutex);
                    ++blockers_entered;
                    gate_cv.notify_all();
                    gate_cv.wait(lock, [&]() {
                        return release_all_blockers || blockers_allowed_to_exit > 0;
                    });
                    if (!release_all_blockers && blockers_allowed_to_exit > 0) {
                        --blockers_allowed_to_exit;
                    }
                    return "ok";
                },
                .category = "test",
                .help = "testblocker",
                .requires_wallet = false,
                .safe_mode = true,
                .required_role = rpc::RPCAuthRole::ADMIN,
            });
            rpc_server.register_method({
                .name = "testgate",
                .method = [&](const json& params) -> json {
                    const int which = params.at(0).get<int>();
                    std::unique_lock<std::mutex> lock(gate_mutex);
                    if (which == 1) {
                        gate1_entered = true;
                        gate_cv.notify_all();
                        gate_cv.wait(lock, [&]() { return release_gate1 || release_all_blockers; });
                    } else {
                        gate2_entered = true;
                        gate_cv.notify_all();
                        gate_cv.wait(lock, [&]() { return release_gate2 || release_all_blockers; });
                    }
                    return which;
                },
                .category = "test",
                .help = "testgate",
                .requires_wallet = false,
                .safe_mode = true,
                .required_role = rpc::RPCAuthRole::ADMIN,
                .param_names = {"which"},
            });

            expect(rpc_server.start(
                "127.0.0.1",
                port,
                "admin",
                "admin-pass",
                "miner",
                "miner-pass",
                "reader",
                "reader-pass"
            ), "POOL-07 role-gated RPCServer starts");

            struct RpcStopGuard {
                rpc::RPCServer& server;
                std::mutex& mutex;
                std::condition_variable& cv;
                bool& release_all;
                ~RpcStopGuard() {
                    {
                        std::lock_guard<std::mutex> lock(mutex);
                        release_all = true;
                    }
                    cv.notify_all();
                    server.stop();
                }
            } stop_guard{rpc_server, gate_mutex, gate_cv, release_all_blockers};

            // Verify preflight_http_request stamps preflight_auth_role accurately per role.
            auto make_preflight_req = [](const std::string& user, const std::string& pass) {
                rpc::HTTPRequest req;
                req.method = "POST";
                req.uri = "/";
                req.headers["host"] = "127.0.0.1";
                req.headers["content-type"] = "application/json";
                req.headers["content-length"] = "64";
                req.remote_addr = "127.0.0.1:50000";
                req.auth_user = user;
                req.auth_password = pass;
                return req;
            };
            {
                auto ro_req = make_preflight_req("reader", "reader-pass");
                expect(!rpc::RPCServerTestAccess::preflight_http_request(rpc_server, ro_req).has_value(),
                       "POOL-07: READONLY preflight succeeds");
                expect(ro_req.preflight_auth_role == rpc::RPCAuthRole::READONLY,
                       "POOL-07: READONLY preflight stamps RPCAuthRole::READONLY");

                auto miner_req = make_preflight_req("miner", "miner-pass");
                expect(!rpc::RPCServerTestAccess::preflight_http_request(rpc_server, miner_req).has_value(),
                       "POOL-07: MINER preflight succeeds");
                expect(miner_req.preflight_auth_role == rpc::RPCAuthRole::MINER,
                       "POOL-07: MINER preflight stamps RPCAuthRole::MINER");

                auto admin_req = make_preflight_req("admin", "admin-pass");
                expect(!rpc::RPCServerTestAccess::preflight_http_request(rpc_server, admin_req).has_value(),
                       "POOL-07: ADMIN preflight succeeds");
                expect(admin_req.preflight_auth_role == rpc::RPCAuthRole::ADMIN,
                       "POOL-07: ADMIN preflight stamps RPCAuthRole::ADMIN");

                auto bad_req = make_preflight_req("reader", "wrong-pass");
                expect(rpc::RPCServerTestAccess::preflight_http_request(rpc_server, bad_req).has_value(),
                       "POOL-07: invalid credentials rejected by preflight");
                expect(bad_req.preflight_auth_role == rpc::RPCAuthRole::NONE,
                       "POOL-07: failed preflight leaves preflight_auth_role as NONE");
            }

            // Occupy all 8 HTTP workers of the real RPCServer.
            constexpr size_t kWorkers = 8;
            const std::string blocker_body = test::json_rpc_body("testblocker");
            std::vector<std::future<test::RpcHttpResponse>> blocker_futures;
            blocker_futures.reserve(kWorkers + 1);
            for (size_t i = 0; i < kWorkers; ++i) {
                blocker_futures.push_back(std::async(std::launch::async, [&]() {
                    return test::send_raw_rpc(port, "admin", "admin-pass", blocker_body);
                }));
            }
            {
                std::unique_lock<std::mutex> lock(gate_mutex);
                expect(gate_cv.wait_for(lock, std::chrono::seconds(3), [&]() {
                    return blockers_entered == kWorkers;
                }), "POOL-07: all 8 RPCServer HTTP workers occupied");
            }

            auto wait_reserved_at_least = [&](size_t target_bytes) {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (rpc::RPCServerTestAccess::reserved_body_bytes(rpc_server) < target_bytes &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                expect(rpc::RPCServerTestAccess::reserved_body_bytes(rpc_server) >= target_bytes,
                       "POOL-07: queued RPC request reserved HTTPBodyBudget");
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
            };

            // 1. READONLY spoof with "method":"submitblock" must NOT jump ahead of normal testgate(1).
            const std::string gate1_body = test::json_rpc_body("testgate", json::array({1}));
            const std::string spoof_submit_body =
                R"({"jsonrpc":"2.0","id":2,"method":"submitblock","params":["00"]})";

            auto f_gate1 = std::async(std::launch::async, [&]() {
                return test::send_raw_rpc(port, "admin", "admin-pass", gate1_body);
            });
            wait_reserved_at_least(kWorkers * blocker_body.size() + gate1_body.size());

            auto f_ro_spoof = std::async(std::launch::async, [&]() {
                return test::send_raw_rpc(port, "reader", "reader-pass", spoof_submit_body);
            });
            wait_reserved_at_least(
                kWorkers * blocker_body.size() + gate1_body.size() + spoof_submit_body.size()
            );

            // Free exactly 1 worker: since READONLY submitblock is NOT in high_priority_jobs_,
            // the freed worker must pick normal testgate(1) FIRST and block on release_gate1.
            {
                std::lock_guard<std::mutex> lock(gate_mutex);
                ++blockers_allowed_to_exit;
            }
            gate_cv.notify_one();
            {
                std::unique_lock<std::mutex> lock(gate_mutex);
                expect(gate_cv.wait_for(lock, std::chrono::seconds(2), [&]() {
                    return gate1_entered;
                }), "POOL-07: normal testgate(1) ran ahead of READONLY submitblock spoof");
            }
            expect(f_ro_spoof.wait_for(std::chrono::milliseconds(60)) == std::future_status::timeout,
                   "POOL-07: READONLY request with method=submitblock was NOT routed to high_priority_jobs_");

            {
                std::lock_guard<std::mutex> lock(gate_mutex);
                release_gate1 = true;
            }
            gate_cv.notify_all();
            expect(f_gate1.get().status == 200, "POOL-07: testgate(1) returned 200");
            const auto ro_resp = f_ro_spoof.get();
            expect(ro_resp.status == 200, "POOL-07: READONLY submitblock returned JSON-RPC response");
            expect_rpc_error(
                ro_resp.body,
                rpc::RPC_FORBIDDEN_BY_SAFE_MODE,
                "POOL-07: READONLY submitblock denied by role authorization"
            );

            // 2. MINER submitblock MUST jump ahead of normal testgate(2) via high_priority_jobs_.
            blocker_futures.push_back(std::async(std::launch::async, [&]() {
                return test::send_raw_rpc(port, "admin", "admin-pass", blocker_body);
            }));
            {
                std::unique_lock<std::mutex> lock(gate_mutex);
                expect(gate_cv.wait_for(lock, std::chrono::seconds(2), [&]() {
                    return blockers_entered == kWorkers + 1;
                }), "POOL-07: 8th worker re-occupied for MINER priority test");
            }

            const std::string gate2_body = test::json_rpc_body("testgate", json::array({2}));
            const std::string miner_submit_body =
                R"({"jsonrpc":"2.0","id":3,"method":"submitblock","params":["00"]})";

            auto f_gate2 = std::async(std::launch::async, [&]() {
                return test::send_raw_rpc(port, "admin", "admin-pass", gate2_body);
            });
            wait_reserved_at_least(kWorkers * blocker_body.size() + gate2_body.size());

            auto f_miner_submit = std::async(std::launch::async, [&]() {
                return test::send_raw_rpc(port, "miner", "miner-pass", miner_submit_body);
            });
            wait_reserved_at_least(
                kWorkers * blocker_body.size() + gate2_body.size() + miner_submit_body.size()
            );

            // Free exactly 1 worker while release_gate2 is STILL false:
            // MINER submitblock MUST execute from high_priority_jobs_ and return BEFORE gate2 releases!
            {
                std::lock_guard<std::mutex> lock(gate_mutex);
                ++blockers_allowed_to_exit;
            }
            gate_cv.notify_one();
            expect(f_miner_submit.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
                   "POOL-07: MINER-authenticated submitblock jumped ahead of queued testgate(2) via high_priority_jobs_");
            const auto miner_resp = f_miner_submit.get();
            expect(miner_resp.status == 200, "POOL-07: MINER submitblock returned HTTP 200");
            expect_rpc_error(
                miner_resp.body,
                rpc::RPC_DESERIALIZATION_ERROR,
                "POOL-07: MINER submitblock reached handler and rejected invalid hex \"00\""
            );

            {
                std::unique_lock<std::mutex> lock(gate_mutex);
                expect(gate_cv.wait_for(lock, std::chrono::seconds(2), [&]() {
                    return gate2_entered;
                }), "POOL-07: queued testgate(2) ran after MINER submitblock");
                release_gate2 = true;
                release_all_blockers = true;
            }
            gate_cv.notify_all();
            expect(f_gate2.get().status == 200, "POOL-07: testgate(2) returned 200");
            for (auto& f : blocker_futures) {
                expect(f.get().status == 200, "POOL-07: blocker returned 200");
            }
        }

        // --- D. Safe --blocknotify execution (POSIX) ---
#ifndef _WIN32
        {
            const auto notify_dir = dir / "blocknotify";
            std::filesystem::create_directories(notify_dir);
            const auto out_file = notify_dir / "notified.txt";
            const auto script_path = notify_dir / "notify.sh";
            {
                std::ofstream out(script_path, std::ios::binary | std::ios::trunc);
                out << "#!/bin/sh\n";
                out << "printf '%s\\n' \"$1\" >> \"" << out_file.string() << "\"\n";
            }
            expect(::chmod(script_path.c_str(), 0700) == 0, "POOL-07 chmod blocknotify script");

            node::NodeConfig config;
            config.data_dir = (notify_dir / "node1").string();
            config.network = "degree-load";
            config.enable_auto_connect = false;
            config.enable_p2p_listen = false;
            config.enable_mining = false;
            config.block_notify_cmd = script_path.string();

            auto node = std::make_shared<node::Node>(config);
            expect(node->start(test::make_key(185)), "POOL-07 blocknotify node starts");

            rpc::RPCServer server;
            const auto components = node->component_handle();
            expect(server.set_context(rpc::RPCServerContext{
                .blockchain = components.blockchain,
                .chain_state = components.chain_state,
                .mempool = components.mempool,
                .chain_mutations = components.services.mutations,
                .node_services = components.services,
            }), "POOL-07 blocknotify RPC context installs");

            const Address miner = test::address_from_seed(186);
            core::Block block1 = rpc::build_block_template(
                components.blockchain.get(),
                components.chain_state.get(),
                components.mempool.get(),
                miner
            );
            expect(mine_block_on_parent(block1, *components.blockchain->get_tip()),
                   "POOL-07 blocknotify mine block");
            const std::string expected_hash = rpc::hash256_to_hex_string(block1.get_hash());
            const json res = expect_rpc_result(
                rpc::RPCServerTestAccess::call(
                    server,
                    "submitblock",
                    json::array({rpc::bytes_to_hex_string(block1.serialize())}),
                    rpc::RPCAuthRole::MINER
                ),
                "POOL-07 blocknotify submitblock"
            );
            expect(res.is_null(), "POOL-07 blocknotify submitblock accepted");

            std::string observed_line;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (std::chrono::steady_clock::now() < deadline) {
                if (std::filesystem::exists(out_file)) {
                    std::ifstream in(out_file);
                    if (std::getline(in, observed_line) && !observed_line.empty()) {
                        break;
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            expect(observed_line == expected_hash,
                   "POOL-07: --blocknotify invokes executable asynchronously with exact block hash as argv[1]");
            node->stop();

            // Shell metacharacters must NEVER be expanded (direct execv, never /bin/sh -c).
            const auto marker_path = notify_dir / "shell_injection_marker";
            node::NodeConfig unsafe_cfg;
            unsafe_cfg.data_dir = (notify_dir / "node2").string();
            unsafe_cfg.network = "degree-load";
            unsafe_cfg.enable_auto_connect = false;
            unsafe_cfg.enable_p2p_listen = false;
            unsafe_cfg.enable_mining = false;
            unsafe_cfg.block_notify_cmd = "/nonexistent/blocknotify; touch " + marker_path.string();

            auto node2 = std::make_shared<node::Node>(unsafe_cfg);
            expect(node2->start(test::make_key(187)), "POOL-07 shell-safety node starts");
            const auto comp2 = node2->component_handle();
            core::Block block2 = rpc::build_block_template(
                comp2.blockchain.get(),
                comp2.chain_state.get(),
                comp2.mempool.get(),
                miner
            );
            expect(mine_block_on_parent(block2, *comp2.blockchain->get_tip()), "POOL-07 shell-safety mine");
            expect(comp2.services.mutations->process_block(block2).is_accepted(),
                   "POOL-07 shell-safety block accepted");
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            node2->stop();
            expect(!std::filesystem::exists(marker_path),
                   "POOL-07: --blocknotify never invokes a shell or expands metacharacters");

            // Hanging 30s --blocknotify script: Node::stop() MUST interrupt promptly (< 2 s)
            // and reap the child process cleanly with zero zombie / orphan sleeper left behind.
            {
                const auto pid_file = notify_dir / "slow_notify.pid";
                const auto slow_script = notify_dir / "slow_notify.sh";
                {
                    std::ofstream out(slow_script, std::ios::binary | std::ios::trunc);
                    out << "#!/bin/sh\n";
                    out << "sleep 30 &\n";
                    out << "sleep_pid=$!\n";
                    out << "printf '%s %s\\n' \"$$\" \"$sleep_pid\" > \"" << pid_file.string() << ".tmp\"\n";
                    out << "mv \"" << pid_file.string() << ".tmp\" \"" << pid_file.string() << "\"\n";
                    out << "wait\n";
                }
                expect(::chmod(slow_script.c_str(), 0700) == 0, "POOL-07 chmod slow blocknotify script");

                node::NodeConfig slow_cfg;
                slow_cfg.data_dir = (notify_dir / "node3").string();
                slow_cfg.network = "degree-load";
                slow_cfg.enable_auto_connect = false;
                slow_cfg.enable_p2p_listen = false;
                slow_cfg.enable_mining = false;
                slow_cfg.block_notify_cmd = slow_script.string();

                auto node3 = std::make_shared<node::Node>(slow_cfg);
                expect(node3->start(test::make_key(188)), "POOL-07 slow blocknotify node starts");
                const auto comp3 = node3->component_handle();
                core::Block block3 = rpc::build_block_template(
                    comp3.blockchain.get(),
                    comp3.chain_state.get(),
                    comp3.mempool.get(),
                    miner
                );
                expect(mine_block_on_parent(block3, *comp3.blockchain->get_tip()),
                       "POOL-07 slow blocknotify mine block");
                expect(comp3.services.mutations->process_block(block3).is_accepted(),
                       "POOL-07 slow blocknotify block accepted");

                pid_t child_pid = -1;
                pid_t sleep_pid = -1;
                {
                    const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                    while (std::chrono::steady_clock::now() < wait_deadline) {
                        if (std::filesystem::exists(pid_file)) {
                            std::ifstream in(pid_file);
                            long p1 = -1;
                            long p2 = -1;
                            if ((in >> p1 >> p2) && p1 > 0 && p2 > 0) {
                                child_pid = static_cast<pid_t>(p1);
                                sleep_pid = static_cast<pid_t>(p2);
                                break;
                            }
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    }
                }
                expect(child_pid > 0 && sleep_pid > 0,
                       "POOL-07: slow blocknotify child and sleeper started before Node::stop()");

                const auto stop_started = std::chrono::steady_clock::now();
                node3->stop();
                const auto stop_elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stop_started
                ).count();
                expect(stop_elapsed_ms < 2000,
                       "POOL-07: Node::stop() completes promptly (< 2 s) when --blocknotify sleeps 30 s");

                // ::kill(pid, 0) returns 0 for unreaped zombies and -1/ESRCH only once terminated AND reaped.
                expect(::kill(child_pid, 0) == -1 && errno == ESRCH,
                       "POOL-07: --blocknotify child terminated and reaped with zero zombie left behind");
                bool sleeper_gone = false;
                const auto sleeper_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
                while (std::chrono::steady_clock::now() < sleeper_deadline) {
                    if (::kill(sleep_pid, 0) == -1 && errno == ESRCH) {
                        sleeper_gone = true;
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
                expect(sleeper_gone,
                       "POOL-07: --blocknotify process-group termination cleaned up grandchild sleeper");
            }

            // Bounded timeout enforcement while node remains running (including SIGTERM-ignoring script).
            {
                const auto pid_file = notify_dir / "timeout_notify.pid";
                const auto timeout_script = notify_dir / "timeout_notify.sh";
                {
                    std::ofstream out(timeout_script, std::ios::binary | std::ios::trunc);
                    out << "#!/bin/sh\n";
                    out << "trap '' TERM\n";
                    out << "printf '%s\\n' \"$$\" > \"" << pid_file.string() << ".tmp\"\n";
                    out << "mv \"" << pid_file.string() << ".tmp\" \"" << pid_file.string() << "\"\n";
                    out << "while :; do sleep 1; done\n";
                }
                expect(::chmod(timeout_script.c_str(), 0700) == 0, "POOL-07 chmod timeout blocknotify script");

                node::NodeConfig timeout_cfg;
                timeout_cfg.data_dir = (notify_dir / "node4").string();
                timeout_cfg.network = "degree-load";
                timeout_cfg.enable_auto_connect = false;
                timeout_cfg.enable_p2p_listen = false;
                timeout_cfg.enable_mining = false;
                timeout_cfg.block_notify_cmd = timeout_script.string();

                auto node4 = std::make_shared<node::Node>(timeout_cfg);
                node::NodeTestAccess::set_block_notify_timeout(*node4, std::chrono::milliseconds(150));
                expect(node4->start(test::make_key(189)), "POOL-07 timeout blocknotify node starts");
                const auto comp4 = node4->component_handle();
                core::Block block4 = rpc::build_block_template(
                    comp4.blockchain.get(),
                    comp4.chain_state.get(),
                    comp4.mempool.get(),
                    miner
                );
                expect(mine_block_on_parent(block4, *comp4.blockchain->get_tip()),
                       "POOL-07 timeout blocknotify mine block");
                expect(comp4.services.mutations->process_block(block4).is_accepted(),
                       "POOL-07 timeout blocknotify block accepted");

                pid_t child_pid = -1;
                {
                    const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                    while (std::chrono::steady_clock::now() < wait_deadline) {
                        if (std::filesystem::exists(pid_file)) {
                            std::ifstream in(pid_file);
                            long p = -1;
                            if ((in >> p) && p > 0) {
                                child_pid = static_cast<pid_t>(p);
                                break;
                            }
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    }
                }
                expect(child_pid > 0, "POOL-07: timeout blocknotify child started");

                bool reaped_by_timeout = false;
                const auto reap_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (std::chrono::steady_clock::now() < reap_deadline) {
                    if (::kill(child_pid, 0) == -1 && errno == ESRCH) {
                        reaped_by_timeout = true;
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(15));
                }
                expect(reaped_by_timeout,
                       "POOL-07: --blocknotify timeout SIGTERM->SIGKILL terminates and reaps hanging child");
                node4->stop();
            }
        }
#endif

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool09_outbound_subnet_diversity_and_addrman() {
    using geocoin::network::NetworkUtils;

    // 1. Netgroup and local/private IP helpers.
    expect(NetworkUtils::is_local_or_private_ip("127.0.0.1:3030"), "POOL-09: 127.0.0.1 is local");
    expect(NetworkUtils::is_local_or_private_ip("127.255.0.5"), "POOL-09: 127.0.0.0/8 is local");
    expect(NetworkUtils::is_local_or_private_ip("10.1.2.3:3030"), "POOL-09: 10/8 is private");
    expect(NetworkUtils::is_local_or_private_ip("172.16.0.1"), "POOL-09: 172.16/12 is private");
    expect(NetworkUtils::is_local_or_private_ip("172.31.255.1"), "POOL-09: 172.31 is private");
    expect(!NetworkUtils::is_local_or_private_ip("172.32.0.1"), "POOL-09: 172.32 is public");
    expect(NetworkUtils::is_local_or_private_ip("192.168.1.10:3030"), "POOL-09: 192.168/16 is private");
    expect(NetworkUtils::is_local_or_private_ip("169.254.10.20"), "POOL-09: 169.254/16 is link-local");
    expect(NetworkUtils::is_local_or_private_ip("[::1]:3030"), "POOL-09: ::1 is local");
    expect(NetworkUtils::is_local_or_private_ip("fc00::1"), "POOL-09: fc00::/7 is private");
    expect(NetworkUtils::is_local_or_private_ip("fd12:3456::1"), "POOL-09: fd00::/8 is private");
    expect(NetworkUtils::is_local_or_private_ip("fe80::1"), "POOL-09: fe80::/10 is link-local");
    expect(NetworkUtils::is_local_or_private_ip("::ffff:127.0.0.1"),
           "POOL-09: IPv4-mapped IPv6 ::ffff:127.0.0.1 is local");
    expect(NetworkUtils::is_local_or_private_ip("::ffff:10.0.0.1"),
           "POOL-09: IPv4-mapped IPv6 ::ffff:10.0.0.1 is private");
    expect(!NetworkUtils::is_local_or_private_ip("198.51.100.1:3030"), "POOL-09: 198.51.100.1 is public");
    expect(!NetworkUtils::is_local_or_private_ip("[2606:4700:1::1]:3030"), "POOL-09: 2606:4700:: is public");

    expect(NetworkUtils::outbound_netgroup("198.51.100.1:3030") == "v4:198.51",
           "POOL-09: IPv4 outbound_netgroup uses /16");
    expect(NetworkUtils::outbound_netgroup("::ffff:198.51.100.1") == "v4:198.51",
           "POOL-09: IPv4-mapped IPv6 outbound_netgroup maps to IPv4 /16");
    expect(NetworkUtils::outbound_netgroup("[2606:4700:abcd::1]:3030") == "v6:2606:4700",
           "POOL-09: IPv6 outbound_netgroup uses /32");
    expect(NetworkUtils::outbound_netgroup("127.0.0.1:3030") == "v4:127.0",
           "POOL-09: outbound_netgroup formats numeric IPv4 /16 deterministically");
    expect(NetworkUtils::outbound_netgroup("seed.example.invalid:3030").empty(),
           "POOL-09: non-numeric hostname returns empty outbound_netgroup");

    // 2. PeerManager automatic outbound /16 & /32 rejection, manual & loopback exemption.
    {
        network::PeerManager pm;
        const bytes key = test::make_key(191);

        // Insert connected outbound public IPv4 peer in 198.51.0.0/16 and public IPv6 in 2606:4700::/32.
        auto t_v4 = std::make_unique<PoolReadinessTransport>();
        t_v4->forced_remote_ip = "198.51.1.10";
        (void)network::PeerManagerTestAccess::insert_peer(pm, "198.51.1.10:3030", std::move(t_v4), false);

        auto t_v6 = std::make_unique<PoolReadinessTransport>();
        t_v6->forced_remote_ip = "2606:4700:1::1";
        (void)network::PeerManagerTestAccess::insert_peer(pm, "[2606:4700:1::1]:3030", std::move(t_v6), false);

        const auto netgroups = pm.get_outbound_netgroups();
        expect(netgroups.count("v4:198.51") == 1 && netgroups.count("v6:2606:4700") == 1,
               "POOL-09: get_outbound_netgroups reports occupied public /16 and /32 netgroups");

        auto reject_count = [&]() -> uint64_t {
            const auto diag = pm.get_connection_diagnostics();
            auto it = diag.policy_rejects.find("outbound-netgroup-duplicate");
            return it == diag.policy_rejects.end() ? 0 : it->second;
        };

        // Mark probe targets in_progress so non-rejected calls return cleanly without touching external network.
        network::PeerManagerTestAccess::mark_outbound_in_progress(pm, "198.51.99.20:3030");
        network::PeerManagerTestAccess::mark_outbound_in_progress(pm, "198.52.1.20:3030");
        network::PeerManagerTestAccess::mark_outbound_in_progress(pm, "[2606:4700:99::2]:3030");
        network::PeerManagerTestAccess::mark_outbound_in_progress(pm, "[2606:4701:1::2]:3030");

        // Automatic same /16 IPv4 -> rejected by netgroup check BEFORE in_progress check!
        expect(!pm.add_outbound_peer("198.51.99.20:3030", key, /*manual_target=*/false),
               "POOL-09: automatic outbound rejects second peer in same IPv4 /16");
        expect(reject_count() == 1, "POOL-09: IPv4 /16 collision recorded outbound-netgroup-duplicate");

        // Automatic distinct /16 IPv4 -> NOT rejected by netgroup policy.
        expect(!pm.add_outbound_peer("198.52.1.20:3030", key, /*manual_target=*/false),
               "POOL-09: in_progress probe returns false without network I/O");
        expect(reject_count() == 1, "POOL-09: distinct IPv4 /16 is NOT rejected by netgroup diversity");

        // Manual (addnode) same /16 IPv4 -> exempt from netgroup policy!
        expect(!pm.add_outbound_peer("198.51.99.20:3030", key, /*manual_target=*/true),
               "POOL-09: manual in_progress probe returns false without network I/O");
        expect(reject_count() == 1, "POOL-09: manual addnode in same IPv4 /16 is exempt from netgroup cap");

        // Automatic same /32 IPv6 -> rejected by netgroup policy!
        expect(!pm.add_outbound_peer("[2606:4700:99::2]:3030", key, /*manual_target=*/false),
               "POOL-09: automatic outbound rejects second peer in same IPv6 /32");
        expect(reject_count() == 2, "POOL-09: IPv6 /32 collision recorded outbound-netgroup-duplicate");

        // Automatic distinct /32 IPv6 -> NOT rejected by netgroup policy.
        expect(!pm.add_outbound_peer("[2606:4701:1::2]:3030", key, /*manual_target=*/false),
               "POOL-09: distinct IPv6 /32 in_progress probe returns false without network I/O");
        expect(reject_count() == 2, "POOL-09: distinct IPv6 /32 is NOT rejected by netgroup diversity");

        // Real loopback peers (same 127.0.0.0/8) BOTH connect cleanly with manual_target=false!
        test::BoundListener listener1;
        test::BoundListener listener2;
        const uint16_t p1 = listener1.port();
        const uint16_t p2 = listener2.port();
        expect(pm.add_outbound_peer("127.0.0.1:" + std::to_string(p1), key, /*manual_target=*/false),
               "POOL-09: first automatic loopback outbound peer connects");
        expect(pm.add_outbound_peer("127.0.0.1:" + std::to_string(p2), key, /*manual_target=*/false),
               "POOL-09: second automatic loopback outbound peer also connects (local cluster exempt)");
        expect(pm.get_outbound_netgroups().count("v4:127.0") == 0,
               "POOL-09: loopback peers are excluded from public outbound netgroup tracking");
        expect(reject_count() == 2, "POOL-09: loopback peers never trigger netgroup rejection");
    }

    // 3. AddrMan::select_avoiding_netgroups avoids excluded public netgroups and exempts loopback.
    {
        network::AddrMan addrman;
        addrman.add("198.51.1.1:3030");
        addrman.add("198.51.2.2:3030");
        addrman.add("198.52.3.3:3030");
        addrman.add("[2606:4700:1::1]:3030");
        addrman.add("[2606:4701:2::2]:3030");

        const std::unordered_set<std::string> excluded{"v4:198.51", "v6:2606:4700"};
        for (int i = 0; i < 20; ++i) {
            const std::string picked = addrman.select_avoiding_netgroups(excluded);
            expect(picked == "198.52.3.3:3030" || picked == "[2606:4701:2::2]:3030",
                   "POOL-09: AddrMan::select_avoiding_netgroups skips all excluded /16 and /32 netgroups");
        }

        const std::unordered_set<std::string> all_excluded{
            "v4:198.51", "v4:198.52", "v6:2606:4700", "v6:2606:4701"
        };
        expect(addrman.select_avoiding_netgroups(all_excluded).empty(),
               "POOL-09: AddrMan returns empty when every public candidate is in an excluded netgroup");

        addrman.add("127.0.0.1:19333");
        expect(addrman.select_avoiding_netgroups(all_excluded) == "127.0.0.1:19333",
               "POOL-09: AddrMan exempts loopback addresses from public netgroup exclusion");
    }
}

void test_pool12_rpc_profiles_and_credentials() {
    using geocoin::rpc::RPCCommandProfile;
    using geocoin::rpc::RPCServer;

    RPCServer server;
    expect(server.command_profile() == RPCCommandProfile::FULL,
           "POOL-12: default RPCServer profile is FULL");

    // FULL rejects missing admin credentials even if miner/readonly are supplied.
    expect(!server.start("127.0.0.1", test::find_free_port(), "", "", "miner", "miner-pass"),
           "POOL-12: FULL profile rejects missing admin credentials");

    // Switch to MINING_ONLY via set_command_profile() before start().
    expect(server.set_command_profile(RPCCommandProfile::MINING_ONLY),
           "POOL-12: set_command_profile(MINING_ONLY) succeeds before start()");
    expect(server.command_profile() == RPCCommandProfile::MINING_ONLY,
           "POOL-12: command_profile() reflects MINING_ONLY");

    // MINING_ONLY rejects empty credentials and admin-only credentials (without miner creds).
    expect(!server.start("127.0.0.1", test::find_free_port(), "", "", "", ""),
           "POOL-12: MINING_ONLY rejects empty credentials");
    expect(!server.start("127.0.0.1", test::find_free_port(), "admin", "admin-pass", "", ""),
           "POOL-12: MINING_ONLY rejects missing miner credentials");

    // MINING_ONLY succeeds with ONLY MINER credentials (no ADMIN password!).
    const uint16_t mining_port = test::find_free_port();
    expect(server.start("127.0.0.1", mining_port, "", "", "pool-miner", "pool-miner-pass"),
           "POOL-12: MINING_ONLY starts cleanly with ONLY MINER credentials");
    expect(!server.set_command_profile(RPCCommandProfile::FULL),
           "POOL-12: set_command_profile() is rejected while server is running");
    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    // Miner credential reaches mining methods and is rejected for admin/wallet methods.
    const auto gbt_resp = test::send_rpc(mining_port, "pool-miner", "pool-miner-pass", "getblocktemplate");
    expect(gbt_resp.status == 200, "POOL-12: MINING_ONLY miner request returns JSON-RPC response");
    const int gbt_code = gbt_resp.body["error"]["code"].get<int>();
    expect(gbt_code != static_cast<int>(rpc::RPC_METHOD_NOT_FOUND) &&
               gbt_code != static_cast<int>(rpc::RPC_FORBIDDEN_BY_SAFE_MODE),
           "POOL-12: MINING_ONLY routes getblocktemplate to handler");

    for (const char* forbidden : {"stop", "getnewaddress", "sendtoaddress", "sendmany", "help"}) {
        const auto resp = test::send_rpc(mining_port, "pool-miner", "pool-miner-pass", forbidden);
        expect(resp.status == 200 &&
                   resp.body["error"]["code"].get<int>() == static_cast<int>(rpc::RPC_METHOD_NOT_FOUND),
               std::string("POOL-12: MINING_ONLY excludes ") + forbidden);
    }
    const auto empty_auth = test::send_rpc(mining_port, "", "", "getblocktemplate");
    expect(empty_auth.status == 401, "POOL-12: empty credentials never authenticate when admin is omitted");
    server.stop();

    // Switch to READ_ONLY after stop().
    expect(server.set_command_profile(RPCCommandProfile::READ_ONLY),
           "POOL-12: set_command_profile(READ_ONLY) succeeds after stop()");
    expect(server.command_profile() == RPCCommandProfile::READ_ONLY,
           "POOL-12: command_profile() reflects READ_ONLY");

    // READ_ONLY rejects missing readonly credentials even if admin/miner are provided.
    expect(!server.start("127.0.0.1", test::find_free_port(), "admin", "admin-pass", "miner", "miner-pass", "", ""),
           "POOL-12: READ_ONLY rejects missing readonly credentials");

    // READ_ONLY succeeds with ONLY READONLY credentials (no ADMIN password!).
    const uint16_t ro_port = test::find_free_port();
    expect(server.start("127.0.0.1", ro_port, "", "", "", "", "pool-reader", "pool-reader-pass"),
           "POOL-12: READ_ONLY starts cleanly with ONLY READONLY credentials");
    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    const auto ro_help = test::send_rpc(ro_port, "pool-reader", "pool-reader-pass", "help");
    expect(ro_help.status == 200 && !ro_help.body.contains("error"),
           "POOL-12: READ_ONLY allows readonly help command");

    for (const char* forbidden : {"stop", "getblocktemplate", "submitblock", "sendtoaddress", "sendmany"}) {
        const auto resp = test::send_rpc(ro_port, "pool-reader", "pool-reader-pass", forbidden);
        expect(resp.status == 200 &&
                   resp.body["error"]["code"].get<int>() == static_cast<int>(rpc::RPC_METHOD_NOT_FOUND),
               std::string("POOL-12: READ_ONLY excludes ") + forbidden);
    }
    const auto ro_empty = test::send_rpc(ro_port, "", "", "help");
    expect(ro_empty.status == 401, "POOL-12: READ_ONLY rejects unauthenticated requests");
    server.stop();
}

void test_pool15_off_mutex_pbkdf2_and_vault_generation() {
    const auto dir = test::make_temp_dir("geocoin-pool15-vault-pbkdf2");
    std::error_code ec;
    try {
        const std::string wallet_path = (dir / "vault.dat").string();
        wallet::Wallet wallet;
        expect(wallet.initialize(test::make_key(193)), "POOL-15 wallet initializes");
        const Address primary = wallet.get_address();
        expect(wallet.save_to_file(wallet_path, "") && wallet.enable_vault("vault-secret-1"),
               "POOL-15 vault enables");
        expect(wallet.is_vault() && wallet.is_locked(), "POOL-15 vault starts locked");

        // 1. Concurrent read-only queries complete in < 50ms while acquire_vault_access() runs 600k PBKDF2.
        {
            std::atomic<bool> worker_started{false};
            std::atomic<bool> worker_done{false};
            std::atomic<bool> access_ok{false};
            std::thread unlock_worker([&]() {
                worker_started.store(true, std::memory_order_release);
                auto guard = wallet.acquire_vault_access("vault-secret-1");
                access_ok.store(static_cast<bool>(guard), std::memory_order_release);
                worker_done.store(true, std::memory_order_release);
            });

            while (!worker_started.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));

            int64_t max_read_ms = 0;
            size_t reads_during_pbkdf2 = 0;
            while (!worker_done.load(std::memory_order_acquire)) {
                const auto t0 = std::chrono::steady_clock::now();
                const auto addrs = wallet.get_all_addresses();
                const bool locked_now = wallet.is_locked();
                const bool has_primary = wallet.has_key(primary);
                const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0
                ).count();
                (void)locked_now;
                expect(!addrs.empty() && has_primary, "POOL-15: wallet readers observe consistent public keys");
                max_read_ms = std::max(max_read_ms, elapsed_ms);
                ++reads_during_pbkdf2;
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            unlock_worker.join();
            expect(access_ok.load(), "POOL-15: off-mutex acquire_vault_access succeeds");
            expect(wallet.is_locked(), "POOL-15: releasing ScopedVaultAccess re-locks vault");
            expect(reads_during_pbkdf2 > 0, "POOL-15: concurrent readers executed while PBKDF2 was running");
            expect(max_read_ms < 50,
                   "POOL-15: get_all_addresses()/is_locked() did not block on acquire_vault_access() PBKDF2 (< 50ms)");
        }

        // 2. Concurrent read-only queries complete in < 50ms while unlock() runs 600k PBKDF2.
        {
            std::atomic<bool> worker_started{false};
            std::atomic<bool> worker_done{false};
            std::atomic<bool> unlock_ok{false};
            std::thread unlock_worker([&]() {
                worker_started.store(true, std::memory_order_release);
                unlock_ok.store(wallet.unlock("vault-secret-1", 60), std::memory_order_release);
                worker_done.store(true, std::memory_order_release);
            });

            while (!worker_started.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));

            int64_t max_read_ms = 0;
            size_t reads_during_pbkdf2 = 0;
            while (!worker_done.load(std::memory_order_acquire)) {
                const auto t0 = std::chrono::steady_clock::now();
                const auto addrs = wallet.get_all_addresses();
                const bool locked_now = wallet.is_locked();
                const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0
                ).count();
                (void)locked_now;
                expect(addrs.size() == 1 && addrs[0] == primary,
                       "POOL-15: get_all_addresses() returns primary key during unlock()");
                max_read_ms = std::max(max_read_ms, elapsed_ms);
                ++reads_during_pbkdf2;
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            unlock_worker.join();
            expect(unlock_ok.load() && !wallet.is_locked(), "POOL-15: off-mutex unlock() succeeds");
            expect(reads_during_pbkdf2 > 0, "POOL-15: concurrent readers executed during unlock() PBKDF2");
            expect(max_read_ms < 50,
                   "POOL-15: get_all_addresses()/is_locked() did not block on unlock() PBKDF2 (< 50ms)");
            wallet.lock();
            expect(wallet.is_locked(), "POOL-15: wallet re-locks after unlock test");
        }

        // 3. Concurrent change_password() bumps vault_generation_ while unlock() is off-mutex -> fails closed.
        {
            std::atomic<bool> worker_started{false};
            std::atomic<bool> stale_unlock_ok{true};
            std::thread stale_unlock([&]() {
                worker_started.store(true, std::memory_order_release);
                stale_unlock_ok.store(wallet.unlock("vault-secret-1", 60), std::memory_order_release);
            });

            while (!worker_started.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));

            // change_password acquires mutex_ while stale_unlock is in off-mutex PBKDF2,
            // rotates wrapped_master_key_ and increments vault_generation_.
            expect(wallet.change_password(wallet_path, "vault-secret-1", "vault-secret-2"),
                   "POOL-15: concurrent change_password succeeds while unlock runs PBKDF2 off-mutex");
            stale_unlock.join();

            expect(!stale_unlock_ok.load(),
                   "POOL-15: in-flight unlock fails closed when vault_generation_ changes concurrently");
            expect(wallet.is_locked(),
                   "POOL-15: vault stays cleanly locked after failed-closed concurrent generation mismatch");
            expect(!wallet.unlock("vault-secret-1", 60),
                   "POOL-15: old password is rejected after concurrent password rotation");
            expect(wallet.unlock("vault-secret-2", 60) && !wallet.is_locked(),
                   "POOL-15: new password unlocks uncorrupted vault cleanly");
            wallet.lock();
        }

        // 4. Concurrent clear() bumps vault_generation_ while acquire_vault_access() is off-mutex -> fails closed.
        {
            std::atomic<bool> worker_started{false};
            std::atomic<bool> stale_access_ok{true};
            std::thread stale_access([&]() {
                worker_started.store(true, std::memory_order_release);
                auto guard = wallet.acquire_vault_access("vault-secret-2");
                stale_access_ok.store(static_cast<bool>(guard), std::memory_order_release);
            });

            while (!worker_started.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            wallet.clear();
            stale_access.join();

            expect(!stale_access_ok.load(),
                   "POOL-15: in-flight acquire_vault_access fails closed on concurrent wallet.clear()");
            expect(!wallet.is_vault() && wallet.get_key_count() == 0,
                   "POOL-15: cleared wallet state remains uncorrupted after concurrent acquire_vault_access()");
        }

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool16_in_memory_headers_hashrate_and_mininginfo() {
    consensus::SelectParams(consensus::Network::MAIN);
    const auto dir = test::make_temp_dir("geocoin-pool16-ram-headers");
    std::error_code ec;
    try {
        auto storage = std::make_shared<storage::BlockStorage>(dir.string());
        expect(storage->is_open(), "POOL-16 block storage opens");
        auto chain_state = std::make_shared<state::ChainState>(std::make_unique<state::MemoryStorage>());
        chain_state->set_block_storage(storage);
        auto blockchain = std::make_shared<core::Blockchain>(chain_state, storage);
        expect(blockchain->initialize(), "POOL-16 blockchain initializes");
        auto mempool = std::make_shared<network::Mempool>(chain_state);

        // Add 15 header-only active blocks (ZERO block bodies written to RocksDB, !has_data()).
        const Timestamp base_ts = now_unix() - 1000;
        for (Height h = 1; h <= 15; ++h) {
            const Hash256 hash = core::BlockchainTestAccess::set_synthetic_tip(
                *blockchain, h, base_ts + h * 30
            );
            core::BlockchainTestAccess::clear_have_data(*blockchain, hash);
            const auto* idx = blockchain->find_block_index(hash);
            expect(idx != nullptr && !idx->has_data(),
                   "POOL-16: synthetic block has no on-disk body data (!has_data())");
            core::Block disk_block;
            expect(!blockchain->get_block_by_height(h, disk_block),
                   "POOL-16: get_block_by_height fails (confirming zero body data on disk)");
        }

        // Verify direct in-memory header lookup succeeds for active heights and fails for missing heights.
        core::BlockHeader tip_header{};
        expect(blockchain->get_active_header_at_height(15, tip_header) &&
                   tip_header.timestamp == static_cast<uint32_t>(base_ts + 15 * 30),
               "POOL-16: get_active_header_at_height reads tip header directly from RAM");
        core::BlockHeader missing_header{};
        expect(!blockchain->get_active_header_at_height(999, missing_header),
               "POOL-16: get_active_header_at_height returns false for out-of-range height");

        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{
            .blockchain = blockchain,
            .chain_state = chain_state,
            .mempool = mempool,
        }), "POOL-16 RPC context installs");

        // Both getnetworkhashps and getmininginfo must succeed with ZERO disk body reads!
        const json hashps = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "getnetworkhashps", json::array({10, 15}), rpc::RPCAuthRole::MINER),
            "POOL-16: getnetworkhashps succeeds on body-pruned chain"
        );
        expect(hashps.is_number() && hashps.get<double>() > 0.0,
               "POOL-16: getnetworkhashps returns positive hashrate from RAM headers");

        const json hashps_default = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "getnetworkhashps", json::array(), rpc::RPCAuthRole::MINER),
            "POOL-16: getnetworkhashps default window succeeds on body-pruned chain"
        );
        expect(hashps_default.is_number() && hashps_default.get<double>() > 0.0,
               "POOL-16: getnetworkhashps default window returns positive hashrate");

        const json hashps_missing = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "getnetworkhashps", json::array({5, 999}), rpc::RPCAuthRole::MINER),
            "POOL-16: getnetworkhashps missing height returns 0"
        );
        expect(hashps_missing.get<double>() == 0.0,
               "POOL-16: getnetworkhashps returns 0.0 for missing height");

        const json mining_info = expect_rpc_result(
            rpc::RPCServerTestAccess::call(server, "getmininginfo", json::array(), rpc::RPCAuthRole::MINER),
            "POOL-16: getmininginfo succeeds on body-pruned chain"
        );
        expect(mining_info["blocks"] == 15 &&
                   mining_info["networkhashps"].is_number() &&
                   mining_info["networkhashps"].get<double>() > 0.0,
               "POOL-16: getmininginfo computes positive networkhashps from RAM headers");

        storage->close();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool10_sendmany_and_multi_address_inputs() {
    const auto dir = test::make_temp_dir("geocoin-pool10-sendmany-multiaddr");
    std::error_code ec;
    try {
        node::NodeConfig config;
        config.data_dir = dir.string();
        config.network = "degree-load";
        config.enable_auto_connect = false;
        config.enable_p2p_listen = false;
        config.enable_mining = false;

        auto node = std::make_shared<node::Node>(config);
        expect(node->start(test::make_key(194)), "POOL-10P3 loadnet node starts");
        const auto components = node->component_handle();
        auto chain_state = components.chain_state;
        auto blockchain = components.blockchain;
        auto mempool = components.mempool;

        auto wallet = std::make_shared<wallet::Wallet>();
        expect(wallet->initialize(test::make_key(195)), "POOL-10P3 wallet initializes");
        const Address addr1 = wallet->get_address();
        const Address addr2 = wallet->create_new_key("payout-source-2");
        const Address change_dest = wallet->create_new_key("payout-change");
        expect(!addr2.empty() && addr2 != addr1 && !change_dest.empty() && change_dest != addr1,
               "POOL-10P3 wallet creates distinct spendable addresses");

        const Address recip1 = test::address_from_seed(196);
        const Address recip2 = test::address_from_seed(197);
        const Address recip3 = test::address_from_seed(198);
        const Address miner = test::address_from_seed(199);

        // Seed 1 mature 10 GC UTXO on addr1 and 1 mature 10 GC UTXO on addr2 (total 20 GC;
        // neither address alone can fund the 15 GC batch payout!).
        const auto cb1 = core::Transaction::create_coinbase(1, addr1, 10 * COIN);
        const auto cb2 = core::Transaction::create_coinbase(2, addr2, 10 * COIN);
        expect(chain_state->apply_transaction(cb1, 1, true) &&
                   chain_state->apply_transaction(cb2, 2, true),
               "POOL-10P3 fund two distinct wallet addresses");
        const Height mature_height = consensus::params::COINBASE_MATURITY + 50;
        expect(chain_state->set_height(mature_height), "POOL-10P3 advance height for maturity");
        const Hash256 synth_tip = core::BlockchainTestAccess::set_synthetic_tip(
            *blockchain, mature_height, now_unix() - 60
        );
        expect(chain_state->set_tip_hash(synth_tip), "POOL-10P3 sync chainstate tip");

        rpc::RPCServer server;
        expect(server.set_context(rpc::RPCServerContext{
            .blockchain = blockchain,
            .wallet = wallet,
            .chain_state = chain_state,
            .mempool = mempool,
            .peer_manager = components.peer_manager,
            .chain_mutations = components.services.mutations,
            .node_services = components.services,
        }), "POOL-10P3 RPC context installs");

        // 1. sendmany batch payout across 2 wallet addresses -> 3 recipients totaling 15 GC (> either single 10 GC UTXO).
        const json batch_res = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "sendmany",
                json::array({json{
                    {recip1.str(), 5.0},
                    {recip2.str(), 6.0},
                    {recip3.str(), 4.0},
                }}),
                rpc::RPCAuthRole::ADMIN
            ),
            "POOL-10P3: sendmany batch payout across 2 wallet addresses must succeed"
        );
        expect(batch_res.is_string() && batch_res.get<std::string>().size() == 64,
               "POOL-10P3: sendmany returns 64-hex txid");
        Hash256 batch_txid{};
        expect(utils::hex_to_hash256_checked(batch_res.get<std::string>(), batch_txid),
               "POOL-10P3: sendmany txid parses as Hash256");

        core::Transaction batch_tx;
        expect(mempool->get_transaction(batch_txid, batch_tx),
               "POOL-10P3: sendmany transaction entered mempool");
        expect(batch_tx.inputs.size() == 2,
               "POOL-10P3: sendmany aggregated inputs from both distinct wallet addresses");
        expect(batch_tx.outputs.size() == 4,
               "POOL-10P3: sendmany created 3 recipient outputs plus 1 change output");
        expect(chain_state->validate_transaction(batch_tx),
               "POOL-10P3: multi-address sendmany tx passes ChainState::validate_transaction()");

        // Mine a block including the multi-address sendmany transaction and apply_block()!
        core::Block payout_block = rpc::build_block_template(
            blockchain.get(), chain_state.get(), mempool.get(), miner
        );
        bool found_batch_in_block = false;
        for (const auto& block_tx : payout_block.transactions) {
            if (block_tx.get_hash() == batch_txid) {
                found_batch_in_block = true;
                break;
            }
        }
        expect(found_batch_in_block, "POOL-10P3: mined block template includes sendmany tx");
        expect(mine_block_on_parent(payout_block, *blockchain->get_tip()),
               "POOL-10P3: mine block containing sendmany tx");
        consensus::ValidationState vs;
        expect(consensus::check_block(payout_block, vs) &&
                   chain_state->apply_block(payout_block, vs, true),
               "POOL-10P3: apply_block() accepts mined block with multi-address sendmany tx");
        expect(chain_state->get_balance(recip1) == 5 * COIN &&
                   chain_state->get_balance(recip2) == 6 * COIN &&
                   chain_state->get_balance(recip3) == 4 * COIN,
               "POOL-10P3: all 3 sendmany recipients credited exact balances on-chain");
        mempool->remove_transaction(batch_txid);

        // 2. sendmany wrapped object form with explicit change_address + strict unknown-field rejection.
        const auto cb3 = core::Transaction::create_coinbase(10, addr1, 4 * COIN);
        const auto cb4 = core::Transaction::create_coinbase(11, addr2, 4 * COIN);
        expect(chain_state->apply_transaction(cb3, 10, true) &&
                   chain_state->apply_transaction(cb4, 11, true),
               "POOL-10P3 fund second pair for object-form sendmany");
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(
                server,
                "sendmany",
                json::array({json{
                    {"amounts", json{{recip1.str(), 1.0}}},
                    {"unknown_field", 123},
                }}),
                rpc::RPCAuthRole::ADMIN
            ),
            rpc::RPC_INVALID_PARAMETER,
            "POOL-10P3: sendmany object form rejects unknown fields"
        );
        const json obj_res = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "sendmany",
                json::array({json{
                    {"amounts", json{{recip1.str(), 3.0}, {recip2.str(), 3.0}}},
                    {"change_address", change_dest.str()},
                }}),
                rpc::RPCAuthRole::ADMIN
            ),
            "POOL-10P3: sendmany wrapped object form with change_address succeeds"
        );
        Hash256 obj_txid{};
        expect(utils::hex_to_hash256_checked(obj_res.get<std::string>(), obj_txid),
               "POOL-10P3: object-form sendmany txid valid");
        core::Transaction obj_tx;
        expect(mempool->get_transaction(obj_txid, obj_tx),
               "POOL-10P3: object-form sendmany tx entered mempool");
        bool paid_change_dest = false;
        for (const auto& out : obj_tx.outputs) {
            if (out.address == change_dest && out.value > 0) {
                paid_change_dest = true;
            }
        }
        expect(paid_change_dest && chain_state->validate_transaction(obj_tx),
               "POOL-10P3: object-form sendmany routes change to explicit change_address and validates");
        mempool->remove_transaction(obj_txid);

        // 3. signrawtransactionwithwallet across 2 distinct wallet addresses + sendrawtransaction!
        const auto raw_cb1 = core::Transaction::create_coinbase(20, addr1, 5 * COIN);
        const auto raw_cb2 = core::Transaction::create_coinbase(21, addr2, 5 * COIN);
        expect(chain_state->apply_transaction(raw_cb1, 20, true) &&
                   chain_state->apply_transaction(raw_cb2, 21, true),
               "POOL-10P3 fund two distinct addresses for raw multi-address tx");

        const json raw_hex = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "createrawtransaction",
                json::array({
                    json::array({
                        json{{"txid", utils::hash256_to_hex(raw_cb1.get_hash())}, {"vout", 0}},
                        json{{"txid", utils::hash256_to_hex(raw_cb2.get_hash())}, {"vout", 0}},
                    }),
                    json{
                        {recip1.str(), 4.0},
                        {recip2.str(), 4.5},
                    },
                }),
                rpc::RPCAuthRole::READONLY
            ),
            "POOL-10P3: createrawtransaction builds multi-address unsigned tx"
        );

        const json signed_res = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "signrawtransactionwithwallet",
                json::array({raw_hex}),
                rpc::RPCAuthRole::ADMIN
            ),
            "POOL-10P3: signrawtransactionwithwallet signs multi-address inputs"
        );
        expect(signed_res["complete"].get<bool>() &&
                   signed_res["errors"].empty() &&
                   signed_res["missing_inputs"] == 0,
               "POOL-10P3: signrawtransactionwithwallet completes with zero errors across 2 distinct addresses");

        bytes signed_bytes;
        expect(utils::hex_to_bytes_checked(signed_res["hex"].get<std::string>(), signed_bytes),
               "POOL-10P3: signed hex decodes");
        const core::Transaction signed_tx = core::Transaction::deserialize_canonical(signed_bytes);
        expect(signed_tx.inputs.size() == 2 &&
                   signed_tx.witnesses.size() == 2 &&
                   chain_state->validate_transaction(signed_tx),
               "POOL-10P3: multi-address signed raw tx passes ChainState::validate_transaction()");

        const json broadcast_txid = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "sendrawtransaction",
                json::array({signed_res["hex"]}),
                rpc::RPCAuthRole::ADMIN
            ),
            "POOL-10P3: sendrawtransaction admits multi-address signed raw tx"
        );
        expect(broadcast_txid.get<std::string>() == signed_res["txid"].get<std::string>(),
               "POOL-10P3: sendrawtransaction returns matching txid");

        // Fail closed when one input belongs to an external (unowned) address.
        const auto ext_cb = core::Transaction::create_coinbase(22, recip3, 5 * COIN);
        expect(chain_state->apply_transaction(ext_cb, 22, true),
               "POOL-10P3 fund external address UTXO");
        const auto own_cb = core::Transaction::create_coinbase(23, addr1, 5 * COIN);
        expect(chain_state->apply_transaction(own_cb, 23, true),
               "POOL-10P3 fund owned address UTXO");
        const json mixed_raw = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "createrawtransaction",
                json::array({
                    json::array({
                        json{{"txid", utils::hash256_to_hex(own_cb.get_hash())}, {"vout", 0}},
                        json{{"txid", utils::hash256_to_hex(ext_cb.get_hash())}, {"vout", 0}},
                    }),
                    json{{recip1.str(), 8.0}},
                }),
                rpc::RPCAuthRole::READONLY
            ),
            "POOL-10P3: createrawtransaction builds mixed owned/unowned tx"
        );
        const json mixed_signed = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "signrawtransactionwithwallet",
                json::array({mixed_raw}),
                rpc::RPCAuthRole::ADMIN
            ),
            "POOL-10P3: signrawtransactionwithwallet responds on unowned input"
        );
        expect(!mixed_signed["complete"].get<bool>() && !mixed_signed["errors"].empty(),
               "POOL-10P3: signrawtransactionwithwallet fails closed when any input is unowned");

        // 4. sendmany input validation errors (empty recipients, invalid address, sub-dust amount).
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(server, "sendmany", json::array({json::object()}), rpc::RPCAuthRole::ADMIN),
            rpc::RPC_INVALID_PARAMETER,
            "POOL-10P3: sendmany rejects empty recipients object"
        );
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(
                server, "sendmany", json::array({json{{"NOT_A_VALID_ADDR", 1.0}}}), rpc::RPCAuthRole::ADMIN
            ),
            rpc::RPC_INVALID_ADDRESS_OR_KEY,
            "POOL-10P3: sendmany rejects invalid recipient address"
        );
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(
                server, "sendmany", json::array({json{{recip1.str(), 0.00000001}}}), rpc::RPCAuthRole::ADMIN
            ),
            rpc::RPC_INVALID_PARAMETER,
            "POOL-10P3: sendmany rejects sub-dust amount"
        );

        // 5. sendmany with password-protected vault wallet: rejects wrong/missing password, accepts valid password.
        const std::string vault_path = (dir / "sendmany-vault.dat").string();
        expect(wallet->save_to_file(vault_path, "") && wallet->enable_vault("sendmany-pw"),
               "POOL-10P3 enable vault for password checks");
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(
                server, "sendmany", json::array({json{{recip1.str(), 1.0}}}), rpc::RPCAuthRole::ADMIN
            ),
            rpc::RPC_WALLET_UNLOCK_NEEDED,
            "POOL-10P3: locked vault sendmany without password rejects with RPC_WALLET_UNLOCK_NEEDED"
        );
        expect_rpc_error(
            rpc::RPCServerTestAccess::call(
                server,
                "sendmany",
                json::array({json{{recip1.str(), 1.0}}, "wrong-pw"}),
                rpc::RPCAuthRole::ADMIN
            ),
            rpc::RPC_WALLET_PASSPHRASE_INCORRECT,
            "POOL-10P3: locked vault sendmany with wrong password rejects with RPC_WALLET_PASSPHRASE_INCORRECT"
        );
        const json pw_res = expect_rpc_result(
            rpc::RPCServerTestAccess::call(
                server,
                "sendmany",
                json::array({json{{recip1.str(), 1.0}, {recip2.str(), 1.0}}, "sendmany-pw"}),
                rpc::RPCAuthRole::ADMIN
            ),
            "POOL-10P3: locked vault sendmany with correct password succeeds"
        );
        expect(pw_res.is_string() && pw_res.get<std::string>().size() == 64 && wallet->is_locked(),
               "POOL-10P3: sendmany with password returns txid and re-locks vault on completion");

        // 6. Concurrent sendmany calls serialize cleanly under wallet_lifecycle_mutex_ without double-spending UTXOs.
        expect(wallet->unlock("sendmany-pw", 60), "POOL-10P3 unlock vault for concurrent sendmany");
        constexpr size_t kConcurrentBatches = 4;
        for (size_t i = 0; i < kConcurrentBatches; ++i) {
            const auto cb = core::Transaction::create_coinbase(
                static_cast<Height>(30 + i),
                (i % 2 == 0) ? addr1 : addr2,
                10 * COIN
            );
            expect(chain_state->apply_transaction(cb, static_cast<Height>(30 + i), true),
                   "POOL-10P3 fund distinct UTXO for concurrent sendmany");
        }
        std::atomic<size_t> ready{0};
        std::atomic<bool> go{false};
        std::mutex res_mtx;
        std::vector<std::string> batch_txids;
        std::vector<std::string> batch_errs;
        std::vector<std::thread> workers;
        for (size_t i = 0; i < kConcurrentBatches; ++i) {
            workers.emplace_back([&, i]() {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                const double a1 = 1.0 + 0.01 * static_cast<double>(i);
                const double a2 = 1.5 + 0.01 * static_cast<double>(i);
                const json resp = rpc::RPCServerTestAccess::call(
                    server,
                    "sendmany",
                    json::array({json{{recip1.str(), a1}, {recip2.str(), a2}}}),
                    rpc::RPCAuthRole::ADMIN
                );
                std::lock_guard<std::mutex> lk(res_mtx);
                if (resp.contains("error") && !resp["error"].is_null()) {
                    batch_errs.push_back(resp["error"].dump());
                } else if (resp.contains("result") && resp["result"].is_string()) {
                    batch_txids.push_back(resp["result"].get<std::string>());
                } else {
                    batch_errs.push_back("unexpected response: " + resp.dump());
                }
            });
        }
        while (ready.load(std::memory_order_acquire) != kConcurrentBatches) {
            std::this_thread::yield();
        }
        go.store(true, std::memory_order_release);
        for (auto& w : workers) {
            w.join();
        }
        if (!batch_errs.empty()) {
            throw std::runtime_error("POOL-10P3 concurrent sendmany failed: " + batch_errs.front());
        }
        expect(batch_txids.size() == kConcurrentBatches,
               "POOL-10P3: all concurrent sendmany calls succeeded");
        expect(std::set<std::string>(batch_txids.begin(), batch_txids.end()).size() == kConcurrentBatches,
               "POOL-10P3: all concurrent sendmany txids are distinct");

        std::set<std::pair<Hash256, uint32_t>> spent_outpoints;
        for (const auto& id_hex : batch_txids) {
            Hash256 h{};
            expect(utils::hex_to_hash256_checked(id_hex, h), "POOL-10P3 concurrent txid hex valid");
            core::Transaction tx;
            expect(mempool->get_transaction(h, tx), "POOL-10P3 concurrent sendmany tx in mempool");
            for (const auto& in : tx.inputs) {
                expect(spent_outpoints.emplace(in.prev_tx_hash, in.vout).second,
                       "POOL-10P3: concurrent sendmany calls never double-select the same UTXO");
            }
        }

        wallet->lock();
        node->stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

} // namespace

int main() {
    try {
        test_pool01_gbt_sync_and_peer_guards();
        test_pool04_and_pool17_template_validity_and_tx_cap();
        test_pool08_and_pool05_gbt_metadata_and_delegation_margin();
        test_pool13_submitblock_status_codes();
        test_pool10_concurrent_sendtoaddress_serialization();
        test_pool06_chain_coordinator_priority_and_backpressure();
        test_pool06_peer_manager_tx_budget_and_non_tx_priority();
        test_pool03_instant_block_inv_relay_latency();
        test_pool07_gbt_cache_longpoll_http_priority_and_blocknotify();
        test_pool09_outbound_subnet_diversity_and_addrman();
        test_pool12_rpc_profiles_and_credentials();
        test_pool15_off_mutex_pbkdf2_and_vault_generation();
        test_pool16_in_memory_headers_hashrate_and_mininginfo();
        test_pool10_sendmany_and_multi_address_inputs();
        std::cout << "test_rpc_pool_readiness: ok\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_rpc_pool_readiness failed: " << e.what() << "\n";
        return 1;
    }
}
