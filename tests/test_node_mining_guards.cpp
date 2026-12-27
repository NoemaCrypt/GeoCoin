#include "tcp_test_client.hpp"
#include "geocoin/node/node.hpp"
#include "geocoin/core/merkle.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/optimized_miner.hpp"
#include "geocoin/consensus/proof_of_work.hpp"
#include "geocoin/rpc/rpc_mining_helpers.hpp"
#include "geocoin/rpc/rpc_server.hpp"
#include "rpc_test_utils.hpp"
#include "geocoin/wallet/wallet.hpp"
#include "secure_channel_test_fixture.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>

#ifndef _WIN32
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace geocoin::core {

struct BlockchainTestAccess {
    static Hash256 set_fake_active_tip(Blockchain& blockchain, Height height)
    {
        std::lock_guard lock(blockchain.mutex_);
        auto* prev = blockchain.chain_active_.tip();

        Block block;
        block.header.version = 1;
        block.header.prev_block_hash = prev ? prev->get_block_hash() : Hash256{};
        block.header.timestamp = static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count() - 1
        );
        block.header.bits = prev ? prev->get_bits() : consensus::ProofOfWork::get_initial_bits();

        auto index = std::make_unique<chain::BlockIndex>(block.header);
        index->hash = block.get_hash();
        index->prev = prev;
        index->height = height;
        index->status = chain::BlockStatus::VALID_SCRIPTS;
        index->chain_work = prev ? prev->chain_work + uint256(1) : uint256(1);
        index->build_skip();

        const Hash256 hash = index->hash;
        auto* index_ptr = index.get();
        blockchain.block_index_[hash] = std::move(index);
        blockchain.chain_active_.set_tip(index_ptr);
        return hash;
    }

    static chain::BlockIndex* append_synthetic_active_block(
        Blockchain& blockchain,
        storage::BlockStorage& storage,
        const Address& miner_address,
        const Address& foundation_address
    ) {
        std::lock_guard lock(blockchain.mutex_);
        auto* prev = blockchain.chain_active_.tip();
        const Height next_height = prev ? prev->height + 1 : 0;

        Block block;
        block.header.version = 1;
        block.header.prev_block_hash = prev ? prev->get_block_hash() : Hash256{};
        block.header.timestamp = prev
            ? static_cast<Timestamp>(prev->get_block_time() + consensus::params::TARGET_BLOCK_TIME)
            : 1700000000;
        block.header.bits = consensus::calculate_next_difficulty(prev, block.header.timestamp);
        block.transactions.push_back(Transaction::create_coinbase(
            next_height,
            miner_address,
            consensus::ProofOfWork::calculate_block_reward(next_height),
            0,
            foundation_address
        ));
        block.transactions.front().timestamp = block.header.timestamp;
        block.header.merkle_root = block.calculate_merkle_root();
        block.header.witness_commitment = block.calculate_witness_commitment();

        int32_t file = 0;
        uint32_t pos = 0;
        if (!storage.save_block_with_pos(block, next_height, file, pos, false)) {
            throw std::runtime_error("append_synthetic_active_block failed to save block");
        }
        auto index = std::make_unique<chain::BlockIndex>(block.header);
        index->hash = block.get_hash();
        index->prev = prev;
        index->height = next_height;
        index->block_pos.file = file;
        index->block_pos.pos = pos;
        index->status = chain::BlockStatus::HAVE_DATA | chain::BlockStatus::VALID_TRANSACTIONS;
        index->chain_work = consensus::calculate_chainwork(prev, block.header.bits);
        index->build_skip();

        auto* index_ptr = index.get();
        blockchain.block_index_[index->hash] = std::move(index);
        consensus::ValidationState vs;
        if (!blockchain.connect_tip(vs, index_ptr)) {
            throw std::runtime_error("append_synthetic_active_block failed connect_tip: " +
                                     vs.get_reject_reason());
        }
        return index_ptr;
    }
};

} // namespace geocoin::core

namespace geocoin::state {

struct ChainStateTestAccess {
    static void seed_interest_pool(ChainState& state, Amount amount, const Address& holder)
    {
        std::lock_guard<std::recursive_mutex> lock(state.mutex_);
        state.interest_pool_balance_ = amount;

        UTXO utxo;
        utxo.tx_hash = {};
        utxo.tx_hash[0] = 0xe1;
        utxo.vout = 0;
        utxo.value = 200 * COIN;
        utxo.address = holder;
        utxo.height = 1;
        utxo.is_coinbase = false;
        state.add_utxo(utxo);
    }
};

} // namespace geocoin::state

namespace geocoin::node {

struct NodeTestAccess {
    static core::Block create_mining_block(Node& node)
    {
        return node.create_mining_block();
    }

    static uint32_t calculate_next_difficulty(Node& node, Timestamp block_timestamp)
    {
        return node.calculate_next_difficulty(block_timestamp);
    }

    static Height get_best_peer_height(Node& node, Height floor_height)
    {
        return node.get_best_peer_height(floor_height);
    }

    static void set_fake_mining_stats(
        Node& node,
        size_t mining_threads,
        uint64_t total_hashes,
        uint64_t last_reported_hashes,
        double current_hashrate,
        std::chrono::milliseconds elapsed
    ) {
        node.mining_ = true;
        node.mining_threads_.clear();
        node.mining_threads_.resize(mining_threads);
        node.mining_threads_requested_ = mining_threads;
        node.mining_threads_spawned_ = mining_threads;
        node.mining_threads_active_.store(mining_threads);
        {
            std::lock_guard<std::mutex> lock(node.mining_stats_mutex_);
            node.total_hashes_.store(total_hashes, std::memory_order_relaxed);
            node.last_reported_hashes_ = last_reported_hashes;
            node.current_hashrate_ = current_hashrate;
            node.mining_last_hashrate_time_ = std::chrono::steady_clock::now() - elapsed;
        }
    }

    static void clear_fake_mining(Node& node)
    {
        node.mining_ = false;
        node.mining_threads_.clear();
        node.mining_threads_active_.store(0);
        std::lock_guard<std::mutex> lock(node.mining_stats_mutex_);
        node.current_hashrate_ = 0.0;
        node.last_reported_hashes_ = 0;
        node.total_hashes_.store(0, std::memory_order_relaxed);
    }

    // Mirrors what a mining worker does when it terminates on an exception
    // (and what the update loop does on a runtime failure): the flag drops
    // while the std::thread objects stay joinable in mining_threads_.
    static void simulate_worker_self_termination(Node& node)
    {
        node.mining_.store(false, std::memory_order_release);
    }

    static size_t tracked_mining_threads(Node& node)
    {
        std::lock_guard<std::mutex> lock(node.mining_control_mutex_);
        return node.mining_threads_.size();
    }

    static std::shared_ptr<storage::BlockStorage> block_storage(Node& node)
    {
        return node.block_storage_;
    }

    static void set_pruned_retention_for_floor_test(Node& node, Height retention)
    {
        std::lock_guard<std::mutex> lock(node.lifecycle_control_mutex_);
        node.config_.pruned_block_retention = retention;
    }

    static void run_pruning(Node& node)
    {
        node.prune_old_block_bodies_if_needed();
    }
};

} // namespace geocoin::node

namespace geocoin::network {

struct PeerManagerTestAccess {
    static bool force_authenticated_ready(
        PeerManager& manager,
        const std::string& address,
        Height height
    ) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto it = manager.peers_.find(address);
        if (it == manager.peers_.end() || !it->second.peer) {
            return false;
        }

        auto secure_fixture = geocoin::test::make_secure_channel_fixture();
        if (!it->second.peer->activate_secure_channel(std::move(secure_fixture.peer_keys))) {
            return false;
        }
        it->second.channel_binding = secure_fixture.channel_binding;
        it->second.secure_established = true;

        auto session = std::make_shared<AuthSession>();
        session->session_id = {};
        session->role = AuthRole::PROVER;
        session->status = AuthStatus::COMPLETED;
        session->current_round = 3;
        session->started_at = std::chrono::steady_clock::now();
        session->last_activity = session->started_at;
        session->channel_binding = secure_fixture.channel_binding;
        it->second.auth_session = std::move(session);

        auto info = it->second.peer->get_info();
        info.height = height;
        it->second.peer->update_info(info);
        it->second.peer->set_state(PeerState::READY);
        it->second.last_message_at = std::chrono::steady_clock::now();
        it->second.last_useful_message_at = it->second.last_message_at;
        return true;
    }
};

} // namespace geocoin::network

namespace {

void expect(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::filesystem::path make_temp_dir(const std::string& name)
{
    const auto path = std::filesystem::temp_directory_path()
        / (name + "-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::remove_all(path);
    std::filesystem::create_directories(path);
    return path;
}

geocoin::bytes make_key(uint8_t seed)
{
    geocoin::bytes key(32);
    for (size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<uint8_t>(seed + i);
    }
    return key;
}

geocoin::Hash256 hash_from_seed(uint8_t seed)
{
    geocoin::Hash256 hash{};
    for (size_t i = 0; i < hash.size(); ++i) {
        hash[i] = static_cast<geocoin::byte>(seed + i * 17);
    }
    return hash;
}

class SocketPair {
public:
    SocketPair()
    {
        int fds[2] = {-1, -1};
        if (!geocoin::test::make_test_socket_pair(fds)) {
            throw std::runtime_error("socketpair failed");
        }
        peer_fd_ = fds[0];
        read_fd_ = fds[1];
    }

    ~SocketPair()
    {
        if (peer_fd_ >= 0) {
            geocoin::test::close_test_socket(peer_fd_);
        }
        if (read_fd_ >= 0) {
            geocoin::test::close_test_socket(read_fd_);
        }
    }

    int take_peer_fd()
    {
        int fd = peer_fd_;
        peer_fd_ = -1;
        return fd;
    }

    bool activate_peer_channel(geocoin::network::Peer& peer)
    {
        auto fixture = geocoin::test::make_secure_channel_fixture();
        remote_channel_ = std::move(fixture.remote_channel);
        if (!peer.activate_secure_channel(std::move(fixture.peer_keys))) {
            remote_channel_.reset();
            return false;
        }
        return true;
    }

private:
    int peer_fd_ = -1;
    int read_fd_ = -1;
    std::unique_ptr<geocoin::network::SecureChannel> remote_channel_;
};

geocoin::node::NodeConfig base_config(const std::filesystem::path& dir)
{
    geocoin::node::NodeConfig config;
    config.data_dir = dir.string();
    config.enable_auto_connect = false;
    config.enable_p2p_listen = false;
    config.enable_mining = false;
    return config;
}

void test_not_running_rejects_start_mining()
{
    const auto dir = make_temp_dir("geocoin-node-mining-not-running");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet wallet;
        expect(wallet.initialize(make_key(42)), "wallet initializes for non-running overload");

        geocoin::node::Node node(base_config(dir));
        expect(!node.start_mining(), "start_mining rejects non-running node");
        expect(!node.start_mining(0, wallet.get_address()),
               "start_mining overload rejects non-running node after clamping zero threads");
        expect(node.get_config().mining_threads == 1,
               "start_mining overload clamps zero requested threads to one");
        node.stop_mining();
        expect(!node.is_mining(), "stop_mining is a no-op when mining is inactive");
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_running_without_address_rejects_start_mining()
{
    const auto dir = make_temp_dir("geocoin-node-mining-no-address");
    std::error_code ec;
    try {
        geocoin::node::Node node(base_config(dir));
        expect(node.start(make_key(1)), "isolated node starts");
        expect(!node.start_mining(), "start_mining rejects missing mining address");
        expect(!node.get_status().mining, "node remains non-mining after missing address");
        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_sync_target_blocks_start_mining()
{
    const auto dir = make_temp_dir("geocoin-node-mining-sync-target");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet wallet;
        expect(wallet.initialize(make_key(43)), "wallet initializes for sync target guard");

        auto config = base_config(dir);
        config.network = "degree-load";
        config.mining_address = wallet.get_address();
        const size_t safe_thread_limit = geocoin::node::cpu_mining_thread_limit();
        config.mining_threads = safe_thread_limit + 10;

        geocoin::node::Node node(config);
        expect(node.start(make_key(3)), "isolated node starts for sync target guard");
        auto block = geocoin::node::NodeTestAccess::create_mining_block(node);
        const auto parent = node.get_blockchain()->get_active_tip_snapshot();
        std::atomic<bool> mining{true};
        std::atomic<uint64_t> hashes{0};
        geocoin::consensus::OptimizedMiner miner;
        expect(miner.mine_block_optimized(block, block.header.bits,
                   static_cast<uint32_t>(parent.median_time_past), parent.hash, parent.height + 1,
                   4096, &mining, -1, &hashes), "mine a valid header for the sync guard");

        SocketPair sockets;
        auto peer = std::make_shared<geocoin::network::Peer>("127.0.0.1:3030", sockets.take_peer_fd());
        expect(sockets.activate_peer_channel(*peer),
               "sync guard peer uses an active secure channel");
        auto info = peer->get_info();
        info.height = 2;
        peer->update_info(info);
        peer->set_state(geocoin::network::PeerState::READY);

        expect(node.get_sync_manager()->start_sync(peer, 2), "sync manager accepts ahead peer");
        expect(!node.get_status().mining_blocked_by_sync,
               "unvalidated discovery cannot pause mining while waiting for headers");
        expect(node.get_sync_manager()->handle_headers(peer, {block.header}),
               "sync guard receives a real validated header before blocking mining");
        const auto status = node.get_status();
        expect(status.syncing, "node status reports sync in progress");
        expect(status.mining_blocked_by_sync, "status blocks mining by sync target");
        expect(!node.start_mining(), "start_mining rejects while sync target is ahead");
        expect(node.get_config().mining_threads == safe_thread_limit,
               "start_mining clamps thread count before sync guard returns");
        expect(!node.is_mining(), "sync target rejection does not start mining thread");

        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_zero_threads_rejects_start_mining()
{
    const auto dir = make_temp_dir("geocoin-node-mining-zero-threads");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet wallet;
        expect(wallet.initialize(make_key(42)), "wallet initializes");

        auto config = base_config(dir);
        config.mining_address = wallet.get_address();
        config.mining_threads = 0;

        geocoin::node::Node node(config);
        expect(node.start(make_key(2)), "isolated node starts for zero-thread guard");
        expect(!node.start_mining(), "start_mining rejects zero mining threads");
        expect(!node.get_status().mining, "node remains non-mining after zero-thread rejection");
        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_mining_block_template_helpers()
{
    const auto dir = make_temp_dir("geocoin-node-mining-template");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet wallet;
        expect(wallet.initialize(make_key(44)), "wallet initializes for mining template");

        auto config = base_config(dir);
        config.mining_address = wallet.get_address();
        config.mining_threads = 1;

        geocoin::node::Node node(config);
        expect(node.start(make_key(5)), "isolated node starts for mining template");
        const auto tip = node.get_blockchain()->get_tip();
        expect(tip != nullptr, "mining template has active tip");

        const auto block = geocoin::node::NodeTestAccess::create_mining_block(node);
        expect(block.header.version == 1, "mining template sets block version");
        expect(block.header.prev_block_hash == tip->get_block_hash(),
               "mining template points to active tip");
        expect(block.header.bits == geocoin::node::NodeTestAccess::calculate_next_difficulty(
                   node,
                   block.header.timestamp
               ),
               "mining template uses node difficulty helper");
        expect(block.header.geo_tag != 0, "mining template computes geo tag from previous tip");
        expect(block.transactions.size() == 1, "empty mempool template contains only coinbase");
        expect(block.transactions[0].is_coinbase(), "first mining transaction is coinbase");
        expect(!block.transactions[0].outputs.empty(), "coinbase has at least one output");
        expect(block.transactions[0].outputs[0].address == wallet.get_address(),
               "coinbase pays configured mining address");

        std::vector<geocoin::Hash256> tx_hashes;
        tx_hashes.reserve(block.transactions.size());
        for (const auto& tx : block.transactions) {
            tx_hashes.push_back(tx.get_hash());
        }
        expect(block.header.merkle_root == geocoin::core::compute_merkle_root(tx_hashes),
               "mining template merkle root matches transactions");
        expect(block.header.witness_commitment == block.calculate_witness_commitment(),
               "mining template witness commitment matches transactions");

        const auto due_height =
            geocoin::consensus::params::INTEREST_POOL_ACTIVATION_HEIGHT +
            geocoin::consensus::params::INTEREST_DISTRIBUTION_INTERVAL;
        const auto fake_tip_hash = geocoin::core::BlockchainTestAccess::set_fake_active_tip(
            *node.get_blockchain(),
            due_height - 1
        );
        node.get_chain_state()->set_height(due_height - 1);
        node.get_chain_state()->set_tip_hash(fake_tip_hash);
        geocoin::state::ChainStateTestAccess::seed_interest_pool(
            *node.get_chain_state(),
            100 * geocoin::COIN,
            wallet.get_address()
        );

        const auto expect_due_interest = [&](const geocoin::core::Block& due_block, const char* label) {
            expect(due_block.header.prev_block_hash == fake_tip_hash, label);
            expect(due_block.transactions.size() >= 2, label);
            expect(due_block.transactions[1].type ==
                       geocoin::core::TransactionType::INTEREST_DISTRIBUTION,
                   label);
            const auto count = std::count_if(
                due_block.transactions.begin(),
                due_block.transactions.end(),
                [](const auto& tx) {
                    return tx.type == geocoin::core::TransactionType::INTEREST_DISTRIBUTION;
                }
            );
            expect(count == 1, label);
            expect(due_block.header.witness_commitment == due_block.calculate_witness_commitment(), label);
        };

        const auto due_node_block = geocoin::node::NodeTestAccess::create_mining_block(node);
        expect_due_interest(due_node_block, "node due-height template includes one interest tx at index 1");

        const auto due_rpc_block = geocoin::rpc::build_block_template(
            node.get_blockchain().get(),
            node.get_chain_state().get(),
            node.get_mempool().get(),
            wallet.get_address()
        );
        expect_due_interest(due_rpc_block, "RPC due-height template includes one interest tx at index 1");

        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_committed_chain_events_are_fifo()
{
    const auto dir = make_temp_dir("geocoin-node-chain-events");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet wallet;
        expect(wallet.initialize(make_key(0x5a)), "chain-event wallet initializes");

        auto config = base_config(dir);
        config.network = "degree-test";
        config.mining_address = wallet.get_address();
        geocoin::node::Node node(config);
        expect(node.start(make_key(0x5b)), "chain-event node starts");

        std::mutex events_mutex;
        std::condition_variable events_ready;
        std::vector<std::pair<uint64_t, geocoin::Height>> events;
        node.set_chain_mutation_event_callback(
            [&](const geocoin::services::ChainMutationEvent& event) {
                if (event.kind !=
                    geocoin::services::ChainMutationEventKind::ACTIVE_CHAIN_CHANGED) {
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(events_mutex);
                    events.emplace_back(event.sequence, event.transition.new_height);
                }
                events_ready.notify_one();
            }
        );

        auto mine_and_submit = [&]() {
            auto block = geocoin::node::NodeTestAccess::create_mining_block(node);
            const auto parent = node.get_blockchain()->get_active_tip_snapshot();
            expect(parent.index != nullptr, "chain-event template has parent index");
            std::atomic<bool> mining{true};
            std::atomic<uint64_t> hashes{0};
            geocoin::consensus::OptimizedMiner miner;
            expect(miner.mine_block_optimized(
                       block,
                       block.header.bits,
                       static_cast<uint32_t>(parent.median_time_past),
                       parent.hash,
                       parent.height + 1,
                       4096,
                       &mining,
                       -1,
                       &hashes),
                   "chain-event block mines within unit-test budget");
            const auto submission = node.process_block(block);
            expect(submission.is_accepted() && submission.active_tip_changed &&
                       submission.block_is_active,
                   "mined block commits through the node mutation port");
            return submission.event_sequence;
        };

        const uint64_t first_sequence = mine_and_submit();
        const uint64_t second_sequence = mine_and_submit();
        expect(second_sequence > first_sequence,
               "coordinator assigns monotonically increasing event sequences");

        {
            std::unique_lock<std::mutex> lock(events_mutex);
            expect(events_ready.wait_for(lock, std::chrono::seconds(2), [&]() {
                       return events.size() == 2;
                   }),
                   "event dispatcher drains both committed block events");
            expect(events[0] == std::make_pair(first_sequence, geocoin::Height{1}) &&
                       events[1] == std::make_pair(second_sequence, geocoin::Height{2}),
                   "chain observers receive commits in writer order");
        }

        node.clear_chain_mutation_event_callback();
        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_start_stop_mining_with_tiny_cooperative_batch()
{
    const auto dir = make_temp_dir("geocoin-node-mining-start-stop-tiny");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet wallet;
        expect(wallet.initialize(make_key(45)), "wallet initializes for tiny mining lifecycle");

        auto config = base_config(dir);
        config.mining_address = wallet.get_address();
        config.mining_threads = 1;
        config.mining_sha256_backend = "invalid-test-backend";
        config.mining_cooperative_batch_iterations = 1;
        config.mining_cooperative_pause_us = 20000;

        geocoin::node::Node node(config);
        expect(node.start(make_key(6)), "isolated node starts for tiny mining lifecycle");
        expect(node.start_mining(), "start_mining succeeds with one tiny cooperative worker");
        expect(node.is_mining(), "node reports mining after successful start");
        expect(node.get_config().mining_sha256_backend == "auto",
               "unknown mining backend falls back to auto");
        geocoin::wallet::Wallet other_wallet;
        expect(other_wallet.initialize(make_key(46)), "alternate payout wallet initializes");
        expect(!node.start_mining(2, other_wallet.get_address()),
               "duplicate mining start is rejected");
        const auto active_config = node.get_config();
        expect(active_config.mining_threads == 1 &&
                   active_config.mining_address == wallet.get_address(),
               "rejected mining start cannot mutate the active session configuration");

        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        auto status = node.get_status();
        expect(status.mining, "status reports tiny miner active");
        expect(status.mining_threads == 1, "status reports one tiny mining thread");

        std::thread first_stop([&node]() { node.stop_mining(); });
        std::thread second_stop([&node]() { node.stop_mining(); });
        first_stop.join();
        second_stop.join();
        expect(!node.is_mining(), "concurrent stop_mining calls serialize and clear mining flag");
        status = node.get_status();
        expect(!status.mining, "status reports miner stopped");
        expect(status.hashrate == 0.0, "stopped miner reports zero hashrate");

        expect(node.start_mining(), "mining can restart after a concurrent managed stop");
        node.stop_mining();

        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_restart_after_worker_self_termination_reaps_stale_threads()
{
    const auto dir = make_temp_dir("geocoin-node-mining-worker-exit");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet wallet;
        expect(wallet.initialize(make_key(47)), "wallet initializes for worker-exit lifecycle");

        auto config = base_config(dir);
        config.mining_address = wallet.get_address();
        config.mining_threads = 1;
        config.mining_cooperative_batch_iterations = 1;
        config.mining_cooperative_pause_us = 20000;

        geocoin::node::Node node(config);
        expect(node.start(make_key(7)), "isolated node starts for worker-exit lifecycle");
        expect(node.start_mining(), "first mining session starts");
        expect(geocoin::node::NodeTestAccess::tracked_mining_threads(node) == 1,
               "first session tracks one worker");

        // The worker exits on its own; nobody calls stop_mining() in between.
        geocoin::node::NodeTestAccess::simulate_worker_self_termination(node);
        for (int i = 0; i < 100 && node.get_status().mining; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        expect(!node.is_mining(), "self-terminated session reports mining stopped");

        // Regression: restarting used to append new workers behind the stale
        // joinable thread objects, so get_status() over-reported the thread
        // count and stale handles lingered until the next stop_mining().
        expect(node.start_mining(), "mining restarts after a worker self-terminated");
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        const auto status = node.get_status();
        expect(status.mining, "restarted session reports mining");
        expect(status.mining_threads == 1, "restarted session reports only its own worker");
        expect(geocoin::node::NodeTestAccess::tracked_mining_threads(node) == 1,
               "stale worker handles are reaped before a new session starts");

        node.stop_mining();
        expect(!node.is_mining(), "restarted session stops cleanly");
        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_status_ibd_and_pruning_guards()
{
    const auto dir = make_temp_dir("geocoin-node-status-pruning");
    std::error_code ec;
    try {
        {
            geocoin::node::Node node(base_config(dir));
            expect(!node.is_running(), "fresh node is not running before start");
            const auto info = node.get_pruned_data_info();
            expect(!info.enabled && info.first_available_height == 0,
                   "full non-started node reports unpruned data info");
            expect(!node.is_height_pruned_for_api(0), "full node never reports height pruned");
            geocoin::Height out_height = 123;
            expect(!node.is_block_pruned_for_api({}, &out_height),
                   "full non-started node reports block unpruned");
            expect(out_height == 123, "unpruned missing block leaves output height untouched");
        }

        auto config = base_config(dir);
        config.node_type = geocoin::node::NodeType::PRUNED;
        config.pruned_block_retention = 10;
        config.pruned_delete_old_blocks = false;
        config.pruned_delete_old_indexes = false;

        geocoin::node::Node node(config);
        expect(node.start(make_key(4)), "isolated pruned node starts");
        const auto status = node.get_status();
        expect(status.running, "started node status reports running");
        expect(status.current_height == 0, "started isolated node begins at genesis height");
        expect(status.target_height == 0, "started isolated node has no sync target");
        expect(status.initial_sync_complete, "started isolated node has no peer sync pending");
        expect(!status.mining && status.hashrate == 0.0, "non-mining status has zero hashrate");
        expect(node.is_initial_block_download(), "genesis-only node reports initial block download");

        const auto pruned = node.get_pruned_data_info();
        expect(pruned.enabled && pruned.retention == 10 && pruned.tip_height == 0,
               "pruned node reports configured retention and tip");
        expect(pruned.first_available_height == 0, "genesis pruned node first available height is zero");
        expect(!node.is_height_pruned_for_api(0), "genesis height is available on pruned node");

        geocoin::Height missing_height = 77;
        expect(!node.is_block_pruned_for_api(hash_from_seed(0x44), &missing_height),
               "missing block is not reported as pruned");
        expect(missing_height == 77, "missing block leaves output height untouched");

        const std::string error = node.describe_pruned_api_error(5);
        expect(error.find("10") != std::string::npos, "pruned error includes retention");
        expect(error.find("5") != std::string::npos, "pruned error includes requested height");

        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_status_treats_authenticated_peer_height_as_untrusted_hint()
{
    const auto dir = make_temp_dir("geocoin-node-status-peer-height");
    std::error_code ec;
    try {
        geocoin::node::Node node(base_config(dir));
        expect(node.start(make_key(0x54)), "isolated node starts for authenticated peer status test");

        SocketPair sockets;
        auto peer_manager = node.get_peer_manager();
        const std::string address = "127.0.0.88:3030";
        expect(peer_manager->add_inbound_peer(sockets.take_peer_fd(), address, make_key(0x55)),
               "inbound peer can be attached for status height test");
        expect(geocoin::network::PeerManagerTestAccess::force_authenticated_ready(
                   *peer_manager,
                   address,
                   17
               ),
               "test peer can be marked authenticated and ready");

        expect(geocoin::node::NodeTestAccess::get_best_peer_height(node, 3) == 17,
               "best peer height uses authenticated peer height");
        const auto status = node.get_status();
        expect(status.current_height == 0, "started status peer-height test begins at genesis height");
        expect(status.connected_peers == 1, "status reports connected peer count");
        expect(status.authenticated_peers == 1, "status reports authenticated peer count");
        expect(status.best_peer_height == 17,
               "status exposes the peer-advertised height as diagnostics");
        expect(status.target_height == 0,
               "peer-advertised height does not become a validated sync target");
        expect(status.initial_sync_complete,
               "an advertisement alone does not falsify validated sync completion");
        expect(!status.mining_blocked_by_sync,
               "an advertisement alone cannot permanently disable mining");

        node.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_status_hashrate_without_starting_miner()
{
    const auto dir = make_temp_dir("geocoin-node-status-hashrate");
    std::error_code ec;
    try {
        geocoin::node::Node node(base_config(dir));

        geocoin::node::NodeTestAccess::set_fake_mining_stats(
            node,
            2,
            1000,
            100,
            10.0,
            std::chrono::milliseconds(1000)
        );
        auto status = node.get_status();
        expect(status.mining, "fake mining status reports mining");
        expect(status.mining_threads == 2, "fake mining status reports thread count");
        expect(status.hashrate > 400.0 && status.hashrate < 500.0,
               "hashrate is smoothed from positive hash delta");

        geocoin::node::NodeTestAccess::set_fake_mining_stats(
            node,
            1,
            1000,
            2000,
            100.0,
            std::chrono::milliseconds(1000)
        );
        status = node.get_status();
        expect(status.mining_threads == 1, "fake mining status updates thread count");
        expect(status.hashrate > 40.0 && status.hashrate < 60.0,
               "hashrate reset branch treats wrapped counters as zero delta");

        geocoin::node::NodeTestAccess::clear_fake_mining(node);
        status = node.get_status();
        expect(!status.mining, "fake mining status can be cleared");
        expect(status.hashrate == 0.0, "non-mining status resets reported hashrate");
        expect(status.mining_threads == 0, "non-mining status reports zero threads");

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_f_node_10_invalid_mining_address_rejected_without_config_mutation()
{
    const auto dir = make_temp_dir("geocoin-fnode10-invalid-mining-addr");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet valid_wallet;
        expect(valid_wallet.initialize(make_key(0x7a)), "F-NODE-10 valid wallet initializes");
        const geocoin::Address valid_addr = valid_wallet.get_address();

        // 1. start_mining(threads, invalid_address) rejects WITHOUT mutating config_.
        {
            auto config = base_config(dir / "overload");
            config.network = "degree-load";
            config.mining_address = valid_addr;
            config.mining_threads = 1;
            config.enable_mining = false;

            geocoin::node::Node node(config);
            expect(node.start(make_key(0x7b)), "F-NODE-10 node starts");

            expect(!node.start_mining(4, geocoin::Address("GEOinvalid-checksum-address")),
                   "F-NODE-10 start_mining overload rejects invalid address");
            auto after_invalid = node.get_config();
            expect(after_invalid.mining_threads == 1 &&
                       after_invalid.mining_address == valid_addr &&
                       !after_invalid.enable_mining,
                   "F-NODE-10 invalid address rejection leaves config_ untouched");
            expect(!node.is_mining() && !node.get_status().mining_error.empty(),
                   "F-NODE-10 invalid address rejection does not start workers and records error");

            expect(!node.start_mining(4, geocoin::Address("")),
                   "F-NODE-10 start_mining overload rejects empty address");
            auto after_empty = node.get_config();
            expect(after_empty.mining_threads == 1 &&
                       after_empty.mining_address == valid_addr &&
                       !after_empty.enable_mining,
                   "F-NODE-10 empty address rejection leaves config_ untouched");

            node.stop();
        }

        // 2. start_mining() with preconfigured invalid address rejects in start_mining_unlocked().
        {
            auto config = base_config(dir / "preconfigured");
            config.network = "degree-load";
            config.mining_address = geocoin::Address("GEOnot-a-valid-address");
            config.mining_threads = 1;

            geocoin::node::Node node(config);
            expect(node.start(make_key(0x7c)), "F-NODE-10 preconfigured node starts");
            expect(!node.start_mining(),
                   "F-NODE-10 start_mining_unlocked rejects invalid configured mining address");
            expect(!node.is_mining() &&
                       node.get_status().mining_error == "Invalid mining address",
                   "F-NODE-10 start_mining_unlocked records invalid address error without spawning workers");
            node.stop();
        }

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_f_node_02_runtime_pruning_floors_preserve_reorg_and_daa_windows()
{
    const auto dir = make_temp_dir("geocoin-fnode02-pruning-floors");
    std::error_code ec;
    try {
        geocoin::wallet::Wallet miner_wallet;
        expect(miner_wallet.initialize(make_key(0x7d)), "F-NODE-02 miner wallet initializes");
        const auto miner_addr = miner_wallet.get_address();

        // 1. Fixed-difficulty network (degree-load):
        //    body floor = MAX_REORG_DEPTH + 1 = 145
        //    index floor = MAX_REORG_DEPTH + MEDIAN_TIME_SPAN = 155
        {
            auto config = base_config(dir / "fixed");
            config.network = "degree-load";
            config.node_type = geocoin::node::NodeType::PRUNED;
            config.pruned_block_retention = geocoin::consensus::params::MAX_REORG_DEPTH + 1;
            config.pruned_delete_old_blocks = true;
            config.pruned_delete_old_indexes = true;

            geocoin::node::Node node(config);
            expect(node.start(make_key(0x7e)), "F-NODE-02 fixed-diff pruned node starts");
            auto storage = geocoin::node::NodeTestAccess::block_storage(node);
            auto blockchain = node.get_blockchain();
            const auto foundation = node.get_chain_state()->get_foundation_address();

            std::vector<geocoin::Hash256> hashes{blockchain->get_tip()->get_block_hash()};
            constexpr geocoin::Height kFixedTip = 160;
            for (geocoin::Height h = 1; h <= kFixedTip; ++h) {
                auto* idx = geocoin::core::BlockchainTestAccess::append_synthetic_active_block(
                    *blockchain, *storage, miner_addr, foundation);
                hashes.push_back(idx->get_block_hash());
            }

            // Force retention below floor to verify runtime clamp in node_pruning.cpp!
            geocoin::node::NodeTestAccess::set_pruned_retention_for_floor_test(node, 10);
            geocoin::node::NodeTestAccess::run_pruning(node);

            // Body retention clamped to 145 -> keep_from = 160 - 145 + 1 = 16 -> 0..15 pruned, 16..160 kept.
            expect(!storage->has_block(hashes[15]),
                   "F-NODE-02 fixed-diff body pruning removes height tip - 145");
            expect(storage->has_block(hashes[16]),
                   "F-NODE-02 fixed-diff body pruning retains last 145 block bodies (MAX_REORG_DEPTH + 1)");

            // Index retention clamped to 155 -> keep_from = 160 - 155 + 1 = 6 -> anchor at height 5.
            geocoin::storage::BlockStorage::PrunedIndexAnchor anchor;
            expect(storage->get_pruned_index_anchor(anchor) &&
                       anchor.height == 5 && anchor.hash == hashes[5],
                   "F-NODE-02 fixed-diff index pruning clamps retention floor to 155 (anchor height 5)");

            node.stop();
        }

        // Reopen the same database with a wider API window. Indexes 6..15
        // survived pruning but their bodies cannot be served.
        {
            auto config = base_config(dir / "fixed");
            config.network = "degree-load";
            config.node_type = geocoin::node::NodeType::PRUNED;
            config.pruned_block_retention = 200;
            auto node = std::make_shared<geocoin::node::Node>(config);
            expect(node->start(make_key(0x7e)), "restart with larger retention");
            const auto info = node->get_pruned_data_info();
            expect(info.tip_height == 160 && info.first_available_height == 16 &&
                   node->is_height_pruned_for_api(15) && !node->is_height_pruned_for_api(16),
                   "restart preserves the physical boundary of retained bodies");

            const auto components = node->component_handle();
            geocoin::rpc::RPCServer server;
            expect(server.set_context(geocoin::rpc::RPCServerContext{
                .blockchain = components.blockchain,
                .chain_state = components.chain_state,
                .mempool = components.mempool,
                .node_services = components.services,
            }), "install restarted pruned RPC context");
            const auto port = geocoin::test::find_free_port();
            expect(server.start("127.0.0.1", port, "admin", "admin-pass", "miner", "miner-pass"),
                   "start pruned RPC");
            using geocoin::test::json;
            const auto rpc = [port](const std::string& method, const json& params = json::array(), bool pruned = false) {
                const std::string role = method == "getnetworkhashps" ? "miner" : "admin";
                const auto response = geocoin::test::send_rpc(port, role, role + "-pass", method, params);
                if (pruned) {
                    expect(response.body.at("error").at("code") == geocoin::rpc::RPC_MISC_ERROR,
                           "RPC rejects requests below the retained range");
                    return json{};
                }
                if (!response.body.contains("result")) {
                    throw std::runtime_error(method + " failed: " + response.body.dump());
                }
                return response.body.at("result");
            };
            const auto range = rpc("getprunedrange");
            expect(range.at("first_available_height") == 16 && range.at("available_blocks") == 145,
                   "getprunedrange reports only surviving bodies");
            const auto missing = rpc("getblockavailability", {15});
            const auto kept = rpc("getblockavailability", {16});
            expect(missing.at("found") && missing.at("pruned") && !missing.at("available"),
                   "indexed block without a body remains unavailable");
            expect(kept.at("found") && !kept.at("pruned") && kept.at("available"),
                   "first retained block is available");
            expect(rpc("getblockavailability", json::array({missing.at("hash")})).at("available") == false,
                   "availability by hash agrees with height");
            const auto listed = rpc("getavailableblocks", {15, 2});
            expect(listed.at("start") == 16 && listed.at("blocks").at(0).at("available"),
                   "block list starts at first available body");
            rpc("getblockbyheight", {15, false}, true);
            expect(rpc("getblockbyheight", {16, false}).is_string(),
                   "block reads match advertised availability");
            rpc("getnetworkhashps", {1, 16}, true);
            expect(rpc("getnetworkhashps", {1, 17}).get<double>() > 0.0,
                   "hashrate requires two available endpoints");
            server.stop();
            node->stop();
        }

        // 2. Dynamic-difficulty network (degree-test):
        //    body floor = MAX_REORG_DEPTH + 1 = 145
        //    index floor = MAX_REORG_DEPTH + MEDIAN_TIME_SPAN + DIFFICULTY_DAA_WINDOW = 215
        {
            auto config = base_config(dir / "dynamic");
            config.network = "degree-test";
            config.node_type = geocoin::node::NodeType::PRUNED;
            config.pruned_block_retention = geocoin::consensus::params::MAX_REORG_DEPTH + 1;
            config.pruned_delete_old_blocks = true;
            config.pruned_delete_old_indexes = true;

            geocoin::node::Node node(config);
            expect(node.start(make_key(0x7f)), "F-NODE-02 dynamic-diff pruned node starts");
            auto storage = geocoin::node::NodeTestAccess::block_storage(node);
            auto blockchain = node.get_blockchain();
            const auto foundation = node.get_chain_state()->get_foundation_address();

            std::vector<geocoin::Hash256> hashes{blockchain->get_tip()->get_block_hash()};
            constexpr geocoin::Height kDynTip = 220;
            for (geocoin::Height h = 1; h <= kDynTip; ++h) {
                auto* idx = geocoin::core::BlockchainTestAccess::append_synthetic_active_block(
                    *blockchain, *storage, miner_addr, foundation);
                hashes.push_back(idx->get_block_hash());
            }

            geocoin::node::NodeTestAccess::set_pruned_retention_for_floor_test(node, 10);
            geocoin::node::NodeTestAccess::run_pruning(node);

            // Body retention clamped to 145 -> keep_from = 220 - 145 + 1 = 76 -> 0..75 pruned, 76..220 kept.
            expect(!storage->has_block(hashes[75]),
                   "F-NODE-02 dynamic-diff body pruning removes height tip - 145");
            expect(storage->has_block(hashes[76]),
                   "F-NODE-02 dynamic-diff body pruning retains last 145 block bodies");

            // Index retention clamped to 215 -> keep_from = 220 - 215 + 1 = 6 -> anchor at height 5.
            geocoin::storage::BlockStorage::PrunedIndexAnchor anchor;
            expect(storage->get_pruned_index_anchor(anchor) &&
                       anchor.height == 5 && anchor.hash == hashes[5],
                   "F-NODE-02 dynamic-diff index pruning clamps retention floor to 215 (anchor height 5)");

            // Verify DAA + MTP remain computable at the worst-case MAX_REORG_DEPTH fork point (height 76)!
            const auto* worst_fork_parent = blockchain->find_block_index(hashes[76]);
            expect(worst_fork_parent != nullptr, "F-NODE-02 worst-case reorg fork point retained");
            uint32_t next_bits = 0;
            expect(geocoin::consensus::try_calculate_next_difficulty(
                       worst_fork_parent,
                       worst_fork_parent->get_block_time() + geocoin::consensus::params::TARGET_BLOCK_TIME,
                       next_bits),
                   "F-NODE-02 dynamic-diff index floor preserves F-CONS-03 DAA+MTP context at MAX_REORG_DEPTH");

            node.stop();
        }

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

} // namespace

int main()
{
    try {
        test_not_running_rejects_start_mining();
        test_running_without_address_rejects_start_mining();
        test_sync_target_blocks_start_mining();
        test_zero_threads_rejects_start_mining();
        test_mining_block_template_helpers();
        test_committed_chain_events_are_fifo();
        test_start_stop_mining_with_tiny_cooperative_batch();
        test_restart_after_worker_self_termination_reaps_stale_threads();
        test_status_ibd_and_pruning_guards();
        test_status_treats_authenticated_peer_height_as_untrusted_hint();
        test_status_hashrate_without_starting_miner();
        test_f_node_10_invalid_mining_address_rejected_without_config_mutation();
        test_f_node_02_runtime_pruning_floors_preserve_reorg_and_daa_windows();
        std::cout << "test_node_mining_guards: ok\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_node_mining_guards failed: " << e.what() << "\n";
        return 1;
    }
}
