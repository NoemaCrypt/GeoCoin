#include "geocoin/consensus/consensus.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/node/chain_coordinator.hpp"
#include "geocoin/node/chain_event_dispatcher.hpp"
#include "geocoin/node/node.hpp"
#include "geocoin/node/node_connection_plan.hpp"
#include "geocoin/network/addrman.hpp"
#include "rpc_test_utils.hpp"
#include "tcp_test_client.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace geocoin::node {

struct NodeTestAccess {
    static bool has_no_default_seed_nodes(const Node& node)
    {
        return node.get_default_seed_nodes().empty();
    }

    static bool addrman_contains(Node& node, const std::string& address)
    {
        std::lock_guard<std::mutex> lock(node.addrman_mutex_);
        if (!node.addrman_) {
            return false;
        }
        const auto addresses = node.addrman_->get_all();
        return std::find(addresses.begin(), addresses.end(), address) != addresses.end();
    }

    static bool reconnect_target_contains(Node& node, const std::string& address)
    {
        std::lock_guard<std::mutex> lock(node.outbound_reconnect_targets_mutex_);
        return node.outbound_reconnect_targets_.count(address) > 0;
    }

    static size_t reconnect_target_count(Node& node)
    {
        std::lock_guard<std::mutex> lock(node.outbound_reconnect_targets_mutex_);
        return node.outbound_reconnect_targets_.size();
    }

    static void record_reconnect_target(Node& node, const std::string& address, bool manual)
    {
        node.record_outbound_reconnect_target_(address, manual);
    }

    static void record_reconnect_failure(Node& node, const std::string& address, bool manual_target)
    {
        node.record_outbound_reconnect_failure_(address, manual_target);
    }

    static std::vector<std::string> snapshot_reconnect_targets(
        const Node& node,
        std::set<std::string>* manual_out = nullptr
    ) {
        return node.snapshot_outbound_reconnect_targets_(manual_out);
    }

    static std::shared_ptr<storage::BlockStorage> block_storage(Node& node)
    {
        return node.block_storage_;
    }

    static void force_lifecycle_starting(Node& node)
    {
        std::lock_guard<std::mutex> lock(node.lifecycle_control_mutex_);
        node.lifecycle_state_ = Node::LifecycleState::STARTING;
    }

    static void finish_forced_starting_to_running(Node& node)
    {
        {
            std::lock_guard<std::mutex> lock(node.lifecycle_control_mutex_);
            node.lifecycle_state_ = Node::LifecycleState::RUNNING;
        }
        node.lifecycle_cv_.notify_all();
    }

    static bool is_lifecycle_stopped(const Node& node)
    {
        std::lock_guard<std::mutex> lock(node.lifecycle_control_mutex_);
        return node.lifecycle_state_ == Node::LifecycleState::STOPPED;
    }

    static void publish_block_side_effects(Node& node, const core::Block& block, Height height)
    {
        services::ChainMutationEvent event;
        event.sequence = node.chain_coordinator_->latest_event_sequence() + 1;
        event.kind = services::ChainMutationEventKind::ACTIVE_CHAIN_CHANGED;
        event.transition.sequence = event.sequence;
        event.transition.new_height = height;
        event.transition.new_tip_hash = block.get_hash();
        services::ChainBlockChange change;
        change.height = height;
        change.hash = block.get_hash();
        change.block = block;
        change.body_available = true;
        event.transition.connected.push_back(std::move(change));
        node.handle_chain_mutation_event(event);
    }
};

} // namespace geocoin::node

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
        key[i] = static_cast<geocoin::byte>(seed + i);
    }
    return key;
}

geocoin::Address address_from_key(uint8_t seed)
{
    geocoin::Address address;
    expect(geocoin::crypto::compute_address_from_private_key(make_key(seed), address),
           "address derives from private key");
    return address;
}

geocoin::core::Transaction make_signed_standard_spend(
    const geocoin::core::Transaction& funding,
    uint8_t sender_seed,
    const geocoin::Address& recipient,
    geocoin::Amount amount,
    geocoin::Amount fee
)
{
    expect(!funding.outputs.empty(), "funding transaction has output");
    expect(funding.outputs[0].value > amount + fee, "funding output can pay amount plus fee");

    geocoin::core::Transaction tx;
    tx.version = 2;
    tx.type = geocoin::core::TransactionType::STANDARD;
    tx.timestamp = 123456789;

    geocoin::core::TxInput input;
    input.prev_tx_hash = funding.get_hash();
    input.vout = 0;
    tx.inputs.push_back(input);

    tx.outputs.push_back({amount, recipient, {}});
    tx.outputs.push_back({funding.outputs[0].value - amount - fee, funding.outputs[0].address, {}});
    tx.sign_input(0, make_key(sender_seed));
    return tx;
}

geocoin::node::NodeConfig base_config(const std::filesystem::path& dir)
{
    geocoin::node::NodeConfig config;
    config.data_dir = dir.string();
    config.enable_auto_connect = false;
    config.enable_p2p_listen = false;
    config.enable_mining = false;
    config.outbound_connect_timeout_ms = 1;
    return config;
}

void test_chain_event_dispatcher_never_blocks_writer_and_reports_gap()
{
    std::mutex mutex;
    std::condition_variable cv;
    bool release_first = false;
    bool first_seen = false;
    bool publisher_done = false;
    bool all_published = true;
    std::vector<geocoin::services::ChainMutationEvent> delivered;

    geocoin::node::ChainEventDispatcher dispatcher(
        [&](const geocoin::services::ChainMutationEvent& event) {
            std::unique_lock<std::mutex> lock(mutex);
            delivered.push_back(event);
            if (event.sequence == 1) {
                first_seen = true;
                cv.notify_all();
                cv.wait(lock, [&]() { return release_first; });
            }
            cv.notify_all();
        }
    );

    expect(dispatcher.start(), "chain event dispatcher starts");
    geocoin::services::ChainMutationEvent first;
    first.sequence = 1;
    first.approximate_bytes = 1;
    expect(dispatcher.publish(first), "first observer event publishes");

    {
        std::unique_lock<std::mutex> lock(mutex);
        expect(cv.wait_for(lock, std::chrono::seconds(2), [&]() { return first_seen; }),
               "dispatcher consumer receives first event");
    }

    std::thread publisher([&]() {
        for (uint64_t sequence = 2; sequence <= 301; ++sequence) {
            geocoin::services::ChainMutationEvent event;
            event.sequence = sequence;
            event.approximate_bytes = 1;
            if (sequence == 258) {
                event.kind = geocoin::services::ChainMutationEventKind::ACTIVE_CHAIN_CHANGED;
                event.transition.fork_height = 10;
            }
            all_published = dispatcher.publish(std::move(event)) && all_published;
        }
        {
            std::lock_guard<std::mutex> lock(mutex);
            publisher_done = true;
        }
        cv.notify_all();
    });

    bool non_blocking = false;
    {
        std::unique_lock<std::mutex> lock(mutex);
        non_blocking = cv.wait_for(
            lock,
            std::chrono::milliseconds(500),
            [&]() { return publisher_done; }
        );
        release_first = true;
    }
    cv.notify_all();
    publisher.join();

    {
        std::unique_lock<std::mutex> lock(mutex);
        (void)cv.wait_for(lock, std::chrono::seconds(5), [&]() {
            return std::any_of(delivered.begin(), delivered.end(), [](const auto& event) {
                return event.kind == geocoin::services::ChainMutationEventKind::RESCAN_REQUIRED;
            });
        });
    }
    dispatcher.stop();

    const auto gap = std::find_if(delivered.begin(), delivered.end(), [](const auto& event) {
        return event.kind == geocoin::services::ChainMutationEventKind::RESCAN_REQUIRED;
    });
    expect(non_blocking, "saturated observer queue never blocks the chain writer");
    expect(all_published, "dispatcher records saturated publications for recovery");
    expect(gap != delivered.end(), "dispatcher emits a recovery marker after saturation");
    expect(gap->gap.first_missing_sequence == 258 &&
               gap->gap.last_missing_sequence == 301,
           "recovery marker describes the complete missing sequence range");
    expect(gap->gap.chain_transition_lost && gap->gap.rescan_from_height == 11,
           "recovery marker preserves the earliest safe chain rescan height");
}

class SingleAcceptServer {
public:
    SingleAcceptServer() = default;

    ~SingleAcceptServer()
    {
        stop();
    }

    uint16_t port() const
    {
        return listener_.port();
    }

    void start()
    {
        running_.store(true, std::memory_order_relaxed);
        thread_ = std::thread([this]() {
            listener_.accept_into(socket_);
            while (running_.load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
            }
        });
    }

    void stop()
    {
        if (!running_.exchange(false, std::memory_order_relaxed) && !thread_.joinable()) {
            return;
        }
        socket_.close();
        listener_.close();
        if (thread_.joinable()) {
            thread_.join();
        }
    }

private:
    geocoin::test::BoundListener listener_{1};
    geocoin::test::TcpStream socket_;
    std::atomic<bool> running_{false};
    std::thread thread_;
};

bool wait_for_outbound_attempt(
    geocoin::node::Node& node,
    const std::string& target,
    geocoin::network::PeerOutboundAttemptInfo* out = nullptr
)
{
    for (int i = 0; i < 60; ++i) {
        const auto diagnostics = node.get_peer_manager()->get_connection_diagnostics();
        const auto it = std::find_if(
            diagnostics.outbound_attempts.begin(),
            diagnostics.outbound_attempts.end(),
            [&](const auto& attempt) {
                return attempt.address == target;
            }
        );
        if (it != diagnostics.outbound_attempts.end() && !it->in_progress) {
            if (out) {
                *out = *it;
            }
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return false;
}

bool wait_for_connected_peer(
    geocoin::node::Node& node,
    const std::string& target
)
{
    for (int i = 0; i < 60; ++i) {
        auto peer = node.get_peer_manager()->get_peer(target);
        if (peer && peer->is_connected()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return false;
}

bool wait_for_reconnect_target(
    geocoin::node::Node& node,
    const std::string& target
)
{
    for (int i = 0; i < 60; ++i) {
        if (geocoin::node::NodeTestAccess::reconnect_target_contains(node, target)) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return false;
}

void test_connect_to_peer_rejects_when_not_running()
{
    const auto dir = make_temp_dir("geocoin-node-connections-not-running");
    std::error_code ec;
    try {
        geocoin::node::Node node(base_config(dir));
        const std::string target =
            "127.0.0.1:" + std::to_string(geocoin::test::find_free_port());
        expect(!node.connect_to_peer(target), "connect_to_peer rejects before node start");
        expect(!node.is_running(), "node remains stopped after rejected manual connect");
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_connect_only_autoconnect_records_manual_attempt(bool disable_in_file)
{
    const auto dir = make_temp_dir("geocoin-node-connections-connect-only");
    std::error_code ec;
    try {
        const std::string target =
            "127.0.0.1:" + std::to_string(geocoin::test::find_free_port());

        auto config = base_config(dir);
        config.enable_auto_connect = disable_in_file;
        if (disable_in_file) {
            std::filesystem::create_directories(dir / config.network);
            std::ofstream conf(dir / config.network / "geocoin.conf");
            expect(static_cast<bool>(conf << "no-auto-connect=1\n"), "write no-auto-connect config");
        }
        config.connect_nodes = {target, target};
        config.max_outbound_peers = 1;

        geocoin::node::Node node(config);
        expect(node.start(make_key(0x44)), "connect-only node starts");
        expect(!node.get_config().enable_auto_connect, "explicit peers keep automatic discovery disabled");
        expect(node.get_status().running, "connect-only status reports running");

        geocoin::network::PeerOutboundAttemptInfo attempt;
        expect(wait_for_outbound_attempt(node, target, &attempt),
               "connect-only loop records outbound attempt");
        expect(attempt.manual, "connect-only outbound attempt is marked manual");
        expect(attempt.fail_count >= 1, "failed connect-only target increments fail count");
        expect(!attempt.last_error.empty(), "failed connect-only target records last error");
        expect(node.get_peer_manager()->get_stats().outbound_peers == 0,
               "failed connect-only target leaves no outbound peers");

        node.stop();
        expect(!node.is_running(), "connect-only node stops cleanly");

        const std::filesystem::path peers_file =
            std::filesystem::path(node.get_config().data_dir) / "addresses" / "peers.dat";
        expect(std::filesystem::exists(peers_file),
               "connection loop persists peers.dat on clean shutdown");

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_seed_autoconnect_records_config_seed_attempt()
{
    const auto dir = make_temp_dir("geocoin-node-connections-seed");
    std::error_code ec;
    try {
        const std::string target =
            "127.0.0.1:" + std::to_string(geocoin::test::find_free_port());

        auto config = base_config(dir);
        // Mainnet adds a production addnode to fresh configs and public bootstrap
        // targets independently of seed_nodes. Keep this loopback fixture isolated.
        config.network = "degree-load";
        config.enable_auto_connect = true;
        config.seed_nodes = {target, target};
        config.max_outbound_peers = 1;
        config.dns_seed_delay_ms = 5000;

        geocoin::node::Node node(config);
        expect(node.get_config().seed_nodes == config.seed_nodes,
               "seed failure fixture has only its configured seeds");
        expect(geocoin::node::NodeTestAccess::has_no_default_seed_nodes(node),
               "seed failure fixture has no DNS or hardcoded public seeds");
        expect(node.start(make_key(0x45)), "seed auto-connect node starts");
        const auto status = node.get_status();
        expect(status.running, "seed auto-connect status reports running");
        expect(status.current_height == 0, "seed auto-connect starts from genesis height");
        expect(status.hashrate == 0.0, "seed auto-connect does not mine");
        expect(node.is_initial_block_download(), "genesis-only seed node reports IBD");

        geocoin::network::PeerOutboundAttemptInfo attempt;
        expect(wait_for_outbound_attempt(node, target, &attempt),
               "seed auto-connect loop records outbound attempt");
        expect(attempt.manual, "configured seed target is prioritized as manual target");
        expect(attempt.fail_count >= 1, "failed seed target increments fail count");
        expect(!attempt.last_error.empty(), "failed seed target records last error");
        expect(node.get_peer_manager()->get_stats().outbound_peers == 0,
               "failed seed target leaves no outbound peers");

        node.stop();
        expect(!node.is_running(), "seed auto-connect node stops cleanly");
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_seed_autoconnect_success_records_addrman()
{
    const auto dir = make_temp_dir("geocoin-node-connections-seed-success");
    std::error_code ec;
    try {
        SingleAcceptServer acceptor;
        acceptor.start();
        const std::string target = "127.0.0.1:" + std::to_string(acceptor.port());

        auto config = base_config(dir);
        config.network = "degree-load";
        config.enable_auto_connect = true;
        config.seed_nodes = {target};
        config.max_outbound_peers = 1;
        config.outbound_connect_timeout_ms = 250;
        config.dns_seed_delay_ms = 5000;

        geocoin::node::Node node(config);
        expect(node.get_config().seed_nodes == config.seed_nodes,
               "seed success fixture has only its configured seeds");
        expect(geocoin::node::NodeTestAccess::has_no_default_seed_nodes(node),
               "seed success fixture has no DNS or hardcoded public seeds");
        expect(node.start(make_key(0x46)), "seed success auto-connect node starts");
        expect(wait_for_connected_peer(node, target),
               "seed success auto-connect creates outbound peer");
        expect(wait_for_reconnect_target(node, target),
               "successful seed connection completes reconnect bookkeeping");
        expect(geocoin::node::NodeTestAccess::addrman_contains(node, target),
               "successful seed connection records address in AddrMan");

        node.stop();
        acceptor.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_manual_connect_success_records_addrman()
{
    const auto dir = make_temp_dir("geocoin-node-connections-manual-success");
    std::error_code ec;
    try {
        SingleAcceptServer acceptor;
        acceptor.start();
        const std::string target = "127.0.0.1:" + std::to_string(acceptor.port());

        auto config = base_config(dir);
        config.enable_auto_connect = false;
        config.max_outbound_peers = 1;
        config.outbound_connect_timeout_ms = 250;

        geocoin::node::Node node(config);
        expect(node.start(make_key(0x49)), "manual success node starts");
        expect(node.connect_to_peer(target), "manual connect_to_peer succeeds");
        expect(wait_for_connected_peer(node, target), "manual connect creates outbound peer");
        expect(geocoin::node::NodeTestAccess::addrman_contains(node, target),
               "manual connect records address in AddrMan");
        expect(geocoin::node::NodeTestAccess::reconnect_target_contains(node, target),
               "manual connect records reconnect target");

        const auto diagnostics = node.get_peer_manager()->get_connection_diagnostics();
        const auto it = std::find_if(
            diagnostics.outbound_attempts.begin(),
            diagnostics.outbound_attempts.end(),
            [&](const auto& attempt) {
                return attempt.address == target;
            }
        );
        expect(it != diagnostics.outbound_attempts.end() && it->manual &&
                   it->fail_count == 0 && !it->in_backoff && it->last_success_age_ms >= 0 &&
                   it->last_error.empty(),
               "manual connect records successful outbound diagnostics");

        node.stop();
        acceptor.stop();
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_one_try_disconnect_does_not_schedule_reconnect()
{
    const auto dir = make_temp_dir("geocoin-node-connections-onetry");
    std::error_code ec;
    try {
        SingleAcceptServer acceptor;
        acceptor.start();
        const std::string target = "127.0.0.1:" + std::to_string(acceptor.port());
        auto config = base_config(dir);
        config.network = "degree-load";
        config.outbound_connect_timeout_ms = 250;
        geocoin::node::Node node(config);
        expect(node.start(make_key(0x4a)), "onetry node starts");
        const auto peers = node.get_peer_manager();
        expect(peers->connect_to_node(target, {}) && wait_for_connected_peer(node, target),
               "onetry connects to loopback peer");
        // Give the running node time to observe the live connection, then
        // wait for its update loop to process the remote close.
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        acceptor.stop();
        for (int i = 0; i < 60 && peers->get_stats().outbound_peers; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        expect(peers->get_stats().outbound_peers == 0, "onetry peer disconnected");
        expect(!geocoin::node::NodeTestAccess::reconnect_target_contains(node, target),
               "onetry must not create a persistent reconnect target");
        node.stop();
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
    std::filesystem::remove_all(dir, ec);
}

void test_submit_transaction_lookup_and_block_callbacks()
{
    const auto dir = make_temp_dir("geocoin-node-submit-callbacks");
    std::error_code ec;
    try {
        auto config = base_config(dir);
        config.enable_auto_connect = false;
        config.enable_p2p_listen = false;
        config.mempool_max_size = 1024 * 1024;

        geocoin::node::Node node(config);
        expect(!node.submit_transaction(geocoin::core::Transaction{}),
               "submit_transaction rejects while node is stopped");
        expect(node.start(make_key(0x47)), "facade node starts");
        const auto duplicate_start = node.start_with_result(make_key(0x48));
        expect(!duplicate_start.ok() &&
                   duplicate_start.failure == geocoin::node::NodeStartFailure::INVALID_LIFECYCLE,
               "node rejects duplicate start with a typed lifecycle failure");
        expect(!duplicate_start.automatic_chain_data_recovery_allowed(),
               "a lifecycle failure can never authorize automatic chain recovery");

        const geocoin::Address sender = address_from_key(0x51);
        const geocoin::Address recipient = address_from_key(0x52);
        const geocoin::Amount funding_value = 10 * geocoin::COIN;
        const geocoin::Amount send_value = 2 * geocoin::COIN;
        // One Falcon STANDARD input with two outputs remains below this small
        // base relay fee (0.00005 GC).
        const geocoin::Amount fee = geocoin::consensus::params::MIN_TX_FEE * 10;

        auto chain_state = node.get_chain_state();
        const auto funding = geocoin::core::Transaction::create_coinbase(1, sender, funding_value);
        expect(chain_state->apply_transaction(funding, 1, true), "node facade funding transaction applies");
        chain_state->set_height(geocoin::consensus::params::COINBASE_MATURITY + 5);
        expect(node.get_balance(sender) >= funding.outputs[0].value,
               "node facade get_balance sees chain state");

        geocoin::core::Block genesis;
        expect(node.get_block_by_height(0, genesis), "node facade reads genesis by height");
        geocoin::core::Block same_genesis;
        expect(node.get_block(genesis.get_hash(), same_genesis), "node facade reads genesis by hash");
        const auto unchanged_activation = node.activate_tip(genesis.get_hash());
        expect(unchanged_activation.is_accepted(), "active tip activation uses the mutation port");
        expect(!unchanged_activation.active_tip_changed,
               "activating the current tip does not publish a false transition");

        const auto spend = make_signed_standard_spend(funding, 0x51, recipient, send_value, fee);
        expect(node.submit_transaction(spend), "node facade accepts valid mempool transaction");

        geocoin::core::Transaction found;
        expect(node.get_transaction(spend.get_hash(), found), "node facade finds mempool transaction");
        expect(found.get_hash() == spend.get_hash(), "node facade returns the same mempool tx");
        expect(!node.submit_transaction(spend), "node facade rejects duplicate mempool transaction");

        size_t callback_count = 0;
        geocoin::Height callback_height = 0;
        uint64_t callback_timestamp = 0;
        node.set_transaction_callback([&](const geocoin::core::Transaction& tx,
                                          geocoin::Height height,
                                          uint64_t timestamp) {
            if (tx.get_hash() == spend.get_hash()) {
                ++callback_count;
                callback_height = height;
                callback_timestamp = timestamp;
            }
        });

        geocoin::core::Block accepted;
        accepted.header.version = 1;
        accepted.header.prev_block_hash = genesis.get_hash();
        accepted.header.timestamp = 987654;
        accepted.header.bits = geocoin::consensus::ProofOfWork::get_initial_bits();
        accepted.header.nonce = 42;
        accepted.transactions = {spend};
        accepted.header.merkle_root = accepted.calculate_merkle_root();
        accepted.header.witness_commitment = accepted.calculate_witness_commitment();

        // Production publishes these effects only after ChainCoordinator has
        // committed an active tip. This test exercises the private observer
        // fan-out without restoring the old public post-acceptance bypass.
        geocoin::node::NodeTestAccess::publish_block_side_effects(
            node,
            accepted,
            geocoin::consensus::params::COINBASE_MATURITY + 6
        );
        expect(callback_count == 1, "accepted block notifies transaction callback once");
        expect(callback_height == geocoin::consensus::params::COINBASE_MATURITY + 6,
               "callback receives accepted block height");
        expect(callback_timestamp == accepted.header.timestamp, "callback receives block timestamp");

        node.clear_transaction_callback();
        geocoin::node::NodeTestAccess::publish_block_side_effects(
            node,
            accepted,
            geocoin::consensus::params::COINBASE_MATURITY + 7
        );
        expect(callback_count == 1, "cleared transaction callback is not called again");

        const geocoin::Height height_before_stop = chain_state->get_height();
        const geocoin::Hash256 tip_before_stop = chain_state->get_tip_hash();
        node.stop();
        const auto stopped_restart = node.start_with_result(make_key(0x49));
        expect(!stopped_restart.ok() &&
                   stopped_restart.failure == geocoin::node::NodeStartFailure::INVALID_LIFECYCLE,
               "stopped node instance rejects unsafe in-place restart with a typed failure");
        expect(chain_state->get_height() == height_before_stop &&
                   chain_state->get_tip_hash() == tip_before_stop,
               "rejected restart leaves live chain state unchanged");
        const auto stopped_submission = node.process_block(accepted);
        expect(stopped_submission.outcome == geocoin::services::SubmissionOutcome::UNAVAILABLE,
               "stopped node rejects block submission through mutation port");
        const auto stopped_activation = node.activate_tip(genesis.get_hash());
        expect(stopped_activation.outcome == geocoin::services::SubmissionOutcome::UNAVAILABLE,
               "stopped node rejects tip activation through mutation port");
        expect(callback_count == 1, "stopped node ignores accepted block notification");

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_f_node_03_closed_storage_reads_and_concurrent_stop()
{
    const auto dir = make_temp_dir("geocoin-fnode03-closed-reads");
    std::error_code ec;
    try {
        {
            auto config = base_config(dir);
            config.network = "degree-load";
            geocoin::node::Node node(config);
            expect(node.start(make_key(0x61)), "F-NODE-03 node starts");

            geocoin::core::Block genesis;
            expect(node.get_block_by_height(0, genesis), "F-NODE-03 genesis readable while running");
            const auto genesis_hash = genesis.get_hash();
            const auto genesis_tx = genesis.transactions.front().get_hash();

            // 1. Direct storage close while node is running: reads must return false without throwing.
            auto storage = geocoin::node::NodeTestAccess::block_storage(node);
            expect(storage && storage->is_open(), "F-NODE-03 storage initially open");
            storage->close();

            geocoin::core::Block out_block;
            geocoin::core::Transaction out_tx;
            expect(!node.get_block(genesis_hash, out_block),
                   "F-NODE-03 get_block returns false cleanly when storage is closed");
            expect(!node.get_block_by_height(0, out_block),
                   "F-NODE-03 get_block_by_height returns false cleanly when storage is closed");
            expect(!node.get_transaction(genesis_tx, out_tx),
                   "F-NODE-03 get_transaction returns false cleanly when storage is closed");
            expect(!node.request_witness(genesis_hash),
                   "F-NODE-03 request_witness returns false cleanly when storage is closed");
            (void)node.is_initial_block_download();

            node.stop();
        }

        // 2. Concurrent readers racing with node.stop(): zero uncaught exceptions.
        const auto race_dir = make_temp_dir("geocoin-fnode03-concurrent-stop");
        {
            auto config = base_config(race_dir);
            config.network = "degree-load";
            geocoin::node::Node node(config);
            expect(node.start(make_key(0x62)), "F-NODE-03 race node starts");

            geocoin::core::Block genesis;
            expect(node.get_block_by_height(0, genesis), "F-NODE-03 race genesis readable");
            const auto genesis_hash = genesis.get_hash();
            const auto genesis_tx = genesis.transactions.front().get_hash();

            std::atomic<bool> stop_readers{false};
            std::atomic<int> exceptions{0};
            std::vector<std::thread> readers;
            for (int t = 0; t < 4; ++t) {
                readers.emplace_back([&]() {
                    while (!stop_readers.load(std::memory_order_acquire)) {
                        try {
                            geocoin::core::Block blk;
                            geocoin::core::Transaction tx;
                            (void)node.get_block(genesis_hash, blk);
                            (void)node.get_block_by_height(0, blk);
                            (void)node.get_transaction(genesis_tx, tx);
                            (void)node.request_witness(genesis_hash);
                            (void)node.is_initial_block_download();
                        } catch (...) {
                            exceptions.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            node.stop();
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            stop_readers.store(true, std::memory_order_release);
            for (auto& th : readers) {
                th.join();
            }
            expect(exceptions.load() == 0,
                   "F-NODE-03 concurrent reads during stop() never throw uncaught exceptions");

            geocoin::core::Block blk;
            geocoin::core::Transaction tx;
            expect(!node.get_block(genesis_hash, blk), "F-NODE-03 get_block returns false after stop");
            expect(!node.get_block_by_height(0, blk), "F-NODE-03 get_block_by_height returns false after stop");
            expect(!node.get_transaction(genesis_tx, tx), "F-NODE-03 get_transaction returns false after stop");
            expect(!node.request_witness(genesis_hash), "F-NODE-03 request_witness returns false after stop");
            (void)node.is_initial_block_download();
        }
        std::filesystem::remove_all(race_dir, ec);
        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_f_node_04_concurrent_stop_during_start()
{
    // 1. Deterministic STARTING wait: stop() waits on lifecycle_cv_ while STARTING,
    // while get_config() does NOT block because lifecycle_control_mutex_ is unlocked!
    {
        const auto dir = make_temp_dir("geocoin-fnode04-starting-wait");
        std::error_code ec;
        try {
            auto config = base_config(dir);
            config.network = "degree-load";
            geocoin::node::Node node(config);
            geocoin::node::NodeTestAccess::force_lifecycle_starting(node);

            std::atomic<bool> stop_entered{false};
            std::atomic<bool> stop_finished{false};
            std::thread stopper([&]() {
                stop_entered.store(true, std::memory_order_release);
                node.stop();
                stop_finished.store(true, std::memory_order_release);
            });

            for (int i = 0; i < 100 && !stop_entered.load(std::memory_order_acquire); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            expect(!stop_finished.load(std::memory_order_acquire),
                   "F-NODE-04 stop() waits on lifecycle_cv_ while node is STARTING");

            // get_config() must NOT block while STARTING + stop() is waiting!
            const auto cfg_start = std::chrono::steady_clock::now();
            const auto snapshot = node.get_config();
            const auto cfg_elapsed = std::chrono::steady_clock::now() - cfg_start;
            expect(snapshot.network == "degree-load" &&
                       cfg_elapsed < std::chrono::milliseconds(200),
                   "F-NODE-04 get_config() does not block while STARTING with stop() waiting");

            // Duplicate start while STARTING must reject immediately with INVALID_LIFECYCLE.
            const auto dup = node.start_with_result(make_key(0x63));
            expect(!dup.ok() && dup.failure == geocoin::node::NodeStartFailure::INVALID_LIFECYCLE,
                   "F-NODE-04 concurrent start during STARTING returns INVALID_LIFECYCLE");

            geocoin::node::NodeTestAccess::finish_forced_starting_to_running(node);
            stopper.join();
            expect(stop_finished.load(std::memory_order_acquire) &&
                       geocoin::node::NodeTestAccess::is_lifecycle_stopped(node),
                   "F-NODE-04 stop() completes cleanly once STARTING finishes");
            std::filesystem::remove_all(dir, ec);
        } catch (...) {
            std::filesystem::remove_all(dir, ec);
            throw;
        }
    }

    // 2. Real start_with_result() vs stop() + get_config() multi-threaded race loop.
    for (int iter = 0; iter < 6; ++iter) {
        const auto dir = make_temp_dir("geocoin-fnode04-race-" + std::to_string(iter));
        std::error_code ec;
        try {
            auto config = base_config(dir);
            config.network = "degree-load";
            geocoin::node::Node node(config);

            std::atomic<bool> go{false};
            geocoin::node::NodeStartResult start_res;
            std::thread starter([&]() {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                start_res = node.start_with_result(make_key(static_cast<uint8_t>(0x64 + iter)));
            });
            std::thread stopper([&]() {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                if (iter % 2 == 1) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(iter));
                }
                node.stop();
            });
            std::thread observer([&]() {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                for (int k = 0; k < 20; ++k) {
                    (void)node.get_config();
                }
            });

            go.store(true, std::memory_order_release);
            starter.join();
            stopper.join();
            observer.join();

            expect(start_res.ok() ||
                       start_res.failure == geocoin::node::NodeStartFailure::INVALID_LIFECYCLE,
                   "F-NODE-04 concurrent start/stop finishes with valid lifecycle outcome");
            expect(!node.is_running() &&
                       geocoin::node::NodeTestAccess::is_lifecycle_stopped(node),
                   "F-NODE-04 node converges cleanly to STOPPED after concurrent start/stop");
            std::filesystem::remove_all(dir, ec);
        } catch (...) {
            std::filesystem::remove_all(dir, ec);
            throw;
        }
    }
}

void test_f_node_08_nonblocking_connect_and_stop_race()
{
    // 1. While connect_to_peer() is blocked on a stalled TCP backlog, get_config()
    // must NOT stall on lifecycle_control_mutex_.
    {
        const auto dir = make_temp_dir("geocoin-fnode08-nonblocking-connect");
        std::error_code ec;
        try {
            geocoin::test::BoundListener stalled_listener(1);
            std::vector<geocoin::test::TcpStream> backlog_fillers;
            bool backlog_full = false;
            for (size_t i = 0; i < 16; ++i) {
                geocoin::test::TcpStream sock;
                bool timed_out = false;
                if (!sock.connect_within("127.0.0.1", stalled_listener.port(), 100, timed_out)) {
                    backlog_full = timed_out;
                    break;
                }
                backlog_fillers.push_back(std::move(sock));
            }
            expect(backlog_full, "F-NODE-08 local listener backlog filled");

            auto config = base_config(dir);
            config.network = "degree-load";
            config.outbound_connect_timeout_ms = 500;
            geocoin::node::Node node(config);
            expect(node.start(make_key(0x71)), "F-NODE-08 node starts");

            const std::string stalled_target =
                "127.0.0.1:" + std::to_string(stalled_listener.port());
            std::atomic<bool> connect_done{false};
            bool connect_ok = true;
            std::thread connector([&]() {
                connect_ok = node.connect_to_peer(stalled_target);
                connect_done.store(true, std::memory_order_release);
            });

            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            expect(!connect_done.load(std::memory_order_acquire),
                   "F-NODE-08 connect_to_peer is in flight on stalled socket");
            const auto t0 = std::chrono::steady_clock::now();
            const auto cfg = node.get_config();
            const auto dt = std::chrono::steady_clock::now() - t0;
            expect(cfg.network == "degree-load" && dt < std::chrono::milliseconds(150),
                   "F-NODE-08 get_config() does not block while connect_to_peer() is in flight");

            connector.join();
            expect(!connect_ok, "F-NODE-08 stalled connect eventually times out");
            node.stop();
            std::filesystem::remove_all(dir, ec);
        } catch (...) {
            std::filesystem::remove_all(dir, ec);
            throw;
        }
    }

    // 2. If stop() runs while connect_to_peer() is in flight and completes a TCP
    // connect just after running_ drops, connect_to_peer() disconnects the newly
    // added peer and returns false.
    {
        const auto dir = make_temp_dir("geocoin-fnode08-stop-race");
        std::error_code ec;
        try {
            geocoin::test::BoundListener listener(1);
            std::vector<geocoin::test::TcpStream> backlog_fillers;
            bool backlog_full = false;
            for (size_t i = 0; i < 16; ++i) {
                geocoin::test::TcpStream sock;
                bool timed_out = false;
                if (!sock.connect_within("127.0.0.1", listener.port(), 100, timed_out)) {
                    backlog_full = timed_out;
                    break;
                }
                backlog_fillers.push_back(std::move(sock));
            }
            expect(backlog_full, "F-NODE-08 stop-race listener backlog filled");

            auto config = base_config(dir);
            config.network = "degree-load";
            config.outbound_connect_timeout_ms = 1000;
            geocoin::node::Node node(config);
            expect(node.start(make_key(0x72)), "F-NODE-08 stop-race node starts");

            const std::string target = "127.0.0.1:" + std::to_string(listener.port());
            bool connect_ok = true;
            std::thread connector([&]() {
                connect_ok = node.connect_to_peer(target);
            });

            // Wait for connect_to_peer to enter connect(), then call stop()
            // and drain one listener slot so the in-flight TCP connect succeeds
            // right after running_ becomes false!
            std::this_thread::sleep_for(std::chrono::milliseconds(60));
            node.stop();
            geocoin::test::TcpStream accepted_peer;
            (void)listener.accept_into(accepted_peer);
            backlog_fillers.clear();

            connector.join();
            expect(!connect_ok,
                   "F-NODE-08 connect_to_peer returns false when node stopped during connect");
            expect(node.get_peer_manager()->get_peer_count() == 0,
                   "F-NODE-08 peer added concurrently with stop() is disconnected cleanly");
            std::filesystem::remove_all(dir, ec);
        } catch (...) {
            std::filesystem::remove_all(dir, ec);
            throw;
        }
    }
}

void test_f_node_09_reconnect_targets_lru_cap_and_failure_eviction()
{
    const auto dir = make_temp_dir("geocoin-fnode09-reconnect-lru");
    std::error_code ec;
    try {
        auto config = base_config(dir);
        config.network = "degree-load";
        geocoin::node::Node node(config);

        using Access = geocoin::node::NodeTestAccess;

        // 1. Insert 80 distinct non-manual targets -> strictly capped at 64 (LRU eviction).
        for (int i = 0; i < 80; ++i) {
            Access::record_reconnect_target(
                node, "10.0.0." + std::to_string(i + 1) + ":3030", /*manual=*/false);
        }
        expect(Access::reconnect_target_count(node) == 64,
               "F-NODE-09 outbound_reconnect_targets_ enforces hard LRU cap of 64");
        expect(!Access::reconnect_target_contains(node, "10.0.0.1:3030") &&
                   !Access::reconnect_target_contains(node, "10.0.0.16:3030"),
               "F-NODE-09 oldest 16 targets were evicted");
        expect(Access::reconnect_target_contains(node, "10.0.0.17:3030") &&
                   Access::reconnect_target_contains(node, "10.0.0.80:3030"),
               "F-NODE-09 newest 64 targets are retained");

        // Touching oldest surviving entry (10.0.0.17) promotes it to MRU so next insert evicts 10.0.0.18.
        Access::record_reconnect_target(node, "10.0.0.17:3030", /*manual=*/false);
        Access::record_reconnect_target(node, "10.0.0.81:3030", /*manual=*/false);
        expect(Access::reconnect_target_count(node) == 64,
               "F-NODE-09 LRU touch preserves cap");
        expect(Access::reconnect_target_contains(node, "10.0.0.17:3030"),
               "F-NODE-09 touched entry survives LRU eviction");
        expect(!Access::reconnect_target_contains(node, "10.0.0.18:3030"),
               "F-NODE-09 least-recently-used entry is evicted");
        const auto snap = Access::snapshot_reconnect_targets(node);
        expect(!snap.empty() && snap.front() == "10.0.0.81:3030" && snap[1] == "10.0.0.17:3030",
               "F-NODE-09 snapshot returns targets in MRU order");

        // 2. Non-manual target is evicted after 3 consecutive failures.
        const std::string flaky = "10.0.0.80:3030";
        Access::record_reconnect_failure(node, flaky, /*manual_target=*/false);
        expect(Access::reconnect_target_contains(node, flaky),
               "F-NODE-09 non-manual target survives 1st failure");
        Access::record_reconnect_failure(node, flaky, /*manual_target=*/false);
        expect(Access::reconnect_target_contains(node, flaky),
               "F-NODE-09 non-manual target survives 2nd failure");
        // A success resets consecutive failure count!
        Access::record_reconnect_target(node, flaky, /*manual=*/false);
        Access::record_reconnect_failure(node, flaky, /*manual_target=*/false);
        Access::record_reconnect_failure(node, flaky, /*manual_target=*/false);
        expect(Access::reconnect_target_contains(node, flaky),
               "F-NODE-09 reconnect success resets consecutive failure counter");
        Access::record_reconnect_failure(node, flaky, /*manual_target=*/false);
        expect(!Access::reconnect_target_contains(node, flaky),
               "F-NODE-09 non-manual target evicted after 3rd consecutive failure");

        // 3. Manual targets are preserved across 5 consecutive failures AND across 80 non-manual inserts.
        const std::string manual_peer = "10.0.1.1:3030";
        Access::record_reconnect_target(node, manual_peer, /*manual=*/true);
        for (int f = 0; f < 5; ++f) {
            Access::record_reconnect_failure(node, manual_peer, /*manual_target=*/false);
            Access::record_reconnect_failure(node, manual_peer, /*manual_target=*/true);
        }
        expect(Access::reconnect_target_contains(node, manual_peer),
               "F-NODE-09 manual target is never evicted by consecutive failures");
        for (int i = 0; i < 80; ++i) {
            Access::record_reconnect_target(
                node, "10.0.2." + std::to_string(i + 1) + ":3030", /*manual=*/false);
        }
        expect(Access::reconnect_target_count(node) == 64 &&
                   Access::reconnect_target_contains(node, manual_peer),
               "F-NODE-09 manual target survives non-manual LRU churn while cap stays 64");
        std::set<std::string> manual_set;
        (void)Access::snapshot_reconnect_targets(node, &manual_set);
        expect(manual_set.count(manual_peer) == 1,
               "F-NODE-09 manual target retains manual flag in snapshot");

        std::filesystem::remove_all(dir, ec);
    } catch (...) {
        std::filesystem::remove_all(dir, ec);
        throw;
    }
}

void test_pool09_outbound_slot_budget_and_addrman_reservation()
{
    using geocoin::node::detail::compute_outbound_slot_budget;
    using geocoin::node::detail::kDefaultTargetOutboundPeers;
    using geocoin::node::detail::kMaxAutomaticPriorityOutboundSlots;

    expect(kDefaultTargetOutboundPeers == 10, "POOL-09: default target_outbound is 10");
    expect(kMaxAutomaticPriorityOutboundSlots == 4, "POOL-09: automatic seed/priority cap is 4");

    // Automatic mode with AddrMan candidates: target 10, cap automatic priority/seed slots at 4
    // so 6 slots are reserved for diverse AddrMan peers.
    const auto with_addrman = compute_outbound_slot_budget(
        /*connect_only_mode=*/false,
        /*priority_target_count=*/12,
        /*max_outbound_peers=*/16,
        /*addrman_has_candidates=*/true
    );
    expect(with_addrman.target_outbound == 10,
           "POOL-09: automatic target_outbound is 10 when max_outbound_peers >= 10");
    expect(with_addrman.automatic_priority_slot_limit == 4,
           "POOL-09: automatic priority/seed slots are capped at 4 when AddrMan has candidates");
    expect(with_addrman.target_outbound - with_addrman.automatic_priority_slot_limit == 6,
           "POOL-09: 6 outbound slots are reserved for diverse AddrMan peers");

    // Respect lower max_outbound_peers cap.
    const auto clamped = compute_outbound_slot_budget(false, 12, 6, true);
    expect(clamped.target_outbound == 6,
           "POOL-09: target_outbound respects smaller max_outbound_peers");
    expect(clamped.automatic_priority_slot_limit == 4,
           "POOL-09: automatic priority cap stays 4 when max_outbound_peers is 6");

    const auto tiny = compute_outbound_slot_budget(false, 12, 3, true);
    expect(tiny.target_outbound == 3 && tiny.automatic_priority_slot_limit == 3,
           "POOL-09: automatic priority cap never exceeds target_outbound");

    // Without AddrMan candidates (initial cold bootstrap), allow seeds/priority targets up to target_outbound.
    const auto cold_bootstrap = compute_outbound_slot_budget(false, 8, 16, false);
    expect(cold_bootstrap.target_outbound == 10 && cold_bootstrap.automatic_priority_slot_limit == 10,
           "POOL-09: cold bootstrap without AddrMan candidates is not starved by seed cap");

    // Connect-only mode (explicit connect_nodes): no seed cap, target equals priority_target_count (clamped).
    const auto connect_only = compute_outbound_slot_budget(true, 8, 16, true);
    expect(connect_only.target_outbound == 8 && connect_only.automatic_priority_slot_limit == 8,
           "POOL-09: connect_only mode targets all explicit connect_nodes without automatic cap");
}

} // namespace

int main()
{
    try {
        test_connect_to_peer_rejects_when_not_running();
        test_chain_event_dispatcher_never_blocks_writer_and_reports_gap();
        test_connect_only_autoconnect_records_manual_attempt(false);
        test_connect_only_autoconnect_records_manual_attempt(true);
        test_seed_autoconnect_records_config_seed_attempt();
        test_seed_autoconnect_success_records_addrman();
        test_manual_connect_success_records_addrman();
        test_one_try_disconnect_does_not_schedule_reconnect();
        test_submit_transaction_lookup_and_block_callbacks();
        test_f_node_03_closed_storage_reads_and_concurrent_stop();
        test_f_node_04_concurrent_stop_during_start();
        test_f_node_08_nonblocking_connect_and_stop_race();
        test_f_node_09_reconnect_targets_lru_cap_and_failure_eviction();
        test_pool09_outbound_slot_budget_and_addrman_reservation();
        std::cout << "test_node_connections_units: ok\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_node_connections_units failed: " << e.what() << "\n";
        return 1;
    }
}
