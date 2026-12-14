#include "geocoin/node/node.hpp"
#include "geocoin/node/chain_coordinator.hpp"

#include "geocoin/network/addrman.hpp"
#include "geocoin/network/messages.hpp"
#include "geocoin/storage/read_status.hpp"
#include "geocoin/utils/bytes.hpp"
#include "geocoin/utils/logger.hpp"
#include "geocoin/utils/metrics.hpp"
#include "geocoin/utils/secure_memory.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <exception>
#include <limits>
#include <mutex>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#endif

namespace geocoin::node {

NodeServiceHandle Node::service_handle() {
    const auto self = shared_from_this();
    return NodeServiceHandle{
        .chain_query = std::static_pointer_cast<ChainQueryService>(self),
        .info = std::static_pointer_cast<NodeInfoService>(self),
        .mining = std::static_pointer_cast<MiningControlService>(self),
        .network = std::static_pointer_cast<NetworkControlService>(self),
        .events = std::static_pointer_cast<NodeEventService>(self),
        .mutations = std::static_pointer_cast<services::ChainMutationService>(self),
    };
}

NodeComponentHandle Node::component_handle() {
    return NodeComponentHandle{
        .services = service_handle(),
        .blockchain = blockchain_,
        .chain_state = chain_state_,
        .mempool = mempool_,
        .peer_manager = peer_manager_,
        .sync_manager = sync_manager_,
    };
}

bool Node::connect_to_peer(const std::string& address) {
    bytes local_private_key;
    utils::ScopedContainerCleanser key_cleanser(local_private_key);
    std::shared_ptr<network::PeerManager> peer_manager_snapshot;
    {
        std::lock_guard<std::mutex> lifecycle_lock(lifecycle_control_mutex_);
        if (lifecycle_state_ != LifecycleState::RUNNING ||
            !running_.load(std::memory_order_acquire) ||
            !peer_manager_) {
            return false;
        }
        local_private_key = private_key_;
        peer_manager_snapshot = peer_manager_;
    }

    const bool success = peer_manager_snapshot->add_outbound_peer(address, local_private_key, true);
    if (!success) {
        return false;
    }

    if (!running_.load(std::memory_order_acquire)) {
        if (auto peer = peer_manager_snapshot->get_peer(address)) {
            peer_manager_snapshot->disconnect_peer(peer, "node-stopped-during-connect");
        }
        return false;
    }

    record_outbound_reconnect_target_(address, /*manual=*/true);
    std::shared_ptr<network::AddrMan> addrman_snapshot;
    {
        std::lock_guard<std::mutex> lock(addrman_mutex_);
        if (!addrman_) {
            addrman_ = std::make_shared<network::AddrMan>();
        }
        addrman_snapshot = addrman_;
    }
    addrman_snapshot->add(address, "manual-connect");
    addrman_snapshot->good(address);
    return true;
}

bool Node::submit_transaction(const core::Transaction& tx) {
    return admit_transaction(tx).is_accepted();
}

services::TransactionSubmissionResult Node::admit_transaction(
    const core::Transaction& tx
) {
    return admit_transaction_from_(tx, nullptr);
}

services::TransactionSubmissionResult Node::admit_transaction_from_(
    const core::Transaction& tx,
    std::shared_ptr<network::Peer> source_peer
) {
    // Do not hold lifecycle_control_mutex_ while waiting on the coordinator.
    // stop() joins all producers before destroying the coordinator, while the
    // atomic running flag closes the public admission gate.  Holding the
    // lifecycle mutex here would deadlock when stop() joins a mining thread
    // that is currently publishing a block.
    if (!running_.load(std::memory_order_acquire)) {
        GEO_METRIC_INC("node.submit_tx_rejected_total", 1);
        services::TransactionSubmissionResult result;
        result.outcome = services::SubmissionOutcome::UNAVAILABLE;
        result.txid = tx.get_hash();
        result.reject_reason = "node-not-running";
        return result;
    }

    const std::string source_address = source_peer ? source_peer->get_address() : std::string{};
    auto result = chain_coordinator_->admit_transaction_from_peer(tx, source_address);
    if (!result.is_accepted()) {
        GEO_METRIC_INC("node.submit_tx_rejected_total", 1);
        return result;
    }
    GEO_METRIC_INC("node.submit_tx_ok_total", 1);
    return result;
}

services::BlockSubmissionResult Node::process_block(const core::Block& block) {
    if (!running_.load(std::memory_order_acquire)) {
        services::BlockSubmissionResult result;
        result.outcome = services::SubmissionOutcome::UNAVAILABLE;
        result.reject_reason = "node-not-running";
        return result;
    }

    return chain_coordinator_->process_block(block);
}

services::ChainTipActivationResult Node::activate_tip(const Hash256& tip_hash) {
    if (!running_.load(std::memory_order_acquire)) {
        services::ChainTipActivationResult result;
        result.requested_tip_hash = tip_hash;
        result.outcome = services::SubmissionOutcome::UNAVAILABLE;
        result.reject_reason = "node-not-running";
        return result;
    }

    return chain_coordinator_->activate_tip(tip_hash);
}

void Node::set_transaction_callback(TransactionCallback cb) {
    const uint64_t latest_sequence = chain_coordinator_
        ? chain_coordinator_->latest_event_sequence()
        : 0;
    std::lock_guard<std::mutex> lock(tx_callback_mutex_);
    tx_callback_ = std::move(cb);
    tx_callback_min_sequence_ = latest_sequence == (std::numeric_limits<uint64_t>::max)()
        ? latest_sequence
        : latest_sequence + 1;
}

void Node::clear_transaction_callback() {
    std::lock_guard<std::mutex> lock(tx_callback_mutex_);
    tx_callback_ = nullptr;
    tx_callback_min_sequence_ = (std::numeric_limits<uint64_t>::max)();
}

void Node::set_chain_mutation_event_callback(ChainMutationEventCallback cb) {
    const uint64_t latest_sequence = chain_coordinator_
        ? chain_coordinator_->latest_event_sequence()
        : 0;
    std::lock_guard<std::mutex> lock(chain_event_callback_mutex_);
    chain_event_callback_ = std::move(cb);
    chain_event_callback_min_sequence_ = latest_sequence == (std::numeric_limits<uint64_t>::max)()
        ? latest_sequence
        : latest_sequence + 1;
}

void Node::clear_chain_mutation_event_callback() {
    std::lock_guard<std::mutex> lock(chain_event_callback_mutex_);
    chain_event_callback_ = nullptr;
    chain_event_callback_min_sequence_ = (std::numeric_limits<uint64_t>::max)();
}

Amount Node::get_balance(const Address& address) const {
    if (!chain_state_) {
        return 0;
    }
    return chain_state_->get_balance(address);
}

bool Node::get_block(const Hash256& block_hash, core::Block& block) const {
    if (!running_.load(std::memory_order_acquire) || !chain_state_ ||
        !block_storage_ || !block_storage_->is_open()) {
        return false;
    }
    try {
        return chain_state_->get_block(block_hash, block);
    } catch (const storage::ReadError&) {
        if (!running_.load(std::memory_order_acquire) || !block_storage_->is_open()) {
            return false;
        }
        throw;
    }
}

bool Node::get_block_by_height(Height height, core::Block& block) const {
    if (!running_.load(std::memory_order_acquire) || !chain_state_ ||
        !block_storage_ || !block_storage_->is_open()) {
        return false;
    }
    try {
        return chain_state_->get_block_by_height(height, block);
    } catch (const storage::ReadError&) {
        if (!running_.load(std::memory_order_acquire) || !block_storage_->is_open()) {
            return false;
        }
        throw;
    }
}

bool Node::get_transaction(const Hash256& tx_hash, core::Transaction& tx) const {
    if (!running_.load(std::memory_order_acquire)) {
        return false;
    }
    // Сначала проверяем mempool
    if (mempool_ && mempool_->get_transaction(tx_hash, tx)) {
        return true;
    }

    // Поиск в активной цепи через ChainState.
    // Не читаем tx-index storage_ напрямую: старые datadir могли содержать
    // stale записи до введения epoch-aware active-tx индекса.
    if (!chain_state_ || (block_storage_ && !block_storage_->is_open())) {
        return false;
    }
    try {
        auto tx_ptr = chain_state_->get_transaction(tx_hash);
        if (tx_ptr) {
            tx = *tx_ptr;
            return true;
        }
    } catch (const storage::ReadError&) {
        if (!running_.load(std::memory_order_acquire) ||
            (block_storage_ && !block_storage_->is_open())) {
            return false;
        }
        throw;
    }

    return false;
}

std::vector<core::Transaction> Node::get_mempool_transactions() const {
    return mempool_ ? mempool_->get_all_transactions() : std::vector<core::Transaction>{};
}

bool Node::is_mempool_synced_to_tip(const Hash256& tip_hash) const {
    return !chain_coordinator_ || chain_coordinator_->is_mempool_synced_to_tip(tip_hash);
}

void Node::handle_chain_mutation_event(const services::ChainMutationEvent& event) {
    if (event.kind == services::ChainMutationEventKind::TRANSACTION_ACCEPTED) {
        notify_transaction_callback(event.transaction, 0, event.observed_timestamp, event.sequence);
        // The update loop drains and batches the mempool relay set every
        // 500 ms.  For P2P submissions the source peer was marked as knowing
        // the tx before admission, so per-peer inventory filtering still
        // avoids echoing it back without sacrificing batching.
    } else if (event.kind == services::ChainMutationEventKind::ACTIVE_CHAIN_CHANGED) {
        handle_active_chain_transition(event.transition);
    } else {
        GEO_LOG_WARN(
            "node-events",
            "Observer stream gap: sequence " << event.gap.first_missing_sequence
                << ".." << event.gap.last_missing_sequence
        );
        // A lost ACTIVE_CHAIN_CHANGED event also carried the tip announcement.
        // Peers only need the latest tip hash for headers-first discovery of
        // every new ancestor, so re-queue it from authoritative chain state
        // instead of waiting for the next commit (or for peers to poll us).
        // Pruning is local housekeeping and can be caught up immediately.
        if (event.gap.chain_transition_lost) {
            if (blockchain_) {
                const core::ActiveTipSnapshot tip = blockchain_->get_active_tip_snapshot();
                if (tip.index) {
                    {
                        std::lock_guard<std::mutex> lock(relay_mutex_);
                        pending_block_inventory_ = tip.hash;
                    }
                    wake_update_loop(/*block_relay_pending=*/true);
                    enqueue_block_notify_(tip.hash);
                }
            }
            prune_old_block_bodies_if_needed();
        }
    }

    ChainMutationEventCallback callback;
    {
        std::lock_guard<std::mutex> lock(chain_event_callback_mutex_);
        if (event.sequence == 0 || event.sequence >= chain_event_callback_min_sequence_) {
            callback = chain_event_callback_;
        }
    }
    if (callback) {
        // The dispatcher must observe delivery failure to schedule an ordered
        // recovery marker, including when this was the last committed event.
        callback(event);
    }
}

void Node::handle_active_chain_transition(const services::ChainTransition& transition) {
    for (const auto& change : transition.connected) {
        if (!change.body_available) {
            continue;
        }
        for (const auto& tx : change.block.transactions) {
            notify_transaction_callback(
                tx,
                change.height,
                change.block.header.timestamp,
                transition.sequence
            );
        }
    }

    if (!transition.connected.empty() && transition.connected.back().body_available) {
        // A tip hash is sufficient for headers-first discovery of every new
        // ancestor. Coalesce rapid commits instead of pushing unsolicited
        // bodies which a lagging peer would discard and download again.
        const Hash256 tip_hash = transition.connected.back().block.get_hash();
        {
            std::lock_guard<std::mutex> lock(relay_mutex_);
            pending_block_inventory_ = tip_hash;
        }
        wake_update_loop(/*block_relay_pending=*/true);
        enqueue_block_notify_(tip_hash);
    }

    prune_old_block_bodies_if_needed();
}

void Node::wake_update_loop(bool block_relay_pending) {
    {
        std::lock_guard<std::mutex> lock(update_loop_wake_mutex_);
        if (block_relay_pending) {
            pending_block_relay_ = true;
        }
    }
    update_loop_wake_cv_.notify_one();
}

void Node::enqueue_block_notify_(const Hash256& block_hash) {
    if (config_.block_notify_cmd.empty()) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(block_notify_mutex_);
        if (block_notify_stopping_) {
            return;
        }
        // Single-slot coalescing queue: always deliver the latest committed tip
        // without unbounded growth or stalling ChainEventDispatcher.
        pending_block_notify_hash_ = block_hash;
    }
    block_notify_cv_.notify_one();
}

void Node::block_notify_loop_() {
    const std::string command_path = config_.block_notify_cmd;
    if (command_path.empty()) {
        return;
    }
    while (true) {
        Hash256 block_hash{};
        {
            std::unique_lock<std::mutex> lock(block_notify_mutex_);
            block_notify_cv_.wait(lock, [this]() {
                return block_notify_stopping_ || pending_block_notify_hash_.has_value();
            });
            if (block_notify_stopping_) {
                return;
            }
            block_hash = *pending_block_notify_hash_;
            pending_block_notify_hash_.reset();
        }
        invoke_block_notify_command_(command_path, utils::hash256_to_hex(block_hash));
    }
}

void Node::invoke_block_notify_command_(
    const std::string& command_path,
    const std::string& block_hash_hex
) {
    if (command_path.empty() ||
        command_path.find('\0') != std::string::npos ||
        block_hash_hex.size() != 64) {
        return;
    }

    std::chrono::milliseconds timeout = kBlockNotifyTimeout;
    {
        std::lock_guard<std::mutex> lock(block_notify_mutex_);
        if (block_notify_stopping_) {
            return;
        }
        timeout = block_notify_timeout_;
    }

#ifdef _WIN32
    if (command_path.find('"') != std::string::npos) {
        GEO_LOG_WARN("node", "blocknotify rejected executable path containing double-quote");
        return;
    }
    auto utf8_to_wide = [](const std::string& value) -> std::wstring {
        if (value.empty()) {
            return {};
        }
        const int needed = ::MultiByteToWideChar(
            CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0
        );
        if (needed <= 0) {
            return {};
        }
        std::wstring out(static_cast<size_t>(needed), L'\0');
        ::MultiByteToWideChar(
            CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), needed
        );
        return out;
    };

    const std::wstring wide_path = utf8_to_wide(command_path);
    const std::wstring wide_hash = utf8_to_wide(block_hash_hex);
    if (wide_path.empty() || wide_hash.empty()) {
        GEO_LOG_WARN("node", "blocknotify failed UTF-16 conversion");
        return;
    }
    std::wstring cmdline = L"\"" + wide_path + L"\" " + wide_hash;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!::CreateProcessW(
            wide_path.c_str(),
            cmdline.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi)) {
        GEO_LOG_WARN(
            "node",
            "blocknotify CreateProcessW failed for " << command_path
                << " (error=" << ::GetLastError() << ")"
        );
        return;
    }

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool exited = false;
    bool stopped = false;
    while (true) {
        const DWORD wait_rc = ::WaitForSingleObject(pi.hProcess, 50);
        if (wait_rc == WAIT_OBJECT_0) {
            exited = true;
            break;
        }
        if (wait_rc != WAIT_TIMEOUT) {
            GEO_LOG_WARN(
                "node",
                "blocknotify WaitForSingleObject failed for " << command_path
                    << " (rc=" << wait_rc << ", error=" << ::GetLastError() << ")"
            );
            break;
        }
        {
            std::lock_guard<std::mutex> lock(block_notify_mutex_);
            if (block_notify_stopping_) {
                stopped = true;
                break;
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            break;
        }
    }

    if (!exited) {
        ::TerminateProcess(pi.hProcess, 1);
        ::WaitForSingleObject(pi.hProcess, 2000);
        GEO_LOG_WARN(
            "node",
            "blocknotify terminated (" << (stopped ? "node stopping" : "timeout")
                << ") for " << command_path
        );
    } else {
        DWORD exit_code = 0;
        if (::GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code != 0) {
            GEO_LOG_WARN(
                "node",
                "blocknotify exited with code " << exit_code << " for " << command_path
            );
        }
    }
    ::CloseHandle(pi.hProcess);
    ::CloseHandle(pi.hThread);
#else
    const long raw_max_fd = ::sysconf(_SC_OPEN_MAX);
    const int fallback_max_fd = static_cast<int>(
        raw_max_fd < 3 ? 4096L : std::min<long>(raw_max_fd, 65536L)
    );
    std::string arg0 = command_path;
    std::string arg1 = block_hash_hex;
    char* const argv[] = {arg0.data(), arg1.data(), nullptr};

    const pid_t pid = ::fork();
    if (pid < 0) {
        GEO_LOG_WARN("node", "blocknotify fork failed: errno=" << errno);
        return;
    }
    if (pid == 0) {
        // Child process: async-signal-safe calls only, direct execv (never a shell).
        (void)::setpgid(0, 0);
        bool fds_closed = false;
#if defined(__linux__) && defined(SYS_close_range)
        if (::syscall(SYS_close_range, 3U, ~0U, 0U) == 0) {
            fds_closed = true;
        }
#elif defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
        ::closefrom(3);
        fds_closed = true;
#endif
        if (!fds_closed) {
            for (int fd = 3; fd < fallback_max_fd; ++fd) {
                (void)::close(fd);
            }
        }
        ::execv(arg0.c_str(), argv);
        ::_exit(127);
    }

    (void)::setpgid(pid, pid);

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    constexpr auto kPollSlice = std::chrono::milliseconds(25);
    int status = 0;
    bool reaped = false;
    bool stopped = false;

    while (true) {
        const pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            GEO_LOG_WARN(
                "node",
                "blocknotify waitpid failed for " << command_path << ": errno=" << errno
            );
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        {
            std::unique_lock<std::mutex> lock(block_notify_mutex_);
            if (block_notify_stopping_) {
                stopped = true;
                break;
            }
            if (now >= deadline) {
                break;
            }
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now
            );
            const auto wait_slice = std::min(
                kPollSlice,
                std::max(std::chrono::milliseconds(1), remaining)
            );
            if (block_notify_cv_.wait_for(lock, wait_slice, [this]() {
                    return block_notify_stopping_;
                })) {
                stopped = true;
                break;
            }
        }
    }

    if (!reaped) {
        const pid_t pre_sig = ::waitpid(pid, &status, WNOHANG);
        if (pre_sig == pid) {
            reaped = true;
        }
    }

    if (!reaped) {
        auto signal_child_group = [pid](int sig) {
            if (::kill(-pid, sig) < 0) {
                (void)::kill(pid, sig);
            }
        };

        signal_child_group(SIGTERM);
        constexpr auto kGracePeriod = std::chrono::milliseconds(250);
        const auto kill_deadline = std::chrono::steady_clock::now() + kGracePeriod;
        while (true) {
            const pid_t w = ::waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                reaped = true;
                break;
            }
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                GEO_LOG_WARN(
                    "node",
                    "blocknotify waitpid failed during termination for " << command_path
                        << ": errno=" << errno
                );
                return;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= kill_deadline) {
                break;
            }
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                kill_deadline - now
            );
            std::this_thread::sleep_for(
                std::min(
                    std::chrono::milliseconds(10),
                    std::max(std::chrono::milliseconds(1), remaining)
                )
            );
        }

        if (!reaped) {
            signal_child_group(SIGKILL);
            while (true) {
                const pid_t w = ::waitpid(pid, &status, 0);
                if (w == pid) {
                    reaped = true;
                    break;
                }
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    GEO_LOG_WARN(
                        "node",
                        "blocknotify final waitpid failed for " << command_path
                            << ": errno=" << errno
                    );
                    return;
                }
            }
        }

        GEO_LOG_WARN(
            "node",
            "blocknotify terminated (" << (stopped ? "node stopping" : "timeout")
                << ") for " << command_path
        );
        return;
    }

    if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
        GEO_LOG_WARN(
            "node",
            "blocknotify exited with status " << WEXITSTATUS(status)
                << " for " << command_path
        );
    } else if (WIFSIGNALED(status)) {
        GEO_LOG_WARN(
            "node",
            "blocknotify terminated by signal " << WTERMSIG(status)
                << " for " << command_path
        );
    }
#endif
}

void Node::handle_new_transaction(const core::Transaction& tx, std::shared_ptr<network::Peer> source_peer) {
    (void)admit_transaction_from_(tx, std::move(source_peer));
}

void Node::notify_transaction_callback(
    const core::Transaction& tx,
    Height height,
    uint64_t timestamp,
    uint64_t event_sequence
) const {
    TransactionCallback cb;
    {
        std::lock_guard<std::mutex> lock(tx_callback_mutex_);
        if (event_sequence == 0 || event_sequence >= tx_callback_min_sequence_) {
            cb = tx_callback_;
        }
    }

    if (cb) {
        try {
            cb(tx, height, timestamp);
        } catch (const std::exception& error) {
            GEO_LOG_ERROR("node-events", "Transaction callback failed: " << error.what());
        } catch (...) {
            GEO_LOG_ERROR("node-events", "Transaction callback failed with a non-standard exception");
        }
    }
}


} // namespace geocoin::node
