#include "geocoin/network/addrman.hpp"
#include "geocoin/network/dns_resolver.hpp"
#include "geocoin/network/dns_seeds.h"
#include "geocoin/network/p2p_server.hpp"
#include "geocoin/network/peer_discovery.hpp"
#include "geocoin/network/peer_manager.hpp"
#include "geocoin/network/peer_manager_internal.hpp"
#include "secure_channel_test_fixture.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <thread>
#include <vector>
#include <utility>

#ifndef _WIN32
#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace geocoin::network {
struct PeerDiscoveryTestAccess {
    static void use_loopback_seed(PeerDiscovery& discovery) {
        std::lock_guard<std::mutex> lock(discovery.mutex_);
        discovery.dns_seeds_ = {"127.0.0.1"};
    }
};
struct PeerManagerTestAccess {
    static std::shared_ptr<Peer> insert(PeerManager& manager, const std::string& address,
                                       std::unique_ptr<PeerTransport> transport, bool ping_due = false) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        PeerManager::PeerContext ctx;
        ctx.peer = std::make_shared<Peer>(address, std::move(transport));
        const auto now = std::chrono::steady_clock::now();
        ctx.connected_at = ctx.last_message_at = ctx.last_useful_message_at = now;
        ctx.last_ping = ping_due ? now - std::chrono::seconds(31) : now;
        auto result = ctx.peer;
        manager.peers_[address] = std::move(ctx);
        return result;
    }
    static std::unique_ptr<SecureChannel> ready(PeerManager& manager, const std::string& address) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto& ctx = manager.peers_.at(address);
        auto fixture = test::make_secure_channel_fixture();
        if (!ctx.peer->activate_secure_channel(std::move(fixture.peer_keys))) {
            throw std::runtime_error("secure fixture failed");
        }
        ctx.secure_established = true;
        ctx.channel_binding = fixture.channel_binding;
        ctx.peer->set_state(PeerState::READY);
        return std::move(fixture.remote_channel);
    }
    static void set_outstanding_ping(PeerManager& manager, const std::string& address,
                                     std::chrono::seconds ping_age,
                                     std::chrono::seconds sent_age) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto& ctx = manager.peers_.at(address);
        const auto now = std::chrono::steady_clock::now();
        ctx.last_ping = now - ping_age;
        ctx.last_ping_sent_at = now - sent_age;
        ctx.last_pong_at = ctx.last_ping_sent_at - std::chrono::seconds(1);
    }
    static void age_last_seen(PeerManager& manager, const std::string& address,
                              std::chrono::seconds age) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        auto& ctx = manager.peers_.at(address);
        auto info = ctx.peer->get_info();
        info.last_seen = std::chrono::steady_clock::now() - age;
        ctx.peer->update_info(info);
    }
    static bool is_banned(PeerManager& manager, const std::string& address) {
        std::lock_guard<std::mutex> lock(manager.mutex_);
        return manager.is_peer_banned_unlocked(address);
    }
};
} // namespace geocoin::network

namespace {
using namespace geocoin;
using namespace geocoin::network;
using namespace std::chrono_literals;
int checks = 0;

void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
    ++checks;
}

struct TemporaryDirectory {
    std::filesystem::path path = std::filesystem::temp_directory_path() /
        ("geocoin-p2p-review-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    TemporaryDirectory() { std::filesystem::create_directories(path); }
    ~TemporaryDirectory() { std::error_code ec; std::filesystem::remove_all(path, ec); }
};

class CallbackTransport : public PeerTransport {
public:
    bool open = true;
    int send_calls = 0;
    std::string forced_remote_ip;
    bytes next_receive;
    std::function<std::ptrdiff_t()> on_send;
    bool connect(std::chrono::milliseconds) override { return open; }
    void close() noexcept override { open = false; }
    bool is_open() const noexcept override { return open; }
    std::string remote_ip() const override { return forced_remote_ip; }
    std::ptrdiff_t send(const bytes& data) override {
        ++send_calls;
        return on_send ? on_send() : static_cast<std::ptrdiff_t>(data.size());
    }
    std::ptrdiff_t receive(bytes& data, size_t max_size) override {
        if (!open) return -1;
        if (next_receive.empty()) {
            data.clear();
            return 0;
        }
        const size_t n = std::min(max_size, next_receive.size());
        data.assign(next_receive.begin(), next_receive.begin() + static_cast<std::ptrdiff_t>(n));
        next_receive.erase(next_receive.begin(), next_receive.begin() + static_cast<std::ptrdiff_t>(n));
        return static_cast<std::ptrdiff_t>(n);
    }
};

void test_ping_idle_timeout_and_unix_stats() {
    // F-NET-01: unanswered PING must not be overwritten at 30s, so 45s ping-timeout fires;
    // outbound PING must not refresh last_seen, so 60s idle-timeout fires.
    // F-NET-14: get_peer_stats() converts steady_clock timestamps to Unix epoch seconds.
    {
        PeerManager manager;
        const std::string addr = "127.30.0.11:3030";
        auto transport = std::make_unique<CallbackTransport>();
        auto* observer = transport.get();
        auto peer = PeerManagerTestAccess::insert(manager, addr, std::move(transport), false);
        auto channel = PeerManagerTestAccess::ready(manager, addr);

        const auto unix_before = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        const auto stats_before = manager.get_peer_stats();
        check(stats_before.size() == 1, "one connected peer reported in stats");
        check(stats_before[0].conntime >= unix_before - 5 && stats_before[0].conntime <= unix_before + 5,
              "conntime is reported in Unix epoch seconds");
        check(stats_before[0].last_send == 0 && stats_before[0].last_recv == 0,
              "unset last_send and last_recv report 0 before traffic");

        // Trigger a PING at 35s outstanding (no PONG yet): must NOT send another PING or reset last_ping_sent_at.
        PeerManagerTestAccess::set_outstanding_ping(manager, addr, 35s, 35s);
        manager.update();
        check(observer->send_calls == 0, "outstanding PING suppresses duplicate periodic PING");
        check(manager.get_peer(addr) == peer, "peer stays connected before 45s ping-timeout");

        // Advance past 45s ping-timeout -> peer is disconnected.
        PeerManagerTestAccess::set_outstanding_ping(manager, addr, 46s, 46s);
        manager.update();
        check(!manager.get_peer(addr), "unanswered PING triggers ping-timeout");
        const auto diag = manager.get_connection_diagnostics();
        check(diag.disconnect_reasons.count("ping-timeout") == 1, "disconnect reason is ping-timeout");
    }

    {
        PeerManager manager;
        const std::string addr = "127.30.0.12:3030";
        auto transport = std::make_unique<CallbackTransport>();
        auto* observer = transport.get();
        auto peer = PeerManagerTestAccess::insert(manager, addr, std::move(transport), true);
        auto channel = PeerManagerTestAccess::ready(manager, addr);

        // Sending periodic PING records last_send in Unix time but does NOT update last_seen/last_recv.
        PeerManagerTestAccess::age_last_seen(manager, addr, 40s);
        manager.update();
        check(observer->send_calls == 1, "due PING is sent when none is outstanding");
        const auto unix_now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        const auto stats_after_send = manager.get_peer_stats();
        check(stats_after_send.size() == 1, "peer still alive at 40s idle");
        check(stats_after_send[0].last_send >= unix_now - 5 && stats_after_send[0].last_send <= unix_now + 5,
              "last_send is converted to Unix epoch seconds after outbound send");
        check(stats_after_send[0].last_recv == 0, "outbound send does not fabricate last_recv");

        // Aging last_seen past 60s triggers idle-timeout even though outbound PING succeeded.
        PeerManagerTestAccess::age_last_seen(manager, addr, 61s);
        manager.update();
        check(!manager.get_peer(addr), "silent peer hits idle-timeout despite outbound PINGs");
        const auto diag = manager.get_connection_diagnostics();
        check(diag.disconnect_reasons.count("idle-timeout") == 1, "disconnect reason is idle-timeout");
    }

    {
        PeerManager manager;
        const std::string addr = "127.30.0.13:3030";
        auto transport = std::make_unique<CallbackTransport>();
        auto* observer = transport.get();
        (void)PeerManagerTestAccess::insert(manager, addr, std::move(transport), false);
        auto channel = PeerManagerTestAccess::ready(manager, addr);
        bytes record;
        check(channel->protect(create_message(MessageType::VERACK, {}), record), "encrypt verack");
        observer->next_receive = record;
        manager.update();
        const auto unix_now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        const auto stats = manager.get_peer_stats();
        check(stats.size() == 1 && stats[0].last_recv >= unix_now - 5 && stats[0].last_recv <= unix_now + 5,
              "last_recv is converted to Unix epoch seconds after inbound receive");
    }
}

void test_dns_remote_ip_bans_and_manual_ban_clamp() {
    // F-NET-06: DNS-named peers must be temp-banned, manually banned, and disconnected by resolved numeric IP.
    {
        PeerManager manager;
        auto transport = std::make_unique<CallbackTransport>();
        transport->forced_remote_ip = "203.0.113.77";
        auto peer = PeerManagerTestAccess::insert(manager, "seed.example.test:3030", std::move(transport));
        check(manager.misbehaving_peer(peer, detail::kPolicyBanScoreThreshold, "dns-abuse"),
              "misbehaving DNS peer is penalized");
        check(!manager.get_peer("seed.example.test:3030"), "penalized DNS peer is disconnected");
        check(PeerManagerTestAccess::is_banned(manager, "203.0.113.77:3030"),
              "misbehaving DNS peer is temp-banned by its resolved numeric IP");
    }
    {
        PeerManager manager;
        auto transport = std::make_unique<CallbackTransport>();
        transport->forced_remote_ip = "203.0.113.78";
        (void)PeerManagerTestAccess::insert(manager, "seed2.example.test:3030", std::move(transport));
        check(manager.disconnect_peer("203.0.113.78"),
              "disconnect_peer matches DNS-named peer by resolved numeric IP");
        check(!manager.get_peer("seed2.example.test:3030"), "matched DNS peer is removed");
    }
    {
        PeerManager manager;
        auto transport = std::make_unique<CallbackTransport>();
        transport->forced_remote_ip = "203.0.113.79";
        (void)PeerManagerTestAccess::insert(manager, "seed3.example.test:3030", std::move(transport));
        // F-NET-07: huge ban_seconds must clamp cleanly instead of overflowing signed system_clock duration.
        check(manager.set_manual_ban("203.0.113.79", (std::numeric_limits<uint64_t>::max)()),
              "manual ban clamps huge ban_seconds without overflow");
        check(!manager.get_peer("seed3.example.test:3030"),
              "set_manual_ban disconnects DNS-named peer by resolved numeric IP");
        check(PeerManagerTestAccess::is_banned(manager, "203.0.113.79:3030"),
              "clamped huge manual ban remains active");
        const auto unix_now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        const auto bans = manager.list_bans();
        check(bans.size() == 1 && bans[0].address == "203.0.113.79" && bans[0].banned_until > unix_now,
              "clamped huge manual ban produces a future Unix expiration");
    }
    {
        PeerManager manager;
        auto v4mapped_transport = std::make_unique<CallbackTransport>();
        v4mapped_transport->forced_remote_ip = "::ffff:203.0.113.80";
        auto v4mapped_peer = PeerManagerTestAccess::insert(
            manager, "seed4.example.test:3030", std::move(v4mapped_transport));
        check(v4mapped_peer->get_remote_ip() == "203.0.113.80",
              "Peer::get_remote_ip normalizes IPv4-mapped IPv6 transport remote_ip");
        check(manager.set_manual_ban("203.0.113.80", 3600),
              "manual ban accepts canonical IPv4 matching IPv4-mapped transport remote_ip");
        check(!manager.get_peer("seed4.example.test:3030"),
              "manual ban disconnects peer whose transport reported IPv4-mapped IPv6");

        auto v6_transport = std::make_unique<CallbackTransport>();
        v6_transport->forced_remote_ip = "[2001:0DB8::0001]";
        auto v6_peer = PeerManagerTestAccess::insert(
            manager, "seed5.example.test:3030", std::move(v6_transport));
        check(v6_peer->get_remote_ip() == "2001:db8::1",
              "Peer::get_remote_ip strips brackets and canonicalizes IPv6 transport remote_ip");
    }
}

void test_addrman_evicts_failed_before_untried() {
    // F-NET-11: AddrMan eviction prefers evicting failed peers ahead of fresh untried peers.
    AddrMan addrman;
    addrman.set_limits(2, 2);
    check(addrman.add("198.51.100.1:3030"), "add peer A");
    check(addrman.add("203.0.113.2:3030"), "add peer B");
    addrman.attempt("198.51.100.1:3030", false);
    check(addrman.add("192.0.2.3:3030"), "add peer C triggers eviction");
    const auto all = addrman.get_all();
    check(all.size() == 2, "AddrMan stays within max_entries");
    const bool has_failed = std::find(all.begin(), all.end(), "198.51.100.1:3030") != all.end();
    const bool has_untried = std::find(all.begin(), all.end(), "203.0.113.2:3030") != all.end();
    const bool has_new = std::find(all.begin(), all.end(), "192.0.2.3:3030") != all.end();
    check(!has_failed && has_untried && has_new,
          "AddrMan evicts failed peer ahead of fresh untried peer");
}

void test_session_replacement() {
    PeerManager manager;
    const std::string address = "127.30.0.3:3030";
    auto transport = std::make_unique<CallbackTransport>();
    auto* observer = transport.get();
    auto old_peer = PeerManagerTestAccess::insert(manager, address, std::move(transport), true);
    auto channel = PeerManagerTestAccess::ready(manager, address);
    std::shared_ptr<Peer> replacement;
    observer->on_send = [&] {
        // The manager releases its mutex for PING. Model a reconnect that
        // replaces the map entry during that unlocked interval.
        replacement = PeerManagerTestAccess::insert(manager, address, std::make_unique<CallbackTransport>());
        return -1;
    };
    manager.update();
    check(replacement && replacement->is_connected(), "old PING failure must not disconnect replacement session");
    check(manager.get_peer(address) == replacement, "replacement remains registered");
    check(!old_peer->is_connected(), "failed old session is closed");
}

#ifndef _WIN32
struct Fd {
    int value;
    explicit Fd(int fd = -1) : value(fd) {}
    ~Fd() { if (value >= 0) ::close(value); }
    int release() { return std::exchange(value, -1); }
};

void test_buffered_eof() {
    PeerManager manager;
    int pair[2];
    check(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
    Fd remote(pair[1]);
    const std::string address = "127.30.0.1:3030";
    check(manager.add_inbound_peer(pair[0], address, bytes(32, 7)), "inbound admission");
    auto channel = PeerManagerTestAccess::ready(manager, address);
    bytes batch;
    for (size_t i = 0; i < detail::kMaxFramesPerPeerUpdate; ++i) {
        bytes record;
        check(channel->protect(create_message(MessageType::VERACK, {}), record), "encrypt prefix");
        batch.insert(batch.end(), record.begin(), record.end());
    }
    bytes last;
    check(channel->protect(create_message(MessageType::ADDR, AddrMessage{}.serialize()), last), "encrypt final message");
    batch.insert(batch.end(), last.begin(), last.end());
    size_t delivered = 0;
    manager.set_message_callback([&](auto, auto type, const auto&) {
        if (type == MessageType::ADDR) ++delivered;
    });
    check(::send(remote.value, batch.data(), batch.size(), 0) == static_cast<ssize_t>(batch.size()), "write batch");
    check(::shutdown(remote.value, SHUT_WR) == 0, "orderly remote EOF");
    manager.update();
    check(delivered == 0, "first update honors frame budget");
    manager.update();
    check(delivered == 1, "buffered application message is delivered before EOF");
    manager.update();
    check(!manager.get_peer(address), "EOF removes the drained peer");
    check(manager.get_connection_diagnostics().policy_rejects.empty(), "orderly EOF never penalizes peer");
}

void test_invalid_inbound() {
    PeerManager manager;
    check(!manager.add_inbound_peer(-1, "127.30.0.2:3030", bytes(32, 7)), "invalid socket cannot be admitted");
    check(manager.get_stats().total_peers == 0, "invalid socket leaves no peer entry");
    int pair[2];
    check(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
    Fd remote(pair[1]);
    check(!manager.add_inbound_peer(pair[0], "invalid", bytes(32, 7)), "reject malformed endpoint");
    char byte;
    check(::recv(remote.value, &byte, 1, MSG_DONTWAIT) == 0, "rejected inbound socket is released");
}

void test_callback_failure() {
    PeerManager manager;
    int pair[2];
    check(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
    Fd remote(pair[1]);
    const std::string address = "127.30.0.4:3030";
    check(manager.add_inbound_peer(pair[0], address, bytes(32, 7)), "inbound admission");
    auto channel = PeerManagerTestAccess::ready(manager, address);
    size_t called = 0;
    manager.set_message_callback([&](auto, auto, const auto&) {
        if (++called == 1) throw std::runtime_error("local application failure");
    });
    for (int i = 0; i < 2; ++i) {
        bytes record;
        check(channel->protect(create_message(MessageType::ADDR, AddrMessage{}.serialize()), record), "encrypt application message");
        check(::send(remote.value, record.data(), record.size(), 0) == static_cast<ssize_t>(record.size()), "send application message");
    }
    manager.update();
    check(called == 2, "local callback failure does not discard other callbacks");
    check(manager.get_peer(address)->is_connected(), "local callback failure preserves peer");
    check(manager.get_connection_diagnostics().policy_rejects.empty(), "local callback failure does not penalize peer");
}

void test_high_fd(bool send_path) {
    rlimit original_limit{};
    check(::getrlimit(RLIMIT_NOFILE, &original_limit) == 0, "read descriptor limit");
    const rlim_t required_limit = FD_SETSIZE + 64;
    if (original_limit.rlim_max < required_limit) {
        std::cout << "SKIP: process hard limit cannot accommodate high descriptor test\n";
        std::exit(77);
    }
    struct RestoreLimit {
        rlimit value;
        ~RestoreLimit() { ::setrlimit(RLIMIT_NOFILE, &value); }
    } restore_limit{original_limit};
    if (original_limit.rlim_cur < required_limit) {
        rlimit raised = original_limit;
        raised.rlim_cur = required_limit;
        check(::setrlimit(RLIMIT_NOFILE, &raised) == 0, "raise test process soft descriptor limit");
    }
    Fd listener(::socket(AF_INET, SOCK_STREAM, 0));
    check(listener.value >= 0, "listener socket");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    check(::bind(listener.value, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "bind loopback");
    check(::listen(listener.value, 1) == 0, "listen");
    socklen_t length = sizeof(address);
    check(::getsockname(listener.value, reinterpret_cast<sockaddr*>(&address), &length) == 0, "bound port");
    std::vector<std::unique_ptr<Fd>> reserved;
    while (reserved.empty() || reserved.back()->value < FD_SETSIZE + 16) {
        auto fd = std::make_unique<Fd>(::open("/dev/null", O_RDONLY));
        check(fd->value >= 0, "reserve descriptors beyond fd_set capacity");
        reserved.push_back(std::move(fd));
    }
    auto transport = make_tcp_peer_transport("127.0.0.1:" + std::to_string(ntohs(address.sin_port)));
    check(transport->connect(1s), "connect works with descriptor above FD_SETSIZE");
    Fd accepted(::accept(listener.value, nullptr, nullptr));
    check(accepted.value >= 0, "accept high descriptor connection");
    if (!send_path) return;

    // A socketpair and small send buffer force the writable-wait path.
    int pair[2];
    check(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "send socketpair");
    Fd reader(pair[1]);
    int capacity = 4096;
    check(::setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)) == 0, "small send buffer");
#if defined(GEOCOIN_MACOS_ARM64)
    // Darwin's AF_UNIX buffers are small in both directions. Keep this below
    // the payload so the high descriptor still exercises the writable wait.
    int direction_capacity = 16 * 1024;
    check(::setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &direction_capacity, sizeof(direction_capacity)) == 0 &&
          ::setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &direction_capacity, sizeof(direction_capacity)) == 0,
          "send/receive buffers fit a partial payload");
#endif
    auto sending = make_tcp_peer_transport("local:3030", pair[0]);
    const bytes payload(24000, 0x5a);
    // F-NET-05: send() must be strictly non-blocking and queue overflow immediately without waiting.
    const auto sent = sending->send(payload);
    check(sent == static_cast<std::ptrdiff_t>(payload.size()),
          "high descriptor non-blocking send queues payload immediately");

    bytes received;
    std::atomic<bool> drained{false};
    std::thread drain([&] {
        std::this_thread::sleep_for(20ms);
        bytes chunk(32768);
        while (received.size() < payload.size()) {
            auto n = ::recv(reader.value, chunk.data(), chunk.size(), 0);
            if (n <= 0) break;
            received.insert(received.end(), chunk.begin(), chunk.begin() + n);
        }
        drained.store(true, std::memory_order_release);
    });
    const auto flush_deadline = std::chrono::steady_clock::now() + 2s;
    bytes scratch;
    while (!drained.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < flush_deadline) {
        (void)sending->receive(scratch, 64);
        std::this_thread::sleep_for(1ms);
    }
    sending->close();
    drain.join();
    check(received == payload, "high descriptor send preserves every byte via async drain");

    // Verify stalled peer exceeding 16 MiB outbound queue limit is closed immediately.
    int stall_pair[2];
    check(::socketpair(AF_UNIX, SOCK_STREAM, 0, stall_pair) == 0, "stall socketpair");
    Fd stall_reader(stall_pair[1]);
    auto stalled = make_tcp_peer_transport("stalled:3030", stall_pair[0]);
    const bytes big_chunk(4 * 1024 * 1024, 0x33);
    bool closed_on_overflow = false;
    for (int i = 0; i < 6; ++i) {
        if (stalled->send(big_chunk) < 0) {
            closed_on_overflow = true;
            break;
        }
    }
    check(closed_on_overflow && !stalled->is_open(),
          "slow peer exceeding outbound queue cap is closed without blocking");
}

void test_address_store() {
    TemporaryDirectory dir;
    const auto path = dir.path / "peers.dat";
    const std::string original = "127.0.0.1:3030 0 0 0\n";
    { std::ofstream file(path); file << original; }
    AddrMan manager;
    check(manager.add("127.0.0.2:3030"), "address to save");
    rlimit previous{};
    check(::getrlimit(RLIMIT_FSIZE, &previous) == 0, "read file limit");
    const auto old_handler = std::signal(SIGXFSZ, SIG_IGN);
    rlimit limited = previous;
    limited.rlim_cur = 0;
    check(::setrlimit(RLIMIT_FSIZE, &limited) == 0, "inject write failure");
    const bool saved = manager.save(path.string());
    const int restored = ::setrlimit(RLIMIT_FSIZE, &previous);
    std::signal(SIGXFSZ, old_handler);
    check(restored == 0, "restore file limit");
    check(!saved, "save reports the write failure");
    std::ifstream file(path);
    check(std::string(std::istreambuf_iterator<char>(file), {}) == original, "failed save preserves previous address book");
    check(manager.save(path.string()), "save retries successfully");
    AddrMan restored_manager;
    check(restored_manager.load(path.string()), "reload saved address book");
    check(restored_manager.get_all() == manager.get_all(), "successful save round trip");
}
#endif

void test_discovery_thread() {
    TemporaryDirectory dir;
    PeerDiscovery discovery((dir.path / "peers.dat").string());
    // No seeds: this thread finishes without performing DNS or network I/O.
    discovery.start_dns_thread(0, true);
    std::this_thread::sleep_for(100ms);
    discovery.stop_dns_thread();
    discovery.start_dns_thread(0, true);
    std::this_thread::sleep_for(100ms);
    discovery.stop_dns_thread();
    check(true, "completed DNS threads can be joined and restarted");

    // F-NET-12: IPv6 bracketing, is_banned() uint64 overflow saturation, and live peer_count provider.
    DiscoveredPeer ipv6_peer{"::1", 3030, 0, 1, 0, false};
    check(ipv6_peer.to_string() == "[::1]:3030", "DiscoveredPeer::to_string brackets IPv6 literals");
    DiscoveredPeer ipv4_peer{"127.0.0.1", 3030, 0, 1, 0, false};
    check(ipv4_peer.to_string() == "127.0.0.1:3030", "DiscoveredPeer::to_string preserves IPv4 literals");

    PeerDiscovery ban_discovery((dir.path / "ban_peers.dat").string());
    ban_discovery.set_max_attempts(3);
    ban_discovery.set_ban_time((std::numeric_limits<uint64_t>::max)());
    DiscoveredPeer failing{"198.51.100.42", 3030, 0, 1000, 3, false};
    ban_discovery.add_peer(failing);
    check(ban_discovery.get_peers(10).empty(),
          "PeerDiscovery::is_banned saturates instead of overflowing uint64");

    PeerDiscovery short_circuit((dir.path / "short_circuit.dat").string());
    short_circuit.initialize(true);
    PeerDiscoveryTestAccess::use_loopback_seed(short_circuit);
    short_circuit.add_peer("198.51.100.1", 3030, false);
    std::atomic<int> provider_calls{0};
    const auto started = std::chrono::steady_clock::now();
    short_circuit.start_dns_thread([&]() -> size_t {
        provider_calls.fetch_add(1, std::memory_order_relaxed);
        return 2;
    }, false);
    const auto deadline = started + 2s;
    while (provider_calls.load(std::memory_order_relaxed) == 0 &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(5ms);
    }
    short_circuit.stop_dns_thread();
    check(std::chrono::steady_clock::now() - started < 2s,
          "start_dns_thread short-circuits before 11s sleep when peer_count >= 2");
    check(provider_calls.load(std::memory_order_relaxed) >= 1,
          "start_dns_thread queries live peer_count_provider");
    check(short_circuit.count() == 1,
          "short-circuited DNS thread skips DNS seeding");
}

void test_listener() {
    auto manager = std::make_shared<PeerManager>();
    P2PServer server(manager, bytes(32, 7), 0, {"127.0.0.1", "::1"});
    check(server.start(), "ephemeral listener starts");
    check(server.get_port() != 0, "listener reports actual assigned port");
    auto transport = make_tcp_peer_transport("127.0.0.1:" + std::to_string(server.get_port()));
    check(transport->connect(1s), "connect to reported listener port");
    const auto deadline = std::chrono::steady_clock::now() + 1s;
    while (server.get_accepted_connections() == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(1ms);
    }
    check(server.get_accepted_connections() == 1, "listener accepts the connection");

    // F-NET-06: outbound aliases resolving to banned or self IPs must enforce post-connect checks.
    auto find_outbound_error = [](const PeerManager& mgr, const std::string& target) -> std::string {
        const auto diag = mgr.get_connection_diagnostics();
        for (const auto& attempt : diag.outbound_attempts) {
            if (attempt.address == target) {
                return attempt.last_error;
            }
        }
        return {};
    };
    {
        PeerManager outbound_mgr;
        outbound_mgr.set_manual_ban("127.0.0.1", 3600);
        outbound_mgr.set_manual_ban("::1", 3600);
        const std::string localhost_target = "localhost:" + std::to_string(server.get_port());
        check(!PeerManagerTestAccess::is_banned(outbound_mgr, localhost_target),
              "hostname target bypasses pre-connect numeric IP ban check");
        check(!outbound_mgr.add_outbound_peer(localhost_target, bytes(32, 9), true, true),
              "outbound DNS hostname peer resolving to banned IP is rejected post-connect");
        check(find_outbound_error(outbound_mgr, localhost_target) == "banned-after-connect",
              "post-connect ban check records banned-after-connect diagnostic");
    }
    {
        std::string alias_host;
        for (const char* candidate : {"127.1", "localhost."}) {
            const std::string endpoint = std::string(candidate) + ":" + std::to_string(server.get_port());
            if (!NetworkUtils::is_self_address(endpoint, static_cast<int>(server.get_port())) &&
                !DNSResolver::resolve_seeds_with_port(
                    std::vector<std::string>{candidate},
                    static_cast<int>(server.get_port())).empty()) {
                alias_host = candidate;
                break;
            }
        }
        check(!alias_host.empty(), "found loopback alias bypassing pre-connect self-address check");

        PeerManager self_mgr;
        self_mgr.set_local_port(static_cast<int>(server.get_port()));
        const std::string alias_target = alias_host + ":" + std::to_string(server.get_port());
        check(!NetworkUtils::is_self_address(alias_target, static_cast<int>(server.get_port())),
              "loopback alias bypasses pre-connect is_self_address check");
        check(!self_mgr.add_outbound_peer(alias_target, bytes(32, 9), true, true),
              "outbound alias peer resolving to self IP:port is rejected post-connect");
        check(find_outbound_error(self_mgr, alias_target) == "self-after-connect",
              "post-connect self check records self-after-connect diagnostic");
    }

    std::thread first([&] { server.stop(); });
    std::thread second([&] { server.stop(); });
    first.join();
    second.join();
    check(!server.is_running(), "concurrent stops finish");
    check(server.start(), "listener can restart after stop");
    server.stop();
}

void test_dns_addresses() {
    const auto result = DNSResolver::resolve_seeds_with_port(
        std::vector<std::string>{"127.0.0.1", "::1", "127.0.0.1"}, 4040);
    check(result == std::vector<std::string>{"127.0.0.1:4040", "[::1]:4040"},
          "DNS resolver keeps IPv4 and IPv6 and removes duplicate endpoints");
    check(DNSResolver::resolve_seeds_with_port(std::vector<std::string>{"127.0.0.1"}, 65536).empty(),
          "DNS resolver rejects an out-of-range port");
}

void test_testnet_discovery() {
    TemporaryDirectory dir;
    PeerDiscovery discovery((dir.path / "peers.dat").string());
    discovery.initialize(true);
    PeerDiscoveryTestAccess::use_loopback_seed(discovery);
    check(discovery.load_from_dns() == 1, "testnet resolves its local test seed");
    const auto peers = discovery.get_all_peers();
    check(peers.size() == 1 && peers.front().port == DEFAULT_TESTNET_P2P_PORT,
          "testnet discovery uses the testnet P2P port");
}
} // namespace

int main(int argc, char** argv) {
    try {
        check(argc == 2, "scenario argument required");
        const std::string scenario = argv[1];
        if (scenario == "discovery_thread") test_discovery_thread();
        else if (scenario == "listener") test_listener();
        else if (scenario == "session_replacement") {
            test_session_replacement();
            test_ping_idle_timeout_and_unix_stats();
            test_dns_remote_ip_bans_and_manual_ban_clamp();
            test_addrman_evicts_failed_before_untried();
        }
        else if (scenario == "dns_addresses") test_dns_addresses();
        else if (scenario == "testnet_discovery") test_testnet_discovery();
#ifndef _WIN32
        else if (scenario == "buffered_eof") test_buffered_eof();
        else if (scenario == "invalid_inbound") test_invalid_inbound();
        else if (scenario == "high_fd_connect") test_high_fd(false);
        else if (scenario == "high_fd_send") test_high_fd(true);
        else if (scenario == "address_store") test_address_store();
        else if (scenario == "callback_failure") test_callback_failure();
#endif
        else throw std::runtime_error("unknown scenario");
        std::cout << scenario << ": " << checks << " checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL after " << checks << " checks: " << error.what() << '\n';
        return 1;
    }
}
