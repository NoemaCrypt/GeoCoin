#pragma once

#include "geocoin/rpc/rpc_types.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace geocoin::rpc {

inline constexpr size_t kDefaultMaxInFlightHttpBodyBytes = 64 * 1024 * 1024; // 64 MiB

size_t max_http_body_bytes() noexcept;
size_t max_http_body_bytes_for_role(RPCAuthRole role) noexcept;

void cleanse_http_request_secrets(HTTPRequest& request) noexcept;

using HTTPPreflightHandler =
    std::function<std::optional<HTTPResponse>(const HTTPRequest&)>;
using HTTPPriorityPredicate =
    std::function<bool(const HTTPRequest&)>;

class HTTPRequestGate {
public:
    explicit HTTPRequestGate(size_t max_pending) : max_pending_(max_pending) {}

    bool try_acquire() noexcept;
    void release() noexcept;
    void close() noexcept;
    size_t pending() const noexcept { return pending_.load(std::memory_order_acquire); }

private:
    const size_t max_pending_;
    std::atomic<bool> accepting_{true};
    std::atomic<size_t> pending_{0};
};

class GatePermitGuard {
public:
    GatePermitGuard() noexcept = default;
    explicit GatePermitGuard(HTTPRequestGate* gate) noexcept : gate_(gate) {}
    ~GatePermitGuard() { release(); }

    GatePermitGuard(GatePermitGuard&& other) noexcept : gate_(other.gate_) {
        other.gate_ = nullptr;
    }
    GatePermitGuard& operator=(GatePermitGuard&& other) noexcept {
        if (this != &other) {
            release();
            gate_ = other.gate_;
            other.gate_ = nullptr;
        }
        return *this;
    }
    GatePermitGuard(const GatePermitGuard&) = delete;
    GatePermitGuard& operator=(const GatePermitGuard&) = delete;

    void dismiss() noexcept { gate_ = nullptr; }
    void release() noexcept {
        if (gate_ != nullptr) {
            gate_->release();
            gate_ = nullptr;
        }
    }

private:
    HTTPRequestGate* gate_{nullptr};
};

class HTTPBodyBudget;

/**
 * Move-only RAII guard reserving in-flight HTTP body bytes against an
 * HTTPBodyBudget. Releases automatically on destruction, move-overwrite,
 * or explicit release().
 */
class HTTPBodyReservation {
public:
    HTTPBodyReservation() noexcept = default;
    ~HTTPBodyReservation();

    HTTPBodyReservation(HTTPBodyReservation&& other) noexcept;
    HTTPBodyReservation& operator=(HTTPBodyReservation&& other) noexcept;
    HTTPBodyReservation(const HTTPBodyReservation&) = delete;
    HTTPBodyReservation& operator=(const HTTPBodyReservation&) = delete;

    explicit operator bool() const noexcept { return valid_; }
    size_t bytes() const noexcept { return bytes_; }
    void release() noexcept;

private:
    friend class HTTPBodyBudget;
    HTTPBodyReservation(
        std::shared_ptr<HTTPBodyBudget> budget,
        size_t bytes,
        bool valid) noexcept
        : budget_(std::move(budget)), bytes_(bytes), valid_(valid) {}

    std::shared_ptr<HTTPBodyBudget> budget_;
    size_t bytes_{0};
    bool valid_{false};
};

class HTTPBodyBudget : public std::enable_shared_from_this<HTTPBodyBudget> {
    struct PrivateTag {};

public:
    HTTPBodyBudget(PrivateTag, size_t max_bytes) noexcept : max_bytes_(max_bytes) {}

    static std::shared_ptr<HTTPBodyBudget> create(
        size_t max_bytes = kDefaultMaxInFlightHttpBodyBytes) {
        return std::make_shared<HTTPBodyBudget>(PrivateTag{}, max_bytes);
    }

    [[nodiscard]] HTTPBodyReservation try_reserve(size_t bytes) noexcept;
    size_t max_bytes() const noexcept { return max_bytes_; }
    size_t reserved_bytes() const noexcept {
        return reserved_bytes_.load(std::memory_order_acquire);
    }

private:
    friend class HTTPBodyReservation;
    void release_bytes(size_t bytes) noexcept;

    const size_t max_bytes_;
    std::atomic<size_t> reserved_bytes_{0};
};

/**
 * Called once headers and body are buffered and a handler slot is reserved.
 * Return false to refuse the handoff; the request is then answered with 503
 * and the socket stays with the caller. Return true to take ownership of the
 * socket, the gate slot, and the body byte reservation.
 */
using HTTPDispatchHandler =
    std::function<bool(std::intptr_t socket_fd, HTTPRequest request, HTTPBodyReservation body_reservation)>;

/**
 * Read one HTTP/1.1 request and run the header preflight before the body.
 * Returns true when the caller still owns the socket. Returns false when
 * dispatch took the socket and the reserved handler slot.
 */
bool serve_http_client(
    std::intptr_t socket_fd,
    std::string remote_addr,
    std::function<HTTPResponse(const HTTPRequest&)> handler,
    const std::shared_ptr<HTTPRequestGate>& request_gate,
    HTTPPreflightHandler preflight_handler,
    HTTPDispatchHandler dispatch = {},
    const std::shared_ptr<HTTPBodyBudget>& body_budget = nullptr);

/** Write the response, then drop credentials from the request. */
void finish_http_exchange(
    std::intptr_t socket_fd,
    HTTPRequest& request,
    HTTPResponse response);

enum class HTTPReadStepResult {
    NeedMoreData,
    Dispatched,
    Closed
};

/**
 * Non-blocking per-connection HTTP/1.1 request reader driven by poll()/WSAPoll().
 * Multiplexing all accepted sockets in one I/O loop prevents Slowloris clients
 * from exhausting handler threads before headers or authentication complete.
 */
class HTTPClientReader {
public:
    HTTPClientReader(std::intptr_t socket_fd, std::string remote_addr);
    ~HTTPClientReader();
    HTTPClientReader(const HTTPClientReader&) = delete;
    HTTPClientReader& operator=(const HTTPClientReader&) = delete;
    HTTPClientReader(HTTPClientReader&& other) noexcept;
    HTTPClientReader& operator=(HTTPClientReader&& other) noexcept;

    std::intptr_t fd() const noexcept { return socket_fd_; }
    std::chrono::steady_clock::time_point deadline() const noexcept { return deadline_; }

    HTTPReadStepResult advance(
        const std::shared_ptr<HTTPRequestGate>& request_gate,
        const HTTPPreflightHandler& preflight_handler,
        const HTTPDispatchHandler& dispatch,
        const std::shared_ptr<HTTPBodyBudget>& body_budget = nullptr);

    void on_timeout();

private:
    void cleanse_secrets() noexcept;
    void send_and_shutdown(const HTTPResponse& response);

    std::intptr_t socket_fd_{-1};
    std::string remote_addr_;
    std::string raw_;
    size_t header_scan_offset_{0};
    bool headers_parsed_{false};
    bool has_length_{false};
    size_t content_length_{0};
    HTTPRequest request_;
    HTTPBodyReservation body_reservation_;
    std::chrono::steady_clock::time_point deadline_{};
};

/**
 * @brief HTTP Server
 *
 * Implements Bitcoin-compatible JSON-RPC over HTTP
 */
class HTTPServer {
public:
    HTTPServer(const std::string& host, uint16_t port);
    ~HTTPServer();

    /**
     * @brief Start HTTP server
     */
    bool start();

    /**
     * @brief Stop HTTP server
     */
    void stop();

    /**
     * @brief Check if server is running
     */
    bool is_running() const { return running_; }

    /**
     * @brief Set request handler
     */
    void set_handler(std::function<HTTPResponse(const HTTPRequest&)> handler);

    /** Reject a request from headers alone, before its body is read. */
    void set_preflight_handler(HTTPPreflightHandler handler);

    /** Classify requests that should be dequeued ahead of normal RPC work (e.g. submitblock). */
    void set_priority_predicate(HTTPPriorityPredicate predicate);

    /** Override worker count (0 = default 8). Must be set before start(). */
    void set_worker_count(size_t worker_count);

    /** 0 disables the corresponding cap. Must be set before start(). */
    void set_connection_limits(size_t max_connections, size_t max_connections_per_ip);

    /** 0 uses kDefaultMaxInFlightHttpBodyBytes (64 MiB). Must be set before start(). */
    void set_max_inflight_body_bytes(size_t max_bytes);

    /** Current reserved in-flight HTTP body bytes across all connections/jobs. */
    size_t reserved_body_bytes() const noexcept;

private:
    struct QueuedClient {
        std::intptr_t fd = -1;
        std::string remote_addr;
        std::string group_key;
    };

    struct HandlerJob {
        std::intptr_t fd = -1;
        HTTPRequest request;
        HTTPBodyReservation body_reservation;
        std::function<HTTPResponse(const HTTPRequest&)> handler;
        std::string group_key;

        HandlerJob() = default;
        HandlerJob(
            std::intptr_t socket_fd,
            HTTPRequest req,
            HTTPBodyReservation reservation,
            std::function<HTTPResponse(const HTTPRequest&)> fn,
            std::string key)
            : fd(socket_fd)
            , request(std::move(req))
            , body_reservation(std::move(reservation))
            , handler(std::move(fn))
            , group_key(std::move(key)) {}
        ~HandlerJob() {
            cleanse_http_request_secrets(request);
        }
        HandlerJob(HandlerJob&&) = default;
        HandlerJob& operator=(HandlerJob&&) = default;
        HandlerJob(const HandlerJob&) = delete;
        HandlerJob& operator=(const HandlerJob&) = delete;
    };

    void accept_loop();
    void io_loop(
        std::function<HTTPResponse(const HTTPRequest&)> handler,
        HTTPPreflightHandler preflight_handler,
        HTTPPriorityPredicate priority_predicate);
    void handler_loop();
    bool enqueue_handler(HandlerJob job, bool high_priority);
    void release_connection_for_ip(const std::string& remote_ip);
    void wake_accept_loop() noexcept;
    void close_accept_wake_pipe() noexcept;
    void wake_io_loop() noexcept;
    void close_wake_pipe() noexcept;
    void cleanup_locked();

    std::string host_;
    uint16_t port_;
    std::atomic<bool> running_{false};
    std::atomic<std::intptr_t> listen_fd_{-1};
    int accept_wake_pipe_[2]{-1, -1};
    int wake_pipe_[2]{-1, -1};

    std::thread accept_thread_;
    std::thread io_thread_;
    std::vector<std::thread> handler_threads_;
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::deque<QueuedClient> queue_;
    std::mutex handler_mutex_;
    std::condition_variable handler_cv_;
    std::deque<HandlerJob> high_priority_jobs_;
    std::deque<HandlerJob> handler_queue_;
    std::vector<std::intptr_t> active_fds_;
    std::shared_ptr<HTTPRequestGate> request_gate_;
    std::shared_ptr<HTTPBodyBudget> body_budget_;
    mutable std::mutex lifecycle_mutex_;
    std::atomic<size_t> active_connections_{0};
    // 0 disables the cap. Production can set these from geocoin.conf.
    size_t max_connections_{0};
    size_t max_connections_per_ip_{0};
    size_t max_inflight_body_bytes_{0};
    size_t worker_count_{0};
    std::mutex connection_counts_mutex_;
    std::unordered_map<std::string, size_t> active_connections_by_ip_;

    std::function<HTTPResponse(const HTTPRequest&)> request_handler_;
    HTTPPreflightHandler preflight_handler_;
    HTTPPriorityPredicate priority_predicate_;
};

/**
 * @brief Parse HTTP Basic Auth header
 */
bool parse_basic_auth(const std::string& auth_header, std::string& user, std::string& password);

/**
 * @brief Create HTTP 401 Unauthorized response
 */
HTTPResponse create_unauthorized_response();

/**
 * @brief Create HTTP 500 Internal Server Error response
 */
HTTPResponse create_error_response(const std::string& message);

/**
 * @brief Create HTTP 200 OK response with JSON body
 */
HTTPResponse create_json_response(const json& body);

} // namespace geocoin::rpc
