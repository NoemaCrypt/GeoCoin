#include "geocoin/rpc/rpc_protocol.hpp"
#include "geocoin/rpc/rpc_security.hpp"
#include "geocoin/utils/logger.hpp"
#include "rpc_socket.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <thread>
#include <utility>

namespace geocoin::rpc {

namespace {
constexpr size_t kMaxPendingRpcRequests = 32;
constexpr size_t kHttpWorkerCount = 8;
constexpr size_t kMaxHttpWorkerCount = 32;
constexpr size_t kMaxFallbackConnections = 512;

#ifndef _WIN32
void open_nonblocking_pipe(int (&fds)[2], const char* error_message) {
    if (::pipe(fds) != 0) {
        throw std::runtime_error(error_message);
    }
    for (int fd : fds) {
        const int fl = ::fcntl(fd, F_GETFL, 0);
        if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
            (void)::close(fds[0]);
            (void)::close(fds[1]);
            fds[0] = -1;
            fds[1] = -1;
            throw std::runtime_error(error_message);
        }
        const int fdfl = ::fcntl(fd, F_GETFD, 0);
        if (fdfl >= 0) {
            (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
        }
    }
}
#endif
}

void HTTPServer::wake_accept_loop() noexcept {
#ifndef _WIN32
    if (accept_wake_pipe_[1] >= 0) {
        const char byte = 1;
        (void)::write(accept_wake_pipe_[1], &byte, 1);
    }
#endif
}

void HTTPServer::close_accept_wake_pipe() noexcept {
#ifndef _WIN32
    if (accept_wake_pipe_[0] >= 0) {
        (void)::close(accept_wake_pipe_[0]);
        accept_wake_pipe_[0] = -1;
    }
    if (accept_wake_pipe_[1] >= 0) {
        (void)::close(accept_wake_pipe_[1]);
        accept_wake_pipe_[1] = -1;
    }
#endif
}

void HTTPServer::wake_io_loop() noexcept {
#ifndef _WIN32
    if (wake_pipe_[1] >= 0) {
        const char byte = 1;
        (void)::write(wake_pipe_[1], &byte, 1);
    }
#endif
}

void HTTPServer::close_wake_pipe() noexcept {
#ifndef _WIN32
    if (wake_pipe_[0] >= 0) {
        (void)::close(wake_pipe_[0]);
        wake_pipe_[0] = -1;
    }
    if (wake_pipe_[1] >= 0) {
        (void)::close(wake_pipe_[1]);
        wake_pipe_[1] = -1;
    }
#endif
}

HTTPServer::HTTPServer(const std::string& host, uint16_t port)
    : host_(host), port_(port) {
}

HTTPServer::~HTTPServer() {
    stop();
}

bool HTTPServer::start() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        return false;
    }

    cleanup_locked();
    try {
        std::string address_text = host_;
        if (address_text == "localhost") {
            address_text = "127.0.0.1";
        } else if (address_text.size() > 2 &&
                   address_text.front() == '[' && address_text.back() == ']') {
            address_text = address_text.substr(1, address_text.size() - 2);
        }

        request_gate_ = std::make_shared<HTTPRequestGate>(kMaxPendingRpcRequests);
        const size_t effective_body_budget = max_inflight_body_bytes_ > 0
            ? max_inflight_body_bytes_
            : kDefaultMaxInFlightHttpBodyBytes;
        body_budget_ = HTTPBodyBudget::create(effective_body_budget);
#ifndef _WIN32
        open_nonblocking_pipe(wake_pipe_, "failed to create RPC wake pipe");
        open_nonblocking_pipe(accept_wake_pipe_, "failed to create RPC accept wake pipe");
#endif
        const std::intptr_t bound_fd = socket_detail::listen_tcp(address_text, port_);
        const auto bound_socket = socket_detail::from_fd(bound_fd);
        if (!socket_detail::set_nonblocking(bound_socket)) {
            socket_detail::close_socket(bound_socket);
            throw std::runtime_error("failed to set RPC listen socket non-blocking");
        }
#ifndef _WIN32
        const int listen_fdfl = ::fcntl(bound_socket, F_GETFD, 0);
        if (listen_fdfl >= 0) {
            (void)::fcntl(bound_socket, F_SETFD, listen_fdfl | FD_CLOEXEC);
        }
#endif
        listen_fd_.store(bound_fd, std::memory_order_release);
        running_.store(true, std::memory_order_release);

        const auto handler = request_handler_;
        const auto preflight = preflight_handler_;
        const auto priority_predicate = priority_predicate_;
        const size_t effective_workers = worker_count_ > 0
            ? std::min<size_t>(worker_count_, kMaxHttpWorkerCount)
            : kHttpWorkerCount;
        for (size_t i = 0; i < effective_workers; ++i) {
            handler_threads_.emplace_back([this]() { handler_loop(); });
        }
        io_thread_ = std::thread([this, handler, preflight, priority_predicate]() {
            io_loop(handler, preflight, priority_predicate);
        });
        accept_thread_ = std::thread([this]() { accept_loop(); });

        GEO_LOG_INFO("rpc", "RPC server started on " << host_ << ":" << port_);
        return true;
    } catch (const std::exception& e) {
        GEO_LOG_ERROR("rpc", "Failed to start RPC server: " << e.what());
        running_.store(false, std::memory_order_release);
        cleanup_locked();
        return false;
    }
}

void HTTPServer::stop() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    const bool was_running = running_.exchange(false, std::memory_order_acq_rel);
    cleanup_locked();
    if (was_running) {
        GEO_LOG_INFO("rpc", "RPC server stopped");
    }
}

void HTTPServer::cleanup_locked() {
    if (request_gate_) {
        request_gate_->close();
    }
    running_.store(false, std::memory_order_release);

    std::deque<QueuedClient> discarded;
    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        discarded.swap(queue_);
        for (const std::intptr_t fd : active_fds_) {
            socket_detail::shutdown_both(socket_detail::from_fd(fd));
        }
    }
    queue_cv_.notify_all();
    handler_cv_.notify_all();
    wake_accept_loop();
    wake_io_loop();

    for (const auto& client : discarded) {
        const auto socket = socket_detail::from_fd(client.fd);
        socket_detail::shutdown_both(socket);
        socket_detail::close_socket(socket);
        release_connection_for_ip(client.group_key);
    }

    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    const auto listen_fd = listen_fd_.exchange(-1, std::memory_order_acq_rel);
    if (listen_fd >= 0) {
        const auto socket = socket_detail::from_fd(listen_fd);
        socket_detail::shutdown_both(socket);
        socket_detail::close_socket(socket);
    }
    close_accept_wake_pipe();

    if (io_thread_.joinable()) {
        io_thread_.join();
    }
    close_wake_pipe();

    std::deque<HandlerJob> abandoned_handlers;
    {
        std::lock_guard<std::mutex> lock(handler_mutex_);
        while (!high_priority_jobs_.empty()) {
            abandoned_handlers.push_back(std::move(high_priority_jobs_.front()));
            high_priority_jobs_.pop_front();
        }
        while (!handler_queue_.empty()) {
            abandoned_handlers.push_back(std::move(handler_queue_.front()));
            handler_queue_.pop_front();
        }
    }
    handler_cv_.notify_all();
    for (auto& thread : handler_threads_) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    handler_threads_.clear();
    for (auto& job : abandoned_handlers) {
        cleanse_http_request_secrets(job.request);
        job.body_reservation.release();
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            const auto it = std::find(active_fds_.begin(), active_fds_.end(), job.fd);
            if (it != active_fds_.end()) {
                active_fds_.erase(it);
            }
        }
        const auto socket = socket_detail::from_fd(job.fd);
        socket_detail::shutdown_both(socket);
        socket_detail::close_socket(socket);
        if (request_gate_) {
            request_gate_->release();
        }
        release_connection_for_ip(job.group_key);
    }

    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        for (const std::intptr_t fd : active_fds_) {
            socket_detail::close_socket(socket_detail::from_fd(fd));
        }
        active_fds_.clear();
        for (const auto& client : queue_) {
            socket_detail::close_socket(socket_detail::from_fd(client.fd));
            release_connection_for_ip(client.group_key);
        }
        queue_.clear();
    }

    request_gate_.reset();
    body_budget_.reset();
    active_connections_.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> counts_lock(connection_counts_mutex_);
        active_connections_by_ip_.clear();
    }
}

void HTTPServer::set_handler(std::function<HTTPResponse(const HTTPRequest&)> handler) {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        throw std::logic_error("HTTP request handler cannot change while the server is running");
    }
    request_handler_ = std::move(handler);
}

void HTTPServer::set_preflight_handler(HTTPPreflightHandler handler) {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        throw std::logic_error("HTTP preflight handler cannot change while the server is running");
    }
    preflight_handler_ = std::move(handler);
}

void HTTPServer::set_priority_predicate(HTTPPriorityPredicate predicate) {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        throw std::logic_error("HTTP priority predicate cannot change while the server is running");
    }
    priority_predicate_ = std::move(predicate);
}

void HTTPServer::set_worker_count(size_t worker_count) {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        throw std::logic_error("HTTP worker count cannot change while the server is running");
    }
    worker_count_ = worker_count;
}

void HTTPServer::set_connection_limits(size_t max_connections, size_t max_connections_per_ip) {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        throw std::logic_error("HTTP connection limits cannot change while the server is running");
    }
    max_connections_ = max_connections;
    max_connections_per_ip_ = max_connections_per_ip;
}

void HTTPServer::set_max_inflight_body_bytes(size_t max_bytes) {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        throw std::logic_error("HTTP body budget cannot change while the server is running");
    }
    max_inflight_body_bytes_ = max_bytes;
}

size_t HTTPServer::reserved_body_bytes() const noexcept {
    try {
        std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
        return body_budget_ ? body_budget_->reserved_bytes() : 0;
    } catch (...) {
        return 0;
    }
}

void HTTPServer::release_connection_for_ip(const std::string& remote_ip) {
    size_t active = active_connections_.load(std::memory_order_relaxed);
    while (active > 0 &&
           !active_connections_.compare_exchange_weak(
               active,
               active - 1,
               std::memory_order_relaxed,
               std::memory_order_relaxed)) {
    }
    std::lock_guard<std::mutex> lock(connection_counts_mutex_);
    auto it = active_connections_by_ip_.find(remote_ip);
    if (it == active_connections_by_ip_.end()) {
        return;
    }
    if (it->second <= 1) {
        active_connections_by_ip_.erase(it);
    } else {
        --it->second;
    }
}

void HTTPServer::io_loop(
    std::function<HTTPResponse(const HTTPRequest&)> handler,
    HTTPPreflightHandler preflight_handler,
    HTTPPriorityPredicate priority_predicate) {
    struct ActiveClient {
        HTTPClientReader reader;
        std::string group_key;
    };
    std::vector<ActiveClient> clients;

    auto close_client = [&](ActiveClient& client) {
        const std::intptr_t fd = client.reader.fd();
        if (fd >= 0) {
            {
                std::lock_guard<std::mutex> lock(queue_mutex_);
                const auto it = std::find(active_fds_.begin(), active_fds_.end(), fd);
                if (it != active_fds_.end()) {
                    active_fds_.erase(it);
                }
            }
            socket_detail::close_socket(socket_detail::from_fd(fd));
        }
        release_connection_for_ip(client.group_key);
    };

    auto drain_queue = [&]() {
        std::deque<QueuedClient> incoming;
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            incoming.swap(queue_);
            for (const auto& c : incoming) {
                active_fds_.push_back(c.fd);
            }
        }
        for (auto& c : incoming) {
            clients.push_back(ActiveClient{
                HTTPClientReader(c.fd, std::move(c.remote_addr)),
                std::move(c.group_key)
            });
        }
    };

    while (running_.load(std::memory_order_acquire)) {
        drain_queue();

        if (clients.empty()) {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            queue_cv_.wait(lock, [this]() {
                return !running_.load(std::memory_order_acquire) || !queue_.empty();
            });
            continue;
        }

        const auto now = std::chrono::steady_clock::now();
        int timeout_ms = 250;
        for (const auto& client : clients) {
            const auto dl = client.reader.deadline();
            if (dl <= now) {
                timeout_ms = 0;
                break;
            }
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(dl - now).count();
            timeout_ms = std::min<int>(timeout_ms, static_cast<int>(std::min<long long>(rem, 250)));
        }

#ifdef _WIN32
        std::vector<WSAPOLLFD> fds;
        fds.reserve(clients.size());
        for (const auto& client : clients) {
            WSAPOLLFD pfd{};
            pfd.fd = socket_detail::from_fd(client.reader.fd());
            pfd.events = POLLIN;
            fds.push_back(pfd);
        }
        timeout_ms = std::min(timeout_ms, 10);
        const int ready = ::WSAPoll(fds.data(), static_cast<ULONG>(fds.size()), timeout_ms);
        const size_t client_offset = 0;
#else
        std::vector<pollfd> fds;
        fds.reserve(clients.size() + 1);
        const bool has_wake = wake_pipe_[0] >= 0;
        if (has_wake) {
            pollfd wpfd{};
            wpfd.fd = wake_pipe_[0];
            wpfd.events = POLLIN;
            fds.push_back(wpfd);
        }
        const size_t client_offset = has_wake ? 1 : 0;
        for (const auto& client : clients) {
            pollfd pfd{};
            pfd.fd = socket_detail::from_fd(client.reader.fd());
            pfd.events = POLLIN;
            fds.push_back(pfd);
        }
        const int ready = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), timeout_ms);
        if (has_wake && ready > 0 && (fds[0].revents & POLLIN) != 0) {
            char sink[64];
            while (::read(wake_pipe_[0], sink, sizeof(sink)) > 0) {
            }
        }
#endif
        if (ready < 0 && !socket_detail::interrupted(socket_detail::last_error())) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }

        if (!running_.load(std::memory_order_acquire)) {
            break;
        }

        const auto step_now = std::chrono::steady_clock::now();
        std::vector<ActiveClient> remaining;
        remaining.reserve(clients.size());
        for (size_t i = 0; i < clients.size(); ++i) {
            auto& client = clients[i];
            const short revents = (ready > 0) ? fds[client_offset + i].revents : 0;
            const bool readable = (revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0;

            if (!readable && step_now >= client.reader.deadline()) {
                client.reader.on_timeout();
                close_client(client);
                continue;
            }
            if (!readable) {
                remaining.push_back(std::move(client));
                continue;
            }

            HTTPReadStepResult step = HTTPReadStepResult::Closed;
            try {
                step = client.reader.advance(
                    request_gate_,
                    preflight_handler,
                    [this, handler, priority_predicate, group_key = client.group_key](
                        std::intptr_t fd,
                        HTTPRequest request,
                        HTTPBodyReservation body_reservation) {
                        bool high_priority = false;
                        if (priority_predicate) {
                            try {
                                high_priority = priority_predicate(request);
                            } catch (...) {
                                high_priority = false;
                            }
                        }
                        return enqueue_handler(
                            HandlerJob(
                                fd,
                                std::move(request),
                                std::move(body_reservation),
                                handler,
                                group_key
                            ),
                            high_priority
                        );
                    },
                    body_budget_);
            } catch (const std::exception& error) {
                GEO_LOG_ERROR(
                    "rpc",
                    "HTTP connection failed: " << sanitize_rpc_log_value(error.what(), 256));
                step = HTTPReadStepResult::Closed;
            } catch (...) {
                GEO_LOG_ERROR("rpc", "HTTP connection failed");
                step = HTTPReadStepResult::Closed;
            }

            if (step == HTTPReadStepResult::NeedMoreData) {
                if (step_now >= client.reader.deadline()) {
                    client.reader.on_timeout();
                    close_client(client);
                } else {
                    remaining.push_back(std::move(client));
                }
            } else if (step == HTTPReadStepResult::Closed) {
                close_client(client);
            }
            // HTTPReadStepResult::Dispatched: socket ownership moved to handler_threads_.
        }
        clients.swap(remaining);
    }

    for (auto& client : clients) {
        const std::intptr_t fd = client.reader.fd();
        if (fd >= 0) {
            socket_detail::shutdown_both(socket_detail::from_fd(fd));
        }
        close_client(client);
    }
    clients.clear();
}

bool HTTPServer::enqueue_handler(HandlerJob job, bool high_priority) {
    bool queued = false;
    struct RejectCleanup {
        HandlerJob& job;
        bool& queued;
        ~RejectCleanup() {
            if (!queued) {
                cleanse_http_request_secrets(job.request);
                job.body_reservation.release();
            }
        }
    } cleanup{job, queued};
    {
        std::lock_guard<std::mutex> lock(handler_mutex_);
        if (!running_.load(std::memory_order_acquire)) {
            return false;
        }
        if (high_priority) {
            high_priority_jobs_.push_back(std::move(job));
        } else {
            handler_queue_.push_back(std::move(job));
        }
        queued = true;
    }
    handler_cv_.notify_one();
    return true;
}

void HTTPServer::handler_loop() {
    while (true) {
        HandlerJob job;
        {
            std::unique_lock<std::mutex> lock(handler_mutex_);
            handler_cv_.wait(lock, [this]() {
                return !running_.load(std::memory_order_acquire) ||
                       !high_priority_jobs_.empty() ||
                       !handler_queue_.empty();
            });
            if (high_priority_jobs_.empty() && handler_queue_.empty()) {
                return;
            }
            if (!high_priority_jobs_.empty()) {
                job = std::move(high_priority_jobs_.front());
                high_priority_jobs_.pop_front();
            } else {
                job = std::move(handler_queue_.front());
                handler_queue_.pop_front();
            }
        }

        HTTPResponse response;
        try {
            if (job.handler) {
                response = job.handler(job.request);
            } else {
                response = create_error_response("No request handler set");
            }
        } catch (const std::exception& error) {
            GEO_LOG_ERROR(
                "rpc",
                "Unhandled RPC handler exception: " <<
                    sanitize_rpc_log_value(error.what(), 256));
            response = create_error_response("Internal RPC error");
        } catch (...) {
            GEO_LOG_ERROR("rpc", "Unhandled non-standard RPC handler exception");
            response = create_error_response("Internal RPC error");
        }

        finish_http_exchange(job.fd, job.request, std::move(response));
        job.body_reservation.release();
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            const auto it = std::find(active_fds_.begin(), active_fds_.end(), job.fd);
            if (it != active_fds_.end()) {
                active_fds_.erase(it);
            }
        }
        socket_detail::close_socket(socket_detail::from_fd(job.fd));
        if (request_gate_) {
            request_gate_->release();
        }
        release_connection_for_ip(job.group_key);
    }
}

void HTTPServer::accept_loop() {
    const auto listen_fd = socket_detail::from_fd(listen_fd_.load(std::memory_order_acquire));
    if (!socket_detail::valid(listen_fd)) {
        return;
    }
    while (running_.load(std::memory_order_acquire)) {
#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        const int ready = ::WSAPoll(&pfd, 1, 50);
        if (ready == 0) {
            continue;
        }
        if (ready < 0) {
            if (!running_.load(std::memory_order_acquire)) {
                break;
            }
            const int error = socket_detail::last_error();
            if (socket_detail::interrupted(error)) {
                continue;
            }
            GEO_LOG_ERROR("rpc", "RPC accept poll failed with error " << error);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
            if (!running_.load(std::memory_order_acquire)) {
                break;
            }
            GEO_LOG_ERROR("rpc", "RPC accept socket reported poll error");
            break;
        }
#else
        pollfd fds[2]{};
        nfds_t nfds = 0;
        const bool has_wake = accept_wake_pipe_[0] >= 0;
        if (has_wake) {
            fds[nfds].fd = accept_wake_pipe_[0];
            fds[nfds].events = POLLIN;
            ++nfds;
        }
        const nfds_t listen_idx = nfds;
        fds[nfds].fd = listen_fd;
        fds[nfds].events = POLLIN;
        ++nfds;

        const int ready = ::poll(fds, nfds, has_wake ? -1 : 50);
        if (ready == 0) {
            continue;
        }
        if (ready < 0) {
            if (!running_.load(std::memory_order_acquire)) {
                break;
            }
            const int error = socket_detail::last_error();
            if (socket_detail::interrupted(error)) {
                continue;
            }
            GEO_LOG_ERROR("rpc", "RPC accept poll failed with error " << error);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        if (has_wake && (fds[0].revents & POLLIN) != 0) {
            char sink[64];
            while (::read(accept_wake_pipe_[0], sink, sizeof(sink)) > 0) {
            }
        }
        if (!running_.load(std::memory_order_acquire)) {
            break;
        }
        const short listen_revents = fds[listen_idx].revents;
        if ((listen_revents & (POLLERR | POLLNVAL)) != 0 &&
            (listen_revents & POLLIN) == 0) {
            GEO_LOG_ERROR("rpc", "RPC accept socket reported poll error");
            break;
        }
        if ((listen_revents & POLLIN) == 0) {
            continue;
        }
#endif

        while (running_.load(std::memory_order_acquire)) {
            sockaddr_storage address{};
            socklen_t length = sizeof(address);
            const auto client = ::accept(
                listen_fd,
                reinterpret_cast<sockaddr*>(&address),
                &length);
            if (!socket_detail::valid(client)) {
                if (!running_.load(std::memory_order_acquire)) {
                    break;
                }
                const int error = socket_detail::last_error();
                if (socket_detail::would_block(error)) {
                    break;
                }
                if (socket_detail::transient_accept_error(error)) {
                    if (socket_detail::resource_exhaustion_accept_error(error)) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                        break;
                    }
                    continue;
                }
                GEO_LOG_ERROR("rpc", "RPC accept loop exiting on non-transient socket error " << error);
                return;
            }
            if (!running_.load(std::memory_order_acquire)) {
                socket_detail::close_socket(client);
                return;
            }

            const std::string remote_addr = socket_detail::peer_address(client);
            const std::string group_key = rpc_client_network_key(remote_addr);
            bool accepted = false;
            {
                std::lock_guard<std::mutex> lock(connection_counts_mutex_);
                const auto it = active_connections_by_ip_.find(group_key);
                const size_t per_ip = (it == active_connections_by_ip_.end()) ? 0 : it->second;
                const size_t active = active_connections_.load(std::memory_order_relaxed);
                const size_t effective_global_cap = max_connections_ > 0
                    ? max_connections_
                    : kMaxFallbackConnections;
                const bool under_global = active < effective_global_cap;
                const bool under_ip = max_connections_per_ip_ == 0 || per_ip < max_connections_per_ip_;
                if (under_global && under_ip) {
                    active_connections_by_ip_[group_key] = per_ip + 1;
                    active_connections_.fetch_add(1, std::memory_order_relaxed);
                    accepted = true;
                }
            }

            if (!accepted) {
                socket_detail::shutdown_both(client);
                socket_detail::close_socket(client);
                continue;
            }
            if (!socket_detail::set_nonblocking(client)) {
                socket_detail::close_socket(client);
                release_connection_for_ip(group_key);
                continue;
            }

            bool queued = false;
            {
                std::lock_guard<std::mutex> lock(queue_mutex_);
                if (running_.load(std::memory_order_acquire)) {
                    queue_.push_back(QueuedClient{
                        socket_detail::to_fd(client),
                        remote_addr,
                        group_key
                    });
                    queued = true;
                }
            }
            if (!queued) {
                socket_detail::close_socket(client);
                release_connection_for_ip(group_key);
                return;
            }
            queue_cv_.notify_one();
            wake_io_loop();
        }
    }
}

} // namespace geocoin::rpc
