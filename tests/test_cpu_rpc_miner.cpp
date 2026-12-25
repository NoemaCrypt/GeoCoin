#define main geocoin_rpc_miner_entry_for_cpu_test
#include "../tools/rpc_miner.cpp"
#undef main

#include <functional>
#ifndef _WIN32
#include <csignal>
#endif

#if defined(GEOCOIN_MACOS_ARM64)
void check_arm_sha2_nonce_batches() {
    geocoin::bytes header(HeaderPow::kHeaderSize);
    uint64_t sequence = 0x9328de0109ff003bULL;
    for (size_t variant = 0; variant < 8; ++variant) {
        for (size_t i = 0; i < header.size(); ++i) {
            header[i] = static_cast<uint8_t>(i * 173 + variant * 67);
        }
        const auto pow = HeaderPow::prepare(header.data());
        if (!pow.have_arm_sha2) return;
        for (size_t batch = 0; batch < 128; ++batch) {
            uint64_t nonces[4] = {0, UINT64_MAX, 0x0102030405060708ULL, sequence};
            if (batch != 0) {
                for (auto& nonce : nonces) {
                    sequence ^= sequence << 13;
                    sequence ^= sequence >> 7;
                    sequence ^= sequence << 17;
                    nonce = sequence;
                }
            }
            uint8_t four[4][32];
            uint8_t pair[2][32];
            pow.hash4(nonces[0], nonces[1], nonces[2], nonces[3], four);
            pow.hash_pair(nonces[0], nonces[1], pair[0], pair[1]);
            for (size_t lane = 0; lane < 4; ++lane) {
                for (size_t byte = 0; byte < sizeof(nonces[lane]); ++byte) {
                    header[HeaderPow::kNonceOffset + byte] = static_cast<uint8_t>(nonces[lane] >> (byte * 8));
                }
                const auto expected = geocoin::crypto::double_sha256(header);
                if (std::memcmp(four[lane], expected.data(), expected.size()) != 0 ||
                    (lane < 2 && std::memcmp(pair[lane], expected.data(), expected.size()) != 0)) {
                    throw std::runtime_error("ARM SHA2 nonce batch differs from canonical proof-of-work hash");
                }
            }
        }
    }
}
#endif

int main() {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    try {
#if defined(GEOCOIN_MACOS_ARM64)
        check_arm_sha2_nonce_batches();
#endif
        const auto capacity = geocoin::node::cpu_mining_thread_limit();
        geocoin::bytes block(124, 0);
        const auto mined = mine_block_bytes(block, 0x207fffff, 1, 2);
        if (!mined.found || mined.timed_out || !mined.error.empty() ||
            mined.requested_threads != 1 || mined.spawned_threads != 1 || mined.allowed_threads != capacity) {
            throw std::runtime_error("one-worker offline mining failed: " + mined.error);
        }
        const auto automatic = mine_block_bytes(block, 0x207fffff, 0, 2);
        if (!automatic.found || automatic.spawned_threads != capacity || automatic.requested_threads != capacity) {
            throw std::runtime_error("automatic threads did not use OS capacity: " + automatic.error);
        }
        const auto clamped = mine_block_bytes(block, 0x207fffff, capacity + 1024, 2);
        if (!clamped.found || clamped.spawned_threads != capacity || clamped.requested_threads != capacity + 1024) {
            throw std::runtime_error("oversized request was not reported/clamped: " + clamped.error);
        }
        const auto timed = mine_block_bytes(block, 0, 1, 0);
        if (timed.found || !timed.timed_out || timed.error.empty()) {
            throw std::runtime_error("timeout is not distinguished from worker failure");
        }
        std::atomic<bool> keep_running{true};
        MiningResult cancelled;
        std::thread worker([&] { cancelled = mine_block_bytes(block, 0, 2, 30, &keep_running); });
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        const auto stopped_at = std::chrono::steady_clock::now();
        keep_running = false;
        worker.join();
        if (!cancelled.cancelled || cancelled.timed_out || !cancelled.error.empty() || cancelled.hashes == 0 ||
            std::chrono::steady_clock::now() - stopped_at >= std::chrono::seconds(5)) {
            throw std::runtime_error("real hash loop did not stop cooperatively");
        }
        Options benchmark;
        benchmark.benchmark = true;
        benchmark.threads = 2;
        benchmark.timeout_sec = 1;
        const auto report = run_cpu_benchmark(benchmark);
        if (report.at("hashes").get<uint64_t>() == 0 || report.at("active_threads") != 0 ||
            report.at("spawned_threads").get<size_t>() != (std::min)(size_t{2}, capacity)) {
            throw std::runtime_error("offline benchmark did not exercise production hashing");
        }

        // F-TOOLS-05: start_nonce continuation & TemplateNonceTracker across refreshes.
        {
            const auto second = mine_block_bytes(block, 0x207fffff, 1, 2, nullptr, mined.nonce + 1);
            if (!second.found || second.nonce < mined.nonce + 1) {
                throw std::runtime_error("mine_block_bytes did not advance past start_nonce");
            }
            const auto wrapped = mine_block_bytes(block, 0x207fffff, 1, 2, nullptr, (std::numeric_limits<uint64_t>::max)() - 1);
            if (!wrapped.found) {
                throw std::runtime_error("mine_block_bytes failed across uint64_t nonce wraparound");
            }

            TemplateNonceTracker tracker;
            geocoin::bytes tpl_a(124, 0x11);
            if (tracker.start_nonce_for(tpl_a, 0x207fffff) != 0) {
                throw std::runtime_error("initial template start_nonce must be 0");
            }
            tracker.advance({100, 200}, 300);
            // Mutate only nonce bytes [116..123]: header prefix [0..115] and bits are unchanged.
            tpl_a[116] = 0xaa;
            tpl_a[123] = 0xbb;
            if (tracker.start_nonce_for(tpl_a, 0x207fffff) != 400) {
                throw std::runtime_error("unchanged template did not advance by max_lane_hashes * lane_count");
            }
            tracker.advance({150, 50}, 200);
            if (tracker.start_nonce_for(tpl_a, 0x207fffff) != 700) {
                throw std::runtime_error("subsequent unchanged refresh did not accumulate nonce span");
            }
            // Safe uint64_t wraparound.
            tracker.next_start_nonce = (std::numeric_limits<uint64_t>::max)() - 10;
            tracker.advance({10, 5}, 15);
            if (tracker.start_nonce_for(tpl_a, 0x207fffff) != 9) {
                throw std::runtime_error("nonce continuation did not wrap cleanly modulo 2^64");
            }
            // Any header prefix change resets start_nonce to 0.
            geocoin::bytes tpl_b = tpl_a;
            tpl_b[115] ^= 0x01;
            if (tracker.start_nonce_for(tpl_b, 0x207fffff) != 0) {
                throw std::runtime_error("changed header prefix did not reset start_nonce to 0");
            }
            tracker.advance({64}, 64);
            if (tracker.start_nonce_for(tpl_b, 0x207fffff) != 64) {
                throw std::runtime_error("single-lane continuation failed");
            }
            // Any bits change resets start_nonce to 0.
            if (tracker.start_nonce_for(tpl_b, 0x207ffffe) != 0) {
                throw std::runtime_error("changed bits did not reset start_nonce to 0");
            }
        }

        // F-TOOLS-07: rpc_miner JSON-RPC response validation.
        {
            if (!decode_rpc_response(R"({"result":null,"error":null})", "submitblock").is_null()) {
                throw std::runtime_error("decode_rpc_response must accept null error with null result");
            }
            const auto obj = decode_rpc_response(R"({"result":{"height":7},"error":null})", "getblocktemplate");
            if (!obj.is_object() || obj.at("height") != 7) {
                throw std::runtime_error("decode_rpc_response failed to return result object");
            }
            for (const char* bad_json : {
                     "[]", "\"str\"", "123", "null", "{}", R"({"error":null})",
                     R"({"result":null,"error":{"code":-1,"message":"boom"}})",
                     R"({"error":"boom"})"}) {
                bool threw = false;
                try {
                    (void)decode_rpc_response(bad_json, "getblocktemplate");
                } catch (const std::exception&) {
                    threw = true;
                }
                if (!threw) {
                    throw std::runtime_error(std::string("decode_rpc_response accepted invalid payload: ") + bad_json);
                }
            }
        }

        // F-TOOLS-07: http_post.hpp URL parsing, CRLF injection, IPv6/Host preservation,
        // framing (Content-Length & chunked), empty reason phrase, timeout & size caps.
        {
            using namespace geocoin::tools;
            auto expect_throws = [](auto&& fn, const char* msg) {
                try {
                    fn();
                } catch (const std::exception&) {
                    return;
                }
                throw std::runtime_error(msg);
            };

            // URL & Host header parsing checks.
            {
                const auto v6_port = detail::parse_http_url("http://[::1]:19445/rpc");
                if (v6_port.host != "::1" || v6_port.port != "19445" ||
                    v6_port.host_header != "[::1]:19445" || v6_port.path != "/rpc") {
                    throw std::runtime_error("IPv6 with non-default port parsed incorrectly");
                }
                const auto v6_def = detail::parse_http_url("http://[::1]");
                if (v6_def.host != "::1" || v6_def.port != "80" ||
                    v6_def.host_header != "[::1]" || v6_def.path != "/") {
                    throw std::runtime_error("IPv6 with default port parsed incorrectly");
                }
                const auto v4_port = detail::parse_http_url("http://127.0.0.1:19445/");
                if (v4_port.host_header != "127.0.0.1:19445") {
                    throw std::runtime_error("IPv4 non-default port missing in Host header");
                }
                const auto v4_def = detail::parse_http_url("http://127.0.0.1:80/");
                if (v4_def.host_header != "127.0.0.1") {
                    throw std::runtime_error("IPv4 default port should omit :80 in Host header");
                }
            }

            // CRLF / control-char / whitespace injection rejection.
            expect_throws([] { (void)http_post("https://127.0.0.1:8080/", "u", "p", "application/json", "{}", 1); },
                          "non-http scheme must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/\r\nX-Injected: 1", "u", "p", "application/json", "{}", 1); },
                          "CRLF in URL path must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/ HTTP/1.1", "u", "p", "application/json", "{}", 1); },
                          "whitespace in URL path must be rejected");
            expect_throws([] {
                std::string nul_url = "http://127.0.0.1:8080/a";
                nul_url.push_back('\0');
                nul_url += "b";
                (void)http_post(nul_url, "u", "p", "application/json", "{}", 1);
            }, "NUL in URL must be rejected");
            expect_throws([] { (void)http_post("http://::1:8080/", "u", "p", "application/json", "{}", 1); },
                          "unbracketed IPv6 host must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/", "u", "p", "application/json\r\nX-Bad: 1", "{}", 1); },
                          "CRLF in Content-Type must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/", "u", "p", "application/json bad", "{}", 1); },
                          "whitespace in Content-Type must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/", "u\r\n", "p", "application/json", "{}", 1); },
                          "CRLF in username must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/", "u:x", "p", "application/json", "{}", 1); },
                          "colon in username must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/", "u", "p\n", "application/json", "{}", 1); },
                          "LF in password must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:0/", "u", "p", "application/json", "{}", 1); },
                          "port 0 must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:70000/", "u", "p", "application/json", "{}", 1); },
                          "port > 65535 must be rejected");
            expect_throws([] { (void)http_post("http://127.0.0.1:8080/", "u", "p", "application/json", "{}", 0); },
                          "non-positive timeout must be rejected");

            // F-TOOLS-07: direct boundary tests for parse_chunk_size_line and parse_strict_content_length
            // guarding against unsigned underflow when digit > remaining budget.
            {
                if (detail::parse_chunk_size_line("0", 0) != 0 ||
                    detail::parse_chunk_size_line("00", 0) != 0 ||
                    detail::parse_chunk_size_line("0;final=1", 0) != 0) {
                    throw std::runtime_error("parse_chunk_size_line must allow 0-length terminating chunk at remaining==0");
                }
                for (const char* bad_at_zero : {"1", "f", "F", "01", "fffffffffffffff"}) {
                    expect_throws([&] { (void)detail::parse_chunk_size_line(bad_at_zero, 0); },
                                  "parse_chunk_size_line must reject non-zero chunk when remaining==0");
                }

                if (detail::parse_chunk_size_line("0", 1) != 0 ||
                    detail::parse_chunk_size_line("1", 1) != 1) {
                    throw std::runtime_error("parse_chunk_size_line must allow 0 and 1 when remaining==1");
                }
                for (const char* bad_at_one : {"2", "f", "F", "10", "fffffffffffffff"}) {
                    expect_throws([&] { (void)detail::parse_chunk_size_line(bad_at_one, 1); },
                                  "parse_chunk_size_line must reject chunk > 1 when remaining==1");
                }

                if (detail::parse_strict_content_length("0", 0) != 0 ||
                    detail::parse_strict_content_length("4", 4) != 4) {
                    throw std::runtime_error("parse_strict_content_length must accept values equal to max_body_bytes");
                }
                expect_throws([] { (void)detail::parse_strict_content_length("1", 0); },
                              "parse_strict_content_length must reject 1 when max_body_bytes==0");
                expect_throws([] { (void)detail::parse_strict_content_length("5", 4); },
                              "parse_strict_content_length must reject 5 when max_body_bytes==4");
                expect_throws([] { (void)detail::parse_strict_content_length("9999999999999999999", 4); },
                              "parse_strict_content_length must reject oversized digit string when max_body_bytes==4");
            }

#ifndef _WIN32
            struct OneShotServer {
                int listen_fd = -1;
                uint16_t port = 0;
                std::string captured_request;
                std::thread worker;
                std::atomic<bool> stop_hold{false};

                bool start(int family, std::function<void(int, std::string&, std::atomic<bool>&)> handler) {
                    listen_fd = ::socket(family, SOCK_STREAM, 0);
                    if (listen_fd < 0) return false;
                    int reuse = 1;
                    (void)::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
                    if (family == AF_INET) {
                        sockaddr_in addr{};
                        addr.sin_family = AF_INET;
                        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        addr.sin_port = 0;
                        if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
                            ::close(listen_fd);
                            listen_fd = -1;
                            return false;
                        }
                        socklen_t len = sizeof(addr);
                        if (::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
                            ::close(listen_fd);
                            listen_fd = -1;
                            return false;
                        }
                        port = ntohs(addr.sin_port);
                    } else {
                        int v6only = 1;
                        (void)::setsockopt(listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
                        sockaddr_in6 addr{};
                        addr.sin6_family = AF_INET6;
                        addr.sin6_addr = in6addr_loopback;
                        addr.sin6_port = 0;
                        if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
                            ::close(listen_fd);
                            listen_fd = -1;
                            return false;
                        }
                        socklen_t len = sizeof(addr);
                        if (::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
                            ::close(listen_fd);
                            listen_fd = -1;
                            return false;
                        }
                        port = ntohs(addr.sin6_port);
                    }
                    if (::listen(listen_fd, 4) != 0) {
                        ::close(listen_fd);
                        listen_fd = -1;
                        return false;
                    }
                    worker = std::thread([this, handler = std::move(handler)]() {
                        const int client = ::accept(listen_fd, nullptr, nullptr);
                        if (client < 0) return;
#ifdef SO_NOSIGPIPE
                        {
                            const int no_sigpipe = 1;
                            (void)::setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
                        }
#endif
                        char buf[4096];
                        while (captured_request.find("\r\n\r\n") == std::string::npos) {
                            const ssize_t n = ::recv(client, buf, sizeof(buf), 0);
                            if (n <= 0) break;
                            captured_request.append(buf, static_cast<size_t>(n));
                        }
                        handler(client, captured_request, stop_hold);
                        ::close(client);
                    });
                    return true;
                }

                ~OneShotServer() {
                    stop_hold.store(true);
                    if (listen_fd >= 0) {
                        ::shutdown(listen_fd, SHUT_RDWR);
                        ::close(listen_fd);
                    }
                    if (worker.joinable()) worker.join();
                }
            };

            auto send_all = [](int fd, const std::string& data) -> bool {
                size_t off = 0;
                while (off < data.size()) {
#ifdef MSG_NOSIGNAL
                    constexpr int flags = MSG_NOSIGNAL;
#else
                    constexpr int flags = 0;
#endif
                    const ssize_t n = ::send(fd, data.data() + off, data.size() - off, flags);
                    if (n < 0 && errno == EINTR) continue;
                    if (n <= 0) return false;
                    off += static_cast<size_t>(n);
                }
                return true;
            };

            // 1. IPv4 Content-Length response completing without EOF + Host:port preservation.
            {
                OneShotServer srv;
                if (!srv.start(AF_INET, [&](int fd, std::string&, std::atomic<bool>& stop) {
                    send_all(fd, "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"result\":true}");
                    // Keep socket open briefly so client must frame via Content-Length, not EOF.
                    for (int i = 0; i < 40 && !stop.load(); ++i) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    }
                })) {
                    throw std::runtime_error("failed to start IPv4 loopback test server");
                }
                const std::string url = "http://127.0.0.1:" + std::to_string(srv.port) + "/rpc";
                const auto resp = http_post(url, "miner", "secret", "application/json", "{}", 5);
                srv.stop_hold.store(true);
                srv.worker.join();
                if (resp.status != 200 || resp.body != "{\"result\":true}") {
                    throw std::runtime_error("IPv4 Content-Length response mismatch");
                }
                const std::string expected_host = "Host: 127.0.0.1:" + std::to_string(srv.port) + "\r\n";
                if (srv.captured_request.find(expected_host) == std::string::npos) {
                    throw std::runtime_error("IPv4 Host header missing explicit non-default port");
                }
            }

            // 2. IPv6 [::1]:port loopback + bracketed Host: [::1]:port header.
            {
                OneShotServer srv;
                if (srv.start(AF_INET6, [&](int fd, std::string&, std::atomic<bool>&) {
                    send_all(fd, "HTTP/1.1 200\r\nContent-Length: 14\r\n\r\n{\"result\":123}");
                })) {
                    const std::string url = "http://[::1]:" + std::to_string(srv.port) + "/v6";
                    const auto resp = http_post(url, "miner", "secret", "application/json", "{}", 5);
                    srv.worker.join();
                    if (resp.status != 200 || resp.body != "{\"result\":123}") {
                        throw std::runtime_error("IPv6 loopback response mismatch");
                    }
                    const std::string expected_host = "Host: [::1]:" + std::to_string(srv.port) + "\r\n";
                    if (srv.captured_request.find(expected_host) == std::string::npos) {
                        throw std::runtime_error("IPv6 Host header missing bracketed host:port");
                    }
                }
            }

            // 3. Empty reason phrase (both RFC 7230 "200 " and RFC 9112 "200").
            for (const std::string raw_resp : {
                     std::string("HTTP/1.1 200 \r\nContent-Length: 2\r\n\r\n{}"),
                     std::string("HTTP/1.1 200\r\nContent-Length: 2\r\n\r\n{}")}) {
                OneShotServer srv;
                if (!srv.start(AF_INET, [&, raw_resp](int fd, std::string&, std::atomic<bool>&) {
                    send_all(fd, raw_resp);
                })) {
                    throw std::runtime_error("failed to start empty-reason test server");
                }
                const auto resp = http_post("http://127.0.0.1:" + std::to_string(srv.port) + "/",
                    "u", "p", "application/json", "{}", 5);
                if (resp.status != 200 || resp.body != "{}") {
                    throw std::runtime_error("empty reason phrase response not accepted");
                }
            }

            // 4. Transfer-Encoding: chunked (hex sizes, extensions, trailers, completion without EOF).
            {
                OneShotServer srv;
                if (!srv.start(AF_INET, [&](int fd, std::string&, std::atomic<bool>& stop) {
                    send_all(fd,
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "a;ext=val;flag\r\n{\"result\":\r\n"
                        "A ; q=\"a;b\"\r\n\"chunked\"}\r\n"
                        "0;final=1\r\nX-Trailer: done\r\n\r\n");
                    for (int i = 0; i < 40 && !stop.load(); ++i) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    }
                })) {
                    throw std::runtime_error("failed to start chunked test server");
                }
                const auto resp = http_post("http://127.0.0.1:" + std::to_string(srv.port) + "/",
                    "u", "p", "application/json", "{}", 5);
                srv.stop_hold.store(true);
                if (resp.status != 200 || resp.body != "{\"result\":\"chunked\"}") {
                    throw std::runtime_error("chunked response decode mismatch: " + resp.body);
                }
            }

            // 5. Reject invalid status lines, duplicate/conflicting/non-decimal Content-Length,
            // both Content-Length & Transfer-Encoding, malformed chunks, oversized headers/body/trailers.
            const std::vector<std::pair<std::string, std::string>> bad_responses = {
                {"bad status digits", "HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n"},
                {"bad http version", "HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"},
                {"duplicate content-length", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"},
                {"conflicting content-length", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}"},
                {"non-decimal content-length", "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}"},
                {"cl and te combined", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"},
                {"truncated cl body", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{}"},
                {"bad chunk hex", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"},
                {"bad chunk crlf", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n"},
                {"truncated chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n"},
                {"content-length > 32 MiB", "HTTP/1.1 200 OK\r\nContent-Length: 33554433\r\n\r\n"},
                {"chunk > 32 MiB", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2000001\r\n"},
                {"headers > 64 KiB", "HTTP/1.1 200 OK\r\nX-Pad: " + std::string(70000, 'a') + "\r\n\r\n"},
                {"trailers > 64 KiB", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: " + std::string(70000, 't') + "\r\n\r\n"},
            };
            for (const auto& entry : bad_responses) {
                const std::string& label = entry.first;
                const std::string& payload = entry.second;
                OneShotServer srv;
                if (!srv.start(AF_INET, [&, payload](int fd, std::string&, std::atomic<bool>&) {
                    send_all(fd, payload);
                })) {
                    throw std::runtime_error("failed to start bad-response server for " + label);
                }
                expect_throws([&] {
                    (void)http_post("http://127.0.0.1:" + std::to_string(srv.port) + "/",
                        "u", "p", "application/json", "{}", 5);
                }, ("http_post must reject " + label).c_str());
            }

            // 5b. Chunked response exactly at 32 MiB limit: terminating 0-chunk succeeds,
            // while any non-zero follow-up chunk ("1", "fffffffffffffff") must be rejected
            // without unsigned remaining_budget underflow.
            {
                const std::string block_64k(64 * 1024, 'a');
                const size_t blocks_for_max = kHttpMaxBodyBytes / block_64k.size();
                if (blocks_for_max * block_64k.size() != kHttpMaxBodyBytes) {
                    throw std::runtime_error("kHttpMaxBodyBytes must be a multiple of 64 KiB");
                }
                const std::string max_chunk_hdr = [] {
                    std::ostringstream oss;
                    oss << std::hex << kHttpMaxBodyBytes << "\r\n";
                    return oss.str();
                }();

                {
                    OneShotServer srv;
                    if (!srv.start(AF_INET, [&](int fd, std::string&, std::atomic<bool>&) {
                        if (!send_all(fd, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + max_chunk_hdr)) return;
                        for (size_t i = 0; i < blocks_for_max; ++i) {
                            if (!send_all(fd, block_64k)) return;
                        }
                        (void)send_all(fd, "\r\n0\r\n\r\n");
                    })) {
                        throw std::runtime_error("failed to start exact-limit chunked server");
                    }
                    const auto resp = http_post("http://127.0.0.1:" + std::to_string(srv.port) + "/",
                        "u", "p", "application/json", "{}", 10);
                    if (resp.status != 200 || resp.body.size() != kHttpMaxBodyBytes) {
                        throw std::runtime_error("exact-limit chunked response failed");
                    }
                }

                for (const std::string& tail : {
                         std::string("\r\n1\r\nx\r\n0\r\n\r\n"),
                         std::string("\r\nfffffffffffffff\r\n")}) {
                    OneShotServer srv;
                    if (!srv.start(AF_INET, [&, tail](int fd, std::string&, std::atomic<bool>&) {
                        if (!send_all(fd, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + max_chunk_hdr)) return;
                        for (size_t i = 0; i < blocks_for_max; ++i) {
                            if (!send_all(fd, block_64k)) return;
                        }
                        (void)send_all(fd, tail);
                    })) {
                        throw std::runtime_error("failed to start post-limit chunked server");
                    }
                    expect_throws([&] {
                        (void)http_post("http://127.0.0.1:" + std::to_string(srv.port) + "/",
                            "u", "p", "application/json", "{}", 10);
                    }, "chunked response exceeding 32 MiB after exact-limit chunk must be rejected");
                }
            }

            // 6. Timeout enforcement on stalled response (must throw, not return truncated data).
            {
                OneShotServer srv;
                if (!srv.start(AF_INET, [&](int fd, std::string&, std::atomic<bool>& stop) {
                    send_all(fd, "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"partial\":1");
                    for (int i = 0; i < 300 && !stop.load(); ++i) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    }
                })) {
                    throw std::runtime_error("failed to start timeout test server");
                }
                const auto t0 = std::chrono::steady_clock::now();
                expect_throws([&] {
                    (void)http_post("http://127.0.0.1:" + std::to_string(srv.port) + "/",
                        "u", "p", "application/json", "{}", 1);
                }, "stalled HTTP response must throw on timeout");
                srv.stop_hold.store(true);
                const auto elapsed = std::chrono::steady_clock::now() - t0;
                if (elapsed >= std::chrono::seconds(4)) {
                    throw std::runtime_error("HTTP timeout took too long to trigger");
                }
            }
#endif
        }

        std::cout << "test_cpu_rpc_miner: ok\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "test_cpu_rpc_miner: " << error.what() << '\n';
        return 1;
    }
}
