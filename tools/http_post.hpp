#pragma once

#include "geocoin/utils/base64.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace geocoin::tools {

struct HttpResponse {
    int status = 0;
    std::string body;
};

inline constexpr size_t kHttpMaxHeaderBytes = 64 * 1024;
inline constexpr size_t kHttpMaxBodyBytes = 32 * 1024 * 1024;

namespace detail {

struct ParsedHttpUrl {
    std::string host;
    std::string port;
    uint16_t port_num = 80;
    std::string host_header;
    std::string path;
};

inline bool is_http_ctl(unsigned char ch) noexcept {
    return ch < 0x20 || ch == 0x7f;
}

inline bool is_http_ctl_or_ws(unsigned char ch) noexcept {
    return ch <= 0x20 || ch == 0x7f;
}

inline bool is_http_tchar(unsigned char ch) noexcept {
    if ((ch >= '0' && ch <= '9') ||
        (ch >= 'A' && ch <= 'Z') ||
        (ch >= 'a' && ch <= 'z')) {
        return true;
    }
    switch (ch) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

inline bool is_valid_response_field_value(std::string_view value) noexcept {
    for (unsigned char ch : value) {
        if (ch == '\t') {
            continue;
        }
        if (is_http_ctl(ch)) {
            return false;
        }
    }
    return true;
}

inline std::string_view trim_http_ows(std::string_view value) noexcept {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
        value.remove_prefix(1);
    }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
        value.remove_suffix(1);
    }
    return value;
}

inline std::string ascii_lower(std::string_view value) {
    std::string out(value.size(), '\0');
    for (size_t i = 0; i < value.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(value[i]);
        out[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : static_cast<char>(ch);
    }
    return out;
}

inline void validate_http_header_name(std::string_view name) {
    if (name.empty()) {
        throw std::runtime_error("HTTP header name must not be empty");
    }
    for (unsigned char ch : name) {
        if (!is_http_tchar(ch)) {
            throw std::runtime_error("invalid character in HTTP header name");
        }
    }
}

inline void validate_request_header_value(std::string_view value, const char* label) {
    if (value.empty()) {
        throw std::runtime_error(std::string("empty HTTP ") + label);
    }
    for (unsigned char ch : value) {
        if (is_http_ctl_or_ws(ch)) {
            throw std::runtime_error(std::string("invalid control or whitespace character in HTTP ") + label);
        }
    }
}

inline void validate_basic_auth_credentials(std::string_view username, std::string_view password) {
    for (unsigned char ch : username) {
        if (is_http_ctl(ch) || ch == ':') {
            throw std::runtime_error("invalid character in HTTP Basic auth username");
        }
    }
    for (unsigned char ch : password) {
        if (is_http_ctl(ch)) {
            throw std::runtime_error("invalid control character in HTTP Basic auth password");
        }
    }
}

inline ParsedHttpUrl parse_http_url(const std::string& url) {
    if (url.rfind("http://", 0) != 0) {
        throw std::runtime_error("only http:// RPC URLs are supported");
    }
    for (unsigned char ch : url) {
        if (is_http_ctl_or_ws(ch)) {
            throw std::runtime_error("invalid control or whitespace character in RPC URL");
        }
    }

    const size_t slash = url.find('/', 7);
    const std::string authority = (slash == std::string::npos)
        ? url.substr(7)
        : url.substr(7, slash - 7);
    const std::string path = (slash == std::string::npos) ? "/" : url.substr(slash);

    if (authority.empty()) {
        throw std::runtime_error("invalid RPC URL: empty host");
    }
    for (unsigned char ch : authority) {
        if (ch >= 0x80 || ch == '@' || ch == '?' || ch == '#' || ch == '\\') {
            throw std::runtime_error("invalid character in RPC URL authority");
        }
    }
    if (path.find('#') != std::string::npos) {
        throw std::runtime_error("RPC URL path must not contain a fragment");
    }

    bool is_ipv6_literal = false;
    std::string host;
    std::string port_str = "80";

    if (authority.front() == '[') {
        is_ipv6_literal = true;
        const size_t close = authority.find(']');
        if (close == std::string::npos || close == 1) {
            throw std::runtime_error("invalid IPv6 literal in RPC URL");
        }
        host = authority.substr(1, close - 1);
        bool has_colon = false;
        for (unsigned char ch : host) {
            const bool valid_v6 = (ch >= '0' && ch <= '9') ||
                                  (ch >= 'a' && ch <= 'f') ||
                                  (ch >= 'A' && ch <= 'F') ||
                                  ch == ':' || ch == '.';
            if (!valid_v6) {
                throw std::runtime_error("invalid character in IPv6 literal host");
            }
            if (ch == ':') {
                has_colon = true;
            }
        }
        if (!has_colon) {
            throw std::runtime_error("invalid IPv6 literal in RPC URL");
        }
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') {
                throw std::runtime_error("invalid IPv6 authority in RPC URL");
            }
            port_str = authority.substr(close + 2);
            if (port_str.empty()) {
                throw std::runtime_error("empty port in RPC URL");
            }
        }
    } else {
        if (authority.find('[') != std::string::npos || authority.find(']') != std::string::npos) {
            throw std::runtime_error("invalid brackets in RPC URL host");
        }
        const size_t colon = authority.find(':');
        if (colon != std::string::npos) {
            if (authority.rfind(':') != colon) {
                throw std::runtime_error("IPv6 RPC hosts require brackets");
            }
            host = authority.substr(0, colon);
            port_str = authority.substr(colon + 1);
            if (port_str.empty()) {
                throw std::runtime_error("empty port in RPC URL");
            }
        } else {
            host = authority;
        }
    }

    if (host.empty() || port_str.empty() || port_str.size() > 5) {
        throw std::runtime_error("invalid RPC URL host or port");
    }
    uint32_t port_num = 0;
    for (unsigned char ch : port_str) {
        if (ch < '0' || ch > '9') {
            throw std::runtime_error("invalid RPC URL port");
        }
        port_num = port_num * 10u + static_cast<uint32_t>(ch - '0');
    }
    if (port_num == 0 || port_num > 65535u) {
        throw std::runtime_error("RPC URL port out of range");
    }

    ParsedHttpUrl parsed;
    parsed.host = std::move(host);
    parsed.port_num = static_cast<uint16_t>(port_num);
    parsed.port = std::to_string(parsed.port_num);
    const std::string host_part = is_ipv6_literal ? ("[" + parsed.host + "]") : parsed.host;
    parsed.host_header = (parsed.port_num == 80)
        ? host_part
        : (host_part + ":" + parsed.port);
    parsed.path = path;
    return parsed;
}

inline int parse_http_status_line(std::string_view line) {
    // RFC 7230 / RFC 9112: HTTP-version SP status-code [ SP [ reason-phrase ] ]
    if (line.size() < 12) {
        throw std::runtime_error("RPC response status line is truncated");
    }
    if (line.compare(0, 7, "HTTP/1.") != 0 ||
        (line[7] != '0' && line[7] != '1') ||
        line[8] != ' ') {
        throw std::runtime_error("RPC response is not HTTP/1.x");
    }
    int status = 0;
    for (size_t i = 9; i < 12; ++i) {
        const unsigned char ch = static_cast<unsigned char>(line[i]);
        if (ch < '0' || ch > '9') {
            throw std::runtime_error("RPC response has invalid status code");
        }
        status = status * 10 + static_cast<int>(ch - '0');
    }
    if (status < 100 || status > 599) {
        throw std::runtime_error("RPC response status code out of range");
    }
    if (line.size() > 12) {
        if (line[12] != ' ') {
            throw std::runtime_error("RPC response status line missing separator");
        }
        const std::string_view reason = line.substr(13);
        if (!is_valid_response_field_value(reason)) {
            throw std::runtime_error("RPC response reason phrase contains invalid control character");
        }
    }
    return status;
}

inline size_t parse_strict_content_length(std::string_view value, size_t max_body_bytes) {
    if (value.empty()) {
        throw std::runtime_error("empty Content-Length header");
    }
    size_t length = 0;
    for (unsigned char ch : value) {
        if (ch < '0' || ch > '9') {
            throw std::runtime_error("invalid Content-Length header");
        }
        const size_t digit = static_cast<size_t>(ch - '0');
        if (digit > max_body_bytes || length > (max_body_bytes - digit) / 10) {
            throw std::runtime_error("RPC response body exceeds size limit");
        }
        length = length * 10 + digit;
    }
    return length;
}

inline void validate_chunk_extensions(std::string_view ext) {
    size_t i = 0;
    auto skip_bws = [&] {
        while (i < ext.size() && (ext[i] == ' ' || ext[i] == '\t')) {
            ++i;
        }
    };
    while (i < ext.size()) {
        if (ext[i] != ';') {
            throw std::runtime_error("invalid RPC chunk extension syntax");
        }
        ++i;
        skip_bws();
        const size_t name_start = i;
        while (i < ext.size() && is_http_tchar(static_cast<unsigned char>(ext[i]))) {
            ++i;
        }
        if (i == name_start) {
            throw std::runtime_error("empty RPC chunk extension name");
        }
        skip_bws();
        if (i < ext.size() && ext[i] == '=') {
            ++i;
            skip_bws();
            if (i >= ext.size()) {
                throw std::runtime_error("missing RPC chunk extension value");
            }
            if (ext[i] == '"') {
                ++i;
                bool closed = false;
                while (i < ext.size()) {
                    const unsigned char ch = static_cast<unsigned char>(ext[i]);
                    if (ch == '\\') {
                        ++i;
                        if (i >= ext.size()) {
                            throw std::runtime_error("unterminated escape in RPC chunk extension");
                        }
                        const unsigned char escaped = static_cast<unsigned char>(ext[i]);
                        if (escaped != '\t' && is_http_ctl(escaped)) {
                            throw std::runtime_error("control character in RPC chunk extension");
                        }
                        ++i;
                        continue;
                    }
                    if (ch == '"') {
                        ++i;
                        closed = true;
                        break;
                    }
                    if (ch != '\t' && is_http_ctl(ch)) {
                        throw std::runtime_error("control character in RPC chunk extension");
                    }
                    ++i;
                }
                if (!closed) {
                    throw std::runtime_error("unterminated quoted RPC chunk extension value");
                }
            } else {
                const size_t val_start = i;
                while (i < ext.size() && is_http_tchar(static_cast<unsigned char>(ext[i]))) {
                    ++i;
                }
                if (i == val_start) {
                    throw std::runtime_error("invalid RPC chunk extension value");
                }
            }
            skip_bws();
        }
    }
}

inline size_t parse_chunk_size_line(std::string_view line, size_t max_remaining_body) {
    if (line.empty()) {
        throw std::runtime_error("empty RPC chunk size line");
    }
    for (unsigned char ch : line) {
        if (ch == '\r' || ch == '\n' || ch == '\0') {
            throw std::runtime_error("invalid control character in RPC chunk size line");
        }
    }
    const size_t semi = line.find(';');
    std::string_view size_part = (semi == std::string_view::npos) ? line : line.substr(0, semi);
    if (semi != std::string_view::npos) {
        while (!size_part.empty() && (size_part.back() == ' ' || size_part.back() == '\t')) {
            size_part.remove_suffix(1);
        }
        validate_chunk_extensions(line.substr(semi));
    }
    if (size_part.empty()) {
        throw std::runtime_error("missing RPC chunk size");
    }
    size_t chunk_size = 0;
    for (unsigned char ch : size_part) {
        size_t digit = 0;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<size_t>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            digit = 10u + static_cast<size_t>(ch - 'a');
        } else if (ch >= 'A' && ch <= 'F') {
            digit = 10u + static_cast<size_t>(ch - 'A');
        } else {
            throw std::runtime_error("non-hex digit in RPC chunk size");
        }
        if (digit > max_remaining_body || chunk_size > (max_remaining_body - digit) / 16) {
            throw std::runtime_error("RPC chunked response body exceeds size limit");
        }
        chunk_size = chunk_size * 16 + digit;
    }
    return chunk_size;
}

inline void validate_response_header_line(std::string_view line, std::string_view& out_name, std::string_view& out_value) {
    if (line.empty() || line.front() == ' ' || line.front() == '\t') {
        throw std::runtime_error("invalid HTTP header line");
    }
    const size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        throw std::runtime_error("malformed HTTP header line");
    }
    const std::string_view name = line.substr(0, colon);
    validate_http_header_name(name);
    const std::string_view raw_value = line.substr(colon + 1);
    if (!is_valid_response_field_value(raw_value)) {
        throw std::runtime_error("invalid control character in HTTP header value");
    }
    out_name = name;
    out_value = trim_http_ows(raw_value);
}

struct ParsedResponseHeaders {
    int status = 0;
    bool has_content_length = false;
    size_t content_length = 0;
    bool is_chunked = false;
};

inline ParsedResponseHeaders parse_response_headers(std::string_view header_block, size_t max_body_bytes) {
    if (header_block.find('\0') != std::string_view::npos) {
        throw std::runtime_error("NUL byte in HTTP response headers");
    }
    ParsedResponseHeaders parsed;
    bool has_transfer_encoding = false;
    size_t pos = 0;
    bool first_line = true;

    while (pos <= header_block.size()) {
        const size_t crlf = header_block.find("\r\n", pos);
        const std::string_view line = (crlf == std::string_view::npos)
            ? header_block.substr(pos)
            : header_block.substr(pos, crlf - pos);
        if (line.find('\r') != std::string_view::npos || line.find('\n') != std::string_view::npos) {
            throw std::runtime_error("bare CR or LF in HTTP response headers");
        }

        if (first_line) {
            parsed.status = parse_http_status_line(line);
            first_line = false;
        } else {
            std::string_view name;
            std::string_view value;
            validate_response_header_line(line, name, value);
            const std::string lower_name = ascii_lower(name);
            if (lower_name == "content-length") {
                if (parsed.has_content_length) {
                    throw std::runtime_error("duplicate Content-Length header in RPC response");
                }
                parsed.content_length = parse_strict_content_length(value, max_body_bytes);
                parsed.has_content_length = true;
            } else if (lower_name == "transfer-encoding") {
                if (has_transfer_encoding) {
                    throw std::runtime_error("duplicate Transfer-Encoding header in RPC response");
                }
                const std::string lower_value = ascii_lower(value);
                if (lower_value != "chunked") {
                    throw std::runtime_error("unsupported Transfer-Encoding in RPC response");
                }
                has_transfer_encoding = true;
                parsed.is_chunked = true;
            }
        }

        if (crlf == std::string_view::npos) {
            break;
        }
        pos = crlf + 2;
    }

    if (first_line) {
        throw std::runtime_error("empty HTTP response");
    }
    if (parsed.has_content_length && has_transfer_encoding) {
        throw std::runtime_error("RPC response contains both Content-Length and Transfer-Encoding");
    }
    return parsed;
}

} // namespace detail

inline HttpResponse http_post(
    const std::string& url,
    const std::string& username,
    const std::string& password,
    const std::string& content_type,
    const std::string& body,
    int timeout_seconds
) {
    if (timeout_seconds <= 0) {
        throw std::runtime_error("RPC timeout must be positive");
    }

    const detail::ParsedHttpUrl parsed_url = detail::parse_http_url(url);
    detail::validate_request_header_value(content_type, "Content-Type");
    detail::validate_basic_auth_credentials(username, password);

    const std::string credential = geocoin::utils::base64_encode(username + ":" + password);
    std::ostringstream request;
    request << "POST " << parsed_url.path << " HTTP/1.1\r\n"
            << "Host: " << parsed_url.host_header << "\r\n"
            << "Authorization: Basic " << credential << "\r\n"
            << "Content-Type: " << content_type << "\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n"
            << body;
    const std::string bytes = request.str();

#if defined(_WIN32)
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        throw std::runtime_error("WSAStartup failed");
    }
    struct WsaGuard { ~WsaGuard() { WSACleanup(); } } wsa_guard;
    using Socket = SOCKET;
    constexpr Socket kInvalid = INVALID_SOCKET;
    auto last_error = [] { return WSAGetLastError(); };
    auto close_socket = [](Socket s) { closesocket(s); };
    auto would_block = [] {
        const int e = WSAGetLastError();
        return e == WSAEWOULDBLOCK || e == WSAEINTR;
    };
#else
    using Socket = int;
    constexpr Socket kInvalid = -1;
    auto last_error = [] { return errno; };
    auto close_socket = [](Socket s) { ::close(s); };
    auto would_block = [] {
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
    };
#endif

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    auto remaining_ms = [&]() -> int {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return 0;
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (ms <= 0) {
            return 1;
        }
        if (ms > static_cast<long long>((std::numeric_limits<int>::max)())) {
            return (std::numeric_limits<int>::max)();
        }
        return static_cast<int>(ms);
    };

    auto wait_socket = [&](Socket s, bool for_write) {
        for (;;) {
            const int wait_ms = remaining_ms();
            if (wait_ms <= 0) {
                throw std::runtime_error("RPC request timed out");
            }
#if defined(_WIN32)
            WSAPOLLFD pfd{};
            pfd.fd = s;
            pfd.events = for_write ? POLLWRNORM : POLLRDNORM;
            const int ready = ::WSAPoll(&pfd, 1, wait_ms);
            if (ready == 0) {
                if (std::chrono::steady_clock::now() >= deadline) {
                    throw std::runtime_error("RPC request timed out");
                }
                continue;
            }
            if (ready < 0) {
                throw std::runtime_error("RPC socket poll failed: " + std::to_string(WSAGetLastError()));
            }
            if ((pfd.revents & POLLNVAL) != 0) {
                throw std::runtime_error("RPC socket became invalid");
            }
            return;
#else
            pollfd pfd{};
            pfd.fd = s;
            pfd.events = static_cast<short>(for_write ? POLLOUT : POLLIN);
            const int ready = ::poll(&pfd, 1, wait_ms);
            if (ready == 0) {
                if (std::chrono::steady_clock::now() >= deadline) {
                    throw std::runtime_error("RPC request timed out");
                }
                continue;
            }
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throw std::runtime_error("RPC socket poll failed: " + std::to_string(errno));
            }
            if ((pfd.revents & POLLNVAL) != 0) {
                throw std::runtime_error("RPC socket became invalid");
            }
            return;
#endif
        }
    };

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    addrinfo* resolved = nullptr;
    if (::getaddrinfo(parsed_url.host.c_str(), parsed_url.port.c_str(), &hints, &resolved) != 0 ||
        resolved == nullptr) {
        throw std::runtime_error("RPC host lookup failed");
    }
    struct AddrInfoGuard {
        addrinfo* ptr = nullptr;
        ~AddrInfoGuard() { if (ptr != nullptr) ::freeaddrinfo(ptr); }
    } addr_guard{resolved};

    struct SocketGuard {
        Socket sock;
        void (*close_fn)(Socket);
        ~SocketGuard() {
            if (sock != kInvalid) {
                close_fn(sock);
            }
        }
    } guard{kInvalid, close_socket};

    int last_connect_error = 0;
    for (addrinfo* it = resolved; it != nullptr && guard.sock == kInvalid; it = it->ai_next) {
        if (remaining_ms() <= 0) {
            throw std::runtime_error("RPC request timed out");
        }
        Socket candidate = ::socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (candidate == kInvalid) {
            last_connect_error = last_error();
            continue;
        }
        SocketGuard candidate_guard{candidate, close_socket};
#ifdef SO_NOSIGPIPE
        {
            const int no_sigpipe = 1;
            (void)::setsockopt(candidate, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
        }
#endif
#if defined(_WIN32)
        u_long nonblocking = 1;
        if (::ioctlsocket(candidate, FIONBIO, &nonblocking) != 0) {
            last_connect_error = last_error();
            continue;
        }
        const int rc = ::connect(candidate, it->ai_addr, static_cast<int>(it->ai_addrlen));
        const int err = rc == 0 ? 0 : last_error();
        const bool in_progress = (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
        const int fl = ::fcntl(candidate, F_GETFL, 0);
        if (fl < 0 || ::fcntl(candidate, F_SETFL, fl | O_NONBLOCK) != 0) {
            last_connect_error = last_error();
            continue;
        }
        const int rc = ::connect(candidate, it->ai_addr, it->ai_addrlen);
        const int err = rc == 0 ? 0 : last_error();
        const bool in_progress = (err == EINPROGRESS || err == EWOULDBLOCK || err == EINTR);
#endif
        if (rc == 0) {
            guard.sock = candidate_guard.sock;
            candidate_guard.sock = kInvalid;
            break;
        }
        if (!in_progress) {
            last_connect_error = err;
            continue;
        }
        wait_socket(candidate, true);
        int so_error = 0;
#if defined(_WIN32)
        int so_len = static_cast<int>(sizeof(so_error));
#else
        socklen_t so_len = sizeof(so_error);
#endif
        if (::getsockopt(candidate, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &so_len) == 0 &&
            so_error == 0) {
            guard.sock = candidate_guard.sock;
            candidate_guard.sock = kInvalid;
            break;
        }
        last_connect_error = (so_error != 0) ? so_error : last_error();
    }

    if (guard.sock == kInvalid) {
        throw std::runtime_error("RPC connect failed: " + std::to_string(last_connect_error));
    }

    const Socket sock = guard.sock;
    size_t sent = 0;
    while (sent < bytes.size()) {
        wait_socket(sock, true);
#ifdef MSG_NOSIGNAL
        constexpr int send_flags = MSG_NOSIGNAL;
#else
        constexpr int send_flags = 0;
#endif
        const size_t to_send = (std::min)(bytes.size() - sent, size_t{65536});
        const auto n = ::send(sock, bytes.data() + sent, static_cast<int>(to_send), send_flags);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && would_block()) {
            continue;
        }
        throw std::runtime_error("RPC send failed: " + std::to_string(last_error()));
    }

    auto recv_some = [&](char* dst, size_t cap) -> size_t {
        for (;;) {
            wait_socket(sock, false);
            const auto n = ::recv(sock, dst, static_cast<int>(cap), 0);
            if (n > 0) {
                return static_cast<size_t>(n);
            }
            if (n == 0) {
                return 0;
            }
            if (would_block()) {
                continue;
            }
            throw std::runtime_error("RPC receive failed: " + std::to_string(last_error()));
        }
    };

    std::string header_buf;
    size_t header_end = std::string::npos;
    char chunk[4096];
    for (;;) {
        header_end = header_buf.find("\r\n\r\n");
        if (header_end != std::string::npos) {
            if (header_end + 4 > kHttpMaxHeaderBytes) {
                throw std::runtime_error("RPC response headers exceed size limit");
            }
            break;
        }
        if (header_buf.size() >= kHttpMaxHeaderBytes) {
            throw std::runtime_error("RPC response headers exceed size limit");
        }
        const size_t n = recv_some(chunk, sizeof(chunk));
        if (n == 0) {
            throw std::runtime_error("truncated RPC HTTP response headers");
        }
        header_buf.append(chunk, n);
        if (header_buf.find("\r\n\r\n") == std::string::npos && header_buf.size() > kHttpMaxHeaderBytes) {
            throw std::runtime_error("RPC response headers exceed size limit");
        }
    }

    const detail::ParsedResponseHeaders headers = detail::parse_response_headers(
        std::string_view(header_buf.data(), header_end),
        kHttpMaxBodyBytes
    );
    if (headers.status >= 100 && headers.status < 200) {
        throw std::runtime_error("unsupported informational HTTP status");
    }

    HttpResponse response;
    response.status = headers.status;
    if (headers.status == 204 || headers.status == 304) {
        return response;
    }

    std::string pending = header_buf.substr(header_end + 4);
    header_buf.clear();

    if (headers.has_content_length) {
        if (pending.size() > headers.content_length) {
            throw std::runtime_error("RPC response body exceeds Content-Length");
        }
        response.body = std::move(pending);
        response.body.reserve(headers.content_length);
        while (response.body.size() < headers.content_length) {
            const size_t want = (std::min)(sizeof(chunk), headers.content_length - response.body.size());
            const size_t n = recv_some(chunk, want);
            if (n == 0) {
                throw std::runtime_error("truncated RPC HTTP response body");
            }
            response.body.append(chunk, n);
        }
        return response;
    }

    if (headers.is_chunked) {
        auto read_more = [&]() -> bool {
            const size_t n = recv_some(chunk, sizeof(chunk));
            if (n == 0) {
                return false;
            }
            pending.append(chunk, n);
            return true;
        };

        auto read_crlf_line = [&](size_t max_len, const char* limit_error) -> std::string {
            for (;;) {
                const size_t crlf = pending.find("\r\n");
                if (crlf != std::string::npos) {
                    if (crlf + 2 > max_len) {
                        throw std::runtime_error(limit_error);
                    }
                    std::string line = pending.substr(0, crlf);
                    pending.erase(0, crlf + 2);
                    return line;
                }
                if (pending.size() >= max_len) {
                    throw std::runtime_error(limit_error);
                }
                if (!read_more()) {
                    throw std::runtime_error("truncated RPC chunked response");
                }
            }
        };

        for (;;) {
            const std::string size_line = read_crlf_line(
                kHttpMaxHeaderBytes, "RPC chunk header exceeds size limit");
            if (response.body.size() > kHttpMaxBodyBytes) {
                throw std::runtime_error("RPC chunked response body exceeds size limit");
            }
            const size_t remaining_budget = kHttpMaxBodyBytes - response.body.size();
            const size_t chunk_size = detail::parse_chunk_size_line(size_line, remaining_budget);

            if (chunk_size == 0) {
                size_t trailer_bytes = 0;
                for (;;) {
                    const size_t remaining_trailer = kHttpMaxHeaderBytes - trailer_bytes;
                    const std::string trailer_line = read_crlf_line(
                        remaining_trailer, "RPC chunked trailers exceed size limit");
                    trailer_bytes += trailer_line.size() + 2;
                    if (trailer_line.empty()) {
                        break;
                    }
                    std::string_view tname;
                    std::string_view tvalue;
                    detail::validate_response_header_line(trailer_line, tname, tvalue);
                }
                break;
            }

            size_t remaining_chunk = chunk_size;
            while (remaining_chunk > 0) {
                if (pending.empty() && !read_more()) {
                    throw std::runtime_error("truncated RPC chunked response");
                }
                const size_t take = (std::min)(remaining_chunk, pending.size());
                response.body.append(pending.data(), take);
                pending.erase(0, take);
                remaining_chunk -= take;
            }

            while (pending.size() < 2) {
                if (!read_more()) {
                    throw std::runtime_error("truncated RPC chunked response");
                }
            }
            if (pending[0] != '\r' || pending[1] != '\n') {
                throw std::runtime_error("invalid RPC chunk terminator");
            }
            pending.erase(0, 2);
        }
        return response;
    }

    if (pending.size() > kHttpMaxBodyBytes) {
        throw std::runtime_error("RPC response body exceeds size limit");
    }
    response.body = std::move(pending);
    for (;;) {
        const size_t n = recv_some(chunk, sizeof(chunk));
        if (n == 0) {
            break;
        }
        if (n > kHttpMaxBodyBytes - response.body.size()) {
            throw std::runtime_error("RPC response body exceeds size limit");
        }
        response.body.append(chunk, n);
    }
    return response;
}

} // namespace geocoin::tools
