#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

namespace geocoin::utils {

inline std::string ascii_lower_copy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

inline std::string trim_ascii_copy(std::string value) {
    const auto first = std::find_if_not(value.begin(), value.end(), [](unsigned char c) {
        return std::isspace(c) != 0;
    });
    const auto last = std::find_if_not(value.rbegin(), value.rend(), [](unsigned char c) {
        return std::isspace(c) != 0;
    }).base();
    if (first >= last) {
        return {};
    }
    return std::string(first, last);
}

inline std::string unwrap_ip_literal(std::string_view host) {
    std::string trimmed = trim_ascii_copy(std::string(host));
    if (trimmed.size() >= 2 && trimmed.front() == '[' && trimmed.back() == ']') {
        trimmed = trimmed.substr(1, trimmed.size() - 2);
    }
    const auto zone = trimmed.find('%');
    if (zone != std::string::npos) {
        trimmed.resize(zone);
    }
    return trimmed;
}

inline bool is_valid_ipv6_literal(std::string_view host) {
    const std::string literal = unwrap_ip_literal(host);
    if (literal.empty() || literal.find(':') == std::string::npos) {
        return false;
    }
    in6_addr ipv6{};
    return ::inet_pton(AF_INET6, literal.c_str(), &ipv6) == 1;
}

inline bool is_loopback_rpc_bind_host(std::string_view host) {
    if (host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]") {
        return true;
    }
    const std::string literal = unwrap_ip_literal(host);
    in6_addr ipv6{};
    if (!literal.empty() && ::inet_pton(AF_INET6, literal.c_str(), &ipv6) == 1) {
        const bool is_v6_loopback =
            std::all_of(ipv6.s6_addr, ipv6.s6_addr + 15, [](unsigned char b) { return b == 0; }) &&
            ipv6.s6_addr[15] == 1;
        if (is_v6_loopback) {
            return true;
        }
    }
    return false;
}

inline bool is_wildcard_rpc_bind_host(std::string_view host) {
    if (host.empty() || host == "0.0.0.0" || host == "*" || host == "::" || host == "[::]") {
        return true;
    }
    const std::string literal = unwrap_ip_literal(host);
    if (literal.empty() || literal == "*") {
        return true;
    }

    in_addr ipv4{};
    if (::inet_pton(AF_INET, literal.c_str(), &ipv4) == 1) {
        return ipv4.s_addr == 0;
    }

    in6_addr ipv6{};
    if (::inet_pton(AF_INET6, literal.c_str(), &ipv6) == 1) {
        const bool all_zero = std::all_of(
            ipv6.s6_addr, ipv6.s6_addr + 16, [](unsigned char b) { return b == 0; });
        if (all_zero) {
            return true;
        }
        const bool v4_mapped_any =
            std::all_of(ipv6.s6_addr, ipv6.s6_addr + 10, [](unsigned char b) { return b == 0; }) &&
            ipv6.s6_addr[10] == 0xff && ipv6.s6_addr[11] == 0xff &&
            std::all_of(ipv6.s6_addr + 12, ipv6.s6_addr + 16, [](unsigned char b) { return b == 0; });
        return v4_mapped_any;
    }
    return false;
}

inline bool allow_public_rpc_bind_from_env() {
    const char* raw = std::getenv("GEOCOIN_ALLOW_PUBLIC_RPC_BIND");
    if (raw == nullptr) {
        return false;
    }

    const std::string value = ascii_lower_copy(raw);
    return value == "1" || value == "true" || value == "yes" || value == "on";
}

inline std::vector<std::string> rpc_allowed_hosts_from_env() {
    const char* raw = std::getenv("GEOCOIN_RPC_ALLOWED_HOSTS");
    if (raw == nullptr || *raw == '\0') {
        return {};
    }

    std::vector<std::string> hosts;
    std::string current;
    const auto flush = [&]() {
        const std::string host = ascii_lower_copy(trim_ascii_copy(current));
        current.clear();
        if (!host.empty()) {
            hosts.push_back(host);
        }
    };
    for (char c : std::string(raw)) {
        if (c == ',') {
            flush();
        } else {
            current.push_back(c);
        }
    }
    flush();
    return hosts;
}

inline bool host_header_matches_candidate(
    std::string_view raw_host,
    std::string_view candidate,
    uint16_t port
) {
    const std::string host = ascii_lower_copy(std::string(raw_host));
    const std::string cand = ascii_lower_copy(std::string(candidate));
    if (host.empty() || cand.empty()) {
        return false;
    }

    const std::string port_suffix = ":" + std::to_string(port);
    const auto matches = [&](const std::string& value) {
        return host == value || host == value + port_suffix;
    };
    if (matches(cand)) {
        return true;
    }
    if (cand.front() != '[' && is_valid_ipv6_literal(cand)) {
        const std::string bracketed = "[" + cand + "]";
        if (matches(bracketed)) {
            return true;
        }
    }
    return false;
}

inline bool is_allowed_rpc_host_header(
    std::string_view raw_host,
    std::string_view bind_host,
    uint16_t port
) {
    if (raw_host.empty()) {
        return false;
    }
    if (is_loopback_rpc_bind_host(bind_host)) {
        return host_header_matches_candidate(raw_host, "127.0.0.1", port) ||
               host_header_matches_candidate(raw_host, "localhost", port) ||
               host_header_matches_candidate(raw_host, "[::1]", port);
    }

    if (!is_wildcard_rpc_bind_host(bind_host) &&
        host_header_matches_candidate(raw_host, bind_host, port)) {
        return true;
    }

    for (const auto& allowed : rpc_allowed_hosts_from_env()) {
        if (host_header_matches_candidate(raw_host, allowed, port)) {
            return true;
        }
    }
    return false;
}

inline bool public_rpc_wildcard_bind_has_host_allowlist(std::string_view bind_host) {
    return !is_wildcard_rpc_bind_host(bind_host) || !rpc_allowed_hosts_from_env().empty();
}

} // namespace geocoin::utils
