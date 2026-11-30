#include "geocoin/utils/rpc_bind_policy.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>

#ifdef _WIN32
#include <stdlib.h>
#endif

namespace {

void expect(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void set_env_value(const char* name, const char* value) {
#ifdef _WIN32
    _putenv_s(name, value);
#else
    setenv(name, value, 1);
#endif
}

void unset_env_value(const char* name) {
#ifdef _WIN32
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

} // namespace

int main() {
    try {
        unset_env_value("GEOCOIN_ALLOW_PUBLIC_RPC_BIND");

        expect(geocoin::utils::is_loopback_rpc_bind_host("127.0.0.1"), "127.0.0.1 must be loopback");
        expect(geocoin::utils::is_loopback_rpc_bind_host("localhost"), "localhost must be loopback");
        expect(geocoin::utils::is_loopback_rpc_bind_host("::1"), "::1 must be loopback");
        expect(geocoin::utils::is_loopback_rpc_bind_host("[0:0:0:0:0:0:0:1]"), "expanded IPv6 loopback must be loopback");

        expect(!geocoin::utils::is_loopback_rpc_bind_host("0.0.0.0"), "0.0.0.0 must not be loopback");
        expect(!geocoin::utils::is_loopback_rpc_bind_host("::"), ":: must not be loopback");
        expect(!geocoin::utils::is_loopback_rpc_bind_host("104.253.79.197"), "public IPv4 must not be loopback");

        // All wildcard spellings (including non-canonical IPv6 and IPv4-mapped IPv6)
        expect(geocoin::utils::is_wildcard_rpc_bind_host("0.0.0.0"), "0.0.0.0 is wildcard");
        expect(geocoin::utils::is_wildcard_rpc_bind_host("::"), ":: is wildcard");
        expect(geocoin::utils::is_wildcard_rpc_bind_host("::0"), "::0 is wildcard");
        expect(geocoin::utils::is_wildcard_rpc_bind_host("[::0]"), "[::0] is wildcard");
        expect(geocoin::utils::is_wildcard_rpc_bind_host("0:0:0:0:0:0:0:0"), "expanded :: is wildcard");
        expect(geocoin::utils::is_wildcard_rpc_bind_host("::ffff:0.0.0.0"), "::ffff:0.0.0.0 is wildcard");
        expect(geocoin::utils::is_wildcard_rpc_bind_host("[::ffff:0.0.0.0]"), "[::ffff:0.0.0.0] is wildcard");
        expect(!geocoin::utils::is_wildcard_rpc_bind_host("2001:db8::1"), "routable IPv6 is not wildcard");

        // Host header matching must only bracket genuine IPv6 literals, not host:port strings.
        expect(geocoin::utils::host_header_matches_candidate("[2001:db8::1]:8332", "2001:db8::1", 8332),
               "IPv6 candidate matches bracketed Host header with port");
        expect(!geocoin::utils::host_header_matches_candidate("[example.com:9000]:8332", "example.com:9000", 8332),
               "non-IPv6 hostname containing colon must not be bracketed as IPv6");

        expect(!geocoin::utils::allow_public_rpc_bind_from_env(), "public RPC env override must be disabled by default");
        set_env_value("GEOCOIN_ALLOW_PUBLIC_RPC_BIND", "1");
        expect(geocoin::utils::allow_public_rpc_bind_from_env(), "public RPC env override must accept 1");
        set_env_value("GEOCOIN_ALLOW_PUBLIC_RPC_BIND", "true");
        expect(geocoin::utils::allow_public_rpc_bind_from_env(), "public RPC env override must accept true");
        set_env_value("GEOCOIN_ALLOW_PUBLIC_RPC_BIND", "yes");
        expect(geocoin::utils::allow_public_rpc_bind_from_env(), "public RPC env override must accept yes");
        set_env_value("GEOCOIN_ALLOW_PUBLIC_RPC_BIND", "0");
        expect(!geocoin::utils::allow_public_rpc_bind_from_env(), "public RPC env override must reject 0");
        unset_env_value("GEOCOIN_ALLOW_PUBLIC_RPC_BIND");

        std::cout << "test_rpc_bind_policy: ok\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "test_rpc_bind_policy failed: " << e.what() << "\n";
        return 1;
    }
}
