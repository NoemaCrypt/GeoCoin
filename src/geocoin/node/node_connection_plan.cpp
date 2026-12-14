#include "node_connection_plan.hpp"

#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/network/addrman.hpp"
#include "geocoin/network/dns_seeds.h"
#include "geocoin/network/network_utils.hpp"
#include "geocoin/node/node_runtime.hpp"
#include "geocoin/utils/logging.hpp"

#include <algorithm>
#include <set>

using geocoin::utils::LogPrintf;

namespace geocoin::node::detail {
namespace {

constexpr uint16_t kLocalFallbackP2pPort = 4040;

std::vector<std::string> local_seed_endpoints(uint16_t network_port) {
    std::vector<std::string> endpoints;
    std::set<uint16_t> seen_ports;

    auto add_port = [&](uint16_t port) {
        if (port == 0 || !seen_ports.insert(port).second) {
            return;
        }
        endpoints.push_back(std::string("127.0.0.1:") + std::to_string(port));
    };

    add_port(network_port);
    add_port(kLocalFallbackP2pPort);
    return endpoints;
}

void append_unique(
    std::vector<std::string>& out,
    std::set<std::string>& seen,
    const std::string& endpoint
) {
    if (seen.insert(endpoint).second) {
        out.push_back(endpoint);
    }
}

std::vector<std::string> build_base_priority_targets(
    const NodeConfig& config,
    bool connect_only_mode,
    const std::vector<std::string>& default_seed_nodes,
    const std::vector<std::string>& local_seed_nodes
) {
    std::vector<std::string> targets;
    std::set<std::string> seen;

    if (connect_only_mode) {
        for (const auto& target : config.connect_nodes) {
            append_unique(targets, seen, target);
        }
        return targets;
    }

    for (const auto& seed : config.seed_nodes) {
        append_unique(targets, seen, seed);
    }
    for (const auto& seed : default_seed_nodes) {
        append_unique(targets, seen, seed);
    }
    for (const auto& endpoint : local_seed_nodes) {
        append_unique(targets, seen, endpoint);
    }
    return targets;
}

}  // namespace

bool is_self_endpoint(const std::string& endpoint, int self_check_port) {
    return self_check_port > 0 &&
           network::NetworkUtils::is_self_address(endpoint, self_check_port);
}

OutboundSlotBudget compute_outbound_slot_budget(
    bool connect_only_mode,
    size_t priority_target_count,
    size_t max_outbound_peers,
    bool addrman_has_candidates
) {
    OutboundSlotBudget budget{};
    if (max_outbound_peers == 0) {
        return budget;
    }
    if (connect_only_mode) {
        budget.target_outbound = std::min(
            max_outbound_peers,
            std::max<size_t>(1, priority_target_count)
        );
        budget.automatic_priority_slot_limit = budget.target_outbound;
        return budget;
    }

    budget.target_outbound = std::min<size_t>(kDefaultTargetOutboundPeers, max_outbound_peers);
    if (addrman_has_candidates) {
        budget.automatic_priority_slot_limit = std::min<size_t>(
            kMaxAutomaticPriorityOutboundSlots,
            budget.target_outbound
        );
    } else {
        budget.automatic_priority_slot_limit = budget.target_outbound;
    }
    return budget;
}

#ifdef GEOCOIN_MACOS_ARM64
std::vector<std::string> bootstrap_numeric_seeds(bool use_testnet) {
    auto seeds = network::get_hardcoded_seed_nodes(use_testnet);
    const int port = use_testnet ? network::DEFAULT_TESTNET_P2P_PORT : network::DEFAULT_P2P_PORT;
    for (const auto& host : network::get_dns_seed_hostnames(use_testnet)) {
        std::erase(seeds, host + ":" + std::to_string(port));
    }
    return seeds;
}
#endif

PeerBootstrapPlan build_peer_bootstrap_plan(
    const NodeConfig& config,
    bool connect_only_mode,
    bool use_testnet
) {
    PeerBootstrapPlan plan;
    if (!connect_only_mode) {
        // LOADNET has only explicit peers and local fallback endpoints. The
        // fast bootstrap path must follow the same rule as DNS seeding.
        if (consensus::Params().get_network() != consensus::Network::LOADNET) {
#ifdef GEOCOIN_MACOS_ARM64
            // DNS discovery supplies numeric addresses without duplicating the fixed peers by hostname.
            plan.default_seed_nodes = bootstrap_numeric_seeds(use_testnet);
#else
            plan.default_seed_nodes = network::get_hardcoded_seed_nodes(use_testnet);
#endif
        }
        plan.local_seed_nodes = local_seed_endpoints(consensus::Params().default_port());
    }
    plan.base_priority_targets = build_base_priority_targets(
        config,
        connect_only_mode,
        plan.default_seed_nodes,
        plan.local_seed_nodes
    );
    return plan;
}

size_t add_bootstrap_endpoints(
    network::AddrMan& addrman,
    const std::vector<std::string>& endpoints,
    const std::string& source,
    int self_check_port,
    const char* self_skip_log_prefix
) {
    size_t added = 0;
    for (const auto& endpoint : endpoints) {
        if (is_self_endpoint(endpoint, self_check_port)) {
            if (self_skip_log_prefix != nullptr && node_verbose_enabled()) {
                LogPrintf("  %s: %s\n", self_skip_log_prefix, endpoint.c_str());
            }
            continue;
        }
        if (addrman.add(endpoint, source)) {
            ++added;
        }
    }
    return added;
}

void append_runtime_priority_targets(
    std::vector<std::string>& targets,
    const std::vector<std::string>& added_nodes,
    const std::vector<std::string>& reconnect_targets
) {
    std::set<std::string> seen(targets.begin(), targets.end());
    for (const auto& addr : added_nodes) {
        append_unique(targets, seen, addr);
    }
    for (const auto& addr : reconnect_targets) {
        append_unique(targets, seen, addr);
    }
}

}  // namespace geocoin::node::detail
