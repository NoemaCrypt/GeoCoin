#pragma once

#include "geocoin/node/node.hpp"

#include <cstddef>
#include <set>
#include <string>
#include <vector>

namespace geocoin::network {
class AddrMan;
}

namespace geocoin::node::detail {

inline constexpr size_t kDefaultTargetOutboundPeers = 10;
inline constexpr size_t kMaxAutomaticPriorityOutboundSlots = 4;

struct OutboundSlotBudget {
    size_t target_outbound = 0;
    size_t automatic_priority_slot_limit = 0;
};

struct PeerBootstrapPlan {
    std::vector<std::string> default_seed_nodes;
    std::vector<std::string> local_seed_nodes;
    std::vector<std::string> base_priority_targets;
};

OutboundSlotBudget compute_outbound_slot_budget(
    bool connect_only_mode,
    size_t priority_target_count,
    size_t max_outbound_peers,
    bool addrman_has_candidates
);

bool is_self_endpoint(const std::string& endpoint, int self_check_port);

#ifdef GEOCOIN_MACOS_ARM64
std::vector<std::string> bootstrap_numeric_seeds(bool use_testnet);
#endif

PeerBootstrapPlan build_peer_bootstrap_plan(
    const NodeConfig& config,
    bool connect_only_mode,
    bool use_testnet
);

size_t add_bootstrap_endpoints(
    network::AddrMan& addrman,
    const std::vector<std::string>& endpoints,
    const std::string& source,
    int self_check_port,
    const char* self_skip_log_prefix
);

void append_runtime_priority_targets(
    std::vector<std::string>& targets,
    const std::vector<std::string>& added_nodes,
    const std::vector<std::string>& reconnect_targets
);

}  // namespace geocoin::node::detail
