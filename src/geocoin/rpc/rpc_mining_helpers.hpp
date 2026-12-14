#pragma once

#include "geocoin/core/block.hpp"
#include "geocoin/node/node_services.hpp"
#include "geocoin/rpc/rpc_types.hpp"

#include <cstdint>
#include <optional>
#include <vector>

namespace geocoin::core {
class Blockchain;
}
namespace geocoin::network { class Mempool; }
namespace geocoin::state { class ChainState; }

namespace geocoin::rpc {

struct BuiltBlockTemplate {
    core::Block block;
    Height height{0};
    std::vector<Amount> tx_fees;
    bool interest_distribution_included{false};
    Address foundation_address;
    uint64_t maxtime{0};
};

double bits_to_difficulty(uint32_t bits);
void require_height_available_for_mining_rpc(
    const node::NodeInfoService* node_info,
    Height height
);

BuiltBlockTemplate build_block_template_detailed(
    core::Blockchain* blockchain,
    state::ChainState* chain_state,
    network::Mempool* mempool,
    const Address& mining_address,
    std::optional<Timestamp> requested_timestamp = std::nullopt,
    const node::NodeInfoService* node_info = nullptr
);

core::Block build_block_template(
    core::Blockchain* blockchain,
    state::ChainState* chain_state,
    network::Mempool* mempool,
    const Address& mining_address,
    std::optional<Timestamp> requested_timestamp = std::nullopt,
    const node::NodeInfoService* node_info = nullptr
);

} // namespace geocoin::rpc
