#include "rpc_mining_helpers.hpp"

#include "geocoin/core/block.hpp"
#include "geocoin/core/blockchain.hpp"
#include "geocoin/core/merkle.hpp"
#include "geocoin/network/mempool.hpp"
#include "geocoin/state/state.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/consensus/geo_tag.hpp"
#include "geocoin/consensus/proof_of_work.hpp"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>
#include <thread>
#include <utility>
#include <vector>

namespace geocoin::rpc {

double bits_to_difficulty(uint32_t bits) {
    const uint32_t mantissa = bits & 0x00ffffffU;
    if (mantissa == 0 || (mantissa & 0x00800000U) != 0) {
        return 0.0;
    }
    int nShift = static_cast<int>((bits >> 24) & 0xffU);
    double dDiff = static_cast<double>(0x0000ffff) / static_cast<double>(mantissa);

    while (nShift < 29) {
        dDiff *= 256.0;
        nShift++;
    }
    while (nShift > 29) {
        dDiff /= 256.0;
        nShift--;
    }

    return std::isfinite(dDiff) ? dDiff : 0.0;
}

void require_height_available_for_mining_rpc(
    const node::NodeInfoService* node_info,
    Height height
) {
    if (node_info && node_info->is_height_pruned_for_api(height)) {
        throw RPCException(RPC_MISC_ERROR, node_info->describe_pruned_api_error(height));
    }
}

namespace {

bool is_null_hash256(const Hash256& hash) {
    for (const byte b : hash) {
        if (b != 0) {
            return false;
        }
    }
    return true;
}

BuiltBlockTemplate build_block_template_for_tip(
    state::ChainState* chain_state,
    network::Mempool* mempool,
    const Address& mining_address,
    const core::ActiveTipSnapshot& tip_snapshot,
    std::optional<Timestamp> requested_timestamp
) {
    BuiltBlockTemplate built;
    core::Block& block = built.block;
    const Height next_height = tip_snapshot.index ? tip_snapshot.height + 1 : 0;

    block.header.version = 1;
    uint64_t block_timestamp = requested_timestamp.value_or(
        static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count())
    );
    uint32_t prev_timestamp = 0;
    Hash256 prev_hash{};
    if (tip_snapshot.index) {
        block.header.prev_block_hash = tip_snapshot.hash;
        prev_timestamp = static_cast<uint32_t>(tip_snapshot.median_time_past);
        prev_hash = tip_snapshot.hash;
        const uint64_t min_timestamp = static_cast<uint64_t>(prev_timestamp) + 1;
        if (block_timestamp < min_timestamp) {
            block_timestamp = min_timestamp;
        }
    }
    block.header.timestamp = static_cast<uint32_t>(block_timestamp);
    block.header.bits = consensus::calculate_next_difficulty(tip_snapshot.index, block.header.timestamp);
    block.header.nonce = 0;

    const auto tag = consensus::geo::compute_block_geo_tag(prev_timestamp, prev_hash, next_height,
        consensus::Params().geopow_activation_height());
    block.header.geo_tag = tag.geo_tag;

    core::Transaction interest_distribution;
    const bool has_interest_distribution =
        chain_state->create_interest_distribution_transaction(next_height, interest_distribution);
    size_t mempool_limit = consensus::params::BLOCK_TEMPLATE_SOFT_LIMIT;
    if (has_interest_distribution) {
        const size_t interest_size = interest_distribution.serialize().size();
        mempool_limit = interest_size < mempool_limit ? mempool_limit - interest_size : 0;
    }

    auto mempool_txs = mempool->get_transactions_for_mining(mempool_limit, block.header.timestamp);
    const Amount reward = consensus::ProofOfWork::calculate_block_reward(next_height);
    Amount fees = 0;
    size_t accepted_count = 0;
    const auto projected_fees = chain_state->project_block_transaction_fees(mempool_txs, 0, next_height);
    for (const Amount fee : projected_fees) {
        Amount next_fees = 0;
        Amount coinbase_total = 0;
        if (fee < 0 ||
            !checked_add_amount(fees, fee, next_fees) ||
            !checked_add_amount(reward, next_fees, coinbase_total)) {
            break;
        }
        fees = next_fees;
        ++accepted_count;
    }
    mempool_txs.resize(accepted_count);

    const Address foundation_address = chain_state->get_foundation_address();
    block.transactions.push_back(core::Transaction::create_coinbase(
        next_height,
        mining_address,
        reward,
        fees,
        foundation_address
    ));

    built.tx_fees.reserve((has_interest_distribution ? 1u : 0u) + accepted_count);
    if (has_interest_distribution) {
        block.transactions.push_back(std::move(interest_distribution));
        built.tx_fees.push_back(0);
    }
    for (size_t i = 0; i < mempool_txs.size(); ++i) {
        block.transactions.push_back(mempool_txs[i]);
        built.tx_fees.push_back(i < projected_fees.size() ? projected_fees[i] : Amount{0});
    }

    std::vector<Hash256> tx_hashes;
    tx_hashes.reserve(block.transactions.size());
    for (const auto& tx : block.transactions) {
        tx_hashes.push_back(tx.get_hash());
    }
    block.header.merkle_root = core::compute_merkle_root(tx_hashes);
    block.header.witness_commitment = block.calculate_witness_commitment();

    const uint64_t curtime = static_cast<uint64_t>(block.header.timestamp);
    const uint64_t max_header_time = static_cast<uint64_t>((std::numeric_limits<uint32_t>::max)());
    uint64_t maxtime = curtime <= max_header_time - consensus::params::MAX_FUTURE_BLOCK_TIME
        ? curtime + consensus::params::MAX_FUTURE_BLOCK_TIME
        : max_header_time;
    for (const auto& tx : mempool_txs) {
        if (tx.type != core::TransactionType::MULTISIG_SPEND ||
            is_null_hash256(tx.delegation_proof_txid)) {
            continue;
        }
        const uint64_t spend_upper =
            tx.timestamp <= (std::numeric_limits<uint64_t>::max)() - consensus::params::MAX_FUTURE_BLOCK_TIME
                ? static_cast<uint64_t>(tx.timestamp) + consensus::params::MAX_FUTURE_BLOCK_TIME
                : (std::numeric_limits<uint64_t>::max)();
        maxtime = std::min(maxtime, spend_upper);
        const auto proof = chain_state->get_transaction(tx.delegation_proof_txid);
        if (proof && proof->type == core::TransactionType::DELEGATION_PROOF && proof->valid_until != 0) {
            maxtime = std::min(maxtime, static_cast<uint64_t>(proof->valid_until));
        }
    }
    maxtime = std::max(maxtime, curtime);

    built.height = next_height;
    built.interest_distribution_included = has_interest_distribution;
    built.foundation_address = foundation_address;
    built.maxtime = maxtime;
    return built;
}

} // namespace

BuiltBlockTemplate build_block_template_detailed(
    core::Blockchain* blockchain,
    state::ChainState* chain_state,
    network::Mempool* mempool,
    const Address& mining_address,
    std::optional<Timestamp> requested_timestamp,
    const node::NodeInfoService* node_info
) {
    constexpr unsigned int kMaxAttempts = 5;
    constexpr auto kMempoolSyncWaitBudget = std::chrono::milliseconds(200);
    constexpr auto kMempoolSyncPollInterval = std::chrono::milliseconds(2);
    const auto wait_deadline = std::chrono::steady_clock::now() + kMempoolSyncWaitBudget;

    bool mempool_sync_timed_out = false;
    for (unsigned int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        const auto tip_snapshot = blockchain->get_active_tip_snapshot();
        if (node_info && !node_info->is_mempool_synced_to_tip(tip_snapshot.hash)) {
            while (blockchain->is_active_tip(tip_snapshot.hash) &&
                   !node_info->is_mempool_synced_to_tip(tip_snapshot.hash) &&
                   std::chrono::steady_clock::now() < wait_deadline) {
                std::this_thread::sleep_for(kMempoolSyncPollInterval);
            }
            if (!blockchain->is_active_tip(tip_snapshot.hash)) {
                continue;
            }
            if (!node_info->is_mempool_synced_to_tip(tip_snapshot.hash)) {
                mempool_sync_timed_out = true;
                continue;
            }
        }
        mempool_sync_timed_out = false;

        auto built = build_block_template_for_tip(
            chain_state,
            mempool,
            mining_address,
            tip_snapshot,
            requested_timestamp
        );
        if (blockchain->is_active_tip(tip_snapshot.hash) &&
            (!node_info || node_info->is_mempool_synced_to_tip(tip_snapshot.hash))) {
            return built;
        }
    }
    if (mempool_sync_timed_out) {
        throw RPCException(
            RPC_MISC_ERROR,
            "Mempool is still reconciling to the active chain tip; retry"
        );
    }
    throw RPCException(
        RPC_MISC_ERROR,
        "Chain tip changed while building block template; retry"
    );
}

core::Block build_block_template(
    core::Blockchain* blockchain,
    state::ChainState* chain_state,
    network::Mempool* mempool,
    const Address& mining_address,
    std::optional<Timestamp> requested_timestamp,
    const node::NodeInfoService* node_info
) {
    return build_block_template_detailed(
        blockchain,
        chain_state,
        mempool,
        mining_address,
        requested_timestamp,
        node_info
    ).block;
}

} // namespace geocoin::rpc
