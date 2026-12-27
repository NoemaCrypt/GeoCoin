#include "geocoin/node/node.hpp"

#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/utils/logger.hpp"
#include "geocoin/utils/logging.hpp"

#include <algorithm>
#include <cstdint>
#include <sstream>

using geocoin::utils::LogPrintf;

namespace geocoin::node {

PrunedDataInfo Node::get_pruned_data_info() const {
    PrunedDataInfo info;
    info.enabled = is_pruned_mode();
    info.retention = config_.pruned_block_retention;
    info.tip_height = get_active_height();
    info.first_available_height = 0;

    if (info.enabled && info.retention > 0 && info.tip_height >= info.retention) {
        info.first_available_height = info.tip_height - info.retention + 1;
    }
    // Widening the configured window cannot restore previously deleted bodies.
    if (info.enabled && block_storage_ && block_storage_->is_open()) {
        info.first_available_height = std::max(
            info.first_available_height, block_storage_->block_body_prune_next_height());
    }
    return info;
}

bool Node::is_height_pruned_for_api(Height height) const {
    const PrunedDataInfo info = get_pruned_data_info();
    return info.enabled && height < info.first_available_height;
}

bool Node::is_block_pruned_for_api(const Hash256& block_hash, Height* out_height) const {
    if (!is_pruned_mode() || !blockchain_) {
        return false;
    }
    const auto* idx = blockchain_->find_block_index(block_hash);
    if (!idx) {
        return false;
    }
    if (out_height) {
        *out_height = idx->height;
    }
    return is_height_pruned_for_api(idx->height);
}

std::string Node::describe_pruned_api_error(Height requested_height) const {
    const PrunedDataInfo info = get_pruned_data_info();
    std::ostringstream oss;
    oss << "Запрошены исторические данные на высоте " << requested_height
        << ", но эта Pruned-нода обслуживает только последние "
        << info.retention << " блоков"
        << " (доступно с высоты " << info.first_available_height
        << ", текущая высота " << info.tip_height
        << "). Повторите запрос к FullNode или архивной ноде.";
    return oss.str();
}

void Node::prune_old_block_bodies_if_needed() {
    if (!is_pruned_mode() || !config_.pruned_delete_old_blocks ||
        !block_storage_ || !block_storage_->is_open() || !blockchain_) {
        return;
    }

    const PrunedDataInfo info = get_pruned_data_info();
    if (!info.enabled || info.first_available_height == 0) {
        return;
    }

    constexpr Height kMinBodyRetention = consensus::params::MAX_REORG_DEPTH + 1;
    const Height body_retention = std::max(info.retention, kMinBodyRetention);

    uint64_t pruned_count = 0, pruned_index_count = 0;
    if (!blockchain_->prune_history(body_retention, false, &pruned_count, nullptr)) {
        GEO_LOG_WARN("node", "History maintenance did not complete; source data retained where archival failed");
        return;
    }
    if (config_.pruned_delete_old_indexes) {
        // Retain enough ancestors below any permitted MAX_REORG_DEPTH fork so
        // MTP and dynamic-difficulty LWMA remain identical after restarting a
        // pruned node.
        const Height min_index_retention =
            consensus::params::MAX_REORG_DEPTH +
            static_cast<Height>(consensus::params::MEDIAN_TIME_SPAN) +
            (consensus::Params().fixed_difficulty()
                 ? Height{0}
                 : consensus::params::DIFFICULTY_DAA_WINDOW);
        const Height index_retention = std::max(body_retention, min_index_retention);
        uint64_t extra_bodies = 0;
        if (!blockchain_->prune_history(index_retention, true, &extra_bodies, &pruned_index_count)) {
            GEO_LOG_WARN("node", "Block index pruning did not complete; retaining existing indexes");
        }
        pruned_count += extra_bodies;
    }
    if (pruned_count || pruned_index_count) {
        LogPrintf("Pruned %llu block bodies and %llu index records (retention=%llu)\n",
                  static_cast<unsigned long long>(pruned_count),
                  static_cast<unsigned long long>(pruned_index_count),
                  static_cast<unsigned long long>(body_retention));
    }

}

}  // namespace geocoin::node
