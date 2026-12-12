#pragma once

#include "geocoin/types.hpp"

#include <cstdint>
#include <string>

namespace geocoin::node::detail {

inline constexpr Height kInitialBlockDownloadLagThreshold = 144;
inline constexpr int64_t kInitialBlockDownloadMaxTipAgeSeconds = 24 * 60 * 60;

inline bool is_tip_stale_for_ibd(Timestamp tip_timestamp, int64_t now_seconds) {
    if (now_seconds <= kInitialBlockDownloadMaxTipAgeSeconds) {
        return false;
    }
    return static_cast<uint64_t>(tip_timestamp) <
           static_cast<uint64_t>(now_seconds - kInitialBlockDownloadMaxTipAgeSeconds);
}

inline bool is_height_behind(Height local_height, Height best_peer_height) {
    return best_peer_height > local_height;
}

inline bool is_height_behind_by_more_than(
    Height local_height,
    Height best_peer_height,
    Height threshold
) {
    return best_peer_height > local_height && (best_peer_height - local_height) > threshold;
}

inline std::string make_sync_lag_reason(Height local_height, Height best_peer_height) {
    return "local height " + std::to_string(local_height) +
           " is behind best peer height " + std::to_string(best_peer_height);
}

} // namespace geocoin::node::detail
