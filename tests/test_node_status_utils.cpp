#include "geocoin/node/node_status_utils.hpp"

#include <iostream>
#include <string>

using namespace geocoin;

namespace {

int failures = 0;

void check(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        ++failures;
    }
}

void test_height_lag_without_underflow() {
    using node::detail::is_height_behind_by_more_than;

    check(!is_height_behind_by_more_than(2, 2, 144), "equal low heights are not behind");
    check(!is_height_behind_by_more_than(2, 100, 144), "small positive lag below threshold");
    check(!is_height_behind_by_more_than(2, 146, 144), "lag equal to threshold is not over threshold");
    check(is_height_behind_by_more_than(2, 147, 144), "lag greater than threshold is over threshold");
    check(!is_height_behind_by_more_than(200, 100, 144), "best peer below local height is not behind");
}

void test_sync_lag_reason() {
    const std::string reason = node::detail::make_sync_lag_reason(10, 20);
    check(reason.find("local height 10") != std::string::npos, "reason includes local height");
    check(reason.find("best peer height 20") != std::string::npos, "reason includes peer height");
}

void test_ibd_tip_staleness_clock_underflow_guard() {
    using node::detail::is_tip_stale_for_ibd;
    using node::detail::kInitialBlockDownloadMaxTipAgeSeconds;

    check(!is_tip_stale_for_ibd(0, -100), "negative system clock does not underflow");
    check(!is_tip_stale_for_ibd(1700000000, -1), "pre-epoch clock does not mark tip stale");
    check(!is_tip_stale_for_ibd(0, 0), "epoch zero clock does not underflow");
    check(!is_tip_stale_for_ibd(100, 1000), "early-1970 clock <= 86400 does not underflow");
    check(!is_tip_stale_for_ibd(0, kInitialBlockDownloadMaxTipAgeSeconds),
          "exact 86400s clock boundary does not mark tip stale");
    check(is_tip_stale_for_ibd(0, kInitialBlockDownloadMaxTipAgeSeconds + 1),
          "clock at 86401s marks timestamp 0 stale");
    check(!is_tip_stale_for_ibd(1, kInitialBlockDownloadMaxTipAgeSeconds + 1),
          "clock at 86401s keeps timestamp 1 fresh");
    check(is_tip_stale_for_ibd(1700000000 - 86401, 1700000000),
          "tip older than 24h is stale");
    check(!is_tip_stale_for_ibd(1700000000 - 86400, 1700000000),
          "tip exactly 24h old is not stale");
    check(!is_tip_stale_for_ibd(1700000600, 1700000000),
          "future tip timestamp is not stale");
}

} // namespace

int main() {
    test_height_lag_without_underflow();
    test_sync_lag_reason();
    test_ibd_tip_staleness_clock_underflow_guard();

    if (failures == 0) {
        std::cout << "All node status utility tests passed.\n";
        return 0;
    }

    std::cerr << failures << " node status utility test(s) failed.\n";
    return 1;
}
