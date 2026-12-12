#include "geometry_index.hpp"
#include <algorithm>
#include <optional>

namespace geocoin::nft {
namespace {
std::optional<std::set<uint32_t>> tiles(const std::vector<coordinates::GeographicBox>& boxes) {
    std::set<uint32_t> result;
    for (const auto& box : boxes) {
        auto latitude = [](int64_t value) { return std::clamp<int64_t>((value + 90'000'000'000LL) / 1'000'000'000, 0, 179); };
        auto longitude = [](int64_t value) { return std::clamp<int64_t>((value + 180'000'000'000LL) / 1'000'000'000, 0, 359); };
        const auto south = latitude(box.south), north = latitude(box.north);
        const auto west = longitude(box.west), east = longitude(box.east);
        if ((north - south + 1) * (east - west + 1) > 4096) return {};
        for (auto lat = south; lat <= north; ++lat) for (auto lon = west; lon <= east; ++lon)
            result.insert(static_cast<uint32_t>(lat * 360 + lon));
        if (result.size() > 4096) return {};
    }
    return result;
}
}
void GeometryIndex::Grid::insert_tiles(
    const Hash256& id,
    const std::optional<std::set<uint32_t>>& selected
) {
    if (!selected) {
        global.insert(id);
        return;
    }
    if (selected->empty()) {
        return;
    }
    std::vector<uint32_t> list;
    list.reserve(selected->size());
    for (const auto cell : *selected) {
        cells[cell].insert(id);
        list.push_back(cell);
    }
    memberships.emplace(id, std::move(list));
}
void GeometryIndex::Grid::erase(const Hash256& id) {
    if (const auto it = memberships.find(id); it != memberships.end()) {
        for (const auto cell : it->second) {
            auto entry = cells.find(cell);
            if (entry != cells.end()) {
                entry->second.erase(id);
                if (entry->second.empty()) cells.erase(entry);
            }
        }
        memberships.erase(it);
    }
    global.erase(id);
}
std::set<Hash256> GeometryIndex::Grid::candidates(
    const std::optional<std::set<uint32_t>>& selected
) const {
    auto result = global;
    if (!selected) {
        for (const auto& [id, membership] : memberships) result.insert(id);
    } else {
        for (const auto cell : *selected) {
            if (const auto it = cells.find(cell); it != cells.end()) {
                result.insert(it->second.begin(), it->second.end());
            }
        }
    }
    return result;
}
void GeometryIndex::insert(const Hash256& id, const coordinates::Geometry& geometry, bool cadastral) {
    erase(id);
    const auto selected = tiles(coordinates::geometry_boxes(geometry));
    all_.insert_tiles(id, selected);
    if (cadastral) {
        cadastral_.insert_tiles(id, selected);
    }
}
void GeometryIndex::erase(const Hash256& id) {
    all_.erase(id);
    cadastral_.erase(id);
    std::lock_guard lock(cache_mutex_);
    if (const auto it = cache_.find(id); it != cache_.end()) {
        cache_bytes_ -= it->second.bytes;
        recent_.erase(it->second.position);
        cache_.erase(it);
    }
}
std::set<Hash256> GeometryIndex::candidates(const std::vector<coordinates::GeographicBox>& boxes) const {
    return all_.candidates(tiles(boxes));
}
std::set<Hash256> GeometryIndex::cadastral_candidates(const std::vector<coordinates::GeographicBox>& boxes) const {
    return cadastral_.candidates(tiles(boxes));
}
std::shared_ptr<const coordinates::PreparedGeometry> GeometryIndex::prepare(
    const Hash256& id, const coordinates::Geometry& geometry) const {
    std::lock_guard lock(cache_mutex_);
    if (const auto it = cache_.find(id); it != cache_.end()) {
        recent_.splice(recent_.begin(), recent_, it->second.position);
        return it->second.value;
    }
    auto value = std::make_shared<const coordinates::PreparedGeometry>(geometry);
    const size_t bytes = value->memory_bytes();
    constexpr size_t budget = 32 * 1024 * 1024;
    if (bytes > budget) return value;
    while (!recent_.empty() && cache_bytes_ > budget - bytes) {
        const auto it = cache_.find(recent_.back());
        cache_bytes_ -= it->second.bytes;
        cache_.erase(it);
        recent_.pop_back();
    }
    recent_.push_front(id);
    cache_.emplace(id, Cached{value, bytes, recent_.begin()});
    cache_bytes_ += bytes;
    return value;
}
} // namespace geocoin::nft
