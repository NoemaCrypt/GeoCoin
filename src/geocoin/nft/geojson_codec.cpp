#include "geocoin/nft/geometry_codec.hpp"
#include "geocoin/geography/wgs84.hpp"
#include "geodesy_internal.hpp"
#include "geometry_codec_internal.hpp"
#include <GeographicLib/Geodesic.hpp>
#include <GeographicLib/GeodesicLine.hpp>
// Avoid Boost's 1e7 rescaling grid: at global extent it would discard metre
// precision. This is display-only clipping of already validated native rings.
#define BOOST_GEOMETRY_NO_ROBUSTNESS
#include <boost/geometry.hpp>
#include <boost/geometry/geometries/geometries.hpp>
#include <algorithm>
#include <cmath>
#include <iterator>

namespace geocoin::nft::coordinates {
namespace {
using detail::Json;
using detail::geometry_error;
namespace bg = boost::geometry;
using XY = bg::model::d2::point_xy<long double>;
using FlatPolygon = bg::model::polygon<XY, false, true>;
using FlatMulti = bg::model::multi_polygon<FlatPolygon>;
constexpr double scale = geography::kNanodegreesPerDegree;
constexpr int64_t kPoleLat = geography::kMaxLatitude;
constexpr int64_t kDatelineLon = geography::kMaxLongitude;

struct GeoJsonImportState {
    size_t parts = 0;
    size_t rings = 0;
    size_t vertices = 0;
    struct ExpectedPole {
        size_t part;
        size_t ring;
        int64_t pole_lat_ndeg;
    };
    std::vector<ExpectedPole> expected_poles;
};

Point read_geojson_position(const Json& raw) {
    if (!raw.is_array() || raw.size() != 2 || !raw[0].is_number() || !raw[1].is_number())
        geometry_error("position_format", "GeoJSON positions must contain longitude and latitude only");
    const double lon = raw[0].get<double>(), lat = raw[1].get<double>();
    if (!std::isfinite(lat) || !std::isfinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180)
        geometry_error("coordinate_range", "GeoJSON position outside WGS84 range");
    return {static_cast<int64_t>(std::llround(lat * scale)), static_cast<int64_t>(std::llround(lon * scale))};
}

Ring read_geojson_ring(const Json& array, size_t part, size_t index, GeoJsonImportState& state, double tolerance) {
    Ring ring = detail::read_positions(array, part, index, read_geojson_position);
    if (ring.size() < kMinRingVertices + 1 || ring.front() != ring.back())
        geometry_error("unclosed_ring", "GeoJSON linear rings must be closed and contain at least four positions", part, index);
    if (ring.size() > 1 && ring.front() == ring.back()) ring.pop_back();

    // Strip RFC 7946 antimeridian-pole closure bridges:
    // (lat, ±180) -> (pole, ±180) -> (pole, ∓180) -> (lat, ∓180).
    // Leave both antimeridian endpoints in place so incident edges stay uncut;
    // the zero-length bridge (lat, ±180) -> (lat, ∓180) collapses physically below.
    while (ring.size() >= 4) {
        bool stripped = false;
        const size_t n = ring.size();
        for (size_t i = 0; i < n; ++i) {
            const Point& p0 = ring[i];
            const Point& p1 = ring[(i + 1) % n];
            const Point& p2 = ring[(i + 2) % n];
            const Point& p3 = ring[(i + 3) % n];
            if (std::abs(p0.lon_ndeg) == kDatelineLon &&
                std::abs(p0.lat_ndeg) < kPoleLat &&
                std::abs(p1.lat_ndeg) == kPoleLat &&
                p1.lon_ndeg == p0.lon_ndeg &&
                p2.lat_ndeg == p1.lat_ndeg &&
                p2.lon_ndeg == -p0.lon_ndeg &&
                p3.lat_ndeg == p0.lat_ndeg &&
                p3.lon_ndeg == -p0.lon_ndeg) {
                state.expected_poles.push_back({part, index, p1.lat_ndeg});
                Ring next_ring;
                next_ring.reserve(n - 2);
                const size_t skip1 = (i + 1) % n;
                const size_t skip2 = (i + 2) % n;
                for (size_t k = 0; k < n; ++k) {
                    const size_t idx = (i + 3 + k) % n;
                    if (idx == skip1 || idx == skip2) continue;
                    next_ring.push_back(ring[idx]);
                }
                ring = std::move(next_ring);
                stripped = true;
                break;
            }
        }
        if (!stripped) break;
    }

    if (ring.size() >= kMinRingVertices) {
        Ring refined;
        auto physical = [](Point point) {
            if (std::abs(point.lat_ndeg) == kPoleLat) point.lon_ndeg = 0;
            if (point.lon_ndeg == kDatelineLon) point.lon_ndeg = -kDatelineLon;
            return point;
        };
        auto append = [&](Point point) {
            if (refined.empty() || physical(refined.back()) != physical(point)) refined.push_back(point);
            if (refined.size() + state.vertices > kMaxGeometryVertices)
                geometry_error("import_resolution", "GeoJSON approximation exceeds 256 vertices; increase tolerance_m", part, index);
        };
        for (size_t edge = 0; edge < ring.size(); ++edge) {
            const Point a = ring[edge], b = ring[(edge + 1) % ring.size()];
            if (physical(a) == physical(b)) continue;
            if (std::abs(a.lon_ndeg - b.lon_ndeg) > kDatelineLon &&
                std::abs(a.lat_ndeg) != kPoleLat && std::abs(b.lat_ndeg) != kPoleLat)
                geometry_error("uncut_antimeridian", "Cut GeoJSON edges at the antimeridian before importing", part, index, edge);
            // Snap pole endpoint longitude on meridian edges so linear
            // longitude interpolation tracks the exact meridian.
            Point edge_start = a, edge_finish = b;
            if (std::abs(edge_start.lat_ndeg) == kPoleLat && std::abs(edge_finish.lat_ndeg) < kPoleLat) {
                edge_start.lon_ndeg = edge_finish.lon_ndeg;
            } else if (std::abs(edge_finish.lat_ndeg) == kPoleLat && std::abs(edge_start.lat_ndeg) < kPoleLat) {
                edge_finish.lon_ndeg = edge_start.lon_ndeg;
            }
            auto split = [&](auto&& self, Point start, Point finish, unsigned depth) -> void {
                const auto line = GeographicLib::Geodesic::WGS84().InverseLine(start.lat_ndeg / scale, start.lon_ndeg / scale,
                    finish.lat_ndeg / scale, finish.lon_ndeg / scale);
                double deviation = 0;
                for (double fraction : {0.25, 0.5, 0.75}) {
                    const double lat = (start.lat_ndeg + (finish.lat_ndeg - start.lat_ndeg) * fraction) / scale;
                    const double lon = (start.lon_ndeg + (finish.lon_ndeg - start.lon_ndeg) * fraction) / scale;
                    double along, projected_lat, projected_lon, distance;
                    GeographicLib::Geodesic::WGS84().Inverse(start.lat_ndeg / scale, start.lon_ndeg / scale, lat, lon, along);
                    line.Position(std::min(along, line.Distance()), projected_lat, projected_lon);
                    GeographicLib::Geodesic::WGS84().Inverse(lat, lon, projected_lat, projected_lon, distance);
                    deviation = std::max(deviation, distance);
                }
                if (deviation <= tolerance) append(start);
                else {
                    if (depth >= 32) geometry_error("import_convergence", "GeoJSON approximation did not converge", part, index, edge);
                    const Point middle{(start.lat_ndeg + finish.lat_ndeg) / 2, (start.lon_ndeg + finish.lon_ndeg) / 2};
                    self(self, start, middle, depth + 1); self(self, middle, finish, depth + 1);
                }
            };
            split(split, edge_start, edge_finish, 0);
        }
        if (refined.size() > 1 && physical(refined.front()) == physical(refined.back())) refined.pop_back();
        ring = std::move(refined);
    }
    detail::count_vertices(ring, part, index, state.vertices);
    return ring;
}

double unwrap(double longitude, double reference) {
    while (longitude - reference > 180) longitude -= 360;
    while (longitude - reference < -180) longitude += 360;
    return longitude;
}
struct Position { double lon, lat; };
std::vector<Position> densify(const Ring& ring, double tolerance, size_t& budget) {
    std::vector<Position> result;
    if (ring.empty()) return result;
    // Start at a non-pole vertex so meridian transitions entering/leaving any
    // pole vertex carry the true incoming longitude rather than canonical lon 0.
    size_t start_idx = 0;
    while (start_idx < ring.size() && std::abs(ring[start_idx].lat_ndeg) == kPoleLat) {
        ++start_idx;
    }
    if (start_idx == ring.size()) return result;
    const auto metrics = measure_polygon(ring);
    const bool ccw = !metrics || metrics->signed_area_sqm >= 0.0;
    result.push_back({ring[start_idx].lon_ndeg / scale, ring[start_idx].lat_ndeg / scale});
    for (size_t step = 0; step < ring.size(); ++step) {
        const auto& a = ring[(start_idx + step) % ring.size()];
        const auto& b = ring[(start_idx + step + 1) % ring.size()];
        const bool a_pole = std::abs(a.lat_ndeg) == kPoleLat;
        const bool b_pole = std::abs(b.lat_ndeg) == kPoleLat;
        if (a_pole && b_pole) continue;
        if (!a_pole && b_pole) {
            // Exact meridian transition into a pole vertex.
            if (++budget > 65536) geometry_error("export_limit", "GeoJSON exceeds 65536 display positions; increase tolerance_m");
            result.push_back({result.back().lon, b.lat_ndeg / scale});
            continue;
        }
        if (a_pole && !b_pole) {
            // Exact transition along the pole latitude to the outgoing meridian,
            // moving in the direction that keeps the ring interior on the proper side.
            const Position first = result.back();
            const bool move_right = (first.lat > 0.0) ? !ccw : ccw;
            double b_lon = b.lon_ndeg / scale;
            if (std::abs(std::remainder(b_lon - first.lon, 360.0)) < 1e-12) {
                b_lon = first.lon;
            } else if (move_right) {
                while (b_lon <= first.lon) b_lon += 360.0;
                while (b_lon - 360.0 > first.lon) b_lon -= 360.0;
            } else {
                while (b_lon >= first.lon) b_lon -= 360.0;
                while (b_lon + 360.0 < first.lon) b_lon += 360.0;
            }
            if (b_lon != first.lon) {
                if (++budget > 65536) geometry_error("export_limit", "GeoJSON exceeds 65536 display positions; increase tolerance_m");
                result.push_back({b_lon, first.lat});
            }
            if (++budget > 65536) geometry_error("export_limit", "GeoJSON exceeds 65536 display positions; increase tolerance_m");
            result.push_back({b_lon, b.lat_ndeg / scale});
            continue;
        }
        const auto line = GeographicLib::Geodesic::WGS84().InverseLine(a.lat_ndeg / scale, a.lon_ndeg / scale,
            b.lat_ndeg / scale, b.lon_ndeg / scale);
        const Position first = result.back();
        const Position last{unwrap(b.lon_ndeg / scale, first.lon), b.lat_ndeg / scale};
        auto split = [&](auto&& self, double sa, Position pa, double sb, Position pb, unsigned depth) -> void {
            if (++budget > 65536) geometry_error("export_limit", "GeoJSON exceeds 65536 display positions; increase tolerance_m");
            double deviation = 0;
            Position middle{};
            for (double fraction : {0.25, 0.5, 0.75}) {
                double lat, lon, distance;
                line.Position(sa + (sb - sa) * fraction, lat, lon);
                const double linear_lon = pa.lon + (pb.lon - pa.lon) * fraction;
                lon = unwrap(lon, linear_lon);
                GeographicLib::Geodesic::WGS84().Inverse(lat, lon,
                    pa.lat + (pb.lat - pa.lat) * fraction, linear_lon, distance);
                deviation = std::max(deviation, distance);
                if (fraction == 0.5) middle = {lon, lat};
            }
            if (std::abs(middle.lat) > 89.9999999999 && std::abs(pb.lon - pa.lon) > 90) {
                result.push_back({pa.lon, middle.lat}); result.push_back({pb.lon, middle.lat}); result.push_back(pb);
            } else if (deviation <= tolerance && sb - sa < 1'000'000) {
                result.push_back(pb);
            } else if (depth >= 48) {
                geometry_error("export_convergence", "GeoJSON subdivision did not reach the requested tolerance");
            } else {
                self(self, sa, pa, (sa + sb) / 2, middle, depth + 1);
                self(self, (sa + sb) / 2, middle, sb, pb, depth + 1);
            }
        };
        split(split, 0, first, line.Distance(), last, 0);
    }
    if (std::abs(result.back().lon - result.front().lon) > 180) {
        const auto north = locate_point(ring, {kPoleLat, 0});
        const auto south = locate_point(ring, {-kPoleLat, 0});
        const double pole = (north == PointLocation::inside ||
            (north == PointLocation::boundary && south != PointLocation::inside)) ? 90.0 : -90.0;
        result.push_back({result.back().lon, pole});
        result.push_back({result.front().lon, pole});
    }
    if (result.back().lon != result.front().lon || result.back().lat != result.front().lat)
        result.push_back(result.front());
    return result;
}
FlatPolygon flat_ring(const std::vector<Position>& positions, double shift = 0) {
    FlatPolygon polygon;
    for (const auto& p : positions) polygon.outer().push_back(XY(p.lon + shift, p.lat));
    bg::correct(polygon);
    return polygon;
}

void read_geojson(const Json& value, size_t depth, double tolerance, GeoJsonImportState& state, Geometry& out) {
    if (depth > 8) geometry_error("collection_depth", "GeoJSON collection nesting exceeds eight levels");
    if (!value.is_object() || !value.contains("type") || !value["type"].is_string() || value.contains("crs"))
        geometry_error("geojson_format", "Expected RFC7946 GeoJSON in WGS84 longitude/latitude");
    const auto type = value["type"].get<std::string>();
    if (type == "Feature") {
        if (!value.contains("geometry")) geometry_error("geojson_format", "Feature has no geometry");
        read_geojson(value["geometry"], depth + 1, tolerance, state, out);
        return;
    }
    if (type == "FeatureCollection" || type == "GeometryCollection") {
        const char* key = type == "FeatureCollection" ? "features" : "geometries";
        if (!value.contains(key) || !value[key].is_array() || value[key].size() > kMaxGeometryParts)
            geometry_error("geojson_format", "Invalid GeoJSON collection");
        for (const auto& child : value[key]) {
            read_geojson(child, depth + 1, tolerance, state, out);
        }
        return;
    }
    if ((type != "Polygon" && type != "MultiPolygon") || !value.contains("coordinates") || !value["coordinates"].is_array())
        geometry_error("geojson_type", "Only Polygon and MultiPolygon are supported for parcels");
    const bool is_multi = (type == "MultiPolygon");
    const size_t part_add = is_multi ? value["coordinates"].size() : 1;
    if (part_add == 0 || state.parts + part_add > kMaxGeometryParts)
        geometry_error("part_count", "GeoJSON needs 1..16 polygon parts");
    auto read_polygon = [&](const Json& raw) {
        const size_t part_index = state.parts++;
        if (!raw.is_array() || raw.empty())
            geometry_error("ring_count", "GeoJSON polygon needs exterior and optional holes", part_index);
        if (raw.size() > kMaxGeometryRings - state.rings)
            geometry_error("ring_count", "GeoJSON exceeds 64 rings", part_index);
        Polygon polygon;
        for (size_t r = 0; r < raw.size(); ++r) {
            ++state.rings;
            auto ring = read_geojson_ring(raw[r], part_index, r, state, tolerance);
            if (r == 0) polygon.exterior = std::move(ring);
            else polygon.holes.push_back(std::move(ring));
        }
        out.polygons.push_back(std::move(polygon));
    };
    if (is_multi) {
        for (const auto& raw : value["coordinates"]) read_polygon(raw);
    } else {
        read_polygon(value["coordinates"]);
    }
}
} // namespace

Geometry geometry_from_geojson(const Json& value, double tolerance) {
    const detail::NearestRounding rounding;
    if (!std::isfinite(tolerance) || tolerance < 0.001 || tolerance > 1000)
        geometry_error("import_tolerance", "tolerance_m must be between 0.001 and 1000 metres");
    Geometry result;
    result.polygons.clear();
    GeoJsonImportState state;
    read_geojson(value, 0, tolerance, state, result);
    auto validated = detail::validated_geometry(result);
    for (const auto& expected : state.expected_poles) {
        const Ring& ring = expected.ring == 0
            ? result.polygons[expected.part].exterior
            : result.polygons[expected.part].holes[expected.ring - 1];
        if (locate_point(ring, {expected.pole_lat_ndeg, 0}) != PointLocation::inside) {
            geometry_error("pole_closure",
                "GeoJSON antimeridian-pole closure does not match the ring's smaller interior",
                expected.part, expected.ring);
        }
    }
    return validated;
}
Json geometry_to_geojson(const Geometry& value, double tolerance) {
    const detail::NearestRounding rounding;
    if (!std::isfinite(tolerance) || tolerance < 0.001 || tolerance > 1000)
        geometry_error("export_tolerance", "tolerance_m must be between 0.001 and 1000 metres");
    const auto geometry = detail::validated_geometry(value);
    Json output = Json::array();
    size_t budget = 0;
    for (const auto& part : geometry.polygons) {
        const auto exterior = densify(part.exterior, tolerance, budget);
        FlatMulti remaining; remaining.push_back(flat_ring(exterior));
        bg::model::box<XY> extent; bg::envelope(remaining, extent);
        const double ext_min = static_cast<double>(bg::get<bg::min_corner, 0>(extent));
        const double ext_max = static_cast<double>(bg::get<bg::max_corner, 0>(extent));
        for (const auto& hole : part.holes) {
            const auto positions = densify(hole, tolerance, budget);
            auto hole_polygon = flat_ring(positions);
            bg::model::box<XY> hole_extent; bg::envelope(hole_polygon, hole_extent);
            const double hole_min = static_cast<double>(bg::get<bg::min_corner, 0>(hole_extent));
            const double hole_max = static_cast<double>(bg::get<bg::max_corner, 0>(hole_extent));
            const int first_shift = static_cast<int>(std::floor((ext_min - hole_max) / 360.0));
            const int last_shift = static_cast<int>(std::ceil((ext_max - hole_min) / 360.0));
            for (int shift_idx = first_shift; shift_idx <= last_shift; ++shift_idx) {
                FlatMulti next;
                bg::difference(remaining, flat_ring(positions, 360.0 * static_cast<double>(shift_idx)), next);
                remaining = std::move(next);
            }
        }
        const int first = static_cast<int>(std::floor((bg::get<bg::min_corner, 0>(extent) + 180) / 360));
        const int last = static_cast<int>(std::floor((bg::get<bg::max_corner, 0>(extent) + 180) / 360));
        for (int slab = first; slab <= last; ++slab) {
            FlatMulti clipped;
            bg::intersection(remaining, bg::model::box<XY>(XY(-180 + 360 * slab, -90), XY(180 + 360 * slab, 90)), clipped);
            for (auto& polygon : clipped) {
                bg::correct(polygon);
                if (std::abs(bg::area(polygon)) < 1e-20) continue;
                Json rings = Json::array();
                auto append = [&](const auto& ring) {
                    Json points = Json::array();
                    for (const auto& p : ring) {
                        const double lon = std::clamp(static_cast<double>(bg::get<0>(p)) - 360 * slab, -180.0, 180.0);
                        const double lat = std::clamp(static_cast<double>(bg::get<1>(p)), -90.0, 90.0);
                        points.push_back({std::round(lon * scale) / scale, std::round(lat * scale) / scale});
                    }
                    rings.push_back(std::move(points));
                };
                append(polygon.outer()); for (const auto& hole : polygon.inners()) append(hole);
                output.push_back(std::move(rings));
            }
        }
    }
    if (output.empty()) geometry_error("empty_export", "GeoJSON clipping produced no area");
    return output.size() == 1 ? Json{{"type", "Polygon"}, {"coordinates", output.front()}} :
        Json{{"type", "MultiPolygon"}, {"coordinates", output}};
}
} // namespace geocoin::nft::coordinates
