#include "geocoin/nft/geodesy.hpp"
#include "geocoin/geography/wgs84.hpp"
#include "geodesy_internal.hpp"
#include <GeographicLib/Geocentric.hpp>
#include <GeographicLib/Geodesic.hpp>
#include <GeographicLib/GeodesicLine.hpp>
#include <GeographicLib/Intersect.hpp>
#include <GeographicLib/PolygonArea.hpp>
#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <limits>
#include <set>

static_assert(GEOGRAPHICLIB_VERSION_MAJOR == 2 &&
              GEOGRAPHICLIB_VERSION_MINOR == 3 && GEOGRAPHICLIB_VERSION_PATCH == 0);
static_assert(GEOGRAPHICLIB_PRECISION == 2 && std::numeric_limits<double>::is_iec559);

namespace geocoin::nft::coordinates {
namespace {
using detail::NearestRounding;
using Line = GeographicLib::GeodesicLine;
using GeographicLib::Geocentric;
using GeographicLib::Geodesic;
using GeographicLib::Intersect;
using GeographicLib::Math;

// Numerical tolerance for the pinned solver, in metres; substantially below
// the ~0.11 mm coordinate step at the equator. This is not a survey tolerance.
constexpr double kSolverToleranceM = 0.00001;
constexpr double kScale = geography::kNanodegreesPerDegree;
// Below 3,000,000 m ECEF bounding-sphere radius (diameter < 6,000 km vs WGS84
// polar diameter ~12,713 km), the ring and its smaller interior lie strictly
// within one hemisphere: points outside the sphere are guaranteed outside in
// O(1), and points inside cannot suffer antipodal winding cancellation.
// Larger rings bypass azimuthal winding and use hardened crossing parity.
constexpr double kSmallRingSphereRadiusM = 3'000'000.0;

struct BoundingSphere {
    double x = 0.0;
    double y = 0.0;
    double z = 0.0;
    double r = 0.0;
    bool valid = false;
};

BoundingSphere sphere_for_line(const Line& line) {
    const double len = line.Distance();
    if (!std::isfinite(len) || len < 0.0) return {};
    double mid_lat = 0.0, mid_lon = 0.0;
    line.Position(len * 0.5, mid_lat, mid_lon);
    if (!std::isfinite(mid_lat) || !std::isfinite(mid_lon)) return {};
    double x = 0.0, y = 0.0, z = 0.0;
    Geocentric::WGS84().Forward(mid_lat, mid_lon, 0.0, x, y, z);
    if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) return {};
    // Euclidean chord <= geodesic arc, so every point on the geodesic segment
    // lies within len/2 of the midpoint. Add 1.0 m conservative margin.
    return {x, y, z, len * 0.5 + 1.0, true};
}

std::vector<BoundingSphere> spheres_for_lines(const std::vector<Line>& lines) {
    std::vector<BoundingSphere> out;
    out.reserve(lines.size());
    for (const auto& line : lines) out.push_back(sphere_for_line(line));
    return out;
}

BoundingSphere sphere_for_ring(const std::vector<BoundingSphere>& line_spheres) {
    if (line_spheres.empty()) return {};
    double cx = 0.0, cy = 0.0, cz = 0.0;
    for (const auto& s : line_spheres) {
        if (!s.valid) return {};
        cx += s.x;
        cy += s.y;
        cz += s.z;
    }
    const double inv = 1.0 / static_cast<double>(line_spheres.size());
    cx *= inv;
    cy *= inv;
    cz *= inv;
    double max_r = 0.0;
    for (const auto& s : line_spheres) {
        const double dx = s.x - cx, dy = s.y - cy, dz = s.z - cz;
        const double d = std::sqrt(dx * dx + dy * dy + dz * dz) + s.r;
        if (!std::isfinite(d)) return {};
        max_r = std::max(max_r, d);
    }
    return {cx, cy, cz, max_r + 1.0, true};
}

bool spheres_disjoint(const BoundingSphere& a, const BoundingSphere& b) {
    if (!a.valid || !b.valid) return false;
    const double dx = a.x - b.x;
    const double dy = a.y - b.y;
    const double dz = a.z - b.z;
    const double sum = a.r + b.r + kSolverToleranceM;
    return dx * dx + dy * dy + dz * dz > sum * sum;
}

bool ecef_point(double lat, double lon, double& x, double& y, double& z) {
    Geocentric::WGS84().Forward(lat, lon, 0.0, x, y, z);
    return std::isfinite(x) && std::isfinite(y) && std::isfinite(z);
}

bool point_outside_sphere(double qx, double qy, double qz, const BoundingSphere& s) {
    if (!s.valid) return false;
    const double dx = qx - s.x;
    const double dy = qy - s.y;
    const double dz = qz - s.z;
    const double bound = s.r + kSolverToleranceM;
    return dx * dx + dy * dy + dz * dz > bound * bound;
}

double normalize_azimuth_180(double az) {
    az = Math::AngNormalize(az);
    if (az >= 180.0) az -= 360.0;
    if (az == 0.0) az = 0.0;
    return az;
}

bool azimuth_clear_of_sorted(
    double az,
    const std::vector<double>& sorted_az,
    double min_sep_deg
) {
    if (sorted_az.empty()) return true;
    const auto it = std::lower_bound(sorted_az.begin(), sorted_az.end(), az);
    const double next_az = (it == sorted_az.end()) ? sorted_az.front() : *it;
    const double prev_az = (it == sorted_az.begin()) ? sorted_az.back() : *std::prev(it);
    return std::abs(Math::AngDiff(az, next_az)) >= min_sep_deg &&
           std::abs(Math::AngDiff(az, prev_az)) >= min_sep_deg;
}

bool valid(const Point& p) {
    return geography::Wgs84Point{p.lat_ndeg, p.lon_ndeg}.is_valid();
}

std::pair<int64_t, int64_t> position_key(const Point& p) {
    return {p.lat_ndeg, std::abs(p.lat_ndeg) == geography::kMaxLatitude ? 0 :
        (p.lon_ndeg == geography::kMaxLongitude ? geography::kMinLongitude : p.lon_ndeg)};
}

Line edge(const Point& a, const Point& b) {
    return Geodesic::WGS84().InverseLine(a.lat_ndeg / kScale, a.lon_ndeg / kScale,
        b.lat_ndeg / kScale, b.lon_ndeg / kScale, Intersect::LineCaps);
}

// Intersect maintains mutable instrumentation counters. Never share an
// instance across RPC/mining/validation threads, even through a const reference.
Intersect& intersection_solver() {
    thread_local Intersect solver(Geodesic::WGS84());
    return solver;
}

struct Hit {
    double x;
    double y;
    int coincidence;
    bool intersects;
    bool valid;
};

Hit intersect(const Line& a, const Line& b) {
    int mode = 0, coincidence = 0;
    const auto p = intersection_solver().Segment(a, b, mode, &coincidence);
    const bool on_segments = std::isfinite(p.first) && std::isfinite(p.second) &&
        p.first >= -kSolverToleranceM && p.first <= a.Distance() + kSolverToleranceM &&
        p.second >= -kSolverToleranceM && p.second <= b.Distance() + kSolverToleranceM;
    return {p.first, p.second, coincidence, on_segments,
        std::isfinite(p.first) && std::isfinite(p.second)};
}

double coincident_overlap(const Line& a, const Line& b, const Hit& hit) {
    const double b_start = hit.x - hit.coincidence * hit.y;
    const double b_end = b_start + hit.coincidence * b.Distance();
    return std::min(a.Distance(), std::max(b_start, b_end)) -
        std::max(0.0, std::min(b_start, b_end));
}

void add_coincident_cuts(
    const Line& target,
    const Line& other,
    double target_x,
    double other_y,
    int coincidence,
    std::vector<double>& cuts
) {
    const double other_start = target_x - coincidence * other_y;
    const double other_end = other_start + coincidence * other.Distance();
    const double lo = std::clamp(std::min(other_start, other_end), 0.0, target.Distance());
    const double hi = std::clamp(std::max(other_start, other_end), 0.0, target.Distance());
    cuts.push_back(lo);
    cuts.push_back(hi);
}

std::vector<Line> edges(std::span<const Point> polygon) {
    std::vector<Line> result;
    result.reserve(polygon.size());
    for (size_t i = 0; i < polygon.size(); ++i)
        result.push_back(edge(polygon[i], polygon[(i + 1) % polygon.size()]));
    return result;
}

struct RingLocateContext {
    std::vector<Line> lines;
    std::vector<BoundingSphere> line_spheres;
    BoundingSphere ring_sphere;
    bool has_exterior_ref = false;
    double ref_lat = 0.0;
    double ref_lon = 0.0;
    std::vector<double> ref_vertex_azimuths;
};

bool point_on_ring_boundary(
    std::span<const Point> polygon,
    const std::vector<Line>& lines,
    const std::vector<BoundingSphere>& line_spheres,
    const BoundingSphere& ring_sphere,
    double lat,
    double lon
) {
    double qx = 0.0, qy = 0.0, qz = 0.0;
    const bool has_ecef = ecef_point(lat, lon, qx, qy, qz);
    if (has_ecef && point_outside_sphere(qx, qy, qz, ring_sphere)) {
        return false;
    }
    for (size_t i = 0; i < polygon.size(); ++i) {
        if (has_ecef && point_outside_sphere(qx, qy, qz, line_spheres[i])) {
            continue;
        }
        const auto& p = polygon[i];
        double distance = 0.0;
        Geodesic::WGS84().Inverse(lat, lon, p.lat_ndeg / kScale, p.lon_ndeg / kScale, distance);
        if (distance <= kSolverToleranceM) return true;
        double along = 0.0;
        Geodesic::WGS84().Inverse(p.lat_ndeg / kScale, p.lon_ndeg / kScale, lat, lon, along);
        if (along <= lines[i].Distance() + kSolverToleranceM) {
            double edge_lat = 0.0, edge_lon = 0.0, separation = 0.0;
            lines[i].Position(std::min(along, lines[i].Distance()), edge_lat, edge_lon);
            Geodesic::WGS84().Inverse(lat, lon, edge_lat, edge_lon, separation);
            if (separation <= kSolverToleranceM) return true;
        }
    }
    return false;
}

bool count_transverse_crossings(
    double lat1,
    double lon1,
    double lat2,
    double lon2,
    const std::vector<Line>& lines,
    const std::vector<BoundingSphere>& line_spheres,
    const BoundingSphere& ring_sphere,
    size_t& out_crossings
) {
    out_crossings = 0;
    const Line seg = Geodesic::WGS84().InverseLine(lat1, lon1, lat2, lon2, Intersect::LineCaps);
    const double seg_len = seg.Distance();
    if (!std::isfinite(seg_len) || seg.Arc() >= 179.9) {
        return false;
    }
    if (seg_len <= kSolverToleranceM) {
        return true;
    }
    const BoundingSphere seg_sphere = sphere_for_line(seg);
    if (spheres_disjoint(seg_sphere, ring_sphere)) {
        return true;
    }
    constexpr double kVertexMarginM = 10.0 * kSolverToleranceM;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (spheres_disjoint(seg_sphere, line_spheres[i])) {
            continue;
        }
        const auto& line = lines[i];
        const auto hit = intersect(seg, line);
        if (!hit.valid) return false;
        if (!hit.intersects) continue;
        if (hit.coincidence != 0) return false;
        if (hit.x <= kVertexMarginM || hit.x >= seg_len - kVertexMarginM ||
            hit.y <= kVertexMarginM || hit.y >= line.Distance() - kVertexMarginM) {
            return false;
        }
        ++out_crossings;
    }
    return true;
}

bool find_strictly_exterior_point(
    std::span<const Point> polygon,
    const std::vector<Line>& lines,
    const std::vector<BoundingSphere>& line_spheres,
    const BoundingSphere& ring_sphere,
    double signed_area,
    double& out_lat,
    double& out_lon
) {
    // In GeographicLib::PolygonArea, signed_area > 0 is CCW (interior on the left,
    // exterior on the right at azi + 90); signed_area < 0 is CW (exterior at azi - 90).
    const double outward_turn = signed_area > 0.0 ? 90.0 : -90.0;
    for (size_t i = 0; i < lines.size(); ++i) {
        const double len = lines[i].Distance();
        if (!std::isfinite(len) || len <= 10.0 * kSolverToleranceM) continue;
        double m_lat = 0.0, m_lon = 0.0, m_azi = 0.0;
        lines[i].Position(len * 0.5, m_lat, m_lon, m_azi);
        const double out_azi = Math::AngNormalize(m_azi + outward_turn);
        double step = std::min(10.0, len * 0.25);
        for (int attempt = 0; attempt < 8 && step >= 20.0 * kSolverToleranceM; ++attempt, step *= 0.1) {
            double r_lat = 0.0, r_lon = 0.0;
            Geodesic::WGS84().Direct(m_lat, m_lon, out_azi, step, r_lat, r_lon);
            if (!std::isfinite(r_lat) || !std::isfinite(r_lon)) continue;
            if (point_on_ring_boundary(polygon, lines, line_spheres, ring_sphere, r_lat, r_lon)) continue;
            const Line probe = Geodesic::WGS84().InverseLine(
                m_lat, m_lon, r_lat, r_lon, Intersect::LineCaps);
            if (!std::isfinite(probe.Distance()) || probe.Distance() <= kSolverToleranceM) continue;
            const BoundingSphere probe_sphere = sphere_for_line(probe);
            bool clear = true;
            for (size_t j = 0; j < lines.size(); ++j) {
                if (j == i) continue;
                if (spheres_disjoint(probe_sphere, line_spheres[j])) continue;
                const auto hit = intersect(probe, lines[j]);
                if (!hit.valid || hit.intersects) {
                    clear = false;
                    break;
                }
            }
            if (clear) {
                out_lat = r_lat;
                out_lon = r_lon;
                return true;
            }
        }
    }
    return false;
}

RingLocateContext build_ring_locate_context(
    std::span<const Point> polygon,
    double signed_area
) {
    RingLocateContext ctx;
    if (polygon.size() < kMinRingVertices) return ctx;
    ctx.lines = edges(polygon);
    ctx.line_spheres = spheres_for_lines(ctx.lines);
    ctx.ring_sphere = sphere_for_ring(ctx.line_spheres);
    const bool is_small = ctx.ring_sphere.valid && ctx.ring_sphere.r < kSmallRingSphereRadiusM;
    if (!is_small && signed_area != 0.0) {
        ctx.has_exterior_ref = find_strictly_exterior_point(
            polygon, ctx.lines, ctx.line_spheres, ctx.ring_sphere,
            signed_area, ctx.ref_lat, ctx.ref_lon);
        if (ctx.has_exterior_ref) {
            ctx.ref_vertex_azimuths.reserve(polygon.size());
            for (const auto& p : polygon) {
                double dist = 0.0, az1 = 0.0, az2 = 0.0;
                Geodesic::WGS84().Inverse(ctx.ref_lat, ctx.ref_lon,
                    p.lat_ndeg / kScale, p.lon_ndeg / kScale, dist, az1, az2);
                if (std::isfinite(az1)) {
                    ctx.ref_vertex_azimuths.push_back(normalize_azimuth_180(az1));
                }
            }
            std::sort(ctx.ref_vertex_azimuths.begin(), ctx.ref_vertex_azimuths.end());
        }
    }
    return ctx;
}

// Hardened Jordan-curve crossing-parity locator for large rings where
// azimuthal winding cannot be trusted.
PointLocation locate_by_crossing_parity(
    std::span<const Point> polygon,
    const RingLocateContext& ctx,
    double lat,
    double lon
) {
    if (!ctx.has_exterior_ref) {
        return PointLocation::outside;
    }

    // 1. Direct segment R -> X when clear of vertices/collinearity.
    size_t crossings = 0;
    if (count_transverse_crossings(ctx.ref_lat, ctx.ref_lon, lat, lon,
                                   ctx.lines, ctx.line_spheres, ctx.ring_sphere, crossings)) {
        return (crossings % 2 == 1) ? PointLocation::inside : PointLocation::outside;
    }

    // 2. Angular-gap-guided rays from X, filtered against ref_vertex_azimuths via binary search.
    std::vector<double> x_vertex_azimuths;
    x_vertex_azimuths.reserve(polygon.size());
    for (const auto& p : polygon) {
        double dist = 0.0, az1 = 0.0, az2 = 0.0;
        Geodesic::WGS84().Inverse(lat, lon, p.lat_ndeg / kScale, p.lon_ndeg / kScale,
            dist, az1, az2);
        if (std::isfinite(az1)) {
            x_vertex_azimuths.push_back(normalize_azimuth_180(az1));
        }
    }
    if (!x_vertex_azimuths.empty()) {
        std::sort(x_vertex_azimuths.begin(), x_vertex_azimuths.end());
        struct AngularGap {
            double width;
            double mid_az;
        };
        std::vector<AngularGap> gaps;
        gaps.reserve(x_vertex_azimuths.size());
        for (size_t i = 0; i < x_vertex_azimuths.size(); ++i) {
            const double a = x_vertex_azimuths[i];
            const double b = (i + 1 < x_vertex_azimuths.size())
                ? x_vertex_azimuths[i + 1]
                : (x_vertex_azimuths.front() + 360.0);
            const double width = b - a;
            if (width > 1e-9) {
                gaps.push_back({width, Math::AngNormalize(a + 0.5 * width)});
            }
        }
        std::sort(gaps.begin(), gaps.end(), [](const AngularGap& lhs, const AngularGap& rhs) {
            return lhs.width > rhs.width;
        });
        const double ref_az_margin = std::min(0.05, 90.0 / static_cast<double>(polygon.size() + 1));
        constexpr std::array<double, 4> kGapDistancesM{1'000'000.0, 3'500'000.0, 7'000'000.0, 200'000.0};
        for (const auto& gap : gaps) {
            for (const double dist_m : kGapDistancesM) {
                double w_lat = 0.0, w_lon = 0.0;
                Geodesic::WGS84().Direct(lat, lon, gap.mid_az, dist_m, w_lat, w_lon);
                if (!std::isfinite(w_lat) || !std::isfinite(w_lon)) continue;
                double d_rw = 0.0, az_rw = 0.0, az_wr = 0.0;
                const double arc_rw = Geodesic::WGS84().Inverse(
                    ctx.ref_lat, ctx.ref_lon, w_lat, w_lon, d_rw, az_rw, az_wr);
                if (!std::isfinite(d_rw) || !std::isfinite(arc_rw) ||
                    d_rw <= 10.0 * kSolverToleranceM || arc_rw >= 179.9) {
                    continue;
                }
                if (!azimuth_clear_of_sorted(normalize_azimuth_180(az_rw),
                                             ctx.ref_vertex_azimuths, ref_az_margin)) {
                    continue;
                }
                if (point_on_ring_boundary(polygon, ctx.lines, ctx.line_spheres, ctx.ring_sphere,
                                           w_lat, w_lon)) {
                    continue;
                }
                size_t c1 = 0, c2 = 0;
                if (count_transverse_crossings(ctx.ref_lat, ctx.ref_lon, w_lat, w_lon,
                                               ctx.lines, ctx.line_spheres, ctx.ring_sphere, c1) &&
                    count_transverse_crossings(w_lat, w_lon, lat, lon,
                                               ctx.lines, ctx.line_spheres, ctx.ring_sphere, c2)) {
                    return ((c1 + c2) % 2 == 1) ? PointLocation::inside : PointLocation::outside;
                }
            }
        }
    }

    // 3. Query-seeded dynamic Fibonacci fallback of max(320, 2 * N + 64) waypoints.
    const size_t waypoints = std::max<size_t>(320, 2 * polygon.size() + 64);
    auto canonical_bits = [](double v) -> uint64_t {
        if (v == 0.0) v = 0.0;
        return std::bit_cast<uint64_t>(v);
    };
    uint64_t seed = canonical_bits(lat) ^ (canonical_bits(lon) * 0x9e3779b97f4a7c15ULL);
    seed ^= seed >> 30;
    seed *= 0xbf58476d1ce4e5b9ULL;
    seed ^= seed >> 27;
    seed *= 0x94d049bb133111ebULL;
    seed ^= seed >> 31;
    const double lon_offset = static_cast<double>(seed & 0xffffffffULL) * (360.0 / 4294967296.0);
    const double phase = (static_cast<double>((seed >> 32) & 0xffffffffULL) + 0.5) / 4294967296.0;
    constexpr double kGoldenAngleDeg = 137.50776405003785;
    constexpr double kRadToDeg = 180.0 / 3.14159265358979323846;
    for (size_t k = 0; k < waypoints; ++k) {
        const double z = 1.0 - (2.0 * (static_cast<double>(k) + phase)) / static_cast<double>(waypoints);
        const double w_lat = std::asin(std::clamp(z, -1.0, 1.0)) * kRadToDeg;
        const double w_lon = Math::AngNormalize(lon_offset + static_cast<double>(k) * kGoldenAngleDeg);
        if (point_on_ring_boundary(polygon, ctx.lines, ctx.line_spheres, ctx.ring_sphere, w_lat, w_lon)) {
            continue;
        }
        size_t c1 = 0, c2 = 0;
        if (count_transverse_crossings(ctx.ref_lat, ctx.ref_lon, w_lat, w_lon,
                                       ctx.lines, ctx.line_spheres, ctx.ring_sphere, c1) &&
            count_transverse_crossings(w_lat, w_lon, lat, lon,
                                       ctx.lines, ctx.line_spheres, ctx.ring_sphere, c2)) {
            return ((c1 + c2) % 2 == 1) ? PointLocation::inside : PointLocation::outside;
        }
    }
    return PointLocation::outside;
}

// Work in degrees without rounding derived edge positions back onto the
// nanodegree grid: that would move a point off its own geodesic boundary.
PointLocation locate(
    std::span<const Point> polygon,
    double lat,
    double lon,
    double signed_area,
    const RingLocateContext& ctx
) {
    if (polygon.size() < kMinRingVertices || signed_area == 0.0 ||
        ctx.lines.size() != polygon.size() || ctx.line_spheres.size() != polygon.size()) {
        return PointLocation::outside;
    }
    double qx = 0.0, qy = 0.0, qz = 0.0;
    const bool has_ecef = ecef_point(lat, lon, qx, qy, qz);
    const bool is_small = ctx.ring_sphere.valid && ctx.ring_sphere.r < kSmallRingSphereRadiusM;
    if (is_small) {
        if (has_ecef && point_outside_sphere(qx, qy, qz, ctx.ring_sphere)) {
            return PointLocation::outside;
        }
        double winding = 0.0;
        double previous_azimuth = 0.0, first_azimuth = 0.0;
        for (size_t i = 0; i < polygon.size(); ++i) {
            const auto& p = polygon[i];
            if (!valid(p)) return PointLocation::outside;
            double distance = 0.0, azimuth = 0.0, end_azimuth = 0.0;
            Geodesic::WGS84().Inverse(lat, lon, p.lat_ndeg / kScale, p.lon_ndeg / kScale,
                distance, azimuth, end_azimuth);
            if (distance <= kSolverToleranceM) return PointLocation::boundary;
            if (i == 0) first_azimuth = azimuth;
            else winding += Math::AngDiff(previous_azimuth, azimuth);
            previous_azimuth = azimuth;

            if (has_ecef && point_outside_sphere(qx, qy, qz, ctx.line_spheres[i])) {
                continue;
            }
            const auto& line = ctx.lines[i];
            double along = 0.0, azi = 0.0, ignored = 0.0;
            Geodesic::WGS84().Inverse(p.lat_ndeg / kScale, p.lon_ndeg / kScale,
                lat, lon, along, azi, ignored);
            if (along <= line.Distance() + kSolverToleranceM) {
                double edge_lat = 0.0, edge_lon = 0.0, separation = 0.0;
                line.Position(std::min(along, line.Distance()), edge_lat, edge_lon);
                Geodesic::WGS84().Inverse(lat, lon, edge_lat, edge_lon, separation);
                if (separation <= kSolverToleranceM) return PointLocation::boundary;
            }
        }
        winding += Math::AngDiff(previous_azimuth, first_azimuth);
        // Azimuth increases clockwise. The sign also distinguishes the smaller
        // polygon from its antipodal winding, and is independent of ring order.
        if (std::abs(winding) > 180.0) {
            return winding * signed_area < 0.0 ? PointLocation::inside : PointLocation::outside;
        }
        return PointLocation::outside;
    }

    for (const auto& p : polygon) {
        if (!valid(p)) return PointLocation::outside;
    }
    if (point_on_ring_boundary(polygon, ctx.lines, ctx.line_spheres, ctx.ring_sphere, lat, lon)) {
        return PointLocation::boundary;
    }
    return locate_by_crossing_parity(polygon, ctx, lat, lon);
}
} // namespace

double PolygonMetrics::area_sqm() const noexcept { return std::abs(signed_area_sqm); }

std::optional<uint64_t> PolygonMetrics::area_sqcm() const {
    const NearestRounding rounding;
    const double value = std::round(area_sqm() * kSquareCentimetresPerSquareMetre);
    if (!(value >= 0 && value < static_cast<double>(std::numeric_limits<uint64_t>::max()))) return {};
    return static_cast<uint64_t>(value);
}

std::optional<double> geodesic_distance_m(const Point& a, const Point& b) {
    if (!valid(a) || !valid(b)) return std::nullopt;
    const NearestRounding rounding;
    double distance;
    Geodesic::WGS84().Inverse(a.lat_ndeg / kScale, a.lon_ndeg / kScale,
        b.lat_ndeg / kScale, b.lon_ndeg / kScale, distance);
    if (!std::isfinite(distance)) return std::nullopt;
    return distance;
}

std::optional<Point> geodesic_destination(const Point& origin, double azimuth, double distance) {
    if (!valid(origin) || !std::isfinite(azimuth) || !std::isfinite(distance) || distance < 0)
        return std::nullopt;
    const NearestRounding rounding;
    double lat, lon;
    Geodesic::WGS84().Direct(origin.lat_ndeg / kScale, origin.lon_ndeg / kScale,
        azimuth, distance, lat, lon);
    if (!std::isfinite(lat) || !std::isfinite(lon)) return std::nullopt;
    return Point{static_cast<int64_t>(std::llround(lat * kScale)),
        static_cast<int64_t>(std::llround(lon * kScale))};
}

std::optional<PolygonMetrics> measure_polygon(std::span<const Point> polygon) {
    if (polygon.size() < kMinRingVertices) return std::nullopt;
    const NearestRounding rounding;
    GeographicLib::PolygonArea accumulator(Geodesic::WGS84());
    for (const auto& p : polygon) {
        if (!valid(p)) return std::nullopt;
        accumulator.AddPoint(p.lat_ndeg / kScale, p.lon_ndeg / kScale);
    }
    PolygonMetrics result{};
    accumulator.Compute(false, true, result.perimeter_m, result.signed_area_sqm);
    if (!std::isfinite(result.perimeter_m) || !std::isfinite(result.signed_area_sqm))
        return std::nullopt;
    return result;
}

namespace {
std::optional<GeometryIssue> ring_issue(std::span<const Point> polygon) {
    const auto fail = [](const char* code, const char* message,
                         std::optional<size_t> vertex = {}, std::optional<size_t> edge = {},
                         std::optional<size_t> other = {}) -> std::optional<GeometryIssue> {
        return GeometryIssue{code, message, 0, 0, vertex, edge, other};
    };
    if (polygon.size() < kMinRingVertices) return fail("too_few_vertices", "A ring needs at least three vertices");
    std::set<std::pair<int64_t, int64_t>> unique;
    for (size_t i = 0; i < polygon.size(); ++i) {
        if (!valid(polygon[i])) return fail("coordinate_range", "WGS84 coordinate outside its range", i);
        if (!unique.insert(position_key(polygon[i])).second)
            return fail("duplicate_position", "Two vertices represent the same physical position", i);
    }
    const auto lines = edges(polygon);
    const auto line_spheres = spheres_for_lines(lines);
    for (size_t i = 0; i < lines.size(); ++i) {
        if (lines[i].Distance() <= kSolverToleranceM)
            return fail("short_edge", "Edge shorter than the numerical resolution", {}, i);
        if (lines[i].Arc() >= 180)
            return fail("ambiguous_edge", "Endpoints have no unique shortest geodesic", {}, i);
    }
    for (size_t i = 0; i < lines.size(); ++i) {
        for (size_t j = i + 1; j < lines.size(); ++j) {
            const bool adjacent = j == i + 1 || (i == 0 && j + 1 == lines.size());
            if (!adjacent && spheres_disjoint(line_spheres[i], line_spheres[j])) {
                continue;
            }
            const auto hit = intersect(lines[i], lines[j]);
            if (!hit.valid) return fail("solver_failure", "Geodesic intersection did not converge", {}, i, j);
            if (!hit.intersects) continue;
            if (!adjacent || (hit.coincidence &&
                coincident_overlap(lines[i], lines[j], hit) > kSolverToleranceM))
                return fail("self_intersection", "Ring edges intersect or touch", {}, i, j);
        }
    }
    const auto metrics = measure_polygon(polygon);
    if (!metrics || metrics->area_sqm() < 0.000001)
        return fail("zero_area", "Ring area below one square millimetre");
    if (Geodesic::WGS84().EllipsoidArea() / 2 - metrics->area_sqm() < 1.0)
        return fail("ambiguous_interior", "A half-world ring has no unique smaller interior");
    return {};
}
}

bool is_simple_polygon(std::span<const Point> polygon) {
    const NearestRounding rounding;
    return !ring_issue(polygon);
}

PointLocation locate_point(std::span<const Point> polygon, const Point& point) {
    if (!valid(point)) return PointLocation::outside;
    const NearestRounding rounding;
    const auto metrics = measure_polygon(polygon);
    if (!metrics) return PointLocation::outside;
    const auto ctx = build_ring_locate_context(polygon, metrics->signed_area_sqm);
    return locate(polygon, point.lat_ndeg / kScale, point.lon_ndeg / kScale,
        metrics->signed_area_sqm, ctx);
}

bool polygon_interiors_overlap(std::span<const Point> a, std::span<const Point> b) {
    const NearestRounding rounding;
    const auto am = measure_polygon(a), bm = measure_polygon(b);
    if (!am || !bm || am->area_sqm() == 0 || bm->area_sqm() == 0) return false;
    const auto actx = build_ring_locate_context(a, am->signed_area_sqm);
    const auto bctx = build_ring_locate_context(b, bm->signed_area_sqm);
    const auto& ae = actx.lines;
    const auto& be = bctx.lines;
    const auto& asph = actx.line_spheres;
    const auto& bsph = bctx.line_spheres;
    const auto& aring_sph = actx.ring_sphere;
    const auto& bring_sph = bctx.ring_sphere;
    std::vector<std::vector<double>> cuts_a(ae.size());
    std::vector<std::vector<double>> cuts_b(be.size());
    for (size_t i = 0; i < ae.size(); ++i) cuts_a[i] = {0.0, ae[i].Distance()};
    for (size_t j = 0; j < be.size(); ++j) cuts_b[j] = {0.0, be[j].Distance()};
    if (!spheres_disjoint(aring_sph, bring_sph)) {
        for (size_t i = 0; i < ae.size(); ++i) {
            if (spheres_disjoint(asph[i], bring_sph)) continue;
            for (size_t j = 0; j < be.size(); ++j) {
                if (spheres_disjoint(asph[i], bsph[j])) continue;
                const auto hit = intersect(ae[i], be[j]);
                if (!hit.valid) return true;
                if (!hit.intersects) continue;
                if (hit.coincidence) {
                    // Coincident boundaries overlap only when both polygon
                    // interiors are on the same side of the shared geodesic.
                    if (coincident_overlap(ae[i], be[j], hit) > kSolverToleranceM &&
                        am->signed_area_sqm * bm->signed_area_sqm * hit.coincidence > 0)
                        return true;
                    add_coincident_cuts(ae[i], be[j], hit.x, hit.y, hit.coincidence, cuts_a[i]);
                    add_coincident_cuts(be[j], ae[i], hit.y, hit.x, hit.coincidence, cuts_b[j]);
                } else {
                    const bool a_interior = hit.x > kSolverToleranceM &&
                        hit.x < ae[i].Distance() - kSolverToleranceM;
                    const bool b_interior = hit.y > kSolverToleranceM &&
                        hit.y < be[j].Distance() - kSolverToleranceM;
                    if (a_interior && b_interior) return true;
                    cuts_a[i].push_back(std::clamp(hit.x, 0.0, ae[i].Distance()));
                    cuts_b[j].push_back(std::clamp(hit.y, 0.0, be[j].Distance()));
                }
            }
        }
    }
    for (const auto& p : a)
        if (locate(b, p.lat_ndeg / kScale, p.lon_ndeg / kScale, bm->signed_area_sqm, bctx) == PointLocation::inside)
            return true;
    for (const auto& p : b)
        if (locate(a, p.lat_ndeg / kScale, p.lon_ndeg / kScale, am->signed_area_sqm, actx) == PointLocation::inside)
            return true;
    // Crossings at vertices can put an edge interior inside the other parcel
    // while all serialized vertices remain on its boundary. Test BOTH polygons'
    // cut sub-segments symmetrically so wrapping polygons cannot bypass overlap detection.
    for (size_t i = 0; i < ae.size(); ++i) {
        auto& positions = cuts_a[i];
        std::sort(positions.begin(), positions.end());
        for (size_t j = 1; j < positions.size(); ++j) {
            if (positions[j] - positions[j - 1] <= kSolverToleranceM) continue;
            double lat, lon;
            ae[i].Position((positions[j] + positions[j - 1]) / 2, lat, lon);
            if (locate(b, lat, lon, bm->signed_area_sqm, bctx) == PointLocation::inside) return true;
        }
    }
    for (size_t i = 0; i < be.size(); ++i) {
        auto& positions = cuts_b[i];
        std::sort(positions.begin(), positions.end());
        for (size_t j = 1; j < positions.size(); ++j) {
            if (positions[j] - positions[j - 1] <= kSolverToleranceM) continue;
            double lat, lon;
            be[i].Position((positions[j] + positions[j - 1]) / 2, lat, lon);
            if (locate(a, lat, lon, am->signed_area_sqm, actx) == PointLocation::inside) return true;
        }
    }
    return false;
}

namespace {
void canonical_ring(Ring& ring, bool hole) {
    for (auto& point : ring) {
        if (!valid(point)) continue;
        const auto key = position_key(point);
        point = {key.first, key.second};
    }
    while (ring.size() > 1 && ring.front() == ring.back()) ring.pop_back();
    if (ring.empty()) return;
    const auto metrics = measure_polygon(ring);
    if (metrics && metrics->signed_area_sqm != 0 &&
        (metrics->signed_area_sqm < 0) != hole) std::reverse(ring.begin(), ring.end());
    std::rotate(ring.begin(), std::min_element(ring.begin(), ring.end()), ring.end());
}
std::vector<const Ring*> rings(const Polygon& polygon) {
    std::vector<const Ring*> result{&polygon.exterior};
    for (const auto& hole : polygon.holes) result.push_back(&hole);
    return result;
}
bool rings_touch(const Ring& a, const Ring& b) {
    const auto ae = edges(a), be = edges(b);
    const auto asph = spheres_for_lines(ae), bsph = spheres_for_lines(be);
    const auto aring_sph = sphere_for_ring(asph), bring_sph = sphere_for_ring(bsph);
    if (spheres_disjoint(aring_sph, bring_sph)) return false;
    for (size_t i = 0; i < ae.size(); ++i) {
        if (spheres_disjoint(asph[i], bring_sph)) continue;
        for (size_t j = 0; j < be.size(); ++j) {
            if (spheres_disjoint(asph[i], bsph[j])) continue;
            const auto hit = intersect(ae[i], be[j]);
            if (!hit.valid || hit.intersects) return true;
        }
    }
    return false;
}
double edge_distance(const Line& line, const Point& point, double stop_above) {
    auto distance = [&](double position) {
        double lat, lon, value;
        line.Position(position, lat, lon);
        Geodesic::WGS84().Inverse(lat, lon, point.lat_ndeg / kScale, point.lon_ndeg / kScale, value);
        return value;
    };
    const double length = line.Distance();
    const double first = distance(0), last = distance(length);
    // Triangle inequality provides a cheap conservative exclusion for a
    // radius query; it cannot drop a point close to the middle of an edge.
    const double lower = std::max(0.0, (first + last - length) / 2);
    if (lower > stop_above) return lower;
    double best = std::min(first, last);
    const size_t count = std::max<size_t>(1, static_cast<size_t>(std::ceil(length / 1'000'000)));
    constexpr double ratio = 0.6180339887498948482;
    for (size_t part = 0; part < count; ++part) {
        double a = length * part / count, b = length * (part + 1) / count;
        double c = b - ratio * (b - a), d = a + ratio * (b - a);
        double fc = distance(c), fd = distance(d);
        for (unsigned i = 0; i < 80 && b - a > 0.000001; ++i) {
            if (fc < fd) { b = d; d = c; fd = fc; c = b - ratio * (b - a); fc = distance(c); }
            else { a = c; c = d; fc = fd; d = a + ratio * (b - a); fd = distance(d); }
        }
        best = std::min({best, fc, fd});
    }
    return best;
}
}

Geometry canonicalize_geometry(Geometry geometry) {
    const NearestRounding rounding;
    for (auto& part : geometry.polygons) {
        canonical_ring(part.exterior, false);
        for (auto& hole : part.holes) canonical_ring(hole, true);
        std::sort(part.holes.begin(), part.holes.end());
    }
    std::sort(geometry.polygons.begin(), geometry.polygons.end());
    return geometry;
}

namespace {
void accumulate_metrics(PolygonMetrics& total, const PolygonMetrics& ring, bool hole) {
    if (hole) total.signed_area_sqm -= ring.area_sqm();
    else total.signed_area_sqm += ring.area_sqm();
    total.perimeter_m += ring.perimeter_m;
}
bool usable_metrics(const PolygonMetrics& metrics) {
    return metrics.signed_area_sqm >= 0 && std::isfinite(metrics.perimeter_m);
}
}

std::optional<PolygonMetrics> measure_geometry(const Geometry& geometry) {
    const NearestRounding rounding;
    PolygonMetrics result{};
    if (geometry.polygons.empty()) return {};
    for (const auto& part : geometry.polygons) {
        auto exterior = measure_polygon(part.exterior);
        if (!exterior) return {};
        accumulate_metrics(result, *exterior, false);
        for (const auto& hole : part.holes) {
            auto metrics = measure_polygon(hole);
            if (!metrics) return {};
            accumulate_metrics(result, *metrics, true);
        }
    }
    if (!usable_metrics(result)) return {};
    return result;
}

std::optional<uint64_t> area_square_centimetres(const Geometry& geometry) {
    const auto metrics = measure_geometry(geometry);
    return metrics ? metrics->area_sqcm() : std::nullopt;
}

struct PreparedGeometry::Impl {
    struct PreparedRing {
        const Ring* points;
        RingLocateContext ctx;
        double area;
        double perimeter;
    };
    Geometry geometry;
    PolygonMetrics metrics{};
    std::vector<std::vector<PreparedRing>> parts;

    PointLocation locate(double latitude, double longitude) const {
        for (const auto& part : parts) {
            const auto location = [&](const PreparedRing& ring) {
                return coordinates::locate(
                    *ring.points, latitude, longitude, ring.area, ring.ctx);
            };
            const auto outer = location(part.front());
            if (outer == PointLocation::boundary) return outer;
            if (outer == PointLocation::outside) continue;
            bool excluded = false;
            for (size_t i = 1; i < part.size(); ++i) {
                const auto hole = location(part[i]);
                if (hole == PointLocation::boundary) return hole;
                excluded = excluded || hole == PointLocation::inside;
            }
            if (!excluded) return PointLocation::inside;
        }
        return PointLocation::outside;
    }
};
PreparedGeometry::PreparedGeometry(const Geometry& geometry) : impl_(std::make_unique<Impl>()) {
    const NearestRounding rounding;
    impl_->geometry = canonicalize_geometry(geometry);
    PolygonMetrics total{};
    bool measurable = !impl_->geometry.polygons.empty();
    for (const auto& part : impl_->geometry.polygons) {
        std::vector<Impl::PreparedRing> prepared;
        for (const auto* ring : rings(part)) {
            const auto metrics = measure_polygon(*ring);
            if (metrics) accumulate_metrics(total, *metrics, !prepared.empty());
            else measurable = false;
            auto ctx = metrics ? build_ring_locate_context(*ring, metrics->signed_area_sqm) : RingLocateContext{};
            prepared.push_back({
                ring,
                std::move(ctx),
                metrics ? metrics->signed_area_sqm : 0.0,
                metrics ? metrics->perimeter_m : 0.0
            });
        }
        impl_->parts.push_back(std::move(prepared));
    }
    if (measurable && usable_metrics(total)) impl_->metrics = total;
}
PreparedGeometry::~PreparedGeometry() = default;
const Geometry& PreparedGeometry::geometry() const { return impl_->geometry; }
const PolygonMetrics& PreparedGeometry::metrics() const { return impl_->metrics; }
size_t PreparedGeometry::memory_bytes() const {
    size_t result = sizeof(*this) + sizeof(Impl);
    for (const auto& part : impl_->parts) for (const auto& ring : part)
        result += sizeof(ring) + ring.points->capacity() * sizeof(Point) +
            ring.ctx.lines.capacity() * sizeof(Line) +
            ring.ctx.line_spheres.capacity() * sizeof(BoundingSphere) +
            ring.ctx.ref_vertex_azimuths.capacity() * sizeof(double);
    return result;
}
PointLocation PreparedGeometry::locate(const Point& point) const {
    if (!valid(point)) return PointLocation::outside;
    const NearestRounding rounding;
    return impl_->locate(point.lat_ndeg / kScale, point.lon_ndeg / kScale);
}
std::optional<double> PreparedGeometry::distance_m(const Point& point, double stop_above) const {
    if (!valid(point) || std::isnan(stop_above) || stop_above < 0) return {};
    const NearestRounding rounding;
    if (locate(point) != PointLocation::outside) return 0;
    double best = std::numeric_limits<double>::infinity();
    for (const auto& part : impl_->parts) for (const auto& ring : part)
        for (const auto& line : ring.ctx.lines)
            best = std::min(best, edge_distance(line, point, std::min(best, stop_above)));
    return std::isfinite(best) ? std::optional<double>(best) : std::nullopt;
}

bool PreparedGeometry::overlaps(const PreparedGeometry& other) const {
    const NearestRounding rounding;
    const auto& a = impl_->parts;
    const auto& b = other.impl_->parts;

    // Flatten edges alongside their conservative bounding spheres so we can collect
    // cuts symmetrically on BOTH geometries in one pass.
    struct EdgeRef {
        const Line* line;
        const BoundingSphere* sphere;
        const BoundingSphere* ring_sphere;
    };
    std::vector<EdgeRef> a_edges, b_edges;
    for (const auto& apart : a) for (const auto& aring : apart) {
        for (const auto& point : *aring.points)
            if (other.locate(point) == PointLocation::inside) return true;
        for (size_t i = 0; i < aring.ctx.lines.size(); ++i) {
            a_edges.push_back({&aring.ctx.lines[i], &aring.ctx.line_spheres[i], &aring.ctx.ring_sphere});
        }
    }
    for (const auto& bpart : b) for (const auto& bring : bpart) {
        for (const auto& point : *bring.points)
            if (locate(point) == PointLocation::inside) return true;
        for (size_t j = 0; j < bring.ctx.lines.size(); ++j) {
            b_edges.push_back({&bring.ctx.lines[j], &bring.ctx.line_spheres[j], &bring.ctx.ring_sphere});
        }
    }

    std::vector<std::vector<double>> cuts_a(a_edges.size());
    std::vector<std::vector<double>> cuts_b(b_edges.size());
    for (size_t i = 0; i < a_edges.size(); ++i) cuts_a[i] = {0.0, a_edges[i].line->Distance()};
    for (size_t j = 0; j < b_edges.size(); ++j) cuts_b[j] = {0.0, b_edges[j].line->Distance()};

    for (size_t i = 0; i < a_edges.size(); ++i) {
        const auto& ae = a_edges[i];
        for (size_t j = 0; j < b_edges.size(); ++j) {
            const auto& be = b_edges[j];
            if (spheres_disjoint(*ae.ring_sphere, *be.ring_sphere) ||
                spheres_disjoint(*ae.sphere, *be.sphere)) {
                continue;
            }
            const auto hit = intersect(*ae.line, *be.line);
            if (!hit.valid) return true;
            if (!hit.intersects) continue;
            if (hit.coincidence) {
                if (hit.coincidence > 0 &&
                    coincident_overlap(*ae.line, *be.line, hit) > kSolverToleranceM) return true;
                add_coincident_cuts(*ae.line, *be.line, hit.x, hit.y, hit.coincidence, cuts_a[i]);
                add_coincident_cuts(*be.line, *ae.line, hit.y, hit.x, hit.coincidence, cuts_b[j]);
            } else {
                if (hit.x > kSolverToleranceM && hit.x < ae.line->Distance() - kSolverToleranceM &&
                    hit.y > kSolverToleranceM && hit.y < be.line->Distance() - kSolverToleranceM) return true;
                cuts_a[i].push_back(std::clamp(hit.x, 0.0, ae.line->Distance()));
                cuts_b[j].push_back(std::clamp(hit.y, 0.0, be.line->Distance()));
            }
        }
    }

    const auto any_midpoint_inside = [](
        const std::vector<EdgeRef>& edge_refs,
        std::vector<std::vector<double>>& cuts,
        const Impl& target
    ) -> bool {
        for (size_t i = 0; i < edge_refs.size(); ++i) {
            auto& positions = cuts[i];
            std::sort(positions.begin(), positions.end());
            for (size_t k = 1; k < positions.size(); ++k) {
                if (positions[k] - positions[k - 1] <= kSolverToleranceM) continue;
                double lat = 0.0, lon = 0.0;
                edge_refs[i].line->Position((positions[k] + positions[k - 1]) / 2.0, lat, lon);
                // Keep the midpoint off the integer input grid during the
                // boundary test, as for the single-ring solver above.
                if (target.locate(lat, lon) == PointLocation::inside) return true;
            }
        }
        return false;
    };

    if (any_midpoint_inside(a_edges, cuts_a, *other.impl_)) return true;
    if (any_midpoint_inside(b_edges, cuts_b, *impl_)) return true;
    return false;
}
bool geometry_interiors_overlap(const Geometry& a, const Geometry& b) {
    return PreparedGeometry(a).overlaps(PreparedGeometry(b));
}

GeometryValidation validate_geometry(const Geometry& geometry) {
    const NearestRounding rounding;
    auto fail = [](const char* code, const char* message, size_t part = 0, size_t ring = 0) {
        return GeometryValidation{GeometryIssue{code, message, part, ring, {}, {}, {}}};
    };
    if (geometry.polygons.empty() || geometry.polygons.size() > kMaxGeometryParts)
        return fail("part_count", "Geometry needs 1..16 polygon parts");
    size_t vertices = 0, ring_count = 0;
    const bool multi_part = geometry.polygons.size() > 1;
    std::vector<std::unique_ptr<PreparedGeometry>> prepared_parts;
    if (multi_part) prepared_parts.reserve(geometry.polygons.size());
    for (size_t p = 0; p < geometry.polygons.size(); ++p) {
        const auto& part = geometry.polygons[p];
        const auto all_rings = rings(part);
        for (size_t r = 0; r < all_rings.size(); ++r) {
            vertices += all_rings[r]->size();
            if (vertices > kMaxGeometryVertices || ++ring_count > kMaxGeometryRings)
                return fail("vertex_limit", "Geometry exceeds 256 vertices or 64 rings", p, r);
            if (auto issue = ring_issue(*all_rings[r])) {
                issue->part = p; issue->ring = r;
                return {issue};
            }
        }
        for (size_t h = 0; h < part.holes.size(); ++h) {
            if (locate_point(part.exterior, part.holes[h].front()) != PointLocation::inside ||
                rings_touch(part.exterior, part.holes[h]))
                return fail("hole_outside", "A hole must be strictly inside its exterior", p, h + 1);
            for (size_t j = 0; j < h; ++j)
                if (rings_touch(part.holes[h], part.holes[j]) ||
                    polygon_interiors_overlap(part.holes[h], part.holes[j]))
                    return fail("holes_overlap", "Holes must be disjoint and cannot touch", p, h + 1);
        }
        if (multi_part) {
            prepared_parts.push_back(std::make_unique<PreparedGeometry>(Geometry{{part}}));
            for (size_t j = 0; j < p; ++j) {
                if (prepared_parts[p]->overlaps(*prepared_parts[j]))
                    return fail("parts_overlap", "Polygon parts must have disjoint interiors", p);
            }
        }
    }
    return {};
}

bool GeographicBox::intersects(const GeographicBox& other) const {
    return south <= other.north && north >= other.south && west <= other.east && east >= other.west;
}
std::vector<GeographicBox> radius_boxes(const Point& point, double radius) {
    if (!valid(point) || !std::isfinite(radius) || radius >= 1'000'000)
        return {{-90'000'000'000LL, -180'000'000'000LL, 90'000'000'000LL, 180'000'000'000LL}};
    const NearestRounding rounding;
    // Every WGS84 meridional and prime-vertical radius is >= this value.
    // Using it gives an enclosing spherical cap, not an underestimated box.
    const double angle = std::max(radius, 0.0) / 6335439.0;
    const double radians = std::acos(-1) / 180;
    const double lat = point.lat_ndeg / kScale, lon = point.lon_ndeg / kScale;
    const int64_t south = std::max<int64_t>(-90'000'000'000LL,
        static_cast<int64_t>(std::floor((lat - angle / radians) * kScale)) - 2);
    const int64_t north = std::min<int64_t>(90'000'000'000LL,
        static_cast<int64_t>(std::ceil((lat + angle / radians) * kScale)) + 2);
    if (south == -90'000'000'000LL || north == 90'000'000'000LL)
        return {{south, -180'000'000'000LL, north, 180'000'000'000LL}};
    const double delta = std::asin(std::min(1.0, std::sin(angle) / std::cos(lat * radians))) / radians;
    int64_t west = static_cast<int64_t>(std::floor((lon - delta) * kScale)) - 2;
    int64_t east = static_cast<int64_t>(std::ceil((lon + delta) * kScale)) + 2;
    if (west < -180'000'000'000LL)
        return {{south, west + 360'000'000'000LL, north, 180'000'000'000LL},
                {south, -180'000'000'000LL, north, east}};
    if (east > 180'000'000'000LL)
        return {{south, west, north, 180'000'000'000LL},
                {south, -180'000'000'000LL, north, east - 360'000'000'000LL}};
    return {{south, west, north, east}};
}
std::vector<GeographicBox> geometry_boxes(const Geometry& geometry) {
    std::vector<GeographicBox> result;
    for (const auto& part : geometry.polygons) {
        if (part.exterior.empty()) continue;
        const auto metrics = measure_polygon(part.exterior);
        const auto boxes = radius_boxes(part.exterior.front(), metrics ? metrics->perimeter_m / 2 :
            std::numeric_limits<double>::infinity());
        result.insert(result.end(), boxes.begin(), boxes.end());
    }
    return result;
}

} // namespace geocoin::nft::coordinates
