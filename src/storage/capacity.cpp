// SPDX-License-Identifier: Apache-2.0
#include "yap/storage/capacity.hpp"

#include <charconv>
#include <stdexcept>

namespace yap::storage {
namespace {

std::uint64_t parse_decimal(std::string_view text, std::string_view what) {
    std::uint64_t v = 0;
    const auto* end = text.data() + text.size();
    const auto [p, ec] = std::from_chars(text.data(), end, v);
    if (text.empty() || ec != std::errc{} || p != end || text.front() == '+' || text.front() == '-') {
        throw std::invalid_argument(std::string(what) + ": '" + std::string(text) + "' is not a decimal number");
    }
    return v;
}

StorageLevel level_of(double utilization, const Thresholds& t) {
    const double pct = utilization * 100.0;
    if (pct >= t.critical_percent) return StorageLevel::Critical;
    if (pct >= t.warn_percent) return StorageLevel::Warning;
    return StorageLevel::Ok;
}

}  // namespace

std::uint64_t map_size_bytes(std::uint64_t mib) {
    if (mib < kMinMapSizeMib || mib > kMaxMapSizeMib) {
        throw std::invalid_argument("map size " + std::to_string(mib) + " MiB is outside " +
                                    std::to_string(kMinMapSizeMib) + ".." + std::to_string(kMaxMapSizeMib) +
                                    " MiB (16 MiB .. 1 TiB)");
    }
    return mib << 20;  // mib <= 2^20, so at most 2^40: no overflow
}

std::uint64_t parse_map_size_mib(std::string_view text) { return map_size_bytes(parse_decimal(text, "map size (MiB)")); }

unsigned parse_percent(std::string_view text, std::string_view what) {
    const auto v = parse_decimal(text, what);
    if (v < 1 || v > 100) throw std::invalid_argument(std::string(what) + " must be 1..100, got " + std::to_string(v));
    return static_cast<unsigned>(v);
}

std::string_view level_name(StorageLevel l) noexcept {
    switch (l) {
        case StorageLevel::Ok: return "ok";
        case StorageLevel::Warning: return "warning";
        case StorageLevel::Critical: return "critical";
    }
    return "unknown";
}

void check_thresholds(const Thresholds& t) {
    if (t.warn_percent < 1 || t.critical_percent > 100 || t.warn_percent >= t.critical_percent) {
        throw std::invalid_argument("storage thresholds must satisfy 1 <= warning < critical <= 100 (got " +
                                    std::to_string(t.warn_percent) + " and " + std::to_string(t.critical_percent) +
                                    ")");
    }
}

CapacityAssessment assess(const StorageStats& s, const Thresholds& t) {
    check_thresholds(t);
    CapacityAssessment a;
    if (s.page_size == 0) throw std::invalid_argument("storage stats without a page size");
    a.capacity_pages = s.capacity_bytes / s.page_size;
    const std::uint64_t free = s.reusable_free_pages <= s.high_water_pages ? s.reusable_free_pages : s.high_water_pages;
    a.used_pages = s.high_water_pages - free;
    const std::uint64_t unallocated_pages = a.capacity_pages > s.high_water_pages ? a.capacity_pages - s.high_water_pages : 0;
    a.headroom_bytes = (unallocated_pages + free) * s.page_size;
    a.map_utilization = a.capacity_pages == 0 ? 1.0 : static_cast<double>(a.used_pages) / static_cast<double>(a.capacity_pages);
    const std::uint64_t projected = a.used_pages + s.last_commit_freed_pages;
    a.projected_utilization =
        a.capacity_pages == 0 || projected >= a.capacity_pages ? 1.0
                                                               : static_cast<double>(projected) / static_cast<double>(a.capacity_pages);
    const std::uint64_t next = s.last_commit_freed_pages * s.page_size;
    a.next_commit_headroom_bytes = a.headroom_bytes > next ? a.headroom_bytes - next : 0;
    a.map_level = level_of(a.projected_utilization, t);
    if (s.fs_total_bytes && s.fs_available_bytes && *s.fs_total_bytes > 0) {
        const double avail = static_cast<double>(*s.fs_available_bytes) / static_cast<double>(*s.fs_total_bytes);
        a.fs_utilization = avail >= 1.0 ? 0.0 : 1.0 - avail;
        a.fs_level = level_of(*a.fs_utilization, t);
        a.disk_limited = *s.fs_available_bytes < unallocated_pages * s.page_size;
    }
    a.level = a.map_level > a.fs_level ? a.map_level : a.fs_level;
    return a;
}

}  // namespace yap::storage
