// SPDX-License-Identifier: Apache-2.0
// ADR-0032: map-size bounds, thresholds and the capacity assessment (pure functions, no LMDB).
#include <catch2/catch_test_macros.hpp>

#include <stdexcept>

#include "yap/storage/capacity.hpp"

using namespace yap::storage;

TEST_CASE("map size bounds: 16 MiB .. 1 TiB, decimal only, no overflow", "[storage][capacity]") {
    CHECK(parse_map_size_mib("16") == std::uint64_t{16} << 20);
    CHECK(parse_map_size_mib("16384") == std::uint64_t{16} << 30);
    CHECK(parse_map_size_mib("1048576") == std::uint64_t{1} << 40);
    CHECK(map_size_bytes(kDefaultMapSizeMib) == std::uint64_t{16} << 30);
    for (const char* bad : {"15", "0", "1048577", "", "abc", "-16", "+16", "16 ", " 16", "16MiB", "0x10",
                            "99999999999999999999999"}) {
        INFO(bad);
        CHECK_THROWS_AS(parse_map_size_mib(bad), std::invalid_argument);
    }
    CHECK_THROWS_AS(map_size_bytes(std::uint64_t{1} << 44), std::invalid_argument);  // would overflow if shifted
    CHECK_THROWS_AS(map_size_bytes(UINT64_MAX), std::invalid_argument);
}

TEST_CASE("threshold percentages and their order", "[storage][capacity]") {
    CHECK(parse_percent("80", "warn") == 80);
    CHECK(parse_percent("100", "crit") == 100);
    CHECK_THROWS_AS(parse_percent("0", "warn"), std::invalid_argument);
    CHECK_THROWS_AS(parse_percent("101", "warn"), std::invalid_argument);
    CHECK_THROWS_AS(parse_percent("8x", "warn"), std::invalid_argument);
    CHECK_NOTHROW(check_thresholds({80, 90}));
    CHECK_THROWS_AS(check_thresholds({90, 90}), std::invalid_argument);
    CHECK_THROWS_AS(check_thresholds({95, 90}), std::invalid_argument);
    CHECK_THROWS_AS(check_thresholds({0, 90}), std::invalid_argument);
    CHECK_THROWS_AS(check_thresholds({80, 101}), std::invalid_argument);
}

namespace {
StorageStats stats(std::uint64_t capacity_pages, std::uint64_t high_water, std::uint64_t free_pages) {
    StorageStats s;
    s.page_size = 4096;
    s.capacity_bytes = capacity_pages * 4096;
    s.high_water_pages = high_water;
    s.free_pages = free_pages + 7;  // some free pages are pinned: only the reusable ones count
    s.reusable_free_pages = free_pages;
    return s;
}
}  // namespace

TEST_CASE("assessment counts reusable free pages as capacity, pinned ones as used", "[storage][capacity]") {
    // 1000-page map, 900 pages ever allocated, 400 of them free: 50 % used, not 90 %.
    auto a = assess(stats(1000, 900, 400), {80, 90});
    CHECK(a.capacity_pages == 1000);
    CHECK(a.used_pages == 500);
    CHECK(a.headroom_bytes == (100 + 400) * 4096);
    CHECK(a.map_utilization == 0.5);
    CHECK(a.map_level == StorageLevel::Ok);
    CHECK(!a.fs_utilization);
    CHECK(a.level == StorageLevel::Ok);

    CHECK(assess(stats(1000, 900, 100), {80, 90}).map_level == StorageLevel::Warning);   // 80 %
    CHECK(assess(stats(1000, 950, 49), {80, 90}).map_level == StorageLevel::Critical);   // 90.1 %
    CHECK(assess(stats(1000, 1000, 0), {80, 90}).headroom_bytes == 0);
    // More free pages than allocated (inconsistent input) is clamped, never negative.
    CHECK(assess(stats(1000, 10, 50), {80, 90}).used_pages == 0);
    CHECK_THROWS_AS(assess(stats(1000, 1, 0), {90, 80}), std::invalid_argument);
}

TEST_CASE("the level follows the projection after a commit as large as the last one", "[storage][capacity]") {
    // 50 % used now, but the last commit rewrote 400 pages: the next one needs about as many.
    auto s = stats(1000, 900, 400);
    s.last_commit_freed_pages = 400;
    const auto a = assess(s, {80, 90});
    CHECK(a.map_utilization == 0.5);
    CHECK(a.projected_utilization == 0.9);
    CHECK(a.map_level == StorageLevel::Critical);
    CHECK(a.next_commit_headroom_bytes == (500 - 400) * 4096);
    // The M2.8.3 live MAP_FULL case: 2 826 of 4 096 pages used, the last commit freed 1 283 -> beyond the map.
    auto f = stats(4096, 4096, 1270);
    f.last_commit_freed_pages = 1283;
    const auto b = assess(f, {80, 90});
    CHECK(b.map_utilization < 0.7);
    CHECK(b.projected_utilization == 1.0);
    CHECK(b.next_commit_headroom_bytes == 0);
    CHECK(b.map_level == StorageLevel::Critical);
}

TEST_CASE("file system level and disk-limited capacity", "[storage][capacity]") {
    auto s = stats(1000, 100, 0);
    s.fs_total_bytes = 100 * 4096;
    s.fs_available_bytes = 50 * 4096;  // less than the 900 unallocated map pages
    auto a = assess(s, {80, 90});
    CHECK(a.fs_utilization == 0.5);
    CHECK(a.fs_level == StorageLevel::Ok);
    CHECK(a.disk_limited);
    s.fs_available_bytes = 5 * 4096;  // 95 % used
    a = assess(s, {80, 90});
    CHECK(a.fs_level == StorageLevel::Critical);
    CHECK(a.map_level == StorageLevel::Ok);
    CHECK(a.level == StorageLevel::Critical);  // the worse of the two
    s.fs_available_bytes = 2000 * 4096;  // more than the 900 unallocated map pages
    s.fs_total_bytes = 10000 * 4096;
    CHECK(!assess(s, {80, 90}).disk_limited);
    CHECK(level_name(StorageLevel::Warning) == "warning");
}
