// SPDX-License-Identifier: Apache-2.0
//
// LMDB capacity: configured bounds, statistics and their assessment (ADR-0032).
//
// - The map size is address space, not disk: the data file holds only written pages.
// - Free pages (LMDB freelist) are not all capacity: the next writer reuses only freelist records older than
//   both the last committed transaction (whose freed pages the previous meta page still references) and every
//   live reader. Only those "reusable" pages count as headroom; the rest are reported but not relied on. With
//   random-key SMT updates a block rewrites most of the tree, so pinned free pages can be ~half the file at
//   MAP_FULL (M2.8.2 H2: 1 922 free of 4 089 pages).
// - The next commit needs about as many new pages as the last commit freed (copy-on-write: every page a commit
//   writes replaces one it frees). The level is therefore taken from the projected utilisation after a commit of
//   the same size, not from the current one (M2.8.3 live MAP_FULL run: 68 % used just before the failure, the
//   projection 100 %).
// - Thresholds only report a state; they never stop the node. MAP_FULL stays a fail-stop.
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "yap/storage/store.hpp"

namespace yap::storage {

/// Bounds of a configured map size (ADR-0032 §2).
inline constexpr std::uint64_t kMinMapSizeMib = 16;
inline constexpr std::uint64_t kMaxMapSizeMib = std::uint64_t{1} << 20;  // 1 TiB
inline constexpr std::uint64_t kDefaultMapSizeMib = 16 * 1024;           // 16 GiB

/// Parses a map size in MiB (decimal digits only) and checks the bounds; returns bytes. Throws
/// std::invalid_argument with a message naming the bounds.
[[nodiscard]] std::uint64_t parse_map_size_mib(std::string_view text);
/// Checks the bounds of a map size given in MiB and returns bytes (no overflow: the bound is checked first).
[[nodiscard]] std::uint64_t map_size_bytes(std::uint64_t mib);

/// Parses a threshold percentage 1..100.
[[nodiscard]] unsigned parse_percent(std::string_view text, std::string_view what);

struct TableStats {
    std::uint64_t entries = 0;
    std::uint64_t pages = 0;  ///< branch + leaf + overflow pages
};

/// Raw facts about one LMDB environment (LmdbStore::stats()). Page counts are in pages of page_size bytes.
struct StorageStats {
    std::uint64_t page_size = 0;
    std::uint64_t capacity_bytes = 0;             ///< effective map size of this process
    std::uint64_t recorded_capacity_bytes = 0;    ///< what the database recorded when it was opened
    std::uint64_t requested_capacity_bytes = 0;   ///< what this process asked for (0: read-only, recorded)
    std::uint64_t high_water_pages = 0;           ///< last_pgno + 1: pages ever allocated (file length)
    std::uint64_t free_pages = 0;                 ///< all freelist pages
    std::uint64_t reusable_free_pages = 0;        ///< freelist pages the next writer may reuse (header comment)
    std::uint64_t last_commit_freed_pages = 0;    ///< pages the last commit freed: ~ what the next one allocates
    std::uint64_t file_logical_bytes = 0;         ///< data.mdb st_size
    std::uint64_t file_physical_bytes = 0;        ///< data.mdb st_blocks * 512
    std::optional<std::uint64_t> fs_total_bytes;  ///< file system holding data.mdb (statvfs)
    std::optional<std::uint64_t> fs_available_bytes;
    std::array<TableStats, kTableCount> tables{};  ///< indexed by Table
};

enum class StorageLevel : std::uint8_t { Ok = 0, Warning = 1, Critical = 2 };
[[nodiscard]] std::string_view level_name(StorageLevel l) noexcept;

struct Thresholds {
    unsigned warn_percent = 80;
    unsigned critical_percent = 90;
};

/// Derived figures and states (ADR-0032 §6–7).
struct CapacityAssessment {
    std::uint64_t capacity_pages = 0;
    std::uint64_t used_pages = 0;        ///< high water - reusable free (pinned free pages count as used)
    std::uint64_t headroom_bytes = 0;    ///< (capacity - high water + reusable free) pages, in bytes
    double map_utilization = 0.0;        ///< used / capacity, 0..1
    double projected_utilization = 0.0;  ///< (used + last commit's pages) / capacity, capped at 1: drives map_level
    std::uint64_t next_commit_headroom_bytes = 0;  ///< headroom minus the last commit's pages (0 if negative)
    std::optional<double> fs_utilization;  ///< 1 - available / total
    bool disk_limited = false;           ///< the file system has less room than the unallocated map
    StorageLevel map_level = StorageLevel::Ok;
    StorageLevel fs_level = StorageLevel::Ok;
    StorageLevel level = StorageLevel::Ok;  ///< the worse of the two
};

/// Throws std::invalid_argument when the thresholds are not 1 <= warn < critical <= 100.
void check_thresholds(const Thresholds& t);
[[nodiscard]] CapacityAssessment assess(const StorageStats& s, const Thresholds& t);

}  // namespace yap::storage
