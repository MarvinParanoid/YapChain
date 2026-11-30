// SPDX-License-Identifier: Apache-2.0
//
// Storage monitoring for yapd (ADR-0032 §7): periodic LmdbStore::stats(), the assessed level, a log line on every
// level change, and an atomically replaced status file that operational tooling reads instead of opening the
// live LMDB. Purely diagnostic: it never throws into its caller and never stops the node.
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>

#include "yap/storage/capacity.hpp"

namespace yap::storage {

class LmdbStore;

/// One JSON object (single line) describing the stats and their assessment. `height` and `pid` are optional.
[[nodiscard]] std::string status_json(const StorageStats& s, const CapacityAssessment& a, const Thresholds& t,
                                      std::int64_t unix_ms, std::optional<std::uint64_t> height,
                                      std::optional<long> pid);

/// Human-readable one-line summary for logs.
[[nodiscard]] std::string status_summary(const StorageStats& s, const CapacityAssessment& a);

class StorageMonitor {
public:
    struct Options {
        std::filesystem::path status_file;  ///< empty: no file
        Thresholds thresholds;
        std::chrono::milliseconds min_interval{60'000};  ///< between two stats() walks, except on force
        std::function<void(const std::string&)> log;
    };
    /// `store` must outlive the monitor. Throws std::invalid_argument for invalid thresholds.
    StorageMonitor(const LmdbStore& store, Options options);

    /// Called after a durable commit (or at start-up with force = true). Never throws.
    void on_commit(std::uint64_t height, bool force = false) noexcept;

    [[nodiscard]] StorageLevel level() const noexcept { return level_; }
    [[nodiscard]] std::size_t checks() const noexcept { return checks_; }

private:
    const LmdbStore& store_;
    Options opts_;
    StorageLevel level_ = StorageLevel::Ok;
    bool first_ = true;
    bool file_error_logged_ = false;
    std::size_t checks_ = 0;
    std::chrono::steady_clock::time_point last_{};
};

}  // namespace yap::storage
