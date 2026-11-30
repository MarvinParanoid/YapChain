// SPDX-License-Identifier: Apache-2.0
#include "yap/storage/storage_monitor.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <stdexcept>

#include "yap/storage/lmdb_store.hpp"

namespace yap::storage {
namespace {

std::string fixed(double v, int digits) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.*f", digits, v);
    return buf;
}

std::string mib(std::uint64_t bytes) { return fixed(static_cast<double>(bytes) / (1024.0 * 1024.0), 1) + " MiB"; }

std::string opt_u64(const std::optional<std::uint64_t>& v) { return v ? std::to_string(*v) : "null"; }

/// Writes `data` to `path` atomically (temporary file in the same directory, then rename). No fsync: the file is
/// diagnostic and rewritten periodically.
void write_replace(const std::filesystem::path& path, const std::string& data) {
    const auto tmp = path.string() + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) throw std::runtime_error("open " + tmp + ": " + std::strerror(errno));
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            const int err = errno;
            ::close(fd);
            ::unlink(tmp.c_str());
            throw std::runtime_error("write " + tmp + ": " + std::strerror(err));
        }
        off += static_cast<std::size_t>(n);
    }
    if (::close(fd) != 0) {
        const int err = errno;
        ::unlink(tmp.c_str());
        throw std::runtime_error("close " + tmp + ": " + std::strerror(err));
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        const int err = errno;
        ::unlink(tmp.c_str());
        throw std::runtime_error("rename " + tmp + ": " + std::strerror(err));
    }
}

}  // namespace

std::string status_json(const StorageStats& s, const CapacityAssessment& a, const Thresholds& t, std::int64_t unix_ms,
                        std::optional<std::uint64_t> height, std::optional<long> pid) {
    std::string tables;
    for (std::size_t i = 0; i < kTableCount; ++i) {
        if (!tables.empty()) tables += ",";
        tables += "\"" + std::string(table_name(static_cast<Table>(i))) + "\":{\"entries\":" +
                  std::to_string(s.tables[i].entries) + ",\"pages\":" + std::to_string(s.tables[i].pages) + "}";
    }
    std::string j = "{\"format\":\"yap-storage-status/1\"";
    j += ",\"unix_ms\":" + std::to_string(unix_ms);
    j += ",\"height\":" + (height ? std::to_string(*height) : std::string("null"));
    j += ",\"pid\":" + (pid ? std::to_string(*pid) : std::string("null"));
    j += ",\"level\":\"" + std::string(level_name(a.level)) + "\"";
    j += ",\"map_level\":\"" + std::string(level_name(a.map_level)) + "\"";
    j += ",\"fs_level\":\"" + std::string(level_name(a.fs_level)) + "\"";
    j += ",\"disk_limited\":" + std::string(a.disk_limited ? "true" : "false");
    j += ",\"warn_percent\":" + std::to_string(t.warn_percent);
    j += ",\"critical_percent\":" + std::to_string(t.critical_percent);
    j += ",\"page_size\":" + std::to_string(s.page_size);
    j += ",\"capacity_bytes\":" + std::to_string(s.capacity_bytes);
    j += ",\"recorded_capacity_bytes\":" + std::to_string(s.recorded_capacity_bytes);
    j += ",\"requested_capacity_bytes\":" + std::to_string(s.requested_capacity_bytes);
    j += ",\"high_water_pages\":" + std::to_string(s.high_water_pages);
    j += ",\"free_pages\":" + std::to_string(s.free_pages);
    j += ",\"reusable_free_pages\":" + std::to_string(s.reusable_free_pages);
    j += ",\"last_commit_freed_pages\":" + std::to_string(s.last_commit_freed_pages);
    j += ",\"used_pages\":" + std::to_string(a.used_pages);
    j += ",\"capacity_pages\":" + std::to_string(a.capacity_pages);
    j += ",\"headroom_bytes\":" + std::to_string(a.headroom_bytes);
    j += ",\"map_utilization\":" + fixed(a.map_utilization, 6);
    j += ",\"projected_utilization\":" + fixed(a.projected_utilization, 6);
    j += ",\"next_commit_headroom_bytes\":" + std::to_string(a.next_commit_headroom_bytes);
    j += ",\"fs_utilization\":" + (a.fs_utilization ? fixed(*a.fs_utilization, 6) : std::string("null"));
    j += ",\"file_logical_bytes\":" + std::to_string(s.file_logical_bytes);
    j += ",\"file_physical_bytes\":" + std::to_string(s.file_physical_bytes);
    j += ",\"fs_total_bytes\":" + opt_u64(s.fs_total_bytes);
    j += ",\"fs_available_bytes\":" + opt_u64(s.fs_available_bytes);
    j += ",\"tables\":{" + tables + "}}";
    return j;
}

std::string status_summary(const StorageStats& s, const CapacityAssessment& a) {
    std::string out = "storage " + std::string(level_name(a.level)) + ": map " + fixed(a.map_utilization * 100.0, 1) +
                      " % used of " + mib(s.capacity_bytes) + ", " + fixed(a.projected_utilization * 100.0, 1) +
                      " % after a commit like the last (headroom " + mib(a.headroom_bytes) + ", free pages " +
                      std::to_string(s.free_pages) + " of which reusable " + std::to_string(s.reusable_free_pages) +
                      ", file " + mib(s.file_logical_bytes) + ")";
    if (a.fs_utilization) {
        out += ", file system " + fixed(*a.fs_utilization * 100.0, 1) + " % used (" +
               mib(s.fs_available_bytes.value_or(0)) + " available)";
    }
    if (a.disk_limited) out += ", DISK-LIMITED: the file system has less room than the map";
    return out;
}

StorageMonitor::StorageMonitor(const LmdbStore& store, Options options) : store_(store), opts_(std::move(options)) {
    check_thresholds(opts_.thresholds);
}

void StorageMonitor::on_commit(std::uint64_t height, bool force) noexcept {
    try {
        const auto now = std::chrono::steady_clock::now();
        if (!force && !first_ && now - last_ < opts_.min_interval) return;
        last_ = now;
        const auto s = store_.stats();
        const auto a = assess(s, opts_.thresholds);
        ++checks_;
        const bool changed = first_ || a.level != level_;
        if (changed && opts_.log) {
            std::string line = status_summary(s, a);
            if (!first_) line = "storage level " + std::string(level_name(level_)) + " -> " + std::string(level_name(a.level)) + "; " + line;
            if (a.map_level != StorageLevel::Ok) {
                line += "; remedy: stop the node and raise the map (yap storage expand / YAPD_MAP_SIZE_MIB, ADR-0032)";
            }
            if (a.fs_level != StorageLevel::Ok || a.disk_limited) line += "; remedy: free or add disk space";
            opts_.log(line);
        }
        level_ = a.level;
        first_ = false;
        if (!opts_.status_file.empty()) {
            const auto unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count();
            try {
                write_replace(opts_.status_file,
                              status_json(s, a, opts_.thresholds, unix_ms, height, static_cast<long>(::getpid())) + "\n");
                file_error_logged_ = false;
            } catch (const std::exception& e) {
                if (!file_error_logged_ && opts_.log) opts_.log(std::string("storage status file not written: ") + e.what());
                file_error_logged_ = true;
            }
        }
    } catch (const std::exception& e) {
        try {
            if (opts_.log) opts_.log(std::string("storage check failed (diagnostic only): ") + e.what());
        } catch (...) {  // diagnostics never escape
        }
    } catch (...) {
        try {
            if (opts_.log) opts_.log("storage check failed (diagnostic only)");
        } catch (...) {
        }
    }
}

}  // namespace yap::storage
