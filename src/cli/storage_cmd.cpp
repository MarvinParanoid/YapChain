// SPDX-License-Identifier: Apache-2.0
// yap storage status|expand (ADR-0032): LMDB capacity of the database in <home>/data.
//
// status — read-only; works on a stopped database and next to a running yapd on the same host (LMDB readers).
// expand — offline only: takes yapd's exclusive writer lock, so it refuses while yapd or any other writer or
//          maintenance holds the database. verify-state runs before and after; the new capacity is recorded by
//          one write that rewrites the metadata record with its own value (no content change); the content
//          digest, height and state root must be identical afterwards. A smaller size is refused (never shrinks).
#include <CLI11.hpp>

#include <chrono>
#include <iostream>
#include <stdexcept>

#include "commands.hpp"
#include "yap/chain/recovery.hpp"
#include "yap/chain/store_layout.hpp"
#include "yap/common/hex.hpp"
#include "yap/crypto/hash.hpp"
#include "yap/storage/capacity.hpp"
#include "yap/storage/lmdb_store.hpp"
#include "yap/storage/storage_monitor.hpp"

namespace yap::cli {
namespace {

void require_database(const Context& ctx) {
    if (!std::filesystem::exists(ctx.data_dir() / "data.mdb")) {
        throw CliError(kExitRejected, "no database at " + ctx.data_dir().string());
    }
}

/// SHA-256 over every table, in table and key order, each entry length-prefixed: identical iff the content is.
Hash32 content_digest(const storage::KvStore& s) {
    crypto::Sha256 h;
    auto u64 = [&h](std::uint64_t v) {
        Byte b[8];
        for (int i = 7; i >= 0; --i) {
            b[i] = static_cast<Byte>(v & 0xFF);
            v >>= 8;
        }
        h.update(ByteView(b, 8));
    };
    for (std::size_t t = 0; t < storage::kTableCount; ++t) {
        u64(t);
        s.for_each(static_cast<storage::Table>(t), [&](const Bytes& k, const Bytes& v) {
            u64(k.size());
            h.update(k);
            u64(v.size());
            h.update(v);
        });
    }
    return h.finalize();
}

std::uint64_t mib_of(std::uint64_t bytes) { return bytes >> 20; }

}  // namespace

void register_storage(CLI::App& app, Context& ctx) {
    auto* st = app.add_subcommand("storage", "LMDB capacity of <home>/data (ADR-0032)");
    st->require_subcommand(1);

    auto* status = st->add_subcommand("status", "Capacity, utilisation and file system space (read-only)");
    auto json = std::make_shared<bool>(false);
    auto warn = std::make_shared<std::string>("80");
    auto crit = std::make_shared<std::string>("90");
    status->add_flag("--json", *json, "One JSON object (format yap-storage-status/1)");
    status->add_option("--warn-percent", *warn, "Warning level, % of map or file system used")->capture_default_str();
    status->add_option("--critical-percent", *crit, "Critical level, %")->capture_default_str();
    status->callback([&ctx, json, warn, crit] {
        storage::Thresholds t;
        try {
            t.warn_percent = storage::parse_percent(*warn, "--warn-percent");
            t.critical_percent = storage::parse_percent(*crit, "--critical-percent");
            storage::check_thresholds(t);
        } catch (const std::invalid_argument& e) {
            throw CliError(kExitUsage, e.what());
        }
        require_database(ctx);
        storage::LmdbStore::Options o{ctx.data_dir()};
        o.read_only = true;
        o.create = false;
        storage::LmdbStore store(o);
        const auto s = store.stats();
        const auto a = storage::assess(s, t);
        if (*json) {
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count();
            std::cout << storage::status_json(s, a, t, now, std::nullopt, std::nullopt) << "\n";
            return;
        }
        out("level", storage::level_name(a.level));
        out("map_level", storage::level_name(a.map_level));
        out("fs_level", storage::level_name(a.fs_level));
        out("disk_limited", a.disk_limited ? "true" : "false");
        out("capacity_mib", mib_of(s.capacity_bytes));
        out("page_size", s.page_size);
        out("high_water_pages", s.high_water_pages);
        out("free_pages", s.free_pages);
        out("reusable_free_pages", s.reusable_free_pages);
        out("last_commit_freed_pages", s.last_commit_freed_pages);
        out("used_pages", a.used_pages);
        out("map_used_percent", std::to_string(a.map_utilization * 100.0).substr(0, 6));
        out("map_projected_percent", std::to_string(a.projected_utilization * 100.0).substr(0, 6));
        out("next_commit_headroom_mib", mib_of(a.next_commit_headroom_bytes));
        out("headroom_mib", mib_of(a.headroom_bytes));
        out("file_logical_bytes", s.file_logical_bytes);
        out("file_physical_bytes", s.file_physical_bytes);
        if (s.fs_available_bytes) out("fs_available_bytes", *s.fs_available_bytes);
        if (a.fs_utilization) out("fs_used_percent", std::to_string(*a.fs_utilization * 100.0).substr(0, 6));
        for (std::size_t i = 0; i < storage::kTableCount; ++i) {
            const std::string name(storage::table_name(static_cast<storage::Table>(i)));
            out("table_" + name + "_entries", s.tables[i].entries);
        }
    });

    auto* ex = st->add_subcommand("expand", "Offline: raise the recorded map size, verified before and after");
    auto size = std::make_shared<std::string>();
    ex->add_option("--map-size-mib", *size, "New map size in MiB (16..1048576; never smaller than recorded)")->required();
    ex->callback([&ctx, size] {
        std::uint64_t want = 0;
        try {
            want = storage::parse_map_size_mib(*size);
        } catch (const std::invalid_argument& e) {
            throw CliError(kExitUsage, e.what());
        }
        require_database(ctx);
        Hash32 digest_before{};
        std::uint64_t height = 0;
        Hash32 root{};
        std::uint64_t recorded_before = 0;
        {
            storage::LmdbStore::Options o{ctx.data_dir()};
            o.create = false;
            o.map_size = want;  // in-process only until a commit; refused below if smaller than recorded
            storage::LmdbStore store(o);  // the exclusive writer lock: refuses a running yapd or other maintenance
            recorded_before = store.recorded_map_size();
            if (want < recorded_before) {
                throw CliError(kExitRejected, "the database recorded " + std::to_string(mib_of(recorded_before)) +
                                                  " MiB; a map is never shrunk (asked for " +
                                                  std::to_string(mib_of(want)) + " MiB)");
            }
            const auto before = chain::verify_state(store);  // read-only full verification
            height = before.height;
            root = before.state_root;
            digest_before = content_digest(store);
            out("verify_before", "ok");
            if (want == recorded_before) {
                out("status", "unchanged");
                out("map_size_mib", mib_of(want));
                out("height", height);
                out("state_root", to_hex(root));
                return;
            }
            const auto key = chain::meta_key();
            const auto meta = store.get(storage::Table::Meta, key);
            if (!meta) throw CliError(kExitRejected, "the database has no metadata record (not initialised)");
            storage::WriteBatch b;
            b.expect(storage::Table::Meta, key, *meta);  // CAS: nothing else may have changed it
            b.put(storage::Table::Meta, key, *meta);     // same value: LMDB writes the meta page with the new size
            store.write(b);
        }
        {
            storage::LmdbStore::Options o{ctx.data_dir()};
            o.create = false;
            o.map_size = want;
            storage::LmdbStore store(o);  // writer lock again for the check
            if (store.recorded_map_size() != want) {
                throw CliError(kExitStorage, "the new map size was not recorded (" +
                                                 std::to_string(store.recorded_map_size()) + " bytes)");
            }
            const auto after = chain::verify_state(store);
            const auto digest_after = content_digest(store);
            if (after.height != height || after.state_root != root || digest_after != digest_before) {
                throw CliError(kExitStorage, "content changed during expansion (height, state root or digest)");
            }
        }
        out("verify_after", "ok");
        out("status", "expanded");
        out("map_size_before_mib", mib_of(recorded_before));
        out("map_size_mib", mib_of(want));
        out("height", height);
        out("state_root", to_hex(root));
        out("content_sha256", to_hex(digest_before));
    });
}

}  // namespace yap::cli
