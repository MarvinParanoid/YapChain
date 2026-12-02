// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <sched.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fstream>

#include <algorithm>
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <thread>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "temp_dir.hpp"
#include "yap/storage/lmdb_store.hpp"
#include "yap/storage/storage_monitor.hpp"

using namespace yap;
using namespace yap::storage;

namespace {

std::map<Bytes, Bytes, BytesLess> dump(const KvStore& s, Table t) {
    std::map<Bytes, Bytes, BytesLess> out;
    s.for_each(t, [&](const Bytes& k, const Bytes& v) { out.emplace(k, v); });
    return out;
}

/// Behaviour every KvStore must share (run against MemoryStore and LmdbStore).
void contract(KvStore& s) {
    WriteBatch b;
    b.put(Table::State, {0x01, 0x00}, {0xAA});
    b.put(Table::State, {0x00}, {});                // empty value is allowed
    b.put(Table::State, {0x01}, {0xBB, 0x00, 0xCC});
    b.put(Table::State, {0xFF, 0xFF}, {1});
    b.put(Table::Smt, {0x01}, {0x99});              // same key, different table
    b.erase(Table::State, {0x42});                  // erasing a missing key is a no-op
    s.write(b);

    CHECK(s.get(Table::State, Bytes{0x01}) == Bytes{0xBB, 0x00, 0xCC});
    CHECK(s.get(Table::Smt, Bytes{0x01}) == Bytes{0x99});
    CHECK(s.get(Table::State, Bytes{0x00}) == Bytes{});
    CHECK_FALSE(s.get(Table::Meta, Bytes{0x01}).has_value());
    // Binary keys in unsigned lexicographic order: 00 < 01 < 01 00 < ff ff.
    const auto st = dump(s, Table::State);
    std::vector<Bytes> keys;
    s.for_each(Table::State, [&](const Bytes& k, const Bytes&) { keys.push_back(k); });
    CHECK(keys == std::vector<Bytes>{{0x00}, {0x01}, {0x01, 0x00}, {0xFF, 0xFF}});

    WriteBatch b2;
    b2.erase(Table::State, {0x01});
    b2.put(Table::State, {0x01, 0x00}, {0xAB});
    s.write(b2);
    CHECK_FALSE(s.get(Table::State, Bytes{0x01}).has_value());
    CHECK(s.get(Table::State, Bytes{0x01, 0x00}) == Bytes{0xAB});

    // A batch interrupted inside the transaction leaves no trace.
    const auto before = dump(s, Table::State);
    set_fault_hook([](std::string_view p) {
        if (p == "boom") throw std::runtime_error("injected");
    });
    WriteBatch b3;
    b3.put(Table::State, {0x05}, {5});
    b3.erase(Table::State, {0x00});
    b3.mark("boom");
    b3.put(Table::State, {0x06}, {6});
    CHECK_THROWS_AS(s.write(b3), std::runtime_error);
    set_fault_hook({});
    CHECK(dump(s, Table::State) == before);

    // Preconditions (compare-and-swap) are checked inside the transaction.
    WriteBatch cas_ok;
    cas_ok.expect(Table::State, {0x01, 0x00}, Bytes{0xAB});
    cas_ok.expect(Table::Meta, {0x09}, std::nullopt);
    cas_ok.put(Table::Meta, {0x09}, {9});
    CHECK_NOTHROW(s.write(cas_ok));
    const auto after_cas = dump(s, Table::Meta);
    WriteBatch cas_bad;
    cas_bad.put(Table::State, {0x07}, {7});
    cas_bad.expect(Table::Meta, {0x09}, std::nullopt);  // no longer absent
    CHECK_THROWS_AS(s.write(cas_bad), StorageConflict);
    WriteBatch cas_bad2;
    cas_bad2.expect(Table::State, {0x01, 0x00}, Bytes{0xAC});  // wrong value
    cas_bad2.put(Table::State, {0x07}, {7});
    CHECK_THROWS_AS(s.write(cas_bad2), StorageConflict);
    CHECK_FALSE(s.get(Table::State, Bytes{0x07}).has_value());
    CHECK(dump(s, Table::Meta) == after_cas);

    // A snapshot keeps seeing the moment it was taken and is read-only.
    const auto snap = s.snapshot();
    const auto frozen = dump(*snap, Table::State);
    WriteBatch later;
    later.put(Table::State, {0x55}, {5});
    s.write(later);
    CHECK(dump(*snap, Table::State) == frozen);
    CHECK_FALSE(snap->get(Table::State, Bytes{0x55}).has_value());
    CHECK(s.get(Table::State, Bytes{0x55}) == Bytes{5});
    CHECK_THROWS_AS(snap->write(later), StorageError);
    CHECK(dump(*snap->snapshot(), Table::State) == frozen);  // snapshot of a snapshot: same moment
}

}  // namespace

TEST_CASE("KvStore contract: MemoryStore", "[storage]") {
    MemoryStore s;
    contract(s);
}

TEST_CASE("KvStore contract: LmdbStore", "[storage][lmdb]") {
    test::TempDir dir;
    LmdbStore s({dir.path()});
    contract(s);
}

TEST_CASE("WriteBatch rejects empty keys", "[storage]") {
    WriteBatch b;
    CHECK_THROWS_AS(b.put(Table::State, {}, {1}), std::invalid_argument);
    CHECK_THROWS_AS(b.erase(Table::State, {}), std::invalid_argument);
}

TEST_CASE("only one writer may open an LMDB database; readers may join", "[storage][lmdb]") {
    test::TempDir dir;
    LmdbStore writer({dir.path()});
    CHECK_THROWS_AS(LmdbStore({dir.path()}), StorageError);  // second writer, even in-process
    LmdbStore::Options ro{dir.path()};
    ro.read_only = true;
    ro.create = false;
    CHECK_NOTHROW(LmdbStore(ro));
}

TEST_CASE("LMDB data survives closing and reopening", "[storage][lmdb]") {
    test::TempDir dir;
    {
        LmdbStore s({dir.path()});
        WriteBatch b;
        for (Byte i = 1; i < 100; ++i) b.put(Table::State, {i}, Bytes(i, i));
        s.write(b);
    }
    LmdbStore s({dir.path()});
    CHECK(dump(s, Table::State).size() == 99);
    CHECK(s.get(Table::State, Bytes{42}) == Bytes(42, 42));
}

TEST_CASE("LMDB read-only mode refuses writes and never creates", "[storage][lmdb]") {
    test::TempDir dir;
    {
        LmdbStore s({dir.path()});
        WriteBatch b;
        b.put(Table::Meta, {1}, {2});
        s.write(b);
    }
    LmdbStore::Options ro{dir.path()};
    ro.read_only = true;
    LmdbStore s(ro);
    CHECK(s.get(Table::Meta, Bytes{1}) == Bytes{2});
    WriteBatch b;
    b.put(Table::Meta, {1}, {3});
    CHECK_THROWS_AS(s.write(b), StorageError);

    LmdbStore::Options missing{dir.path() / "nope"};
    missing.create = false;
    CHECK_THROWS_AS(LmdbStore(missing), StorageError);
}

TEST_CASE("LMDB MAP_FULL aborts the batch and keeps the previous data", "[storage][lmdb]") {
    test::TempDir dir;
    LmdbStore::Options small{dir.path()};
    small.map_size = 256 * 1024;
    {
        LmdbStore s(small);
        WriteBatch ok;
        ok.put(Table::State, {1}, Bytes(100, 7));
        s.write(ok);
        WriteBatch huge;
        for (std::uint32_t i = 0; i < 200; ++i) {
            huge.put(Table::State, {static_cast<Byte>(i >> 8), static_cast<Byte>(i), 0x10}, Bytes(4096, 1));
        }
        CHECK_THROWS_AS(s.write(huge), StorageFull);
        CHECK(dump(s, Table::State).size() == 1);  // nothing from the failed batch
        CHECK(s.get(Table::State, Bytes{1}) == Bytes(100, 7));
    }
    // Reopening with a larger map makes the same batch fit.
    LmdbStore::Options big{dir.path()};
    big.map_size = 64 * 1024 * 1024;
    LmdbStore s(big);
    WriteBatch huge;
    for (std::uint32_t i = 0; i < 200; ++i) huge.put(Table::State, {static_cast<Byte>(i >> 8), static_cast<Byte>(i), 0x10}, Bytes(4096, 1));
    CHECK_NOTHROW(s.write(huge));
    CHECK(dump(s, Table::State).size() == 201);
}

TEST_CASE("LMDB readers see consistent snapshots while one writer commits", "[storage][lmdb]") {
    // Each batch moves value between keys while keeping the total constant; a reader scanning
    // from one snapshot must always see the same total.
    test::TempDir dir;
    LmdbStore s({dir.path()});
    auto encode = [](std::uint32_t v) { return Bytes{static_cast<Byte>(v >> 24), static_cast<Byte>(v >> 16),
                                                     static_cast<Byte>(v >> 8), static_cast<Byte>(v)}; };
    auto decode = [](const Bytes& b) {
        return (std::uint32_t{b[0]} << 24) | (std::uint32_t{b[1]} << 16) | (std::uint32_t{b[2]} << 8) | b[3];
    };
    constexpr std::uint32_t kKeys = 16;
    constexpr std::uint32_t kEach = 1000;
    WriteBatch init;
    for (Byte k = 0; k < kKeys; ++k) init.put(Table::State, {static_cast<Byte>(k + 1)}, encode(kEach));
    s.write(init);

    std::atomic<bool> stop{false};
    std::atomic<int> bad{0};
    std::atomic<int> scans{0};
    std::atomic<int> readers_running{0};
    std::vector<std::thread> readers;
    for (int r = 0; r < 3; ++r) {
        readers.emplace_back([&] {
            bool first = true;
            while (!stop.load()) {
                std::uint64_t total = 0;
                s.for_each(Table::State, [&](const Bytes&, const Bytes& v) { total += decode(v); });
                if (total != kKeys * kEach) bad.fetch_add(1);
                scans.fetch_add(1);
                if (first) {
                    readers_running.fetch_add(1);
                    first = false;
                }
            }
        });
    }
    // The writer starts only once every reader is scanning, so the commits below always overlap with reads
    // (on a loaded host the readers could otherwise be scheduled only after the last commit).
    while (readers_running.load() < 3) std::this_thread::yield();
    for (std::uint32_t i = 0; i < 300; ++i) {
        const Byte from = static_cast<Byte>(1 + i % kKeys);
        const Byte to = static_cast<Byte>(1 + (i * 7 + 3) % kKeys);
        if (from == to) continue;
        const auto fv = decode(*s.get(Table::State, Bytes{from}));
        const auto tv = decode(*s.get(Table::State, Bytes{to}));
        const std::uint32_t amount = fv / 2;
        WriteBatch b;
        b.put(Table::State, {from}, encode(fv - amount));
        b.put(Table::State, {to}, encode(tv + amount));
        s.write(b);
    }
    stop = true;
    for (auto& t : readers) t.join();
    CHECK(bad.load() == 0);
    CHECK(scans.load() > 0);
}

TEST_CASE("fault points are reported in order", "[storage]") {
    for (int impl = 0; impl < 2; ++impl) {
        test::TempDir dir;
        std::unique_ptr<KvStore> s;
        if (impl == 0) {
            s = std::make_unique<MemoryStore>();
        } else {
            s = std::make_unique<LmdbStore>(LmdbStore::Options{dir.path()});
        }
        std::vector<std::string> seen;
        set_fault_hook([&](std::string_view p) { seen.emplace_back(p); });
        WriteBatch b;
        b.put(Table::State, {1}, {1});
        b.mark("mid");
        b.put(Table::State, {2}, {2});
        s->write(b);
        set_fault_hook({});
        CHECK(seen == std::vector<std::string>{"before_txn", "mid", "before_commit", "after_commit"});
    }
}

TEST_CASE("a truncated LMDB data file is refused instead of crashing", "[storage][lmdb][audit]") {
    // Audit M1.5: `truncate -s 20000 data.mdb` made every command die with SIGBUS.
    test::TempDir dir;
    {
        LmdbStore s({dir.path()});
        WriteBatch b;
        for (std::uint32_t i = 0; i < 3000; ++i) {
            b.put(Table::State, {static_cast<Byte>(i >> 8), static_cast<Byte>(i), 1}, Bytes(100, 7));
        }
        s.write(b);
    }
    const auto file = dir.path() / "data.mdb";
    REQUIRE(std::filesystem::file_size(file) > 20000);
    REQUIRE(::truncate(file.c_str(), 20000) == 0);
    CHECK_THROWS_AS(LmdbStore({dir.path()}), StorageError);
    LmdbStore::Options ro{dir.path()};
    ro.read_only = true;
    ro.create = false;
    CHECK_THROWS_AS(LmdbStore(ro), StorageError);
}

TEST_CASE("a killed reader's slot is cleared before the next write; pages stay reusable (audit M6)", "[storage][lmdb]") {
    test::TempDir dir;
    LmdbStore writer({dir.path()});
    const auto churn = [&](int rounds) {
        for (int i = 0; i < rounds; ++i) {  // rewrite the same keys: freed pages must be reused
            WriteBatch b;
            for (Byte k = 0; k < 8; ++k) b.put(Table::State, {k}, Bytes(4000, static_cast<Byte>(i)));
            writer.write(b);
        }
    };
    churn(5);
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        // A reader that dies holding a snapshot (e.g. `yap query` killed, OOM): its reader slot stays.
        LmdbStore::Options ro{dir.path()};
        ro.read_only = true;
        ro.create = false;
        LmdbStore reader(ro);
        const auto snap = reader.snapshot();
        (void)snap->get(Table::State, Bytes{0});
        ::raise(SIGKILL);
    }
    int status = 0;
    REQUIRE(::waitpid(child, &status, 0) == child);
    REQUIRE(WIFSIGNALED(status));
    churn(400);
    CHECK(writer.stale_readers_cleared() == 1);
    // Without the check the snapshot would pin every page freed since: about 400 x 8 x 4 KB = 12.5 MB.
    CHECK(std::filesystem::file_size(dir.path() / "data.mdb") < 2u * 1024 * 1024);
}

TEST_CASE("an existing but empty or truncated data file is refused, never re-created (audit L9)", "[storage][lmdb]") {
    for (const std::size_t size : {std::size_t{0}, std::size_t{4096}}) {
        test::TempDir dir;
        { std::ofstream(dir.path() / "data.mdb", std::ios::binary) << std::string(size, '\0'); }
        CHECK_THROWS_AS(LmdbStore({dir.path()}), StorageError);
        CHECK(std::filesystem::file_size(dir.path() / "data.mdb") == size);  // untouched
    }
    test::TempDir fresh;  // a new directory is still created normally
    CHECK_NOTHROW(LmdbStore({fresh.path()}));
}

TEST_CASE("a lockless read-only open of a live database is refused (audit L8)", "[storage][lmdb]") {
    test::TempDir dir;
    LmdbStore::Options ro{dir.path()};
    ro.read_only = true;
    ro.create = false;
    {
        LmdbStore writer({dir.path()});
        // lock.mdb not writable for the reader (as on a read-only mount): LMDB could not coordinate with
        // the live writer, so the open must fail instead of reading pages the writer may be reusing.
        std::filesystem::permissions(dir.path() / "lock.mdb", std::filesystem::perms::owner_write,
                                     std::filesystem::perm_options::remove);
        try {
            LmdbStore r(ro);
            FAIL("a lockless reader opened a database held by a writer");
        } catch (const StorageError& e) {
            CHECK(std::string(e.what()).find("without LMDB's reader lock") != std::string::npos);
        }
        std::filesystem::permissions(dir.path() / "lock.mdb", std::filesystem::perms::owner_write,
                                     std::filesystem::perm_options::add);
        CHECK_NOTHROW(LmdbStore(ro));  // a reader that can use lock.mdb joins the live writer (LMDB's concurrency)
    }
}

// ---------------------------------------------------------------- capacity (ADR-0032)

namespace {
constexpr std::size_t kMiB = std::size_t{1} << 20;

LmdbStore::Options writer(const std::filesystem::path& dir, std::size_t map) {
    LmdbStore::Options o{dir};
    o.map_size = map;
    return o;
}

LmdbStore::Options reader(const std::filesystem::path& dir) {
    LmdbStore::Options o{dir};
    o.read_only = true;
    o.create = false;
    o.map_size = 0;  // ignored by a read-only open
    return o;
}

void put_one(LmdbStore& s, Byte k) {
    WriteBatch b;
    b.put(Table::State, {k}, Bytes(10, k));
    s.write(b);
}
}  // namespace

TEST_CASE("a larger requested map is recorded at the next commit and kept by later opens", "[storage][lmdb][capacity]") {
    test::TempDir dir;
    {
        LmdbStore s(writer(dir.path(), 32 * kMiB));
        CHECK(s.map_size() == 32 * kMiB);
        put_one(s, 1);
    }
    {
        LmdbStore s(writer(dir.path(), 64 * kMiB));
        CHECK(s.recorded_map_size() == 32 * kMiB);
        CHECK(s.map_size() == 64 * kMiB);  // effective at once in this process
        CHECK(!s.kept_larger_recorded_size());
        put_one(s, 2);  // LMDB records the increase with this commit
    }
    {
        LmdbStore ro(reader(dir.path()));
        CHECK(ro.map_size() == 64 * kMiB);
        CHECK(ro.recorded_map_size() == 64 * kMiB);
    }
    {
        // A larger request without any commit is not recorded (LMDB writes no meta page for an empty txn).
        LmdbStore s(writer(dir.path(), 128 * kMiB));
        CHECK(s.map_size() == 128 * kMiB);
    }
    LmdbStore ro(reader(dir.path()));
    CHECK(ro.map_size() == 64 * kMiB);
}

TEST_CASE("a smaller request never shrinks a database (no silent capacity loss)", "[storage][lmdb][capacity]") {
    test::TempDir dir;
    {
        LmdbStore s(writer(dir.path(), 64 * kMiB));
        put_one(s, 1);
    }
    {
        // Before ADR-0032 this open mapped exactly 16 MiB: a database expanded to 64 MiB lost capacity.
        LmdbStore s(writer(dir.path(), 16 * kMiB));
        CHECK(s.map_size() == 64 * kMiB);
        CHECK(s.recorded_map_size() == 64 * kMiB);
        CHECK(s.kept_larger_recorded_size());
        put_one(s, 2);
    }
    LmdbStore ro(reader(dir.path()));
    CHECK(ro.map_size() == 64 * kMiB);
    CHECK(dump(ro, Table::State).size() == 2);
}

TEST_CASE("the map is address space: the data file holds only written pages", "[storage][lmdb][capacity]") {
    test::TempDir dir;
    LmdbStore s(writer(dir.path(), std::size_t{16} << 30));  // the 16 GiB default
    put_one(s, 1);
    const auto st = s.stats();
    CHECK(st.capacity_bytes == std::uint64_t{16} << 30);
    CHECK(st.file_logical_bytes < 1 * kMiB);
    CHECK(st.file_physical_bytes < 1 * kMiB);
    CHECK(st.file_logical_bytes == st.high_water_pages * st.page_size);
}

TEST_CASE("stats: pages, freelist reuse, tables, file system", "[storage][lmdb][capacity]") {
    test::TempDir dir;
    LmdbStore s(writer(dir.path(), 64 * kMiB));
    auto filled = [&](Byte tag) {
        WriteBatch b;
        for (std::uint32_t i = 0; i < 2000; ++i) {
            b.put(Table::Smt, {tag, static_cast<Byte>(i >> 8), static_cast<Byte>(i)}, Bytes(200, tag));
        }
        s.write(b);
    };
    filled(1);
    const auto before = s.stats();
    CHECK(before.page_size >= 4096);
    CHECK(before.tables[static_cast<std::size_t>(Table::Smt)].entries == 2000);
    CHECK(before.tables[static_cast<std::size_t>(Table::Smt)].pages > 50);
    CHECK(before.tables[static_cast<std::size_t>(Table::State)].entries == 0);
    REQUIRE(before.fs_total_bytes);
    REQUIRE(before.fs_available_bytes);
    CHECK(*before.fs_available_bytes <= *before.fs_total_bytes);

    WriteBatch del;
    for (std::uint32_t i = 0; i < 2000; ++i) del.erase(Table::Smt, {1, static_cast<Byte>(i >> 8), static_cast<Byte>(i)});
    s.write(del);
    // Pages freed by the last commit are still referenced by the previous meta page: free, not reusable.
    const auto just_deleted = s.stats();
    CHECK(just_deleted.free_pages > 50);
    CHECK(just_deleted.reusable_free_pages + 50 < just_deleted.free_pages);
    CHECK(just_deleted.last_commit_freed_pages > 50);  // the delete's own freed pages: the next commit's estimate
    put_one(s, 9);  // a later transaction makes the freed pages reusable
    const auto after = s.stats();
    CHECK(after.tables[static_cast<std::size_t>(Table::Smt)].entries == 0);
    CHECK(after.free_pages > 50);
    CHECK(after.reusable_free_pages > 50);
    const auto a = assess(after, {80, 90});
    CHECK(a.used_pages < after.high_water_pages);  // free pages are not counted as used
    CHECK(a.headroom_bytes > (a.capacity_pages - after.high_water_pages) * after.page_size);

    // Refilling reuses the freed pages: the file does not grow by the size of the data again.
    filled(2);
    const auto refill = s.stats();
    CHECK(refill.high_water_pages < before.high_water_pages + before.tables[static_cast<std::size_t>(Table::Smt)].pages / 2);
}

TEST_CASE("a reader that maps less than a writer later allocated gets a clear error", "[storage][lmdb][capacity]") {
    test::TempDir dir;
    {
        LmdbStore s(writer(dir.path(), 16 * kMiB));
        put_one(s, 1);
    }
    LmdbStore ro(reader(dir.path()));  // maps the recorded 16 MiB
    CHECK(ro.map_size() == 16 * kMiB);
    {
        // A writer (another process in practice) enlarges the map and allocates past the reader's map.
        const pid_t pid = ::fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            try {
                LmdbStore s(writer(dir.path(), 64 * kMiB));
                WriteBatch b;
                for (std::uint32_t i = 0; i < 6000; ++i) b.put(Table::State, {2, static_cast<Byte>(i >> 8), static_cast<Byte>(i)}, Bytes(4000, 2));
                s.write(b);
                ::_exit(0);
            } catch (...) {
                ::_exit(1);
            }
        }
        int status = 0;
        REQUIRE(::waitpid(pid, &status, 0) == pid);
        REQUIRE(WIFEXITED(status));
        REQUIRE(WEXITSTATUS(status) == 0);
    }
    try {
        (void)ro.get(Table::State, Bytes{1});
        FAIL("expected MDB_MAP_RESIZED");
    } catch (const StorageError& e) {
        CHECK(std::string(e.what()).find("reopen") != std::string::npos);
    }
    LmdbStore again(reader(dir.path()));
    CHECK(again.map_size() == 64 * kMiB);
    CHECK(again.get(Table::State, Bytes{1}) == Bytes(10, 1));
}

TEST_CASE("storage monitor: level changes are logged once, the status file is replaced, never throws",
          "[storage][lmdb][capacity]") {
    test::TempDir dir;
    LmdbStore s(writer(dir.path() / "data", 1 * kMiB));  // 256 pages of 4 KiB
    std::vector<std::string> lines;
    // The level also covers the real file system under the test directory: put the thresholds above its current
    // use so that only the map moves the level here (the file system part is covered by the pure assess() tests).
    const auto fs_pct = static_cast<unsigned>(assess(s.stats(), {80, 90}).fs_utilization.value_or(0.0) * 100.0);
    const unsigned warn = std::max(40U, fs_pct + 3);
    const unsigned crit = warn + 15;
    if (crit > 98) SKIP("file system under the test directory is " << fs_pct << " % full");
    StorageMonitor::Options mo;
    mo.status_file = dir.path() / "storage-status.json";
    mo.thresholds = {warn, crit};
    mo.min_interval = std::chrono::hours(1);
    mo.log = [&](const std::string& l) { lines.push_back(l); };
    StorageMonitor m(s, mo);
    m.on_commit(0, true);
    REQUIRE(lines.size() == 1);
    CHECK(lines[0].rfind("storage ok", 0) == 0);
    CHECK(m.level() == StorageLevel::Ok);
    auto read_status = [&] {
        std::ifstream f(mo.status_file);
        return nlohmann::json::parse(f);
    };
    auto j = read_status();
    CHECK(j["format"] == "yap-storage-status/1");
    CHECK(j["level"] == "ok");
    CHECK(j["capacity_bytes"] == 1 * kMiB);
    CHECK(j["height"] == 0);
    CHECK(j["tables"]["state"]["entries"] == 0);

    // Fill the map up to the warning level, one value at a time. A throttled call does nothing; a forced one checks.
    std::uint32_t filled = 0;
    while (assess(s.stats(), mo.thresholds).map_utilization * 100.0 < warn) {
        REQUIRE(filled < 250);
        WriteBatch b;
        b.put(Table::State, {7, static_cast<Byte>(filled)}, Bytes(3000, 1));
        s.write(b);
        ++filled;
    }
    REQUIRE(assess(s.stats(), mo.thresholds).map_utilization * 100.0 < crit);
    m.on_commit(1);
    CHECK(m.checks() == 1);
    m.on_commit(1, true);
    CHECK(m.checks() == 2);
    CHECK(m.level() == StorageLevel::Warning);
    REQUIRE(lines.size() == 2);
    CHECK(lines[1].find("storage level ok -> warning") != std::string::npos);
    CHECK(lines[1].find("remedy") != std::string::npos);
    j = read_status();
    CHECK(j["level"] == "warning");
    CHECK(j["map_level"] == "warning");
    CHECK(j["height"] == 1);
    CHECK(j["tables"]["state"]["entries"] == filled);

    // Same level again: no new line.
    m.on_commit(2, true);
    CHECK(lines.size() == 2);

    // Freed pages count as capacity: deleting most data returns to ok once LMDB can reuse them.
    WriteBatch del;
    for (std::uint32_t i = 0; i + 5 < filled; ++i) del.erase(Table::State, {7, static_cast<Byte>(i)});
    s.write(del);
    put_one(s, 3);
    m.on_commit(3, true);
    CHECK(m.level() == StorageLevel::Ok);
    CHECK(lines.back().find("storage level warning -> ok") != std::string::npos);

    // An unwritable status file is reported once and never throws.
    mo.status_file = dir.path() / "missing-dir" / "status.json";
    std::vector<std::string> l2;
    mo.log = [&](const std::string& l) { l2.push_back(l); };
    StorageMonitor bad(s, mo);
    CHECK_NOTHROW(bad.on_commit(4, true));
    CHECK_NOTHROW(bad.on_commit(5, true));
    std::size_t errors = 0;
    for (const auto& l : l2) if (l.find("status file not written") != std::string::npos) ++errors;
    CHECK(errors == 1);
    CHECK_THROWS_AS(StorageMonitor(s, StorageMonitor::Options{{}, {90, 80}, {}, {}}), std::invalid_argument);
}

TEST_CASE("a live reader snapshot pins freed pages: they are not counted as headroom until it ends",
          "[storage][lmdb][capacity]") {
    test::TempDir dir;
    LmdbStore s(writer(dir.path(), 64 * kMiB));
    WriteBatch fill;
    for (std::uint32_t i = 0; i < 2000; ++i) fill.put(Table::Smt, {static_cast<Byte>(i >> 8), static_cast<Byte>(i)}, Bytes(200, 3));
    s.write(fill);
    auto snap = s.snapshot();  // a long-lived reader (in yapd: a query or check-state snapshot)
    WriteBatch del;
    for (std::uint32_t i = 0; i < 2000; ++i) del.erase(Table::Smt, {static_cast<Byte>(i >> 8), static_cast<Byte>(i)});
    s.write(del);
    put_one(s, 1);
    put_one(s, 2);
    const auto pinned = s.stats();
    CHECK(pinned.free_pages > 50);
    CHECK(pinned.reusable_free_pages + 50 < pinned.free_pages);  // the snapshot still references them
    CHECK(snap->get(Table::Smt, Bytes{0, 5}) == Bytes(200, 3));    // and still reads the old version
    snap.reset();
    const auto released = s.stats();
    CHECK(released.reusable_free_pages + 10 >= released.free_pages);  // only the last commit's pages stay pinned
    CHECK(assess(released, {80, 90}).used_pages < assess(pinned, {80, 90}).used_pages);
}

// ---------------------------------------------------------------- disk full (ENOSPC), isolated

namespace {

/// Runs `body` in a child that has its own user and mount namespace with a `size_kib` tmpfs at `dir`. Returns the
/// child's exit status, or 77 when unprivileged user namespaces are unavailable (e.g. restricted by AppArmor).
int in_tmpfs_namespace(const std::filesystem::path& dir, unsigned size_kib, const std::function<int()>& body) {
    const pid_t pid = ::fork();
    if (pid < 0) return 99;
    if (pid == 0) {
        const uid_t uid = ::getuid();
        const gid_t gid = ::getgid();
        if (::unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) ::_exit(77);
        auto write_file = [](const char* path, const std::string& text) {
            std::ofstream f(path);
            f << text;
            return static_cast<bool>(f.flush());
        };
        if (!write_file("/proc/self/setgroups", "deny") || !write_file("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1") ||
            !write_file("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1")) {
            ::_exit(77);
        }
        if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) ::_exit(77);
        const std::string opts = "size=" + std::to_string(size_kib) + "k";
        if (::mount("tmpfs", dir.c_str(), "tmpfs", 0, opts.c_str()) != 0) ::_exit(77);
        int rc = 98;
        try {
            rc = body();
        } catch (...) {
            rc = 97;
        }
        ::_exit(rc);
    }
    int status = 0;
    if (::waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 96;
    return WEXITSTATUS(status);
}

}  // namespace

TEST_CASE("disk full (ENOSPC): the batch is rolled back, data intact, writes resume once space returns",
          "[storage][lmdb][capacity][diskfull]") {
    test::TempDir dir;
    const auto mnt = dir.path() / "small";
    std::filesystem::create_directories(mnt);
    const int rc = in_tmpfs_namespace(mnt, 512, [&]() -> int {
        const auto db = mnt / "data";
        LmdbStore s(writer(db, 64 * kMiB));  // the map is far larger than the 512 KiB file system
        std::uint32_t committed = 0;
        int code = 0;
        for (; committed < 1000; ++committed) {
            WriteBatch b;
            for (std::uint32_t i = 0; i < 8; ++i) b.put(Table::State, {static_cast<Byte>(committed >> 8), static_cast<Byte>(committed), static_cast<Byte>(i)}, Bytes(1000, 5));
            try {
                s.write(b);
            } catch (const StorageFull&) {
                return 10;  // must not be reported as a full map
            } catch (const StorageError& e) {
                code = e.code();
                if (std::string(e.what()).find("bytes available") == std::string::npos) return 16;
                break;
            }
        }
        // ENOSPC when the write is refused outright, EIO when LMDB's write is short (its mapping); both name the
        // remaining space.
        std::fprintf(stderr, "disk full reported as errno %d (%s)\n", code, std::strerror(code));
        if (code != ENOSPC && code != EIO) return 11;
        if (committed == 0) return 12;
        // Nothing of the failed batch is visible; everything committed before it is.
        if (dump(s, Table::State).size() != committed * 8U) return 13;
        const std::size_t entries = dump(s, Table::State).size();
        // Space restored: grow the file system; the same batch now commits.
        if (::mount(nullptr, mnt.c_str(), nullptr, MS_REMOUNT, "size=8m") != 0) return 14;
        WriteBatch b;
        for (std::uint32_t i = 0; i < 8; ++i) b.put(Table::State, {static_cast<Byte>(committed >> 8), static_cast<Byte>(committed), static_cast<Byte>(i)}, Bytes(1000, 5));
        s.write(b);
        if (dump(s, Table::State).size() != entries + 8) return 15;
        return 0;
    });
    if (rc == 77) SKIP("unprivileged user namespaces are not available here (ENOSPC is covered by the live EFBIG test)");
    INFO("child status " << rc);
    CHECK(rc == 0);
}
