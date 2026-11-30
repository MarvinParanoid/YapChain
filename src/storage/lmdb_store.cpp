// SPDX-License-Identifier: Apache-2.0
#include "yap/storage/lmdb_store.hpp"

#include <fcntl.h>
#include <lmdb.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <array>
#include <string>
#include <system_error>

namespace yap::storage {
namespace {

[[noreturn]] void throw_lmdb(int rc, const std::string& what) {
    const std::string msg = what + ": " + mdb_strerror(rc);
    if (rc == MDB_MAP_FULL) throw StorageFull(msg, rc);
    if (rc == MDB_MAP_RESIZED) {
        // A writer enlarged the map after this process opened the database (ADR-0032): reopen to map more.
        throw StorageError(msg + " (the database grew beyond this process's map after it was opened; reopen it)", rc);
    }
    throw StorageError(msg, rc);
}

void check(int rc, const char* what) {
    if (rc != MDB_SUCCESS) throw_lmdb(rc, what);
}

MDB_val as_val(ByteView b) {
    // An empty span may have data() == nullptr; LMDB would then call memcpy(dst, nullptr, 0),
    // which is undefined behaviour (caught by UBSan). Point empty values at a valid dummy byte.
    static Byte empty_dummy = 0;
    Byte* p = b.empty() ? &empty_dummy : const_cast<Byte*>(b.data());  // LMDB does not modify inputs
    return MDB_val{b.size(), p};
}

Bytes to_bytes(const MDB_val& v) {
    const auto* p = static_cast<const Byte*>(v.mv_data);
    return Bytes(p, p + v.mv_size);
}

/// RAII transaction: aborted on destruction unless committed.
class Txn {
public:
    Txn(MDB_env* env, unsigned flags) {
        check(mdb_txn_begin(env, nullptr, flags, &txn_), "mdb_txn_begin");
    }
    ~Txn() {
        if (txn_ != nullptr) mdb_txn_abort(txn_);
    }
    Txn(const Txn&) = delete;
    Txn& operator=(const Txn&) = delete;

    [[nodiscard]] MDB_txn* get() const noexcept { return txn_; }
    void commit() {
        MDB_txn* t = txn_;
        txn_ = nullptr;  // mdb_txn_commit frees the handle even on failure
        check(mdb_txn_commit(t), "mdb_txn_commit");
    }

private:
    MDB_txn* txn_ = nullptr;
};

/// RAII cursor.
class Cursor {
public:
    Cursor(MDB_txn* txn, MDB_dbi dbi) { check(mdb_cursor_open(txn, dbi, &cur_), "mdb_cursor_open"); }
    ~Cursor() { mdb_cursor_close(cur_); }
    Cursor(const Cursor&) = delete;
    Cursor& operator=(const Cursor&) = delete;
    [[nodiscard]] MDB_cursor* get() const noexcept { return cur_; }

private:
    MDB_cursor* cur_ = nullptr;
};

}  // namespace

namespace {

/// True when a read-only open cannot use lock.mdb for writing, so LMDB would read without coordinating
/// with a writer (read-only file system or a read-only lock file).
bool lockless_reader(const std::filesystem::path& dir) {
    const auto lock = dir / "lock.mdb";
    const int fd = ::open(lock.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        ::close(fd);
        return false;
    }
    if (errno == ENOENT) return ::access(dir.c_str(), W_OK) != 0;  // LMDB would have to create it
    return true;
}

}  // namespace

struct LmdbStore::Impl {
    MDB_env* env = nullptr;
    std::array<MDB_dbi, kTableCount> dbi{};
    bool read_only = false;
    int lock_fd = -1;  ///< flock on <dir>/yap.lock: exclusive for the writer, shared for a read-only open
    std::size_t stale_readers = 0;
    std::filesystem::path dir;
    std::size_t requested_map_size = 0;  ///< 0 for a read-only open
    std::size_t recorded_map_size = 0;   ///< what the database recorded (at least its used size) at open
    bool kept_larger = false;

    ~Impl() {
        if (env != nullptr) mdb_env_close(env);  // closes all DBI handles
        if (lock_fd >= 0) ::close(lock_fd);      // releases the writer lock
    }
};

LmdbStore::LmdbStore(const Options& options) : impl_(std::make_unique<Impl>()) {
    impl_->read_only = options.read_only;
    impl_->dir = options.dir;
    if (!options.read_only && options.map_size == 0) throw StorageError("map size must be positive");
    if (options.create && !options.read_only) {
        std::error_code ec;
        std::filesystem::create_directories(options.dir, ec);
        if (ec) throw StorageError("cannot create " + options.dir.string() + ": " + ec.message());
    }
    if (!options.read_only) {
        // One writing process per database: LMDB serialises single transactions, but the engine's
        // read-modify-write of a whole block must not interleave with another writer. The lock is
        // per open file description, so it also prevents opening the same environment twice for
        // writing in one process (which LMDB forbids). It is released when the process dies.
        const auto lock_path = options.dir / "yap.lock";
        impl_->lock_fd = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (impl_->lock_fd < 0) {
            throw StorageError("cannot open " + lock_path.string() + ": " + std::strerror(errno));
        }
        if (::flock(impl_->lock_fd, LOCK_EX | LOCK_NB) != 0) {
            throw StorageError("database " + options.dir.string() + " is in use by another writer or reader");
        }
    } else if (lockless_reader(options.dir)) {
        // LMDB coordinates readers with a live writer through lock.mdb. A reader that cannot open it for
        // writing (a read-only mount) runs WITHOUT that coordination and could read pages a live writer is
        // reusing: torn data, false corruption reports, SIGBUS (audit M2.8.1 L8). Such a read is allowed
        // only while no writer holds yap.lock, and the shared lock keeps one from starting meanwhile.
        // Readers that can use lock.mdb join a live writer normally (LMDB's own concurrency).
        const auto lock_path = options.dir / "yap.lock";
        impl_->lock_fd = ::open(lock_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (impl_->lock_fd < 0 && errno != ENOENT) {
            throw StorageError("cannot open " + lock_path.string() + ": " + std::strerror(errno));
        }
        if (impl_->lock_fd >= 0 && ::flock(impl_->lock_fd, LOCK_SH | LOCK_NB) != 0) {
            throw StorageError("database " + options.dir.string() + " is read without LMDB's reader lock (read-only "
                               "lock.mdb) while a writer (yapd?) holds it: stop the writer first");
        }
    }
    {
        // An existing data.mdb that is empty or shorter than LMDB's two meta pages would be silently
        // initialised as a NEW, empty database (e.g. after a failed copy or a full disk): refuse it.
        std::error_code ec;
        const auto data = options.dir / "data.mdb";
        if (std::filesystem::exists(data, ec)) {
            const auto size = std::filesystem::file_size(data, ec);
            if (ec || size < 2 * 4096) {
                throw StorageError("data file " + data.string() + " exists but is empty or truncated (" +
                                   std::to_string(ec ? 0 : size) + " bytes); refusing to re-initialise it");
            }
        }
    }
    check(mdb_env_create(&impl_->env), "mdb_env_create");
    check(mdb_env_set_maxdbs(impl_->env, kTableCount), "mdb_env_set_maxdbs");
    // No map size before mdb_env_open: LMDB then maps the size recorded in the database (at least its used
    // size), and a writer enlarges it below if asked for more. Setting it first would map exactly the
    // request and silently shrink a database that recorded more (ADR-0032 §1).
    // MDB_NOTLS: read transactions are not bound to a thread slot, so snapshots can coexist with
    // other reads in the same thread. It does not affect durability.
    const unsigned env_flags = (options.read_only ? MDB_RDONLY : 0U) | MDB_NOTLS;
    check(mdb_env_open(impl_->env, options.dir.c_str(), env_flags, 0600), "mdb_env_open");

    // A data file shorter than the pages LMDB believes are in use (e.g. truncated by a disk-full
    // copy) would make LMDB touch unmapped memory: SIGBUS instead of an error. Refuse it here.
    {
        MDB_envinfo info{};
        MDB_stat st{};
        check(mdb_env_info(impl_->env, &info), "mdb_env_info");
        check(mdb_env_stat(impl_->env, &st), "mdb_env_stat");
        std::error_code ec;
        const auto file_size = std::filesystem::file_size(options.dir / "data.mdb", ec);
        const auto needed = (static_cast<std::uintmax_t>(info.me_last_pgno) + 1) * st.ms_psize;
        if (ec || file_size < needed) {
            throw StorageError("data file " + (options.dir / "data.mdb").string() + " is truncated or unreadable (" +
                               std::to_string(ec ? 0 : file_size) + " bytes, at least " + std::to_string(needed) +
                               " needed)");
        }
    }
    {
        MDB_envinfo info{};
        check(mdb_env_info(impl_->env, &info), "mdb_env_info");
        impl_->recorded_map_size = info.me_mapsize;
        if (!options.read_only) {
            impl_->requested_map_size = options.map_size;
            if (options.map_size > info.me_mapsize) {
                // No transaction is active yet. LMDB records the larger size at the next commit.
                check(mdb_env_set_mapsize(impl_->env, options.map_size), "mdb_env_set_mapsize");
            } else if (options.map_size < info.me_mapsize) {
                impl_->kept_larger = true;
            }
        }
    }
    if (!options.read_only) {
        int dead = 0;
        check(mdb_reader_check(impl_->env, &dead), "mdb_reader_check");  // free slots of crashed readers
        impl_->stale_readers += static_cast<std::size_t>(dead);
    }

    // Open (and, for a new store only, create) one named database per table. An existing store (it has the
    // "meta" table) is never given new tables: a store written by an older storage schema lacks some and is
    // reported as incompatible instead of being silently extended (ADR-0036).
    Txn txn(impl_->env, options.read_only ? MDB_RDONLY : 0U);
    bool existing = true;
    if (options.create && !options.read_only) {
        MDB_dbi probe{};
        const int rc = mdb_dbi_open(txn.get(), std::string(table_name(Table::Meta)).c_str(), 0, &probe);
        if (rc != MDB_SUCCESS && rc != MDB_NOTFOUND) throw_lmdb(rc, "mdb_dbi_open");
        existing = rc == MDB_SUCCESS;
    }
    const unsigned db_flags = (options.create && !options.read_only && !existing) ? MDB_CREATE : 0U;
    for (std::size_t i = 0; i < kTableCount; ++i) {
        const std::string name(table_name(static_cast<Table>(i)));
        const int rc = mdb_dbi_open(txn.get(), name.c_str(), db_flags, &impl_->dbi[i]);
        if (rc == MDB_NOTFOUND && db_flags == 0U) {
            throw IncompatibleStore("table '" + name + "' is missing in " + options.dir.string() +
                                    ": the store was written by an older storage schema; it is not migrated or "
                                    "modified (use the binary of its protocol version or a new data directory)");
        }
        check(rc, "mdb_dbi_open");
    }
    txn.commit();
}

LmdbStore::~LmdbStore() = default;

std::optional<Bytes> LmdbStore::get(Table t, ByteView key) const {
    Txn txn(impl_->env, MDB_RDONLY);
    MDB_val k = as_val(key);
    MDB_val v{};
    const int rc = mdb_get(txn.get(), impl_->dbi[static_cast<std::size_t>(t)], &k, &v);
    if (rc == MDB_NOTFOUND) return std::nullopt;
    check(rc, "mdb_get");
    return to_bytes(v);  // copied before the read transaction ends
}

namespace {

void cursor_prefix(MDB_txn* txn, MDB_dbi dbi, ByteView prefix,
                   const std::function<void(const Bytes&, const Bytes&)>& fn) {
    Cursor cur(txn, dbi);
    MDB_val k = as_val(prefix);
    MDB_val v{};
    int rc = mdb_cursor_get(cur.get(), &k, &v, MDB_SET_RANGE);
    while (rc == MDB_SUCCESS) {
        if (k.mv_size < prefix.size() || (!prefix.empty() && std::memcmp(k.mv_data, prefix.data(), prefix.size()) != 0)) {
            return;
        }
        fn(to_bytes(k), to_bytes(v));
        rc = mdb_cursor_get(cur.get(), &k, &v, MDB_NEXT);
    }
    if (rc != MDB_NOTFOUND) throw_lmdb(rc, "mdb_cursor_get");
}

std::optional<Bytes> cursor_last(MDB_txn* txn, MDB_dbi dbi) {
    Cursor cur(txn, dbi);
    MDB_val k{};
    MDB_val v{};
    const int rc = mdb_cursor_get(cur.get(), &k, &v, MDB_LAST);
    if (rc == MDB_NOTFOUND) return std::nullopt;
    if (rc != MDB_SUCCESS) throw_lmdb(rc, "mdb_cursor_get");
    return to_bytes(k);
}

}  // namespace

void LmdbStore::for_each_prefix(Table t, ByteView prefix,
                                const std::function<void(const Bytes&, const Bytes&)>& fn) const {
    Txn txn(impl_->env, MDB_RDONLY);
    cursor_prefix(txn.get(), impl_->dbi[static_cast<std::size_t>(t)], prefix, fn);
}

std::optional<Bytes> LmdbStore::last_key(Table t) const {
    Txn txn(impl_->env, MDB_RDONLY);
    return cursor_last(txn.get(), impl_->dbi[static_cast<std::size_t>(t)]);
}

void LmdbStore::for_each(Table t, const std::function<void(const Bytes&, const Bytes&)>& fn) const {
    Txn txn(impl_->env, MDB_RDONLY);
    Cursor cur(txn.get(), impl_->dbi[static_cast<std::size_t>(t)]);
    MDB_val k{};
    MDB_val v{};
    int rc = mdb_cursor_get(cur.get(), &k, &v, MDB_FIRST);
    while (rc == MDB_SUCCESS) {
        fn(to_bytes(k), to_bytes(v));
        rc = mdb_cursor_get(cur.get(), &k, &v, MDB_NEXT);
    }
    if (rc != MDB_NOTFOUND) throw_lmdb(rc, "mdb_cursor_get");
}

void LmdbStore::write(const WriteBatch& batch) {
    if (impl_->read_only) throw StorageError("store is read-only");
    {
        // Free reader slots of dead processes (checked by LMDB through their pid locks; live readers are
        // kept): a crashed reader would otherwise pin every page freed after its snapshot (audit M6).
        int dead = 0;
        check(mdb_reader_check(impl_->env, &dead), "mdb_reader_check");
        impl_->stale_readers += static_cast<std::size_t>(dead);
    }
    fault_point("before_txn");
    Txn txn(impl_->env, 0);
    for (const auto& op : batch.ops()) {
        const MDB_dbi dbi = impl_->dbi[static_cast<std::size_t>(op.table)];
        switch (op.kind) {
            case WriteOp::Kind::Put: {
                MDB_val k = as_val(op.key);
                MDB_val v = as_val(op.value);
                check(mdb_put(txn.get(), dbi, &k, &v, 0), "mdb_put");
                break;
            }
            case WriteOp::Kind::Erase: {
                MDB_val k = as_val(op.key);
                const int rc = mdb_del(txn.get(), dbi, &k, nullptr);
                if (rc != MDB_NOTFOUND) check(rc, "mdb_del");
                break;
            }
            case WriteOp::Kind::Marker:
                fault_point(op.marker);
                break;
            case WriteOp::Kind::Expect: {
                MDB_val k = as_val(op.key);
                MDB_val v{};
                const int rc = mdb_get(txn.get(), dbi, &k, &v);
                if (rc != MDB_SUCCESS && rc != MDB_NOTFOUND) check(rc, "mdb_get");
                const bool present = rc == MDB_SUCCESS;
                const bool ok = op.expect_absent ? !present : (present && to_bytes(v) == op.value);
                if (!ok) throw StorageConflict("store changed by another writer (precondition failed)");
                break;
            }
        }
    }
    fault_point("before_commit");
    try {
        txn.commit();  // synced to disk before returning (no MDB_NOSYNC)
    } catch (const StorageFull&) {
        throw;
    } catch (const StorageError& e) {
        // LMDB reports a short write (disk full mid-write, or a file size limit) as EIO; a write refused outright
        // is ENOSPC/EFBIG/EDQUOT. Name the space actually left so the operator can tell a full disk from a
        // failing one (ADR-0032 §8). The transaction was aborted: nothing of it is applied.
        const int c = e.code();
        if (c == EIO || c == ENOSPC || c == EFBIG || c == EDQUOT) {
            std::string why = std::string(e.what()) + " [writing " + (impl_->dir / "data.mdb").string();
            struct statvfs vfs{};
            if (::statvfs(impl_->dir.c_str(), &vfs) == 0) {
                why += "; file system: " + std::to_string(static_cast<std::uint64_t>(vfs.f_bavail) * vfs.f_frsize) +
                       " bytes available";
            }
            struct rlimit fs_limit{};
            if (::getrlimit(RLIMIT_FSIZE, &fs_limit) == 0 && fs_limit.rlim_cur != RLIM_INFINITY) {
                why += "; process file size limit: " + std::to_string(static_cast<std::uint64_t>(fs_limit.rlim_cur)) +
                       " bytes";
            }
            why += "]";
            throw StorageError(why, c);
        }
        throw;
    }
    fault_point("after_commit");
}

namespace {

/// Read-only KvStore bound to one MDB_RDONLY transaction.
class LmdbSnapshot final : public KvStore {
public:
    LmdbSnapshot(MDB_env* env, const std::array<MDB_dbi, kTableCount>& dbi) : txn_(env, MDB_RDONLY), dbi_(dbi) {}

    [[nodiscard]] std::optional<Bytes> get(Table t, ByteView key) const override {
        MDB_val k = as_val(key);
        MDB_val v{};
        const int rc = mdb_get(txn_.get(), dbi_[static_cast<std::size_t>(t)], &k, &v);
        if (rc == MDB_NOTFOUND) return std::nullopt;
        check(rc, "mdb_get");
        return to_bytes(v);
    }
    void for_each(Table t, const std::function<void(const Bytes&, const Bytes&)>& fn) const override {
        Cursor cur(txn_.get(), dbi_[static_cast<std::size_t>(t)]);
        MDB_val k{};
        MDB_val v{};
        int rc = mdb_cursor_get(cur.get(), &k, &v, MDB_FIRST);
        while (rc == MDB_SUCCESS) {
            fn(to_bytes(k), to_bytes(v));
            rc = mdb_cursor_get(cur.get(), &k, &v, MDB_NEXT);
        }
        if (rc != MDB_NOTFOUND) throw_lmdb(rc, "mdb_cursor_get");
    }
    void for_each_prefix(Table t, ByteView prefix,
                         const std::function<void(const Bytes&, const Bytes&)>& fn) const override {
        cursor_prefix(txn_.get(), dbi_[static_cast<std::size_t>(t)], prefix, fn);
    }
    [[nodiscard]] std::optional<Bytes> last_key(Table t) const override {
        return cursor_last(txn_.get(), dbi_[static_cast<std::size_t>(t)]);
    }
    void write(const WriteBatch&) override { throw StorageError("snapshot is read-only"); }
    [[nodiscard]] std::unique_ptr<KvStore> snapshot() const override {
        return std::make_unique<ReadOnlyView>(*this);  // same transaction, same point in time
    }

private:
    Txn txn_;
    std::array<MDB_dbi, kTableCount> dbi_;
};

}  // namespace

std::unique_ptr<KvStore> LmdbStore::snapshot() const { return std::make_unique<LmdbSnapshot>(impl_->env, impl_->dbi); }

std::size_t LmdbStore::stale_readers_cleared() const { return impl_->stale_readers; }

std::size_t LmdbStore::map_size() const {
    MDB_envinfo info{};
    check(mdb_env_info(impl_->env, &info), "mdb_env_info");
    return info.me_mapsize;
}

std::size_t LmdbStore::recorded_map_size() const { return impl_->recorded_map_size; }

bool LmdbStore::kept_larger_recorded_size() const { return impl_->kept_larger; }

StorageStats LmdbStore::stats() const {
    StorageStats s;
    MDB_envinfo info{};
    MDB_stat env_st{};
    check(mdb_env_info(impl_->env, &info), "mdb_env_info");
    check(mdb_env_stat(impl_->env, &env_st), "mdb_env_stat");
    s.page_size = env_st.ms_psize;
    s.capacity_bytes = info.me_mapsize;
    s.recorded_capacity_bytes = impl_->recorded_map_size;
    s.requested_capacity_bytes = impl_->requested_map_size;
    {
        // One snapshot for the freelist, the high-water mark and the tables.
        Txn txn(impl_->env, MDB_RDONLY);
        MDB_envinfo snap{};
        check(mdb_env_info(impl_->env, &snap), "mdb_env_info");
        s.high_water_pages = static_cast<std::uint64_t>(snap.me_last_pgno) + 1;
        // Records the next writer may reuse: key (txnid of the freeing transaction) below the oldest of this
        // snapshot's txnid (the last commit, whose freed pages the previous meta page still references) and every
        // live reader's txnid -- LMDB's mdb_find_oldest()/mdb_page_alloc() rule.
        const std::uint64_t last_commit = mdb_txn_id(txn.get());
        std::uint64_t oldest = last_commit;
        mdb_reader_list(
            impl_->env,
            [](const char* msg, void* ctx) -> int {
                // "<pid> <thread hex> <txnid>|-" per live reader; header and "(no ...)" lines do not parse.
                unsigned long long pid = 0, txnid = 0;
                char tid[32];
                if (std::sscanf(msg, "%llu %31s %llu", &pid, tid, &txnid) == 3) {
                    auto* o = static_cast<std::uint64_t*>(ctx);
                    if (txnid < *o) *o = txnid;
                }
                return 0;
            },
            &oldest);
        // The freelist is database 0 (FREE_DBI): each record is a page list whose first word is its length
        // (as mdb_stat -f counts it); its key is the freeing transaction's id.
        Cursor cur(txn.get(), 0);
        MDB_val k{};
        MDB_val v{};
        int rc = mdb_cursor_get(cur.get(), &k, &v, MDB_FIRST);
        while (rc == MDB_SUCCESS) {
            if (v.mv_size < sizeof(std::size_t)) throw StorageError("malformed LMDB freelist record");
            std::size_t n = 0;
            std::memcpy(&n, v.mv_data, sizeof n);
            s.free_pages += n;
            std::size_t freed_by = 0;
            if (k.mv_size == sizeof freed_by) std::memcpy(&freed_by, k.mv_data, sizeof freed_by);
            if (k.mv_size == sizeof freed_by && freed_by < oldest) s.reusable_free_pages += n;
            if (k.mv_size == sizeof freed_by && freed_by == last_commit) s.last_commit_freed_pages += n;
            rc = mdb_cursor_get(cur.get(), &k, &v, MDB_NEXT);
        }
        if (rc != MDB_NOTFOUND) throw_lmdb(rc, "mdb_cursor_get(freelist)");
        for (std::size_t i = 0; i < kTableCount; ++i) {
            MDB_stat st{};
            check(mdb_stat(txn.get(), impl_->dbi[i], &st), "mdb_stat");
            s.tables[i] = {st.ms_entries, st.ms_branch_pages + st.ms_leaf_pages + st.ms_overflow_pages};
        }
    }
    struct stat fst{};
    const auto data = impl_->dir / "data.mdb";
    if (::stat(data.c_str(), &fst) == 0) {
        s.file_logical_bytes = static_cast<std::uint64_t>(fst.st_size);
        s.file_physical_bytes = static_cast<std::uint64_t>(fst.st_blocks) * 512U;
    }
    struct statvfs vfs{};
    if (::statvfs(impl_->dir.c_str(), &vfs) == 0) {
        s.fs_total_bytes = static_cast<std::uint64_t>(vfs.f_blocks) * vfs.f_frsize;
        s.fs_available_bytes = static_cast<std::uint64_t>(vfs.f_bavail) * vfs.f_frsize;
    }
    return s;
}

}  // namespace yap::storage
