// SPDX-License-Identifier: Apache-2.0
//
// LMDB-backed KvStore (ADR-0007, ADR-0022).
//
// - One LMDB environment per directory, one named database per Table.
// - Durability: default LMDB flags; MDB_NOSYNC / MDB_NOMETASYNC / MDB_MAPASYNC are never used,
//   so write() returns only after the transaction is synced to disk.
// - One writer at a time (LMDB serialises write transactions); any number of readers, each
//   reading from a consistent snapshot. Read operations use MDB_RDONLY transactions and never
//   modify the data file.
// - The environment must not be shared across fork(): open it after forking.
// - Locks (flock on <dir>/yap.lock): a writer holds it exclusively. A read-only open that cannot use
//   lock.mdb (read-only mount: LMDB then reads without coordinating with a writer) takes it shared, so it
//   refuses a database a running writer (yapd) holds and no writer can start under it (audit M2.8.1 L8:
//   no torn reads of a live database). Readers that can use lock.mdb join a live writer as LMDB allows.
// - Reader slots of crashed processes are cleared at open and before every write transaction (audit M6):
//   a killed reader must not pin freed pages until the map is full.
// - An existing data.mdb that is empty or shorter than LMDB's two meta pages is refused, never re-created
//   (audit L9).
// - Capacity (ADR-0032): a writer maps max(requested, recorded in the database, used) bytes, so a database is
//   never shrunk below the size it recorded; a larger request is recorded by LMDB at the next commit. A
//   read-only open maps the recorded size. The map is address space only: data.mdb holds written pages.
#pragma once

#include <filesystem>
#include <memory>

#include "yap/storage/capacity.hpp"
#include "yap/storage/store.hpp"

namespace yap::storage {

class LmdbStore final : public KvStore {
public:
    struct Options {
        std::filesystem::path dir;
        /// Requested map size in bytes for a writer; never shrinks an existing database (ADR-0032 §1).
        /// Ignored by a read-only open, which uses the recorded size.
        std::size_t map_size = std::size_t{kDefaultMapSizeMib} << 20;
        bool read_only = false;
        bool create = true;  ///< create the directory and tables if missing
    };

    /// Opens (or creates) the environment. Throws StorageError.
    explicit LmdbStore(const Options& options);
    ~LmdbStore() override;
    LmdbStore(const LmdbStore&) = delete;
    LmdbStore& operator=(const LmdbStore&) = delete;

    [[nodiscard]] std::optional<Bytes> get(Table t, ByteView key) const override;
    void for_each(Table t, const std::function<void(const Bytes&, const Bytes&)>& fn) const override;
    void for_each_prefix(Table t, ByteView prefix,
                         const std::function<void(const Bytes&, const Bytes&)>& fn) const override;
    [[nodiscard]] std::optional<Bytes> last_key(Table t) const override;
    /// One LMDB write transaction per batch. Throws StorageFull on MDB_MAP_FULL and StorageError
    /// otherwise; in both cases the transaction is aborted and nothing is applied.
    void write(const WriteBatch& batch) override;
    /// Holds one MDB_RDONLY transaction for its lifetime (the environment uses MDB_NOTLS, so a thread
    /// may keep a snapshot open while doing other reads). Long-lived snapshots pin old pages.
    [[nodiscard]] std::unique_ptr<KvStore> snapshot() const override;

    /// Effective map size of this process in bytes.
    [[nodiscard]] std::size_t map_size() const;
    /// Map size the database recorded when it was opened (before this process enlarged it).
    [[nodiscard]] std::size_t recorded_map_size() const;
    /// True when the request was smaller than the recorded size and the recorded size was kept.
    [[nodiscard]] bool kept_larger_recorded_size() const;
    /// Page, freelist, table and file statistics from one read snapshot plus statvfs (ADR-0032 §6).
    /// Walks the freelist: cost proportional to its size, so do not call it per block.
    [[nodiscard]] StorageStats stats() const;
    /// Reader-table slots of dead processes cleared since open (diagnostics and tests).
    [[nodiscard]] std::size_t stale_readers_cleared() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace yap::storage
