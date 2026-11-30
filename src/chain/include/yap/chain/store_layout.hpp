// SPDX-License-Identifier: Apache-2.0
//
// Node-local storage layout, schema 2 (ADR-0022, ADR-0036). Not part of consensus and not in the AppHash.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "yap/codec/ycs.hpp"
#include "yap/crypto/address.hpp"
#include "yap/merkle/persistent_smt.hpp"
#include "yap/state/kv.hpp"
#include "yap/storage/store.hpp"

namespace yap::chain {

inline constexpr std::uint32_t kSchemaVersion = 2;  ///< protocol v2 (ADR-0036); schema 1 stores are refused

/// The store is damaged or inconsistent. Never repaired or recreated automatically.
class StoreCorruption : public storage::StorageError {
public:
    using storage::StorageError::StorageError;
};

/// The store was written with a schema version this node does not support.
class IncompatibleSchema : public storage::StorageError {
public:
    using storage::StorageError::StorageError;
};

/// Reads and decodes the metadata record: nullopt if absent; IncompatibleSchema for an unknown
/// version; StoreCorruption if it cannot be decoded.
[[nodiscard]] std::optional<struct StoreMeta> read_meta(const storage::KvStore& store);

/// Key of the single metadata record in Table::Meta.
[[nodiscard]] Bytes meta_key();

struct StoreMeta {
    std::uint32_t schema_version = kSchemaVersion;
    std::string chain_id;
    Hash32 genesis_hash{};
    std::uint64_t last_height = 0;          ///< A: durable application height
    Hash32 last_state_root{};               ///< R(A)
    std::uint64_t last_change_height = 0;   ///< L: mirror of ChainState.last_change_height (I4)
    std::uint64_t last_block_time_ms = 0;   ///< T(A): consensus time of block A; genesis time at A = 0 (P8)
    std::uint64_t genesis_time_ms = 0;      ///< origin of settlement periods (protocol.md §9.5)
    std::uint64_t genesis_supply = 0;       ///< G of the schedule invariant (§7.3 item 5)

    bool operator==(const StoreMeta&) const = default;
    void encode_to(ycs::Writer& w) const;
    static StoreMeta decode_from(ycs::Reader& r);
};

/// One transaction of a committed block: its id and result code (storage schema 2).
struct TxRecord {
    Hash32 tx_id{};
    std::uint32_t code = 0;
    bool operator==(const TxRecord&) const = default;
};

/// Results of one committed block, keyed by height (big-endian u64) in Table::Results.
struct BlockRecord {
    std::uint64_t height = 0;
    Hash32 state_root{};
    bool changed = false;           ///< the block changed the state (I3); true for the genesis record (height 0)
    std::uint64_t time_ms = 0;      ///< consensus time of the block; genesis time for height 0
    std::vector<TxRecord> txs;      ///< in block order

    [[nodiscard]] std::vector<std::uint32_t> codes() const;

    bool operator==(const BlockRecord&) const = default;
    void encode_to(ycs::Writer& w) const;
    static BlockRecord decode_from(ycs::Reader& r);
};

[[nodiscard]] Bytes results_key(std::uint64_t height);
[[nodiscard]] std::optional<std::uint64_t> parse_results_key(ByteView key);

/// Table::Inclusions: tx_id || height (u64 BE) || index (u32 BE) -> YCS{code: u32} (every finalized inclusion).
[[nodiscard]] Bytes inclusion_key(const Hash32& tx_id, std::uint64_t height, std::uint32_t index);
struct Inclusion {
    Hash32 tx_id{};
    std::uint64_t height = 0;
    std::uint32_t index = 0;
    std::uint32_t code = 0;
    bool operator==(const Inclusion&) const = default;
};
struct InclusionValue {
    std::uint32_t code = 0;
    void encode_to(ycs::Writer& w) const;
    static InclusionValue decode_from(ycs::Reader& r);
};
[[nodiscard]] std::optional<Inclusion> parse_inclusion(ByteView key, ByteView value);

/// Table::Executed: sender || nonce (u64 BE) -> YCS{tx_id, height, index} (the unique successful execution).
[[nodiscard]] Bytes executed_key(const crypto::AccountId& sender, std::uint64_t nonce);
struct Execution {
    Hash32 tx_id{};
    std::uint64_t height = 0;
    std::uint32_t index = 0;
    bool operator==(const Execution&) const = default;
    void encode_to(ycs::Writer& w) const;
    static Execution decode_from(ycs::Reader& r);
};

/// state::KvReader view of one table of a KvStore (the base of execution overlays).
class TableReader final : public state::KvReader {
public:
    TableReader(const storage::KvStore& store, storage::Table table) : store_(&store), table_(table) {}
    [[nodiscard]] std::optional<Bytes> get(ByteView key) const override { return store_->get(table_, key); }
    void for_each(const std::function<void(const Bytes&, const Bytes&)>& fn) const override {
        store_->for_each(table_, fn);
    }
    void for_each_prefix(ByteView prefix, const std::function<void(const Bytes&, const Bytes&)>& fn) const override {
        store_->for_each_prefix(table_, prefix, fn);
    }

private:
    const storage::KvStore* store_;
    storage::Table table_;
};

/// Nodes of the persistent SMT stored in Table::Smt.
class StoreNodeReader final : public merkle::NodeReader {
public:
    explicit StoreNodeReader(const storage::KvStore& store) : store_(&store) {}
    [[nodiscard]] std::optional<merkle::SmtNode> node(const Hash32& hash) const override;

private:
    const storage::KvStore* store_;
};

/// Feeds every change of `block_state` (relative to its base) into `smt` and returns the new root.
/// Applies a block's (or the genesis') state changes to the tree and returns the new root. `check_committed`:
/// every changed key's committed value must match its committed leaf (audit M5); false only for the genesis,
/// whose tree starts empty by definition (a concurrent initialiser is caught by the write precondition).
Hash32 apply_state_changes(merkle::SmtUpdater& smt, const state::Overlay& block_state, bool check_committed = true);

}  // namespace yap::chain
