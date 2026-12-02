// SPDX-License-Identifier: Apache-2.0
//
// Execution engine implementing the Application lifecycle of architecture.md §4 (the ABCI++
// shape) over a durable KvStore. The CometBFT adapter (M2) will drive this class.
//
// Durability contract (consensus.md §6, ADR-0022):
//   finalize_block() executes and keeps the result pending in memory — nothing is written;
//   commit() writes the whole height (state changes, results, last height/root, metadata)
//   as ONE store transaction and returns only after it is durable. If the write fails, the
//   previous committed height stays current and the pending block is kept.
#pragma once

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "yap/chain/genesis.hpp"
#include "yap/chain/store_layout.hpp"
#include "yap/state/block.hpp"
#include "yap/storage/store.hpp"

namespace yap::chain {

/// Bytes a transaction occupies in a CometBFT block's Data (field tag + varint length + payload).
[[nodiscard]] std::uint64_t proposal_tx_cost(std::size_t tx_size) noexcept;

/// Size rule C2 (protocol.md §11.4 item 3, ADR-0033): B − E − 2 MiB ≥ proposal_tx_cost(max_tx_bytes), with
/// B = block.max_bytes (−1 = CometBFT's 104 857 600) and E = evidence.max_bytes. Returns "" if it holds.
[[nodiscard]] std::string proposal_capacity_error(std::int64_t block_max_bytes, std::int64_t evidence_max_bytes,
                                                  std::uint32_t max_tx_bytes);
inline constexpr std::int64_t kCometMaxBlockSizeBytes = 104'857'600;
inline constexpr std::int64_t kProposalReserveBytes = 2'097'152;

struct Info {
    std::string chain_id;
    std::uint64_t last_height = 0;
    Hash32 last_state_root{};
};

struct CheckResult {
    tx::TxCode code = tx::TxCode::ErrDecode;
    std::string log;
};

class Engine {
public:
    /// Attaches to `store`. An empty store is uninitialised (call init_chain); a store with
    /// metadata resumes from its last committed height.
    explicit Engine(storage::KvStore& store);
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    /// InitChain: validates `genesis`, writes the initial state atomically, returns app_hash.
    /// Throws std::invalid_argument for an invalid genesis and std::logic_error if initialised.
    /// `extra` operations are written in the same atomic transaction (e.g. dev-chain config).
    Hash32 init_chain(const Genesis& genesis, const storage::WriteBatch& extra = {});

    [[nodiscard]] bool initialized() const noexcept { return meta_.has_value(); }
    /// Info: only durably committed data.
    [[nodiscard]] Info info() const;

    /// CheckTx against the mempool check-state (committed state + accepted transactions since the
    /// last commit) at the consensus time of the last committed block, T(A) (P8). Resets on commit.
    CheckResult check_tx(ByteView tx_bytes);

    /// PrepareProposal: keeps, in order, the candidates that execute with OK on a scratch copy of the
    /// state and fit into `max_bytes` in total (protocol.md §10). `ctx.txs` is ignored.
    /// The byte budget is counted like CometBFT's Txs.Validate: every transaction costs its protobuf
    /// framing inside Data{txs}, i.e. 1 + varint(len) + len bytes (see proposal_tx_cost).
    /// If `codes` is given it receives, per candidate, the code of its sequential execution
    /// (or ErrTooLarge if it did not fit the byte budget).
    [[nodiscard]] std::vector<Bytes> prepare_proposal(const state::BlockContext& ctx, const std::vector<Bytes>& candidates,
                                                      std::uint64_t max_bytes,
                                                      std::vector<tx::TxCode>* codes = nullptr) const;

    /// ProcessProposal: ACCEPT iff every transaction executes with OK. Never modifies the state.
    [[nodiscard]] bool process_proposal(const state::BlockContext& ctx) const;

    /// FinalizeBlock: executes the decided block into a pending overlay; nothing is written.
    state::BlockResult finalize_block(const state::BlockContext& ctx);

    /// Commit: one atomic, durable store write for the pending height. Returns the new root.
    /// `extra` operations (e.g. the dev block itself) are written in the same transaction.
    Hash32 commit(const storage::WriteBatch& extra = {});

    /// Forgets the mempool check state (the nonces and balances of transactions admitted by check_tx since the last
    /// commit). Called when a new CometBFT session starts: its mempool is empty (audit M2.8.5 C-2).
    void reset_check_state() noexcept { check_state_.reset(); }
    /// Discards a finalized but uncommitted block (e.g. a dev block rejected after execution).
    void abort_pending() noexcept;
    [[nodiscard]] bool has_pending() const noexcept { return pending_ != nullptr; }
    [[nodiscard]] const StoreMeta& meta() const;
    [[nodiscard]] const storage::KvStore& store() const noexcept { return *store_; }

    /// Committed consensus state (Table::State) as a read-only view.
    [[nodiscard]] const state::KvReader& committed() const noexcept { return state_view_; }
    [[nodiscard]] std::optional<BlockRecord> block_record(std::uint64_t height) const;
    /// Transaction history (ADR-0036, internal query interface; the public contract is M2.8.5): every finalized
    /// inclusion of `tx_id` in height/index order, successful or not.
    [[nodiscard]] std::vector<Inclusion> inclusions(const Hash32& tx_id) const;
    /// The unique successful execution of (sender, nonce), if any.
    [[nodiscard]] std::optional<Execution> executed(const crypto::AccountId& sender, std::uint64_t nonce) const;
    /// Genesis constants kept in the metadata (settlement origin, genesis supply).
    [[nodiscard]] state::ChainConstants constants() const;

private:
    void require_initialized() const;
    /// Throws StorageConflict if another writer advanced the store since this engine read it.
    void require_fresh() const;
    /// Node-local sequencing of a block context against the metadata (height A + 1, time >= T(A)).
    void check_sequence(const state::BlockContext& ctx) const;
    void append_state_changes(storage::WriteBatch& batch, const state::Overlay& changes) const;
    static void append_smt_changes(storage::WriteBatch& batch, const merkle::SmtUpdater& smt);
    [[nodiscard]] state::RootFn incremental_root(merkle::SmtUpdater& smt) const;

    storage::KvStore* store_;
    TableReader state_view_;
    StoreNodeReader nodes_;
    std::unique_ptr<merkle::SmtUpdater> pending_smt_;
    std::optional<StoreMeta> meta_;
    std::unique_ptr<state::Overlay> pending_;
    std::optional<state::BlockResult> pending_result_;
    std::uint64_t pending_height_ = 0;
    std::uint64_t pending_time_ms_ = 0;
    std::vector<Hash32> pending_tx_ids_;
    std::unique_ptr<state::Overlay> check_state_;
};

}  // namespace yap::chain
