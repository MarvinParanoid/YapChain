// SPDX-License-Identifier: Apache-2.0
//
// Level-1 history verification (D16, ADR-0036): the node's own database against the CometBFT block store, read
// through a supported interface (the RPC of a running node or of `cometbft inspect`). This is a CONSISTENCY check
// against the local block store; it is not a cryptographic authentication of the history (level 2: commit
// signatures from the genesis validator set, deferred).
#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "yap/storage/store.hpp"

namespace yap::chain {

/// The database and the block store disagree (never thrown for transport or storage failures).
class HistoryMismatch : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// One block as the block store holds it (only the fields the check needs).
struct HistoryBlock {
    std::uint64_t height = 0;
    std::string chain_id;
    std::uint64_t time_ms = 0;         ///< header time, converted like the ABCI adapter (protocol.md §9.1)
    Hash32 app_hash{};                 ///< state root after height - 1 (empty at the initial height = genesis root)
    Hash32 last_results_hash{};        ///< Merkle root of the deterministic results of height - 1
    std::vector<Bytes> txs;
};

/// The deterministic fields of one ExecTxResult (CometBFT v0.40.0 DeterministicExecTxResult).
struct HistoryResult {
    std::uint32_t code = 0;
    Bytes data;
    std::int64_t gas_wanted = 0;
    std::int64_t gas_used = 0;
};

class HistorySource {
public:
    virtual ~HistorySource() = default;
    [[nodiscard]] virtual std::optional<HistoryBlock> block(std::uint64_t height) = 0;
    [[nodiscard]] virtual std::optional<std::vector<HistoryResult>> results(std::uint64_t height) = 0;
};

/// Protobuf encoding of ExecTxResult{code = 1, data = 2, gas_wanted = 5, gas_used = 6} (zero fields omitted), the
/// leaf of last_results_hash.
[[nodiscard]] Bytes encode_deterministic_result(const HistoryResult& r);
/// last_results_hash = RFC 6962 Merkle root of the encoded results (CometBFT types/results.go).
[[nodiscard]] Hash32 results_hash(const std::vector<HistoryResult>& results);

struct HistoryReport {
    std::uint64_t from = 0;
    std::uint64_t to = 0;
    std::uint64_t blocks = 0;
    std::uint64_t transactions = 0;
    bool next_block_checked = false;  ///< the block above `to` existed and its AppHash / results hash were compared
};

/// Compares heights [from, to] (to = 0: the database's durable height A) of `store` with `source`: chain id, block
/// time, AppHash(h) == state root of h - 1, transaction ids and count, result codes (and data/gas empty, as protocol
/// v2 produces), last_results_hash(h + 1) recomputed both from the node's results and from the database's codes.
/// Read-only. Throws StoreCorruption (database side) or HistoryMismatch (difference with the block store) on the
/// first difference; errors of the source (e.g. transport) propagate unchanged.
HistoryReport verify_history(const storage::KvStore& store, HistorySource& source, std::uint64_t from, std::uint64_t to);

}  // namespace yap::chain
