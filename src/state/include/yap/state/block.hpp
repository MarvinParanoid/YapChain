// SPDX-License-Identifier: Apache-2.0
//
// Block execution (docs/protocol.md §9.1, §9.2).
#pragma once

#include <functional>
#include <string>
#include <vector>

#include "yap/state/economics.hpp"
#include "yap/state/ledger.hpp"

namespace yap::state {

/// Evidence reported by consensus (non-consensus-critical here: it only produces an event).
struct Misbehavior {
    std::uint8_t type = 0;
    ConsensusAddress validator_address{};
    std::uint64_t height = 0;
    bool operator==(const Misbehavior&) const = default;
};

struct BlockContext {
    std::string chain_id;
    std::uint64_t height = 0;
    std::uint64_t time_ms = 0;
    ConsensusAddress proposer_address{};
    std::vector<CommitVote> last_commit;
    std::vector<Misbehavior> misbehavior;
    std::vector<Bytes> txs;
};

struct BlockResult {
    std::vector<TxResult> tx_results;  ///< exactly one per transaction, in block order
    std::vector<Event> events;         ///< block-level events (evidence, settlement)
    Hash32 state_root{};
    bool changed = false;  ///< §9.2: ok(H) >= 1 or a settlement was due; otherwise nothing was written (P1)
    bool settled = false;  ///< a settlement ran in this block (§9.5)
};

/// Constants of the chain fixed by its genesis (not part of the state; the node keeps them in its metadata).
struct ChainConstants {
    std::uint64_t genesis_time_ms = 0;  ///< origin of settlement periods (§9.5)
    std::uint64_t genesis_supply = 0;   ///< G of the schedule invariant (§7.3 item 5)
};

/// Computes the state root after a block from the block overlay (step 6). The default
/// recomputes the whole tree; the engine supplies an incremental persistent SMT instead.
using RootFn = std::function<Hash32(const Overlay& block_state)>;

/// Executes §9.2 steps 1-6 into `block_state` (an overlay over the state of height H-1).
/// `chain_id` is the network's chain id from genesis. Context violations and arithmetic
/// failures outside transactions throw FailStop; transaction errors only produce result codes.
/// Protocol v2 block execution (protocol.md §9.2). `block_state` must be an empty overlay over the committed state.
BlockResult execute_block(Overlay& block_state, std::string_view chain_id, const ChainConstants& chain,
                          const BlockContext& ctx, const RootFn& root_fn = {});

}  // namespace yap::state
