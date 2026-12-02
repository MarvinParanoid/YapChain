// SPDX-License-Identifier: Apache-2.0
#include "yap/state/block.hpp"

#include <stdexcept>

#include "yap/common/checked.hpp"
#include "yap/common/hex.hpp"
#include "yap/state/economics.hpp"
#include "yap/state/state_root.hpp"

namespace yap::state {

BlockResult execute_block(Overlay& block_state, std::string_view chain_id, const ChainConstants& chain,
                          const BlockContext& ctx, const RootFn& root_fn) {
    if (!block_state.empty()) throw std::logic_error("execute_block: the block overlay must start empty");
    State st(block_state);

    // 1. Context (§9.2 step 1). Height sequencing and time against the previous block are checked by the node's
    //    storage metadata (Engine); these checks use only committed state.
    const ChainState before = st.chain_state();
    if (ctx.chain_id != chain_id) throw FailStop("block context: chain_id mismatch");
    if (ctx.height <= before.last_change_height) throw FailStop("block context: height does not advance");
    if (ctx.height == 1) {
        if (ctx.time_ms != before.last_change_time_ms) throw FailStop("block context: height 1 time != genesis time");
    } else if (ctx.time_ms < before.last_change_time_ms) {
        throw FailStop("block context: time goes backwards");
    }
    validate_last_commit(st, ctx.height, ctx.last_commit);

    // 2. Validator snapshot for the settlement (before the block's transactions).
    const auto validators = st.validators();

    BlockResult result;
    // 3. Evidence: events only.
    for (const auto& m : ctx.misbehavior) {
        result.events.push_back({"validator_misbehavior",
                                 {{"validator", to_hex(m.validator_address)},
                                  {"type", std::to_string(m.type)},
                                  {"height", std::to_string(m.height)}}});
    }
    // 4. Transactions, strictly in block order.
    std::size_t ok = 0;
    result.tx_results.reserve(ctx.txs.size());
    for (const auto& tx : ctx.txs) {
        result.tx_results.push_back(execute_tx(block_state, tx, ctx.time_ms, chain_id));
        if (result.tx_results.back().code == tx::TxCode::Ok) ++ok;
    }
    // 5. Settlement by consensus time (§9.5).
    const tx::ChainParams params = st.params();
    result.settled = settlement_due(params, st.chain_state(), chain.genesis_time_ms, ctx.time_ms);
    if (result.settled) settle_issuance(st, chain.genesis_time_ms, ctx.time_ms, validators, result.events);
    // 6. Version stamp, or 7. no writes at all (P1, every build).
    result.changed = ok > 0 || result.settled;
    ChainState cs = st.chain_state();
    if (result.changed) {
        cs.last_change_height = ctx.height;
        cs.last_change_time_ms = ctx.time_ms;
        st.put_chain_state(cs);
    } else if (!block_state.empty()) {
        throw FailStop("P1: a block without successful transactions or settlement wrote state");
    }
    // 8. Invariants (§7.3): the O(1) supply and schedule checks run in every build (audit M2.8.1 L1); the O(state)
    //    sum of balances (invariant 1) only in debug builds and in verify-state.
    check_supply_invariants(cs, params);
    check_schedule_invariant(cs, params, chain.genesis_supply);
    // Invariant 6 (EI2), O(1): a period is never closed before it has completed (audit M2.8.5 SS-1).
    if (cs.closed_periods > completed_periods(params, chain.genesis_time_ms, cs.last_change_time_ms)) {
        throw FailStop("invariant 6: closed_periods exceeds the periods completed at the last change (EI2)");
    }
#ifndef NDEBUG
    check_invariants(block_state);
#endif
    // 9. Commitment.
    result.state_root = root_fn ? root_fn(block_state) : state_root(block_state);
    return result;
}

}  // namespace yap::state
