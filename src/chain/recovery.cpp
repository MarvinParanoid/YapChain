// SPDX-License-Identifier: Apache-2.0
#include "yap/chain/recovery.hpp"

#include <algorithm>
#include <map>

#include "yap/common/hex.hpp"
#include "yap/state/economics.hpp"
#include "yap/state/state.hpp"
#include "yap/state/state_root.hpp"

namespace yap::chain {

using storage::Table;

VerifyReport verify_state(const storage::KvStore& live) {
    // Every check below reads the same consistent snapshot (concurrent writers cannot cause
    // false corruption reports).
    const auto snapshot = live.snapshot();
    const storage::KvStore& store = *snapshot;
    const auto meta = read_meta(store);  // IncompatibleSchema / StoreCorruption
    if (!meta) throw StoreCorruption("verify_state: store has no metadata");
    VerifyReport rep;
    rep.height = meta->last_height;
    rep.state_root = meta->last_state_root;

    const TableReader state_view(store, Table::State);
    state::ChainState cs;
    tx::ChainParams params;
    try {
        // Supply invariants and decodable ChainState / params / accounts (§7.3, items 1–4), the schedule (item 5).
        state::check_invariants(state_view);
        state::Overlay view(&state_view);
        const state::State st(view);
        cs = st.chain_state();
        params = st.params();
        state::check_supply_invariants(cs, params);
        state::check_schedule_invariant(cs, params, meta->genesis_supply);
        if (cs.closed_periods > state::completed_periods(params, meta->genesis_time_ms, cs.last_change_time_ms)) {
            throw FailStop("closed_periods exceeds the periods completed at the last change (EI2)");
        }
    } catch (const FailStop& e) {
        throw StoreCorruption(std::string("state invariants: ") + e.what());
    }
    // I4: the state version agrees with the metadata mirror.
    if (cs.last_change_height != meta->last_change_height || cs.last_change_height > meta->last_height) {
        throw StoreCorruption("ChainState last_change_height disagrees with metadata");
    }

    // Complete SMT check, then leaves == consensus state entries.
    const StoreNodeReader nodes(store);
    merkle::TreeReport tree;
    try {
        tree = merkle::verify_tree(nodes, meta->last_state_root);
    } catch (const merkle::SmtCorruption& e) {
        throw StoreCorruption(std::string("SMT: ") + e.what());
    }
    std::vector<merkle::SmtLeaf> expected;
    state_view.for_each([&](const Bytes& k, const Bytes& v) {
        expected.push_back({merkle::smt_key(k), merkle::smt_value_hash(v)});
    });
    rep.state_entries = expected.size();
    std::sort(expected.begin(), expected.end(), [](const auto& a, const auto& b) { return a.key < b.key; });
    if (expected != tree.leaves) throw StoreCorruption("SMT leaves do not match the consensus state");

    std::size_t stored_nodes = 0;
    store.for_each(Table::Smt, [&stored_nodes](const Bytes&, const Bytes&) { ++stored_nodes; });
    if (stored_nodes != tree.leaves.size() + tree.internal_nodes) {
        throw StoreCorruption("SMT table holds " + std::to_string(stored_nodes) + " nodes, " +
                              std::to_string(tree.leaves.size() + tree.internal_nodes) + " are reachable");
    }
    // I2: independent full recomputation must give the same root.
    if (state::state_root(state_view) != meta->last_state_root) {
        throw StoreCorruption("recomputed state root differs from metadata last_state_root");
    }

    // I1, I3, I5, I6: every block record 0..A, in order, nothing above A.
    std::vector<BlockRecord> records;
    store.for_each(Table::Results, [&](const Bytes& k, const Bytes& v) {
        const auto h = parse_results_key(k);
        auto rec = ycs::decode<BlockRecord>(v);
        if (!h || !rec || rec->height != *h || *h != records.size()) {
            throw StoreCorruption("results table is not exactly the records 0.." + std::to_string(meta->last_height) +
                                  " (at position " + std::to_string(records.size()) + ")");
        }
        records.push_back(std::move(rec).value());
    });
    if (records.size() != meta->last_height + 1) {
        throw StoreCorruption("results table holds " + std::to_string(records.size()) + " records, expected " +
                              std::to_string(meta->last_height + 1));
    }
    rep.block_records = records.size();
    const BlockRecord& genesis = records.front();
    if (!genesis.changed || genesis.time_ms != meta->genesis_time_ms || !genesis.txs.empty()) {
        throw StoreCorruption("genesis record disagrees with the metadata");
    }
    std::uint64_t last_changed = 0;
    for (std::size_t h = 1; h < records.size(); ++h) {
        const auto& r = records[h];
        const auto& prev = records[h - 1];
        if (r.changed != (r.state_root != prev.state_root)) {
            throw StoreCorruption("change flag disagrees with the roots at height " + std::to_string(h));
        }
        if (r.time_ms < prev.time_ms || (h == 1 && r.time_ms != meta->genesis_time_ms)) {
            throw StoreCorruption("block times are not consistent at height " + std::to_string(h));
        }
        if (r.changed) last_changed = h;
    }
    const auto& head = records.back();
    if (head.state_root != meta->last_state_root || head.time_ms != meta->last_block_time_ms) {
        throw StoreCorruption("block record of the last height disagrees with the metadata");
    }
    if (last_changed != cs.last_change_height) {
        throw StoreCorruption("last state-changing record " + std::to_string(last_changed) +
                              " != ChainState.last_change_height " + std::to_string(cs.last_change_height));
    }
    if (records[last_changed].time_ms != cs.last_change_time_ms) {
        throw StoreCorruption("ChainState.last_change_time_ms disagrees with the record of the last change");
    }
    for (std::size_t h = last_changed + 1; h < records.size(); ++h) {
        if (records[h].state_root != meta->last_state_root) throw StoreCorruption("unchanged tail has another root");
    }

    // Transaction history (ADR-0036): Inclusions == the records' transactions; Executed == their successes.
    std::map<Bytes, std::uint32_t, BytesLess> inclusions;
    std::map<Bytes, Execution, BytesLess> successes;  // by inclusion key
    for (const auto& r : records) {
        for (std::size_t i = 0; i < r.txs.size(); ++i) {
            const auto key = inclusion_key(r.txs[i].tx_id, r.height, static_cast<std::uint32_t>(i));
            inclusions.emplace(key, r.txs[i].code);
            if (r.txs[i].code == static_cast<std::uint32_t>(tx::TxCode::Ok)) {
                successes.emplace(key, Execution{r.txs[i].tx_id, r.height, static_cast<std::uint32_t>(i)});
            }
        }
    }
    std::size_t seen = 0;
    store.for_each(Table::Inclusions, [&](const Bytes& k, const Bytes& v) {
        const auto inc = parse_inclusion(k, v);
        const auto it = inclusions.find(k);
        if (!inc || it == inclusions.end() || it->second != inc->code) {
            throw StoreCorruption("inclusion index entry does not match a block record");
        }
        ++seen;
    });
    if (seen != inclusions.size()) throw StoreCorruption("inclusion index misses block records' transactions");
    rep.inclusions = seen;

    std::map<crypto::AccountId, std::uint64_t> executed_per_sender;
    std::map<crypto::AccountId, std::pair<std::uint64_t, std::uint32_t>> last_position;  // (height, index)
    std::size_t executions = 0;
    store.for_each(Table::Executed, [&](const Bytes& k, const Bytes& v) {
        auto e = ycs::decode<Execution>(v);
        if (k.size() != 40 || !e) throw StoreCorruption("malformed executed index entry");
        crypto::AccountId sender{};
        std::copy(k.begin(), k.begin() + 32, sender.begin());
        std::uint64_t nonce = 0;
        for (std::size_t i = 32; i < 40; ++i) nonce = (nonce << 8) | k[i];
        // One-to-one (audit M2.8.5 ST-1): each successful inclusion is named by exactly one entry, so an entry
        // redirected to another (sender, nonce)'s transaction is caught here; that the key is the transaction's
        // own sender and nonce needs its bytes and is checked by verify_history.
        if (successes.erase(inclusion_key(e->tx_id, e->height, e->index)) != 1) {
            throw StoreCorruption("executed index entry is not a successful inclusion, or names one twice");
        }
        auto& next = executed_per_sender[sender];  // keys are ordered: nonces of one sender ascend
        if (nonce != next) throw StoreCorruption("executed nonces of a sender are not contiguous from 0");
        ++next;
        const std::pair<std::uint64_t, std::uint32_t> pos{e->height, e->index};
        const auto lp = last_position.find(sender);
        if (lp != last_position.end() && !(lp->second < pos)) {
            throw StoreCorruption("executed nonces of a sender are not in block order");
        }
        last_position[sender] = pos;
        ++executions;
    });
    if (!successes.empty()) throw StoreCorruption("executed index misses successful inclusions");
    rep.executions = executions;
    // Every account's nonce is exactly its number of successful executions.
    state_view.for_each_prefix(Bytes{state::ns::kAccount}, [&](const Bytes& k, const Bytes& v) {
        auto a = ycs::decode<state::AccountState>(v);
        if (k.size() != 33 || !a) throw StoreCorruption("malformed account entry");
        crypto::AccountId id{};
        std::copy(k.begin() + 1, k.end(), id.begin());
        const auto it = executed_per_sender.find(id);
        const std::uint64_t n = it == executed_per_sender.end() ? 0 : it->second;
        if (n != a->nonce) throw StoreCorruption("account nonce disagrees with its executed history");
        if (it != executed_per_sender.end()) executed_per_sender.erase(it);
    });
    if (!executed_per_sender.empty()) throw StoreCorruption("executed history for an account absent from the state");

    // Dev chains: exactly one stored block per committed height, consistent with the metadata.
    const ByteView dev_config_key = as_bytes("yapchain/dev");  // owned by the dev module (ADR-0025)
    if (store.get(Table::Meta, dev_config_key)) {
        std::uint64_t count = 0;
        bool out_of_range = false;
        store.for_each(Table::Blocks, [&](const Bytes& k, const Bytes&) {
            ++count;
            std::uint64_t h = 0;
            for (const Byte b : k) h = (h << 8) | b;
            if (k.size() != 8 || h == 0 || h > meta->last_height) out_of_range = true;
        });
        if (out_of_range || count != meta->last_height) {
            throw StoreCorruption("dev blocks table does not hold exactly heights 1.." + std::to_string(meta->last_height));
        }
        if (meta->last_height > 0) {
            // Decoded structurally here; the header layout is owned by the dev module.
            const auto raw = store.get(Table::Blocks, results_key(meta->last_height));
            ycs::Reader r(*raw);
            (void)r.u16();
            (void)r.string(32);
            const auto h = r.u64();
            (void)r.u64();
            (void)r.fixed<32>();
            (void)r.fixed<32>();
            const auto root = r.fixed<32>();
            if (!r.ok() || h != meta->last_height || root != meta->last_state_root) {
                throw StoreCorruption("dev block of the last height disagrees with the metadata");
            }
        }
    }
    rep.smt_leaves = tree.leaves.size();
    rep.smt_internal_nodes = tree.internal_nodes;
    return rep;
}

std::size_t replay(Engine& engine, std::span<const ReplayBlock> blocks,
                   const std::function<void(const ReplayBlock&, const state::BlockResult&)>& on_block) {
    std::size_t executed = 0;
    for (const auto& b : blocks) {
        const std::uint64_t last = engine.info().last_height;
        if (b.ctx.height <= last) continue;  // already durable: never re-applied
        if (b.ctx.height != last + 1) {
            throw FailStop("replay: journal jumps from height " + std::to_string(last) + " to " +
                           std::to_string(b.ctx.height));
        }
        const auto result = engine.finalize_block(b.ctx);
        try {
            if (b.expected_root && *b.expected_root != result.state_root) {
                // Do not commit a diverging height.
                throw FailStop("replay: state root mismatch at height " + std::to_string(b.ctx.height) + ": got " +
                               to_hex(result.state_root) + ", journal says " + to_hex(*b.expected_root));
            }
            engine.commit();
        } catch (...) {
            engine.abort_pending();  // never leave a block behind that a later commit could persist
            throw;
        }
        if (on_block) on_block(b, result);
        ++executed;
    }
    return executed;
}

}  // namespace yap::chain
