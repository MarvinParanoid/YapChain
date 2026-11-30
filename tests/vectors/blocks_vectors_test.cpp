// SPDX-License-Identifier: Apache-2.0
//
// Block execution against the independent Python reference (tools/refgen/exec_ref.py).
#include <catch2/catch_test_macros.hpp>

#include "temp_dir.hpp"
#include "vector_util.hpp"
#include <algorithm>

#include "yap/chain/engine.hpp"
#include "yap/chain/recovery.hpp"
#include "yap/state/state.hpp"
#include "yap/state/state_root.hpp"
#include "yap/storage/lmdb_store.hpp"

using namespace yap;
using test::jhex;
using test::jhexn;
using test::json;
using test::ju64;

namespace {

state::BlockContext context_of(const json& b, const std::string& chain_id) {
    state::BlockContext c;
    c.chain_id = chain_id;
    c.height = ju64(b.at("height"));
    c.time_ms = ju64(b.at("time_ms"));
    for (const auto& v : b.at("last_commit")) {
        c.last_commit.push_back({jhexn<20>(v.at("address")), ju64(v.at("power")), v.at("flag").get<std::uint8_t>()});
    }
    for (const auto& t : b.at("txs")) c.txs.push_back(jhex(t));
    return c;
}

/// Runs a scenario on `store` and returns the state root after every block.
std::vector<Hash32> run_scenario(const json& sc, storage::KvStore& store) {
    auto g = chain::parse_genesis_json(sc.at("genesis").get<std::string>());
    REQUIRE(g.has_value());
    chain::Engine e(store);
    CHECK(to_hex(e.init_chain(*g)) == sc.at("genesis_root").get<std::string>());

    std::vector<Hash32> roots;
    for (const auto& b : sc.at("blocks")) {
        const auto ctx = context_of(b, g->chain_id);
        INFO("height " << ctx.height);

        // ProcessProposal and PrepareProposal agree with the reference's per-tx outcome.
        CHECK(e.process_proposal(ctx) == b.at("accept").get<bool>());
        std::vector<Bytes> ok_txs;
        for (std::size_t i = 0; i < ctx.txs.size(); ++i) {
            if (b.at("codes")[i] == "OK") ok_txs.push_back(ctx.txs[i]);
        }
        auto prepared = ctx;
        prepared.txs = e.prepare_proposal(ctx, ctx.txs, 1'000'000);
        CHECK(prepared.txs == ok_txs);
        CHECK(e.process_proposal(prepared));

        const auto r = e.finalize_block(ctx);
        REQUIRE(r.tx_results.size() == b.at("codes").size());
        for (std::size_t i = 0; i < r.tx_results.size(); ++i) {
            INFO("tx " << i);
            CHECK(tx::to_string(r.tx_results[i].code) == b.at("codes")[i].get<std::string>());
        }
        CHECK(to_hex(r.state_root) == b.at("state_root").get<std::string>());
        CHECK(r.changed == b.at("changed").get<bool>());  // P1: blocks without changes write nothing
        CHECK(e.commit() == r.state_root);

        // Supply invariants and ChainState after every block.
        CHECK_NOTHROW(state::check_invariants(e.committed()));
        state::Overlay view(&e.committed());
        const auto cs = state::State(view).chain_state();
        const auto& want = b.at("chain_state");
        CHECK(cs.last_change_height == ju64(want.at("last_change_height")));
        CHECK(cs.last_change_time_ms == ju64(want.at("last_change_time_ms")));
        CHECK(cs.total_supply == ju64(want.at("total_supply")));
        CHECK(cs.total_minted == ju64(want.at("total_minted")));
        CHECK(cs.total_burned == ju64(want.at("total_burned")));
        CHECK(cs.closed_periods == ju64(want.at("closed_periods")));
        CHECK(cs.skipped_periods == ju64(want.at("skipped_periods")));
        CHECK(state::state_root(e.committed()) == r.state_root);
        roots.push_back(r.state_root);
    }
    // The stored SMT is exactly the tree of the committed state: no missing and no orphan nodes.
    const chain::StoreNodeReader nodes(store);
    const auto report = merkle::verify_tree(nodes, e.info().last_state_root);
    std::size_t stored_nodes = 0;
    store.for_each(storage::Table::Smt, [&](const Bytes&, const Bytes&) { ++stored_nodes; });
    CHECK(stored_nodes == report.leaves.size() + report.internal_nodes);
    std::size_t state_entries = 0;
    e.committed().for_each([&](const Bytes&, const Bytes&) { ++state_entries; });
    CHECK(report.leaves.size() == state_entries);

    // Transaction history (storage schema 2) equals the reference's model: every inclusion, every success.
    std::vector<std::string> got_inc, want_inc, got_exe, want_exe;
    store.for_each(storage::Table::Inclusions, [&](const Bytes& k, const Bytes& v) {
        const auto inc = chain::parse_inclusion(k, v);
        REQUIRE(inc.has_value());
        got_inc.push_back(to_hex(inc->tx_id) + "/" + std::to_string(inc->height) + "/" + std::to_string(inc->index) +
                          "/" + std::string(tx::to_string(static_cast<tx::TxCode>(inc->code))));
    });
    for (const auto& i : sc.at("history").at("inclusions")) {
        want_inc.push_back(i.at("tx_id").get<std::string>() + "/" + i.at("height").get<std::string>() + "/" +
                           std::to_string(i.at("index").get<std::uint32_t>()) + "/" + i.at("code").get<std::string>());
    }
    store.for_each(storage::Table::Executed, [&](const Bytes& k, const Bytes& v) {
        const auto ex = ycs::decode<chain::Execution>(v);
        REQUIRE(ex.has_value());
        std::uint64_t nonce = 0;
        for (std::size_t i = 32; i < 40; ++i) nonce = (nonce << 8) | k[i];
        got_exe.push_back(to_hex(ByteView(k.data(), 32)) + "/" + std::to_string(nonce) + "/" + to_hex(ex->tx_id) + "/" +
                          std::to_string(ex->height) + "/" + std::to_string(ex->index));
    });
    for (const auto& x : sc.at("history").at("executed")) {
        want_exe.push_back(x.at("sender").get<std::string>() + "/" + x.at("nonce").get<std::string>() + "/" +
                           x.at("tx_id").get<std::string>() + "/" + x.at("height").get<std::string>() + "/" +
                           std::to_string(x.at("index").get<std::uint32_t>()));
    }
    std::sort(got_inc.begin(), got_inc.end());
    std::sort(want_inc.begin(), want_inc.end());
    CHECK(got_inc == want_inc);
    CHECK(got_exe == want_exe);  // both sorted by (sender, nonce)
    CHECK_NOTHROW((void)chain::verify_state(store));
    return roots;
}

}  // namespace

TEST_CASE("block execution vectors match the independent reference", "[vectors][blocks]") {
    const auto vec = test::load_vectors("blocks.json");
    std::size_t blocks = 0;
    for (const auto& sc : vec.at("scenarios")) {
        INFO("scenario " << sc.at("name").get<std::string>());
        storage::MemoryStore store;
        blocks += run_scenario(sc, store).size();
    }
    CHECK(blocks >= 50);
}

TEST_CASE("re-execution of every scenario yields identical state roots", "[vectors][blocks][determinism]") {
    const auto vec = test::load_vectors("blocks.json");
    for (const auto& sc : vec.at("scenarios")) {
        INFO("scenario " << sc.at("name").get<std::string>());
        storage::MemoryStore s1, s2;
        const auto first = run_scenario(sc, s1);
        const auto second = run_scenario(sc, s2);
        CHECK(first == second);
    }
}

TEST_CASE("MemoryStore and LMDB produce identical roots on every block", "[vectors][blocks][lmdb]") {
    const auto vec = test::load_vectors("blocks.json");
    for (const auto& sc : vec.at("scenarios")) {
        INFO("scenario " << sc.at("name").get<std::string>());
        storage::MemoryStore mem;
        test::TempDir dir;
        storage::LmdbStore lmdb({dir.path()});
        CHECK(run_scenario(sc, mem) == run_scenario(sc, lmdb));
    }
}
