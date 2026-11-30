// SPDX-License-Identifier: Apache-2.0
//
// Protocol v2 issuance (protocol.md §9.5) and the genesis operator allocation (§11.5) against the independent
// Python reference (tools/refgen/economics_ref.py).
#include <catch2/catch_test_macros.hpp>

#include "ledger_fixture.hpp"
#include "vector_util.hpp"
#include "yap/chain/genesis.hpp"
#include "yap/state/economics.hpp"

using namespace yap;
using test::jhexn;
using test::ju64;

TEST_CASE("settlement vectors (protocol §9.5)", "[vectors][economics]") {
    const auto vec = test::load_vectors("economics.json");
    std::size_t n = 0;
    for (const auto& c : vec.at("settlement")) {
        INFO(c.at("name").get<std::string>());
        const auto params = test::params_from_json(c.at("params"));
        REQUIRE(tx::check_params(params).empty());
        const auto genesis_time = ju64(c.at("genesis_time_ms"));
        const auto time = ju64(c.at("time_ms"));
        const auto& before = c.at("before");

        state::MemoryKvStore store;
        state::Overlay setup(&store);
        state::State st(setup);
        st.put_params(params);
        const std::uint64_t minted = ju64(before.at("total_minted"));
        // A holder account keeps the supply invariant consistent with total_minted.
        if (minted > 0) st.put_account(test::id_of(test::key_of(0xEE)), {minted, 0});
        st.put_chain_state({1, genesis_time, minted, minted, 0, ju64(before.at("closed_periods")),
                            ju64(before.at("skipped_periods"))});
        for (const auto& v : c.at("validators")) {
            const auto pub = jhexn<32>(v.at("consensus_pubkey"));
            const auto addr = state::consensus_address(pub);
            REQUIRE(to_hex(addr) == v.at("address").get<std::string>());
            st.put_validator(addr, {"v", pub, ju64(v.at("power")), jhexn<32>(v.at("reward_account"))});
        }
        setup.apply_to(store);

        state::Overlay block(&store);
        state::State bst(block);
        const bool due = state::settlement_due(params, bst.chain_state(), genesis_time, time);
        CHECK(due == c.at("due").get<bool>());
        if (!due) {
            CHECK(block.empty());
            ++n;
            continue;
        }
        const auto before_dump = test::dump(block);
        std::vector<state::Event> events;
        CHECK(state::settle_issuance(bst, genesis_time, time, bst.validators(), events) == ju64(c.at("minted")));
        const auto cs = bst.chain_state();
        CHECK(cs.total_minted == minted + ju64(c.at("minted")));
        CHECK(cs.closed_periods == ju64(c.at("closed_periods")));
        CHECK(cs.skipped_periods == ju64(c.at("skipped_periods")));
        // Exactly the expected accounts were credited; no zero-balance accounts appeared.
        auto expected = before_dump;
        for (const auto& cr : c.at("credits")) {
            const auto id = jhexn<32>(cr.at("account_id"));
            const auto a = bst.account(id);
            REQUIRE(a.has_value());
            const auto prior = id == test::id_of(test::key_of(0xEE)) ? minted : 0;
            CHECK(a->balance == prior + ju64(cr.at("amount")));
            expected[state::key::account(id)] = ycs::encode(*a);
        }
        expected[state::key::chain_state()] = ycs::encode(cs);
        CHECK(test::dump(block) == expected);
        CHECK_NOTHROW(state::check_invariants(block));
        ++n;
    }
    CHECK(n >= 15);
}

TEST_CASE("genesis operator allocation vectors (protocol §11.5)", "[vectors][economics][genesis]") {
    const auto vec = test::load_vectors("economics.json");
    for (const auto& c : vec.at("operator_allocation")) {
        INFO(c.at("name").get<std::string>());
        std::vector<std::pair<state::ConsensusAddress, std::uint64_t>> vals;
        for (const auto& v : c.at("validators")) vals.emplace_back(jhexn<20>(v.at("address")), ju64(v.at("power")));
        const auto got = chain::operator_allocation(ju64(c.at("total")), vals);
        const auto& want = c.at("allocation");
        REQUIRE(got.size() == want.size());
        std::uint64_t sum = 0;
        for (std::size_t i = 0; i < got.size(); ++i) {
            CHECK(to_hex(got[i].first) == want[i].at("address").get<std::string>());
            CHECK(got[i].second == ju64(want[i].at("amount")));
            sum += got[i].second;
        }
        CHECK(sum == ju64(c.at("total")));
    }
}
