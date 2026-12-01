// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include "ledger_fixture.hpp"
#include "yap/common/checked.hpp"
#include "yap/state/block.hpp"
#include "yap/state/economics.hpp"

using namespace yap;
using namespace yap::test;
using state::CommitVote;

namespace {
constexpr std::uint64_t kG = 1'767'225'600'000;  // genesis time
constexpr std::uint64_t kHour = 3'600'000;

struct Net {
    state::MemoryKvStore store;
    std::vector<state::ConsensusAddress> addrs;
    explicit Net(tx::ChainParams p = tx::testnet_params()) {
        state::Overlay o(&store);
        state::State st(o);
        st.put_params(p);
        st.put_chain_state({0, kG, 0, 0, 0, 0, 0});
        for (Byte i = 0; i < 4; ++i) {
            const auto pub = key_of(static_cast<Byte>(100 + i)).public_key();
            addrs.push_back(state::consensus_address(pub));
            st.put_validator(addrs.back(), {"val", pub, 10, id_of(key_of(static_cast<Byte>(110 + i)))});
        }
        o.apply_to(store);
    }
};
}  // namespace

TEST_CASE("last_commit validation is fail-stop", "[economics]") {
    Net net;
    state::Overlay o(&net.store);
    state::State st(o);
    const auto a = net.addrs[0], b = net.addrs[1];
    CHECK_NOTHROW(state::validate_last_commit(st, 1, {}));
    CHECK_NOTHROW(state::validate_last_commit(st, 2, std::vector<CommitVote>{{a, 10, 2}, {b, 10, 3}}));
    CHECK_THROWS_AS(state::validate_last_commit(st, 1, std::vector<CommitVote>{{a, 10, 2}}), FailStop);
    CHECK_THROWS_AS(state::validate_last_commit(st, 2, std::vector<CommitVote>{{a, 10, 0}}), FailStop);
    CHECK_THROWS_AS(state::validate_last_commit(st, 2, std::vector<CommitVote>{{a, 10, 4}}), FailStop);
    CHECK_THROWS_AS(state::validate_last_commit(st, 2, std::vector<CommitVote>{{a, 10, 2}, {a, 10, 2}}), FailStop);
    CHECK_THROWS_AS(state::validate_last_commit(st, 2, std::vector<CommitVote>{{a, 11, 2}}), FailStop);
    state::ConsensusAddress unknown{};
    CHECK_THROWS_AS(state::validate_last_commit(st, 2, std::vector<CommitVote>{{unknown, 10, 2}}), FailStop);
}

namespace {
/// Runs one settlement on `net` at time `t` and commits it; returns the minted amount.
std::uint64_t settle_at(Net& net, std::uint64_t t, std::vector<state::Event>* events = nullptr) {
    state::Overlay o(&net.store);
    state::State st(o);
    std::vector<state::Event> ev;
    const auto vals = st.validators();
    const auto minted = state::settlement_due(st.params(), st.chain_state(), kG, t)
                            ? state::settle_issuance(st, kG, t, vals, ev)
                            : 0;
    CHECK_NOTHROW(state::check_invariants(o));
    o.apply_to(net.store);
    if (events) *events = ev;
    return minted;
}

state::ChainState cs_of(Net& net) {
    state::Overlay o(&net.store);
    return state::State(o).chain_state();
}
}  // namespace

TEST_CASE("settlement periods: boundaries, one settlement per boundary", "[economics]") {
    Net net;
    const auto R = tx::testnet_params().issuance_per_period;
    CHECK(state::completed_periods(tx::testnet_params(), kG, kG + kHour - 1) == 0);
    CHECK(state::completed_periods(tx::testnet_params(), kG, kG + kHour) == 1);
    CHECK_THROWS_AS(state::completed_periods(tx::testnet_params(), kG, kG - 1), FailStop);
    CHECK(settle_at(net, kG + kHour - 1) == 0);  // not due
    CHECK(settle_at(net, kG + kHour) == R);       // due at the exact boundary
    CHECK(settle_at(net, kG + kHour + 1) == 0);   // the same period is closed: not due again
    CHECK(cs_of(net).closed_periods == 1);
    // 4 equal validators: 150 YAP each per hour, 300 to the pool, 100 to the treasury.
    state::Overlay o(&net.store);
    const state::State st(o);
    for (Byte i = 0; i < 4; ++i) CHECK(st.account(id_of(key_of(static_cast<Byte>(110 + i))))->balance == 150'000'000);
    CHECK(st.account(crypto::system_account_id(crypto::kRewardsPoolAccountName))->balance == 300'000'000);
    CHECK(st.account(crypto::system_account_id(crypto::kTreasuryAccountName))->balance == 100'000'000);
}

TEST_CASE("bounded catch-up: at most K periods, the excess is skipped forever", "[economics]") {
    Net net;
    const auto R = tx::testnet_params().issuance_per_period;
    CHECK(settle_at(net, kG + 10 * kHour) == 10 * R);  // 10 completed: within K = 24
    CHECK(settle_at(net, kG + 58 * kHour) == 24 * R);  // 48 completed: 24 paid, 24 skipped
    auto cs = cs_of(net);
    CHECK(cs.closed_periods == 58);
    CHECK(cs.skipped_periods == 24);
    CHECK(settle_at(net, kG + 58 * kHour + kHour / 2) == 0);  // skipped periods never become eligible again
    CHECK(settle_at(net, kG + 59 * kHour) == R);
    cs = cs_of(net);
    CHECK(cs.total_minted == 35 * R);  // 10 + 24 + 1 eligible periods (genesis supply 0 here)
    CHECK_NOTHROW(state::check_schedule_invariant(cs, tx::testnet_params(), 0));
}

TEST_CASE("issuance stops at max_issuance with an exact partial payment and never resumes after burns", "[economics]") {
    auto p = tx::testnet_params();
    p.max_issuance = 2 * p.issuance_per_period + p.issuance_per_period / 2;  // two and a half periods
    Net net(p);
    CHECK(settle_at(net, kG + kHour) == p.issuance_per_period);
    {  // burn supply directly: the cap is on total_minted, not on total_supply
        state::Overlay o(&net.store);
        state::State st(o);
        auto cs = st.chain_state();
        REQUIRE(st.debit(crypto::system_account_id(crypto::kTreasuryAccountName), 1'000'000));
        cs.total_supply -= 1'000'000;
        cs.total_burned += 1'000'000;
        st.put_chain_state(cs);
        o.apply_to(net.store);
    }
    CHECK(settle_at(net, kG + 5 * kHour) == p.issuance_per_period + p.issuance_per_period / 2);  // partial
    CHECK(cs_of(net).total_minted == p.max_issuance);
    CHECK_FALSE(state::settlement_due(p, cs_of(net), kG, kG + 100 * kHour));  // never again
    CHECK_NOTHROW(state::check_schedule_invariant(cs_of(net), p, 0));
}

TEST_CASE("validator rewards follow the snapshot's total power, not the commit", "[economics]") {
    Net net;
    // Unequal powers: rewrite the validators with powers 3, 7, 1, 2.
    {
        state::Overlay o(&net.store);
        state::State st(o);
        const std::uint64_t powers[4] = {3, 7, 1, 2};
        for (std::size_t i = 0; i < 4; ++i) {
            auto v = *st.validator(net.addrs[i]);
            v.power = powers[i];
            st.put_validator(net.addrs[i], v);
        }
        o.apply_to(net.store);
    }
    std::vector<state::Event> ev;
    REQUIRE(settle_at(net, kG + kHour, &ev) == 1'000'000'000);
    state::Overlay o(&net.store);
    const state::State st(o);
    std::uint64_t sum = 0;
    for (const auto& [addr, info] : st.validators()) sum += st.account(info.reward_account)->balance;
    CHECK(sum == 599'999'999);  // floor(600e6 * p / 13) summed; the remainder 1 goes to the treasury
    CHECK(st.account(crypto::system_account_id(crypto::kTreasuryAccountName))->balance == 100'000'001);
}

TEST_CASE("settlement arithmetic failure is fail-stop", "[economics]") {
    Net net;
    state::Overlay o(&net.store);
    state::State st(o);
    auto cs = st.chain_state();
    cs.total_minted = tx::testnet_params().max_issuance + 1;  // corrupted: above the cap
    st.put_chain_state(cs);
    std::vector<state::Event> ev;
    CHECK_THROWS_AS(state::settle_issuance(st, kG, kG + kHour, st.validators(), ev), FailStop);
}

TEST_CASE("genesis supply accounting", "[economics]") {
    const std::vector<std::uint64_t> balances{100, 200, 300};
    const auto cs = state::genesis_chain_state(balances, 42, 600);
    REQUIRE(cs.has_value());
    CHECK(*cs == state::ChainState{0, 42, 600, 600, 0, 0, 0});
    CHECK_FALSE(state::genesis_chain_state(balances, 42, 599).has_value());
    const std::vector<std::uint64_t> huge{kU64Max, 1};
    CHECK_FALSE(state::genesis_chain_state(huge, 0, kU64Max).has_value());
    CHECK(state::genesis_chain_state({}, 0, 1) == state::ChainState{0, 0, 0, 0, 0, 0, 0});
}

TEST_CASE("block execution: P1, version stamp and invariants in every build (audit L1)", "[economics][invariants]") {
    const auto run = [](state::ChainState cs, std::uint64_t height, std::uint64_t t, tx::ChainParams p = tx::testnet_params(),
                        std::uint64_t genesis_supply = 0) {
        Net net(p);
        {
            state::Overlay o(&net.store);
            state::State(o).put_chain_state(cs);
            o.apply_to(net.store);
        }
        state::Overlay block(&net.store);
        state::BlockContext ctx;
        ctx.chain_id = "yapchain-testnet-2";
        ctx.height = height;
        ctx.time_ms = t;
        auto r = state::execute_block(block, ctx.chain_id, {kG, genesis_supply}, ctx);
        return std::pair{r, block.empty()};
    };
    // An empty block before the first boundary writes nothing (P1) and keeps the root.
    const auto [quiet, quiet_empty] = run({0, kG, 0, 0, 0, 0, 0}, 1, kG);
    CHECK_FALSE(quiet.changed);
    CHECK(quiet_empty);
    // An empty block at a boundary settles and stamps the version.
    const auto [due, due_empty] = run({0, kG, 0, 0, 0, 0, 0}, 5, kG + kHour);
    CHECK(due.changed);
    CHECK(due.settled);
    CHECK_FALSE(due_empty);
    // Context: height 1 must carry the genesis time; time never goes back below the last change.
    CHECK_THROWS_AS(run({0, kG, 0, 0, 0, 0, 0}, 1, kG + 1), FailStop);
    CHECK_THROWS_AS(run({4, kG + 10, 0, 0, 0, 0, 0}, 5, kG + 9), FailStop);
    CHECK_THROWS_AS(run({4, kG, 0, 0, 0, 0, 0}, 4, kG + 1), FailStop);  // height does not advance past L
    // total_supply != total_minted - total_burned: invariant 2, regardless of NDEBUG.
    try {
        (void)run({0, kG, 1'000'000, 1'000'000, 1, 0, 0}, 2, kG + 1);
        FAIL("a broken supply invariant was committed");
    } catch (const FailStop& e) {
        CHECK(std::string(e.what()).find("invariant 2") != std::string::npos);
    }
    // total_minted not on the schedule: invariant 5, regardless of NDEBUG.
    try {
        (void)run({0, kG, 7, 7, 0, 0, 0}, 2, kG + 1);
        FAIL("an off-schedule total_minted was accepted");
    } catch (const FailStop& e) {
        CHECK(std::string(e.what()).find("invariant 5") != std::string::npos);
    }
}

TEST_CASE("property: random time sequences with repeated jumps never pay a period twice or exceed K per settlement",
          "[economics][property]") {
    // Reference-model time sequences (never the host clock): pauses, bursts inside one period, forward jumps of
    // days, repeated jumps. Checks EI1, EI2, EI4, EI5 after every block and the schedule bound at the end.
    for (std::uint64_t seed = 1; seed <= 40; ++seed) {
        INFO("seed " << seed);
        std::uint64_t x = seed * 0x9E3779B97F4A7C15ULL;
        const auto rnd = [&x](std::uint64_t n) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            return x % n;
        };
        auto p = tx::testnet_params();
        if (seed % 4 == 0) p.max_issuance = 50 * p.issuance_per_period;  // reach the cap with a partial payment
        Net net(p);
        std::uint64_t t = kG;
        std::uint64_t prev_closed = 0;
        for (int b = 0; b < 300; ++b) {
            const auto kind = rnd(10);
            const std::uint64_t step = kind < 5 ? rnd(2'000) + 1                     // inside a period
                                     : kind < 8 ? rnd(3 * kHour)                       // pauses
                                     : kind < 9 ? rnd(30 * 24) * kHour + rnd(kHour)   // multi-day jumps
                                                : 0;                                   // same millisecond
            t += step;
            const auto before = cs_of(net);
            const auto minted = settle_at(net, t);
            const auto after = cs_of(net);
            const auto& prm = p;
            CHECK(minted <= prm.max_catchup_periods * prm.issuance_per_period);                 // EI4
            CHECK(after.closed_periods >= prev_closed);                                          // EI5: monotone
            if (minted > 0) CHECK(after.closed_periods == state::completed_periods(prm, kG, t)); // EI5
            CHECK(after.skipped_periods <= after.closed_periods);                                // EI2
            CHECK(after.closed_periods <= state::completed_periods(prm, kG, t));                 // EI2
            CHECK_NOTHROW(state::check_schedule_invariant(after, prm, 0));                       // EI1
            CHECK(after.total_minted - before.total_minted == minted);
            prev_closed = after.closed_periods;
        }
        const auto end = cs_of(net);
        // Never more than the schedule of the consensus time reached, whatever the jumps.
        CHECK(end.total_minted <=
              std::min<std::uint64_t>(p.max_issuance, state::completed_periods(p, kG, t) * p.issuance_per_period));
    }
}
