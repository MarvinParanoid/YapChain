// SPDX-License-Identifier: Apache-2.0
#include "yap/state/economics.hpp"

#include <algorithm>
#include <set>
#include <utility>

#include "yap/common/checked.hpp"
#include "yap/common/hex.hpp"

namespace yap::state {
namespace {

std::uint64_t must(std::optional<std::uint64_t> v, const char* what) {
    if (!v) throw FailStop(std::string("emission arithmetic failure: ") + what);
    return *v;
}

void must_credit(State& st, const crypto::AccountId& id, std::uint64_t amount) {
    if (!st.credit(id, amount)) throw FailStop("emission credit overflow");
}

}  // namespace

void validate_last_commit(const State& st, std::uint64_t height, std::span<const CommitVote> last_commit) {
    if (height == 1 && !last_commit.empty()) {
        throw FailStop("last_commit must be empty at height 1");
    }
    std::set<ConsensusAddress> seen;
    for (const auto& vote : last_commit) {
        if (vote.flag < static_cast<std::uint8_t>(BlockIdFlag::Absent) ||
            vote.flag > static_cast<std::uint8_t>(BlockIdFlag::Nil)) {
            throw FailStop("last_commit: invalid BlockIDFlag");
        }
        if (!seen.insert(vote.validator_address).second) {
            throw FailStop("last_commit: duplicate validator address");
        }
        const auto info = st.validator(vote.validator_address);
        if (!info) throw FailStop("last_commit: unknown validator " + to_hex(vote.validator_address));
        if (info->power != vote.power) throw FailStop("last_commit: power mismatch with ValidatorInfo");
    }
}

std::uint64_t completed_periods(const tx::ChainParams& params, std::uint64_t genesis_time_ms, std::uint64_t time_ms) {
    if (time_ms < genesis_time_ms) throw FailStop("block time before genesis time");
    if (params.settlement_period_ms == 0) throw FailStop("settlement_period_ms is 0");
    return (time_ms - genesis_time_ms) / params.settlement_period_ms;
}

bool settlement_due(const tx::ChainParams& params, const ChainState& cs, std::uint64_t genesis_time_ms,
                    std::uint64_t time_ms) {
    return completed_periods(params, genesis_time_ms, time_ms) > cs.closed_periods &&
           cs.total_minted < params.max_issuance;
}

std::uint64_t settle_issuance(State& st, std::uint64_t genesis_time_ms, std::uint64_t time_ms,
                              std::span<const std::pair<ConsensusAddress, ValidatorInfo>> validators,
                              std::vector<Event>& events) {
    const tx::ChainParams p = st.params();
    ChainState cs = st.chain_state();
    const std::uint64_t done = completed_periods(p, genesis_time_ms, time_ms);
    const std::uint64_t n = must(checked_sub(done, cs.closed_periods), "completed < closed");
    if (n == 0) throw FailStop("settlement without a completed period");
    const std::uint64_t k = std::min(n, p.max_catchup_periods);
    const std::uint64_t room = must(checked_sub(p.max_issuance, cs.total_minted), "total_minted > max_issuance");
    if (room == 0) throw FailStop("settlement after the issuance cap");
    const std::uint64_t amount = std::min(must(checked_mul(k, p.issuance_per_period), "k * R"), room);

    const std::uint64_t v = must(mul_div_floor(amount, p.reward_validators_bps, tx::kBpsDenominator), "v");
    const std::uint64_t pool = must(mul_div_floor(amount, p.reward_pool_bps, tx::kBpsDenominator), "p");
    std::uint64_t t = must(checked_sub(must(checked_sub(amount, v), "amount - v"), pool), "amount - v - p");

    if (validators.empty()) throw FailStop("settlement: empty validator set");
    std::uint64_t w = 0;
    for (const auto& [addr, info] : validators) w = must(checked_add(w, info.power), "W");
    if (w == 0) throw FailStop("settlement: zero total power");
    std::uint64_t distributed = 0;
    for (const auto& [addr, info] : validators) {  // ascending address order (prefix scan)
        const std::uint64_t share = must(mul_div_floor(v, info.power, w), "share");
        must_credit(st, info.reward_account, share);
        distributed = must(checked_add(distributed, share), "sum of shares");
        events.push_back({"validator_reward",
                          {{"validator", to_hex(addr)}, {"account", to_hex(info.reward_account)},
                           {"amount", std::to_string(share)}}});
    }
    t = must(checked_add(t, must(checked_sub(v, distributed), "v - shares")), "t + remainder");
    must_credit(st, crypto::system_account_id(crypto::kRewardsPoolAccountName), pool);
    must_credit(st, crypto::system_account_id(crypto::kTreasuryAccountName), t);

    cs = st.chain_state();  // credits do not touch ChainState; reread to stay explicit
    cs.total_minted = must(checked_add(cs.total_minted, amount), "total_minted");
    cs.total_supply = must(checked_add(cs.total_supply, amount), "total_supply");
    const std::uint64_t skipped_now = n - k;
    cs.closed_periods = done;
    cs.skipped_periods = must(checked_add(cs.skipped_periods, skipped_now), "skipped_periods");
    st.put_chain_state(cs);
    events.push_back({"settlement", {{"minted", std::to_string(amount)},
                                     {"periods_paid", std::to_string(k)},
                                     {"periods_skipped", std::to_string(skipped_now)},
                                     {"closed_periods", std::to_string(done)},
                                     {"validators", std::to_string(v)},
                                     {"rewards_pool", std::to_string(pool)},
                                     {"treasury", std::to_string(t)}}});
    return amount;
}

std::optional<ChainState> genesis_chain_state(std::span<const std::uint64_t> balances, std::uint64_t genesis_time_ms,
                                              std::uint64_t max_issuance) {
    std::uint64_t sum = 0;
    for (const auto b : balances) {
        const auto s = checked_add(sum, b);
        if (!s) return std::nullopt;
        sum = *s;
    }
    if (sum > max_issuance) return std::nullopt;
    return ChainState{0, genesis_time_ms, sum, sum, 0, 0, 0};
}

}  // namespace yap::state
