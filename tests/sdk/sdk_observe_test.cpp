// SPDX-License-Identifier: Apache-2.0
// The portable observation model: strict parsing of the query answers and the §6.2/§6.3 outcome decision.
#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include "yap/common/hex.hpp"
#include "yap/sdk/observe.hpp"

using namespace yap;
using namespace yap::sdk;
using Json = nlohmann::json;

namespace {
const std::string kChain = "yapchain-testnet-2";
const std::string kGenesis(64, 'a');
constexpr std::uint64_t kExpires = 1'000'000;

SignedTransaction make_tx(std::uint64_t nonce = 5) {
    const auto acct = Account::from_seed(crypto::Seed{});
    TransferSpec s{.chain_id = kChain, .to = acct.address(), .amount = Amount{1}, .nonce = nonce, .fee = 1000,
                   .expires_at_ms = kExpires, .memo = {}};
    return sign_transfer(acct, s);
}
std::string chain_json(std::uint64_t h, std::uint64_t t, const std::string& chain = kChain,
                       const std::string& genesis = kGenesis) {
    return Json{{"chain_id", chain}, {"height", std::to_string(h)}, {"genesis_hash", genesis},
                {"last_block_time_ms", std::to_string(t)}, {"total_supply", "10"}, {"total_minted", "10"},
                {"total_burned", "0"}, {"query_api", "1"}, {"state_root", std::string(64, '0')}}
        .dump();
}
std::string account_json(const Address& a, std::uint64_t nonce, std::uint64_t balance = 7) {
    return Json{{"address", a.str()}, {"account_id", to_hex(a.account_id())}, {"exists", true},
                {"balance", std::to_string(balance)}, {"nonce", std::to_string(nonce)}}
        .dump();
}
std::string tx_json(const std::string& id, std::vector<std::pair<std::uint64_t, std::uint32_t>> incs = {}) {
    Json arr = Json::array();
    bool ok = false;
    for (auto [h, code] : incs) {
        arr.push_back({{"height", std::to_string(h)}, {"index", 0}, {"code", code}, {"code_name", code ? "ERR" : "OK"}});
        ok = ok || code == 0;
    }
    return Json{{"tx_id", id}, {"executed", ok}, {"inclusions", arr}}.dump();
}
std::string executed_json(const Address& a, std::uint64_t nonce, std::optional<std::string> id, std::uint64_t h = 9) {
    Json j{{"sender", a.str()}, {"nonce", std::to_string(nonce)}, {"exists", id.has_value()}};
    if (id) {
        j["tx_id"] = *id;
        j["height"] = std::to_string(h);
        j["index"] = 0;
    }
    return j.dump();
}
Observations base(const SignedTransaction& t, std::uint64_t h, std::uint64_t time) {
    Observations o;
    o.tx = parse_tx(h, tx_json(t.tx_id), t.tx_id);
    o.chain = parse_chain(h, chain_json(h, time));
    return o;
}
}  // namespace

TEST_CASE("parsers are strict", "[sdk][observe]") {
    const auto t = make_tx();
    CHECK(parse_chain(10, chain_json(10, 5)).last_block_time_ms == 5);
    CHECK_THROWS_AS(parse_chain(11, chain_json(10, 5)), Error);  // height mismatch
    CHECK_THROWS_AS(parse_chain(10, R"({"chain_id":"x"})"), Error);
    CHECK_THROWS_AS(parse_chain(10, "[1]"), Error);
    CHECK_THROWS_AS(parse_chain(10, std::string(100, '[') + std::string(100, ']')), Error);
    CHECK_THROWS_AS(parse_chain(10, chain_json(10, 5, kChain, "ABC")), Error);
    auto j = Json::parse(chain_json(10, 5));
    j["last_block_time_ms"] = 5;  // a number, not a decimal string
    CHECK_THROWS_AS(parse_chain(10, j.dump()), Error);
    j["last_block_time_ms"] = "05";
    CHECK_THROWS_AS(parse_chain(10, j.dump()), Error);

    const auto other = Account::from_seed(crypto::Seed{1}).address();
    CHECK_THROWS_AS(parse_account(10, account_json(other, 1), t.sender), Error);
    CHECK(parse_account(10, account_json(t.sender, 1), t.sender).nonce == 1);
    CHECK_THROWS_AS(parse_tx(10, tx_json(std::string(64, 'b')), t.tx_id), Error);
    CHECK_THROWS_AS(parse_tx(10, tx_json(t.tx_id, {{11, 0}}), t.tx_id), Error);  // inclusion above the height
    auto tj = Json::parse(tx_json(t.tx_id, {{3, 0}}));
    tj["executed"] = false;  // contradicts the inclusions
    CHECK_THROWS_AS(parse_tx(10, tj.dump(), t.tx_id), Error);
    CHECK_THROWS_AS(parse_executed(10, executed_json(t.sender, 6, std::nullopt), t.sender, 5), Error);
}

TEST_CASE("identity check requires chain id and genesis hash", "[sdk][observe]") {
    const auto c = parse_chain(1, chain_json(1, 1));
    CHECK_NOTHROW(check_identity({kChain, kGenesis}, kChain, c));
    CHECK_THROWS_AS(check_identity({kChain, ""}, kChain, c), Error);
    CHECK_THROWS_AS(check_identity({kChain, kGenesis}, "other", c), Error);
    CHECK_THROWS_AS(check_identity({kChain, std::string(64, 'b')}, kChain, c), Error);
    CHECK_THROWS_AS(check_identity({"yapchain-testnet-3", kGenesis}, "yapchain-testnet-3", c), Error);
}

TEST_CASE("executed is final once the history says so on the transaction's chain", "[sdk][observe]") {
    const auto t = make_tx();
    Observations o;
    CHECK(next_query(t, o) == NeedQuery::Tx);
    o.tx = parse_tx(10, tx_json(t.tx_id, {{4, 9}, {7, 0}}), t.tx_id);
    CHECK(next_query(t, o) == NeedQuery::Chain);  // no conclusion without the chain view (review M1)
    CHECK(decide(t, o).outcome == Outcome::Unknown);
    o.chain = parse_chain(10, chain_json(10, 5));
    const auto r = decide(t, o);
    CHECK(r.outcome == Outcome::Executed);
    CHECK(r.executed_height == 7);
}

TEST_CASE("window open: pending, including T == expires_at_ms and failed inclusions", "[sdk][observe]") {
    const auto t = make_tx();
    for (std::uint64_t time : {kExpires - 1, kExpires}) {
        auto o = base(t, 10, time);
        CHECK(decide(t, o).outcome == Outcome::Pending);
        CHECK_FALSE(next_query(t, o).has_value());
    }
    Observations o;
    o.tx = parse_tx(10, tx_json(t.tx_id, {{8, 9}}), t.tx_id);  // a failed inclusion is not final
    o.chain = parse_chain(10, chain_json(10, kExpires));
    CHECK(decide(t, o).outcome == Outcome::Pending);
}

TEST_CASE("§6.3: non-execution only with T > expires and the account at height >= H", "[sdk][observe]") {
    const auto t = make_tx(5);
    auto o = base(t, 10, kExpires + 1);
    CHECK(next_query(t, o) == NeedQuery::Account);
    CHECK(decide(t, o).outcome == Outcome::Unknown);

    o.account = parse_account(9, account_json(t.sender, 5), t.sender);  // below H
    CHECK(decide(t, o).outcome == Outcome::Unknown);

    o.account = parse_account(10, account_json(t.sender, 5), t.sender);
    CHECK(decide(t, o).outcome == Outcome::NotExecuted);
    o.account = parse_account(12, account_json(t.sender, 3), t.sender);
    CHECK(decide(t, o).outcome == Outcome::NotExecuted);

    auto stale = base(t, 10, kExpires + 1);
    stale.tx = parse_tx(11, tx_json(t.tx_id), t.tx_id);  // chain observed below tx observation
    stale.account = parse_account(12, account_json(t.sender, 5), t.sender);
    CHECK(decide(t, stale).outcome == Outcome::Unknown);
}

TEST_CASE("§6.2: nonce used — executed by this tx, superseded, or unknown", "[sdk][observe]") {
    const auto t = make_tx(5);
    auto o = base(t, 10, kExpires + 1);
    o.account = parse_account(10, account_json(t.sender, 6), t.sender);
    CHECK(next_query(t, o) == NeedQuery::Executed);
    CHECK(decide(t, o).outcome == Outcome::Unknown);

    o.executed = parse_executed(10, executed_json(t.sender, 5, t.tx_id), t.sender, 5);
    CHECK(decide(t, o).outcome == Outcome::Executed);

    const std::string other(64, 'c');
    o.executed = parse_executed(10, executed_json(t.sender, 5, other), t.sender, 5);
    const auto r = decide(t, o);
    CHECK(r.outcome == Outcome::Superseded);
    CHECK(r.executed_tx_id == other);

    o.executed = parse_executed(10, executed_json(t.sender, 5, std::nullopt), t.sender, 5);
    CHECK(decide(t, o).outcome == Outcome::Unknown);  // inconsistent node

    o.executed = parse_executed(9, executed_json(t.sender, 5, other, 8), t.sender, 5);
    CHECK(decide(t, o).outcome == Outcome::Unknown);  // observed below the account
}

TEST_CASE("nothing is concluded for a transaction of another chain (review H2)", "[sdk][observe]") {
    const auto acct = Account::from_seed(crypto::Seed{});
    const auto t = sign_transfer(acct, TransferSpec{.chain_id = "some-other-chain-9", .to = acct.address(), .amount = Amount{1},
                                                    .nonce = 5, .fee = 1000, .expires_at_ms = kExpires, .memo = {}});
    Observations o;
    o.tx = parse_tx(10, tx_json(t.tx_id), t.tx_id);
    o.chain = parse_chain(10, chain_json(10, kExpires + 1));
    o.account = parse_account(10, account_json(t.sender, 0), t.sender);
    CHECK(decide(t, o).outcome == Outcome::Unknown);
    CHECK_FALSE(next_query(t, o).has_value());
    o.tx = parse_tx(10, tx_json(t.tx_id, {{3, 0}}), t.tx_id);
    CHECK(decide(t, o).outcome == Outcome::Unknown);
}
