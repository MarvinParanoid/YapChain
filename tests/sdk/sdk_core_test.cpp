// SPDX-License-Identifier: Apache-2.0
// yap::sdk core against the reference vectors (test-vectors/tx.json) and the contract rules.
#include <catch2/catch_test_macros.hpp>

#include <fstream>
#include <nlohmann/json.hpp>

#include "yap/common/hex.hpp"
#include "yap/sdk/core.hpp"
#include "yap/wallet/keystore.hpp"

using namespace yap;
using namespace yap::sdk;

namespace {
nlohmann::json vectors() {
    std::ifstream f(YAP_TEST_VECTORS_DIR "/tx.json");
    return nlohmann::json::parse(f)["vectors"];
}
const nlohmann::json& vec(const nlohmann::json& all, std::string_view name) {
    for (const auto& v : all["encode"]) {
        if (v["name"] == name) return v;
    }
    FAIL("no vector " << name);
    throw;
}
std::string memo_bytes(const std::string& hex) {
    const auto b = from_hex(hex);
    REQUIRE(b.has_value());
    return {b.value().begin(), b.value().end()};
}
Account account_of(const nlohmann::json& v) {
    const auto seed = from_hex_fixed<32>(v["seed"].get<std::string>());
    REQUIRE(seed.has_value());
    return Account::from_seed(seed.value());
}
std::uint64_t u64(const nlohmann::json& j) { return std::stoull(j.get<std::string>()); }
}  // namespace

TEST_CASE("sign_transfer reproduces the reference vectors byte for byte", "[sdk][vectors]") {
    const auto all = vectors();
    for (const auto* name : {"transfer", "transfer_max_values"}) {
        const auto& v = vec(all, name);
        const auto& b = v["body"];
        const auto acct = account_of(v);
        const auto to = from_hex_fixed<32>(b["payload"]["to"].get<std::string>());
        REQUIRE(to.has_value());
        TransferSpec spec{.chain_id = b["chain_id"].get<std::string>(),
                          .to = Address::from_account_id(to.value()),
                          .amount = Amount{u64(b["payload"]["amount"])},
                          .nonce = u64(b["nonce"]),
                          .fee = u64(b["fee"]),
                          .expires_at_ms = u64(b["expires_at_ms"]),
                          .memo = memo_bytes(b["memo"])};
        const auto stx = sign_transfer(acct, spec);
        CHECK(stx.hex() == v["tx_hex"].get<std::string>());
        CHECK(stx.tx_id == v["tx_id"].get<std::string>());
        CHECK(stx.sender.account_id() == from_hex_fixed<32>(v["sender_account_id"].get<std::string>()).value());
        CHECK(stx.comet_hash.size() == 64);
        CHECK(stx.comet_hash.find_first_of("abcdef") == std::string::npos);
    }
}

TEST_CASE("sign_burn reproduces the reference vector", "[sdk][vectors]") {
    const auto all = vectors();
    const auto& v = vec(all, "burn_with_memo");
    const auto& b = v["body"];
    const auto stx = sign_burn(account_of(v), BurnSpec{.chain_id = b["chain_id"].get<std::string>(),
                                                       .amount = Amount{u64(b["payload"]["amount"])},
                                                       .nonce = u64(b["nonce"]),
                                                       .fee = u64(b["fee"]),
                                                       .expires_at_ms = u64(b["expires_at_ms"]),
                                                       .memo = memo_bytes(b["memo"])});
    CHECK(stx.hex() == v["tx_hex"].get<std::string>());
    CHECK(stx.tx_id == v["tx_id"].get<std::string>());
}

TEST_CASE("from_bytes decodes signed bytes and recomputes the identifiers", "[sdk]") {
    const auto all = vectors();
    for (const auto& v : all["encode"]) {
        const auto bytes = from_hex(v["tx_hex"].get<std::string>()).value();
        const auto stx = SignedTransaction::from_bytes(bytes);
        CHECK(stx.tx_id == v["tx_id"].get<std::string>());
        CHECK(stx.bytes == bytes);
    }
    for (const auto& v : all["decode_invalid"]) {
        const auto bytes = from_hex(v["hex"].get<std::string>());
        REQUIRE(bytes.has_value());
        CHECK_THROWS_AS(SignedTransaction::from_bytes(bytes.value()), Error);
    }
    auto bytes = from_hex(vec(all, "transfer")["tx_hex"].get<std::string>()).value();
    bytes.push_back(0);  // trailing byte
    CHECK_THROWS_AS(SignedTransaction::from_bytes(bytes), Error);
    bytes.pop_back();
    bytes.back() ^= 1;  // a signature bit
    try {
        (void)SignedTransaction::from_bytes(bytes);
        FAIL("accepted a bad signature");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::InvalidTransaction);
    }
}

TEST_CASE("addresses and amounts", "[sdk]") {
    const auto acct = Account::from_seed(crypto::Seed{});
    const auto a = acct.address();
    CHECK(a.str().starts_with("tyap1"));
    CHECK(Address::parse(a.str()) == a);
    CHECK_THROWS_AS(Address::parse(a.str(), "yap"), Error);
    auto bad = a.str();
    bad.back() = bad.back() == 'q' ? 'p' : 'q';
    try {
        (void)Address::parse(bad);
        FAIL("accepted a corrupted address");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::InvalidAddress);
    }
    // The CLI grammar (wallet/amount.hpp): a plain integer is yip; decimals need the YAP suffix.
    CHECK(Amount::parse("1.5YAP").yip == 1'500'000);
    CHECK(Amount::parse("0.000001YAP").yip == 1);
    CHECK(Amount::parse("1500000").yip == 1'500'000);
    CHECK(Amount::parse("18446744073709551615").yip == UINT64_MAX);
    CHECK_THROWS_AS(Amount::parse("1.5"), Error);
    CHECK_THROWS_AS(Amount::parse("0.0000001YAP"), Error);
    CHECK_THROWS_AS(Amount::parse("-1"), Error);
    CHECK_THROWS_AS(Amount::parse("18446744073709551616"), Error);
    CHECK(Amount{1'500'000}.format() == "1.500000 YAP (1500000 yip)");
}

TEST_CASE("keystore: create, read the public part, unlock, wrong password", "[sdk][keystore]") {
    const auto k = create_keystore("correct horse", wallet::KdfParams::interactive());
    CHECK(keystore_address(k.json) == k.address);
    const auto acct = Account::unlock(k.json, "correct horse");
    CHECK(acct.address() == k.address);
    try {
        (void)Account::unlock(k.json, "wrong horse");
        FAIL("unlocked with a wrong password");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::KeystoreWrongPassword);
    }
    CHECK_THROWS_AS(Account::unlock("{}", "x"), Error);
    CHECK_THROWS_AS(keystore_address("not json"), Error);
}

TEST_CASE("fees are validated against local limits", "[sdk][fees]") {
    CHECK(transfer_fee({.min_fee = 1000, .account_creation_fee = 100'000}, true) == 1000);
    CHECK(transfer_fee({.min_fee = 1000, .account_creation_fee = 100'000}, false) == 101'000);
    CHECK_THROWS_AS(transfer_fee({.min_fee = 200'000, .account_creation_fee = 0}, true), Error);
    CHECK_THROWS_AS(transfer_fee({.min_fee = 1000, .account_creation_fee = 2'000'000}, false), Error);
    // The creation fee limit does not matter when the recipient exists.
    CHECK(transfer_fee({.min_fee = 1000, .account_creation_fee = 2'000'000}, true) == 1000);
    CHECK_THROWS_AS(transfer_fee({.min_fee = UINT64_MAX, .account_creation_fee = 1}, false,
                                 {.max_fee = UINT64_MAX, .max_creation_fee = UINT64_MAX}),
                    Error);
}

TEST_CASE("expiry comes from chain time with the contract window", "[sdk][expiry]") {
    CHECK(expiry_from_chain_time(1'000'000, 360) == 1'360'000);
    CHECK_THROWS_AS(expiry_from_chain_time(1'000'000, 359), Error);
    CHECK_THROWS_AS(expiry_from_chain_time(1'000'000, 3601), Error);
    CHECK(expiry_from_chain_time(0, 3600) == 3'600'000);
    // Overflow (review M3): a huge window must not wrap past the checks; a huge chain time must not wrap the expiry.
    CHECK_THROWS_AS(expiry_from_chain_time(1'000'000, std::uint64_t{1} << 61), Error);
    CHECK_THROWS_AS(expiry_from_chain_time(UINT64_MAX - 100, 600), Error);
    CHECK_THROWS_AS(expiry_from_chain_time(0, 600, UINT64_MAX - 10), Error);
}

TEST_CASE("construction rejects invalid input before signing", "[sdk]") {
    const auto acct = Account::from_seed(crypto::Seed{});
    TransferSpec s{.chain_id = "yapchain-testnet-2", .to = acct.address(), .amount = Amount{1}, .fee = 1000,
                   .expires_at_ms = 1, .memo = {}};
    CHECK_NOTHROW(sign_transfer(acct, s));
    auto bad = s;
    bad.chain_id = "";
    CHECK_THROWS_AS(sign_transfer(acct, bad), Error);
    bad = s;
    bad.amount = Amount{0};
    CHECK_THROWS_AS(sign_transfer(acct, bad), Error);
    bad = s;
    bad.memo.assign(1025, 'x');
    CHECK_THROWS_AS(sign_transfer(acct, bad), Error);
}
