// SPDX-License-Identifier: Apache-2.0
// yap::sdk_net without a network: error classification and construction.
#include <catch2/catch_test_macros.hpp>

#include "yap/sdk/node.hpp"

using namespace yap::sdk;

TEST_CASE("broadcast RPC errors: rejected only before CheckTx (CometBFT v0.40.0 texts)", "[sdk][node]") {
    CHECK(classify_rpc_error("Internal error tx already exists in cache") == BroadcastStatus::AlreadyKnown);
    CHECK(classify_rpc_error("endpoint is closed while node is catching up") == BroadcastStatus::Rejected);
    CHECK(classify_rpc_error("Tx too large. Max size is 1048576, but got 2000000") == BroadcastStatus::Rejected);
    CHECK(classify_rpc_error("mempool is full: number of txs 5000 (max: 5000), total txs bytes 1 (max: 2)") ==
          BroadcastStatus::Rejected);
    CHECK(classify_rpc_error("tx pre check: tx size is too big") == BroadcastStatus::Rejected);
    CHECK(classify_rpc_error("appConn mempool: connection refused") == BroadcastStatus::Rejected);
    // CheckTx was already called: the transaction may be in the mempool (review M2).
    CHECK(classify_rpc_error("broadcast confirmation not received: context deadline exceeded") == BroadcastStatus::Unknown);
    CHECK(classify_rpc_error("something new") == BroadcastStatus::Unknown);
    CHECK(classify_rpc_error("") == BroadcastStatus::Unknown);
}

TEST_CASE("a Node needs a usable endpoint and the full pin", "[sdk][node]") {
    const ChainIdentity pin{"yapchain-testnet-2", std::string(64, 'a')};
    auto code = [](auto&& f) {
        try {
            f();
        } catch (const Error& e) {
            return e.code();
        }
        return ErrorCode::InvalidAmount;  // sentinel: nothing thrown
    };
    CHECK(code([&] { Node n("ftp://127.0.0.1:1", pin); }) == ErrorCode::InvalidEndpoint);
    CHECK(code([&] { Node n("http://user:pw@127.0.0.1:1", pin); }) == ErrorCode::InvalidEndpoint);
    CHECK(code([&] { Node n("http://127.0.0.1:1", ChainIdentity{"yapchain-testnet-2", ""}); }) == ErrorCode::IdentityMismatch);
    CHECK(code([&] { Node n("http://127.0.0.1:1", ChainIdentity{"", std::string(64, 'a')}); }) == ErrorCode::IdentityMismatch);
    CHECK_NOTHROW(Node("http://127.0.0.1:1", pin));
}

TEST_CASE("an unreachable node gives NotSent and Unknown, never a conclusion", "[sdk][node]") {
    Node n("http://127.0.0.1:1", ChainIdentity{"yapchain-testnet-2", std::string(64, 'a')});
    const auto acct = Account::from_seed(yap::crypto::Seed{});
    const auto t = sign_transfer(acct, TransferSpec{.chain_id = "yapchain-testnet-2", .to = acct.address(),
                                                    .amount = Amount{1}, .nonce = 0, .fee = 1000, .expires_at_ms = 1,
                                                    .memo = {}});
    CHECK(n.broadcast(t).status == BroadcastStatus::NotSent);  // connection refused: provably never left
    CHECK(n.resolve(t).outcome == Outcome::Unknown);
    const auto other = sign_transfer(acct, TransferSpec{.chain_id = "yapchain-testnet-3", .to = acct.address(),
                                                        .amount = Amount{1}, .nonce = 0, .fee = 1000, .expires_at_ms = 1,
                                                        .memo = {}});
    CHECK_THROWS_AS(n.resolve(other), Error);    // signed for another chain than the pin (review H2)
    CHECK_THROWS_AS(n.broadcast(other), Error);
}
