// SPDX-License-Identifier: Apache-2.0
// Minimal wallet-side use of the SDK from an external project: no node, no LMDB, no CometBFT, no ABCI.
// Built by tests/sdk/consumer (FetchContent) and tests/sdk/package_consumer (find_package of an installed SDK).
#include <iostream>

#include "yap/sdk/core.hpp"
#include "yap/sdk/observe.hpp"
#ifdef CONSUMER_WITH_JOURNAL
#include "yap/sdk/journal.hpp"
#endif
#ifdef CONSUMER_WITH_NETWORK
#include "yap/sdk/node.hpp"
#endif

int main() {
    using namespace yap::sdk;
    const auto acct = Account::from_seed(yap::crypto::Seed{});
    const auto tx = sign_transfer(acct, TransferSpec{.chain_id = "yapchain-testnet-2", .to = acct.address(),
                                                     .amount = Amount::parse("1.5YAP"), .nonce = 0, .fee = 1000,
                                                     .expires_at_ms = expiry_from_chain_time(1'000'000, 600),
                                                     .memo = {}});
    const auto back = SignedTransaction::from_bytes(tx.bytes);
    if (back.tx_id != tx.tx_id) return 1;
    // The portable decision on synthetic observations: nothing observed yet -> the next query is /tx.
    if (next_query(tx, Observations{}) != NeedQuery::Tx) return 2;
#ifdef CONSUMER_WITH_NETWORK
    // Constructing a Node needs the pin; no request is made here.
    try {
        Node n("http://127.0.0.1:1", ChainIdentity{"yapchain-testnet-2", ""});
        return 3;  // an empty genesis pin must be refused
    } catch (const Error& e) {
        if (e.code() != ErrorCode::IdentityMismatch) return 4;
    }
#endif
    std::cout << "address " << acct.address().str() << "\ntx_id " << tx.tx_id << "\nsdk_api " << kSdkApiVersion << "\n";
    return 0;
}
