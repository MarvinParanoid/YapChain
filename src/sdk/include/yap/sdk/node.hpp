// SPDX-License-Identifier: Apache-2.0
//
// Native network access (yap::sdk_net, M2.11a): one CometBFT RPC endpoint, a pinned network identity, typed queries,
// a single non-retrying broadcast and outcome resolution by the portable rules of observe.hpp.
//
// Never: retry a broadcast, re-sign, pick a replacement nonce, or conclude non-execution from a wall clock, a missing
// index entry or a failed request. The node's answers are unverified (see observe.hpp).
#pragma once

#include <optional>
#include <string>

#include "yap/rpc/comet.hpp"
#include "yap/sdk/core.hpp"
#include "yap/sdk/observe.hpp"

namespace yap::sdk {

enum class BroadcastStatus {
    NotSent,       ///< provably never left this machine (connect / TLS / URL failure): safe to send the same bytes again
    Accepted,      ///< in this node's mempool. NOT final
    AlreadyKnown,  ///< the node had these exact bytes already (mempool cache or executed). NOT final: resolve()
    NonceMismatch, ///< CheckTx ERR_NONCE: not the sender's next nonce — already used (possibly by this very tx) or
                   ///< ahead of it. NOT a rejection and not final: resolve()
    Rejected,      ///< CheckTx refused it (code != 0, not ERR_NONCE) or the node returned an RPC error. Not executed now;
                   ///< a later identical broadcast may still be accepted while the window is open
    Unknown,       ///< the request may have reached the node: outcome unknown. Never re-sign; resolve() or resend the SAME bytes
};
[[nodiscard]] std::string_view to_string(BroadcastStatus s) noexcept;

struct BroadcastReport {
    BroadcastStatus status = BroadcastStatus::Unknown;
    std::uint32_t check_tx_code = 0;
    std::string detail;  ///< node log or transport error
};

/// Prepared, unsigned transfer: the network-derived fields filled from one node, within local limits.
struct PreparedTransfer {
    TransferSpec spec;
    bool recipient_exists = false;
    std::uint64_t sender_balance = 0;
    ChainView chain;  ///< the observation the expiry was derived from
};

struct PrepareOptions {
    std::uint64_t window_s = 600;    ///< admission window from consensus time; >= heartbeat + 60 (§5)
    std::uint64_t heartbeat_s = 300;
    FeeLimits limits{};
    std::string memo;
    std::optional<std::uint64_t> nonce;  ///< default: the sender's committed nonce (services track their own, §4)
    /// Refuse chain time more than this ahead of the local clock (§5 point 4; post-dated windows). 0 disables.
    std::uint64_t max_chain_ahead_ms = 120'000;
};

class Node {
public:
    /// The pin is mandatory: chain id AND genesis hash (financial profile §2.1). Throws Error(IdentityMismatch) if empty.
    Node(std::string rpc_url, ChainIdentity pin, rpc::HttpOptions http = {});

    /// Contract §2: CometBFT network, application chain id and genesis hash. Throws Error(IdentityMismatch).
    ChainView verify_identity();

    [[nodiscard]] ChainView chain();
    [[nodiscard]] ParamsView params();
    [[nodiscard]] AccountView account(const Address& a);
    [[nodiscard]] TxView tx(const std::string& tx_id);
    [[nodiscard]] ExecutedView executed(const Address& sender, std::uint64_t nonce);

    /// Verifies the identity, reads params, chain time and both accounts from this node, applies the fee limits and
    /// the §5 window, and returns the spec to sign. The chain id signed is the pinned one, never the node's answer.
    [[nodiscard]] PreparedTransfer prepare_transfer(const Address& from, const Address& to, Amount amount,
                                                    const PrepareOptions& o = {});

    /// One broadcast_tx_sync of the exact bytes, after local checks (decode, pinned chain id, signature). Never retried.
    /// Persist `tx.bytes` BEFORE calling this (the SDK journal does it: yap/sdk/journal.hpp).
    [[nodiscard]] BroadcastReport broadcast(const SignedTransaction& tx);

    /// §6.2/§6.3 on this node: /tx, then /chain, then /account (and /executed if needed). Query failures give Unknown.
    [[nodiscard]] Resolution resolve(const SignedTransaction& tx);

    [[nodiscard]] const ChainIdentity& identity() const noexcept { return pin_; }
    [[nodiscard]] const std::string& hrp() const noexcept { return hrp_; }

private:
    std::pair<std::uint64_t, std::string> query(const std::string& path);
    rpc::Client client_;
    ChainIdentity pin_;
    std::string hrp_ = std::string(kTestnetHrp);
};

}  // namespace yap::sdk
