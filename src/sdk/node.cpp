// SPDX-License-Identifier: Apache-2.0
#include "yap/sdk/node.hpp"

#include <chrono>
#include <utility>

#include "yap/common/hex.hpp"
#include "yap/tx/codes.hpp"

namespace yap::sdk {

std::string_view to_string(BroadcastStatus s) noexcept {
    switch (s) {
        case BroadcastStatus::NotSent: return "not_sent";
        case BroadcastStatus::Accepted: return "accepted";
        case BroadcastStatus::AlreadyKnown: return "already_known";
        case BroadcastStatus::NonceMismatch: return "nonce_mismatch";
        case BroadcastStatus::Rejected: return "rejected";
        case BroadcastStatus::Unknown: return "unknown";
    }
    return "unknown";
}

namespace {
rpc::Client make_client(std::string url, rpc::HttpOptions http) {
    try {
        return rpc::Client(std::move(url), std::move(http));
    } catch (const rpc::TransportError& e) {
        throw Error(ErrorCode::InvalidEndpoint, e.what());
    } catch (const std::invalid_argument& e) {
        throw Error(ErrorCode::InvalidEndpoint, e.what());
    }
}

// CometBFT v0.40.0 broadcast_tx_sync errors raised BEFORE the transaction is handed to CheckTx (rpc/core/mempool.go,
// mempool/clist_mempool.go CheckTx, mempool/errors.go). Any other RPC error after sending — notably "broadcast
// confirmation not received" (CheckTx was called; the transaction may be in the mempool) — is an unknown outcome.
}  // namespace

BroadcastStatus classify_rpc_error(std::string_view text) noexcept {
    if (text.find("tx already exists in cache") != std::string_view::npos) return BroadcastStatus::AlreadyKnown;
    for (const char* m : {"endpoint is closed while node is catching up", "Tx too large", "mempool is full",
                          "tx pre check:", "appConn mempool:"}) {
        if (text.find(m) != std::string_view::npos) return BroadcastStatus::Rejected;
    }
    return BroadcastStatus::Unknown;
}

Node::Node(std::string rpc_url, ChainIdentity pin, rpc::HttpOptions http, std::string hrp)
    : client_(make_client(std::move(rpc_url), std::move(http))), pin_(std::move(pin)), hrp_(std::move(hrp)) {
    if (pin_.chain_id.empty() || pin_.genesis_hash.empty()) {
        throw Error(ErrorCode::IdentityMismatch, "a Node needs the pinned chain id and genesis hash");
    }
}

std::pair<std::uint64_t, std::string> Node::query(const std::string& path) {
    try {
        const auto q = client_.abci_query(path);
        if (q.code != 0) {
            throw Error(ErrorCode::InconsistentAnswer, "query " + path + " failed: code " + std::to_string(q.code) + " " + q.log);
        }
        return {q.height, std::string(q.value.begin(), q.value.end())};
    } catch (const rpc::TransportError& e) {
        throw Error(ErrorCode::NetworkUnavailable, e.what());
    } catch (const rpc::RpcError& e) {
        throw Error(ErrorCode::NetworkUnavailable, e.what());
    } catch (const rpc::MalformedResponse& e) {
        throw Error(ErrorCode::InconsistentAnswer, e.what());
    }
}

ChainView Node::verify_identity() {
    rpc::Status st;
    try {
        st = client_.status();
    } catch (const rpc::TransportError& e) {
        throw Error(ErrorCode::NetworkUnavailable, e.what());
    } catch (const rpc::RpcError& e) {
        throw Error(ErrorCode::NetworkUnavailable, e.what());
    } catch (const rpc::MalformedResponse& e) {
        throw Error(ErrorCode::InconsistentAnswer, e.what());
    }
    auto c = chain();
    check_identity(pin_, st.chain_id, c);
    return c;
}

ChainView Node::chain() {
    auto [h, j] = query("/chain");
    return parse_chain(h, j);
}
ParamsView Node::params() {
    auto [h, j] = query("/params");
    return parse_params(h, j);
}
AccountView Node::account(const Address& a) {
    auto [h, j] = query("/account/" + a.str());
    return parse_account(h, j, a);
}
TxView Node::tx(const std::string& tx_id) {
    auto [h, j] = query("/tx/" + tx_id);
    return parse_tx(h, j, tx_id);
}
ExecutedView Node::executed(const Address& sender, std::uint64_t nonce) {
    auto [h, j] = query("/executed/" + sender.str() + "/" + std::to_string(nonce));
    return parse_executed(h, j, sender, nonce);
}

PreparedTransfer Node::prepare_transfer(const Address& from, const Address& to, Amount amount, const PrepareOptions& o) {
    if (amount.yip == 0) throw Error(ErrorCode::InvalidAmount, "amount must be positive");
    const auto c = verify_identity();
    const auto p = params();
    if (o.max_chain_ahead_ms != 0) {
        const auto now_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        if (c.last_block_time_ms > now_ms + o.max_chain_ahead_ms) {
            throw Error(ErrorCode::InconsistentAnswer, "the node's chain time is ahead of the local clock by more than " +
                                                           std::to_string(o.max_chain_ahead_ms) +
                                                           " ms (§5: a window from it would be post-dated)");
        }
    }
    if (o.memo.size() > p.max_memo_bytes) {
        throw Error(ErrorCode::InvalidTransaction, "memo exceeds the network's max_memo_bytes " + std::to_string(p.max_memo_bytes));
    }
    const auto sender = account(from);
    const auto recipient = account(to);
    const auto fee = transfer_fee({p.min_fee, p.account_creation_fee}, recipient.exists, o.limits);
    return PreparedTransfer{.spec = TransferSpec{.chain_id = pin_.chain_id,
                            .to = to,
                            .amount = amount,
                            .nonce = o.nonce.value_or(sender.nonce),
                            .fee = fee,
                            .expires_at_ms = expiry_from_chain_time(c.last_block_time_ms, o.window_s, o.heartbeat_s, p.max_tx_ttl_ms),
                            .memo = o.memo},
                            .recipient_exists = recipient.exists,
                            .sender_balance = sender.balance,
                            .chain = c};
}

BroadcastReport Node::broadcast(const SignedTransaction& tx) {
    // Local checks: the bytes are a canonical, correctly signed transaction for the pinned chain.
    const auto checked = SignedTransaction::from_bytes(tx.bytes, hrp_);
    // (from_bytes throws Error(InvalidTransaction) for non-canonical bytes or a bad signature)
    if (checked.chain_id != pin_.chain_id) {
        throw Error(ErrorCode::IdentityMismatch, "signed for chain '" + checked.chain_id + "', pinned '" + pin_.chain_id + "'");
    }
    BroadcastReport r;
    rpc::BroadcastResult br;
    try {
        br = client_.broadcast_tx_sync(tx.bytes);
    } catch (const rpc::TransportError& e) {
        r.status = e.request_sent() ? BroadcastStatus::Unknown : BroadcastStatus::NotSent;
        r.detail = e.what();
        return r;
    } catch (const rpc::MalformedResponse& e) {
        r.status = BroadcastStatus::Unknown;
        r.detail = e.what();
        return r;
    } catch (const rpc::RpcError& e) {
        r.status = classify_rpc_error(e.message() + " " + e.data());
        r.detail = e.what();
        return r;
    }
    r.check_tx_code = br.code;
    // Statuses below describe `checked`, which is derived from the bytes (never from caller-supplied fields).
    r.detail = br.log;
    if (br.hash != checked.comet_hash) {
        r.status = BroadcastStatus::Unknown;
        r.detail = "the node answered for another hash " + br.hash;
    } else if (br.code == 0) {
        r.status = BroadcastStatus::Accepted;
    } else if (br.code == std::to_underlying(tx::TxCode::ErrNonce)) {
        r.status = BroadcastStatus::NonceMismatch;
    } else {
        r.status = BroadcastStatus::Rejected;
        if (r.detail.empty()) r.detail = std::string(tx::to_string(static_cast<tx::TxCode>(br.code)));
    }
    return r;
}

Resolution Node::resolve(const SignedTransaction& in) {
    // Re-derive every field from the signed bytes: the decision must not rest on caller-supplied fields.
    const auto t = SignedTransaction::from_bytes(in.bytes, hrp_);
    if (t.chain_id != pin_.chain_id) {
        throw Error(ErrorCode::IdentityMismatch, "the transaction is signed for chain '" + t.chain_id + "', pinned '" +
                                                     pin_.chain_id + "'");
    }
    Observations o;
    try {
        while (const auto need = next_query(t, o)) {
            switch (*need) {
                case NeedQuery::Tx: o.tx = tx(t.tx_id); break;
                case NeedQuery::Chain: {
                    // Identity on every resolution: a reset network may reuse the chain id (§2).
                    o.chain = verify_identity();
                    break;
                }
                case NeedQuery::Account: o.account = account(t.sender); break;
                case NeedQuery::Executed: o.executed = executed(t.sender, t.nonce); break;
            }
        }
    } catch (const Error& e) {
        if (e.code() == ErrorCode::IdentityMismatch) throw;
        Resolution r;
        r.reason = std::string("query failed (outcome unknown, not a rejection): ") + e.what();
        return r;
    }
    return decide(t, o);
}

}  // namespace yap::sdk
