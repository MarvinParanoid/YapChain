// SPDX-License-Identifier: Apache-2.0
//
// Portable observation model (M2.11a): strict parsers of the application's query answers (integration contract v1
// §8) and the outcome decision of §6.2/§6.3. No transport: the native Node (yap/sdk/node.hpp) and a browser
// (WebAssembly) feed the same functions with the bytes their transport fetched, so the rules exist once.
//
// Trust: these are unverified RPC answers (no light client). The rules only guarantee that the SDK never concludes
// more than the observations of one node support; a lying node can still lie.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "yap/sdk/core.hpp"

namespace yap::sdk {

/// The pinned network: chain id plus genesis hash (contract §2, §2.1). Both are required for signing and sending.
struct ChainIdentity {
    std::string chain_id;
    std::string genesis_hash;  ///< 64 lower-case hex: the application's genesis_hash, not a file hash
};

/// `/chain` at one committed height.
struct ChainView {
    std::uint64_t height = 0;  ///< the committed height of the answer
    std::string chain_id;
    std::string genesis_hash;
    std::uint64_t last_block_time_ms = 0;  ///< consensus time T of `height`
    std::uint64_t total_supply = 0, total_minted = 0, total_burned = 0;
    std::string query_api;
};

/// `/params` (the fields a wallet needs; the rest of the answer is ignored).
struct ParamsView {
    std::uint64_t height = 0;
    std::uint64_t min_fee = 0;
    std::uint64_t account_creation_fee = 0;
    std::uint64_t max_tx_ttl_ms = 0;
    std::uint64_t max_memo_bytes = 0;
    std::uint64_t max_tx_bytes = 0;
};

/// `/account/<address>`.
struct AccountView {
    std::uint64_t height = 0;
    std::string address;
    bool exists = false;
    std::uint64_t balance = 0;
    std::uint64_t nonce = 0;  ///< the next nonce to use (committed)
};

/// `/tx/<tx_id>`: every finalized inclusion of the tx_id. `executed` is final; a failed inclusion is not.
struct Inclusion {
    std::uint64_t height = 0;
    std::uint32_t index = 0;
    std::uint32_t code = 0;
    std::string code_name;
};
struct TxView {
    std::uint64_t height = 0;
    std::string tx_id;
    bool executed = false;
    std::vector<Inclusion> inclusions;
};

/// `/executed/<address>/<nonce>`.
struct ExecutedView {
    std::uint64_t height = 0;  ///< the observation height
    std::string sender;
    std::uint64_t nonce = 0;
    bool exists = false;
    std::string tx_id;                ///< when exists
    std::uint64_t executed_height = 0;  ///< when exists
    std::uint32_t index = 0;
};

// Strict parsers: `height` is the abci_query response height, `json` its value. They throw
// Error(InconsistentAnswer) on any missing, mistyped or non-decimal field and when the answer is for another
// address / tx_id / nonce than asked.
[[nodiscard]] ChainView parse_chain(std::uint64_t height, std::string_view json);
[[nodiscard]] ParamsView parse_params(std::uint64_t height, std::string_view json);
[[nodiscard]] AccountView parse_account(std::uint64_t height, std::string_view json, const Address& asked);
[[nodiscard]] TxView parse_tx(std::uint64_t height, std::string_view json, std::string_view asked_tx_id);
[[nodiscard]] ExecutedView parse_executed(std::uint64_t height, std::string_view json, const Address& asked,
                                          std::uint64_t asked_nonce);

/// Contract §2: the CometBFT network name and the application's chain id and genesis hash must all match the pin.
/// Throws Error(IdentityMismatch). An empty pin field is itself a mismatch (financial profile §2.1: fail closed).
void check_identity(const ChainIdentity& pin, std::string_view comet_network, const ChainView& chain);

// ------------------------------------------------------------------ broadcast classification (portable)

/// The status of one broadcast_tx_sync of a transaction. Never a final outcome: only decide()/Node::resolve() conclude.
enum class BroadcastStatus {
    NotSent,       ///< provably never left this machine (connect / TLS / URL failure): safe to send the same bytes again
    Accepted,      ///< in this node's mempool. NOT final
    AlreadyKnown,  ///< the node had these exact bytes already (mempool cache or executed). NOT final: resolve / observe
    NonceMismatch, ///< CheckTx ERR_NONCE: not the sender's next nonce — already used (possibly by this very tx) or
                   ///< ahead of it. NOT a rejection and not final: resolve / observe
    Rejected,      ///< CheckTx refused it (code != 0, not ERR_NONCE), or the node refused it before CheckTx (catching up,
                   ///< too large, mempool full, pre-check). Not in this node's mempool now; it may still be elsewhere
                   ///< (an earlier broadcast) — resolve before acting, never re-sign on this basis
    Unknown,       ///< the request may have reached the node (transport failure after sending, malformed answer, hash
                   ///< mismatch, any other RPC error such as a CheckTx confirmation timeout): outcome unknown. Never
                   ///< re-sign; resolve, or resend the SAME bytes
};
[[nodiscard]] std::string_view to_string(BroadcastStatus s) noexcept;

/// The status of a JSON-RPC error answer to broadcast_tx_sync (CometBFT v0.40.0): AlreadyKnown for "tx already exists
/// in cache", Rejected only for errors raised before CheckTx (catching up, too large, mempool full, pre-check, app
/// connection), Unknown for anything else (e.g. "broadcast confirmation not received" — it may be in the mempool).
[[nodiscard]] BroadcastStatus classify_rpc_error(std::string_view text) noexcept;

/// The status of a broadcast_tx_sync answer: `code` is the CheckTx code and `answered_hash` the hash in the answer;
/// `expected_hash` is the transaction's comet_hash. A different hash is Unknown.
[[nodiscard]] BroadcastStatus classify_check_tx(std::uint32_t code, std::string_view answered_hash,
                                                std::string_view expected_hash) noexcept;

enum class Outcome {
    Executed,     ///< final: this tx_id executed successfully
    Pending,      ///< not executed yet and the admission window is still open (consensus time ≤ expires_at_ms)
    NotExecuted,  ///< final: proven by §6.2/§6.3 — it never executed and never will
    Superseded,   ///< final for this tx: the nonce was used by another tx_id (maybe an earlier attempt of the payment)
    Unknown,      ///< the observations do not settle it; never act as if it failed
};
[[nodiscard]] std::string_view to_string(Outcome o) noexcept;

struct Resolution {
    Outcome outcome = Outcome::Unknown;
    std::string reason;
    std::string executed_tx_id;          ///< Superseded / Executed
    std::uint64_t executed_height = 0;   ///< Executed, when known
    std::uint64_t observed_height = 0;   ///< the chain height the decision rests on
    std::uint64_t observed_time_ms = 0;  ///< its consensus time
};

/// Observations of ONE node, taken in this order (§6.3): `tx` (/tx/<tx_id>), `chain`, then `account` of the sender,
/// then — only needed when the account nonce is above the tx nonce — `executed` for (sender, nonce).
/// The caller MUST have passed `chain` through check_identity() against its pin (the decision itself only compares
/// the transaction's chain id with the observed one; the genesis hash is the caller's pin, not the transaction's).
struct Observations {
    std::optional<TxView> tx;
    std::optional<ChainView> chain;
    std::optional<AccountView> account;
    std::optional<ExecutedView> executed;
};

/// The §6.2/§6.3 decision. Every conclusion needs a /chain observation whose chain id equals the transaction's.
/// It never returns NotExecuted on: wall-clock time, a missing CometBFT index entry, a failed query,
/// T == expires_at_ms, an account observed below the chain height, an answer for another address, or a node on
/// another chain. Pure function: no I/O, no clock, thread-safe.
[[nodiscard]] Resolution decide(const SignedTransaction& tx, const Observations& obs);

/// What `decide` needs next to progress (so a transport can fetch only that), or nullopt when it is settled or
/// cannot progress (e.g. Pending: ask again later).
enum class NeedQuery { Tx, Chain, Account, Executed };
[[nodiscard]] std::optional<NeedQuery> next_query(const SignedTransaction& tx, const Observations& obs);

}  // namespace yap::sdk
