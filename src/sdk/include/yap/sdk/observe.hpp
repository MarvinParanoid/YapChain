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
