// SPDX-License-Identifier: Apache-2.0
#include "yap/sdk/observe.hpp"

#include <nlohmann/json.hpp>
#include <utility>

#include "yap/common/hex.hpp"
#include "yap/tx/codes.hpp"
#include "yap/wallet/amount.hpp"

namespace yap::sdk {

namespace {
using Json = nlohmann::json;
constexpr int kMaxDepth = 64;

[[noreturn]] void bad(const std::string& what) { throw Error(ErrorCode::InconsistentAnswer, what); }

Json object(std::string_view text, const char* what) {
    bool too_deep = false;
    const Json::parser_callback_t limit = [&too_deep](int depth, Json::parse_event_t, Json&) {
        if (depth > kMaxDepth) too_deep = true;
        return depth <= kMaxDepth;
    };
    Json j = Json::parse(text.begin(), text.end(), limit, false);
    if (too_deep || j.is_discarded() || !j.is_object()) bad(std::string(what) + ": the answer is not a bounded JSON object");
    return j;
}
std::string str(const Json& j, const char* k) {
    if (!j.contains(k) || !j[k].is_string()) bad(std::string("query answer lacks string '") + k + "'");
    return j[k].get<std::string>();
}
std::uint64_t dec(const Json& j, const char* k) {
    const auto v = wallet::parse_decimal_u64(str(j, k));
    if (!v) bad(std::string("query answer: '") + k + "' is not a decimal u64");
    return *v;
}
std::uint64_t num(const Json& j, const char* k) {
    if (!j.contains(k) || !j[k].is_number_unsigned()) bad(std::string("query answer lacks number '") + k + "'");
    return j[k].get<std::uint64_t>();
}
std::uint32_t num32(const Json& j, const char* k) {
    const auto v = num(j, k);
    if (v > UINT32_MAX) bad(std::string("query answer: '") + k + "' out of range");
    return static_cast<std::uint32_t>(v);
}
bool flag(const Json& j, const char* k) {
    if (!j.contains(k) || !j[k].is_boolean()) bad(std::string("query answer lacks boolean '") + k + "'");
    return j[k].get<bool>();
}
bool lower_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}
}  // namespace

ChainView parse_chain(std::uint64_t height, std::string_view json) {
    const auto j = object(json, "/chain");
    ChainView c{.height = height,
                .chain_id = str(j, "chain_id"),
                .genesis_hash = str(j, "genesis_hash"),
                .last_block_time_ms = dec(j, "last_block_time_ms"),
                .total_supply = dec(j, "total_supply"),
                .total_minted = dec(j, "total_minted"),
                .total_burned = dec(j, "total_burned"),
                .query_api = str(j, "query_api")};
    if (dec(j, "height") != height) bad("/chain: the answer's height differs from the query height");
    if (!lower_hex64(c.genesis_hash)) bad("/chain: genesis_hash is not 64 lower-case hex");
    return c;
}

ParamsView parse_params(std::uint64_t height, std::string_view json) {
    const auto j = object(json, "/params");
    return ParamsView{.height = height,
                      .min_fee = dec(j, "min_fee"),
                      .account_creation_fee = dec(j, "account_creation_fee"),
                      .max_tx_ttl_ms = dec(j, "max_tx_ttl_ms"),
                      .max_memo_bytes = num(j, "max_memo_bytes"),
                      .max_tx_bytes = num(j, "max_tx_bytes")};
}

AccountView parse_account(std::uint64_t height, std::string_view json, const Address& asked) {
    const auto j = object(json, "/account");
    AccountView a{.height = height,
                  .address = str(j, "address"),
                  .exists = flag(j, "exists"),
                  .balance = dec(j, "balance"),
                  .nonce = dec(j, "nonce")};
    if (a.address != asked.str()) bad("/account: the node answered for another address");
    if (str(j, "account_id") != to_hex(asked.account_id())) bad("/account: account_id does not match the address");
    return a;
}

TxView parse_tx(std::uint64_t height, std::string_view json, std::string_view asked_tx_id) {
    const auto j = object(json, "/tx");
    TxView t{.height = height, .tx_id = str(j, "tx_id"), .executed = flag(j, "executed"), .inclusions = {}};
    if (t.tx_id != asked_tx_id) bad("/tx: the node answered for another tx_id");
    if (!j.contains("inclusions") || !j["inclusions"].is_array()) bad("/tx: no inclusions array");
    bool success = false;
    for (const auto& inc : j["inclusions"]) {
        if (!inc.is_object()) bad("/tx: malformed inclusion");
        t.inclusions.push_back(Inclusion{.height = dec(inc, "height"),
                                         .index = num32(inc, "index"),
                                         .code = num32(inc, "code"),
                                         .code_name = str(inc, "code_name")});
        if (t.inclusions.back().height > height) bad("/tx: an inclusion above the observation height");
        success = success || t.inclusions.back().code == 0;
    }
    if (success != t.executed) bad("/tx: 'executed' contradicts the inclusions");
    return t;
}

ExecutedView parse_executed(std::uint64_t height, std::string_view json, const Address& asked, std::uint64_t asked_nonce) {
    const auto j = object(json, "/executed");
    ExecutedView e;
    e.height = height;
    e.sender = str(j, "sender");
    e.nonce = dec(j, "nonce");
    e.exists = flag(j, "exists");
    if (e.sender != asked.str() || e.nonce != asked_nonce) bad("/executed: the node answered for another sender or nonce");
    if (e.exists) {
        e.tx_id = str(j, "tx_id");
        if (!lower_hex64(e.tx_id)) bad("/executed: tx_id is not 64 lower-case hex");
        e.executed_height = dec(j, "height");
        e.index = num32(j, "index");
        if (e.executed_height > height) bad("/executed: executed above the observation height");
    }
    return e;
}

void check_identity(const ChainIdentity& pin, std::string_view comet_network, const ChainView& chain) {
    if (pin.chain_id.empty() || pin.genesis_hash.empty()) {
        throw Error(ErrorCode::IdentityMismatch, "no pinned network identity (chain id and genesis hash are both required)");
    }
    if (comet_network != pin.chain_id) {
        throw Error(ErrorCode::IdentityMismatch,
                    "the node is on network '" + std::string(comet_network) + "', expected '" + pin.chain_id + "'");
    }
    if (chain.chain_id != pin.chain_id) {
        throw Error(ErrorCode::IdentityMismatch,
                    "the application reports chain '" + chain.chain_id + "', expected '" + pin.chain_id + "'");
    }
    if (chain.genesis_hash != pin.genesis_hash) {
        throw Error(ErrorCode::IdentityMismatch, "genesis hash " + chain.genesis_hash + ", expected " + pin.genesis_hash +
                                                     " (a different network with the same chain id)");
    }
}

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

BroadcastStatus classify_rpc_error(std::string_view text) noexcept {
    if (text.find("tx already exists in cache") != std::string_view::npos) return BroadcastStatus::AlreadyKnown;
    for (const char* m : {"endpoint is closed while node is catching up", "Tx too large", "mempool is full",
                          "considered as full", "tx pre check:", "appConn mempool:"}) {
        if (text.find(m) != std::string_view::npos) return BroadcastStatus::Rejected;
    }
    return BroadcastStatus::Unknown;
}
BroadcastStatus classify_check_tx(std::uint32_t code, std::string_view answered_hash,
                                  std::string_view expected_hash) noexcept {
    if (answered_hash != expected_hash) return BroadcastStatus::Unknown;
    if (code == 0) return BroadcastStatus::Accepted;
    if (code == std::to_underlying(tx::TxCode::ErrNonce)) return BroadcastStatus::NonceMismatch;
    return BroadcastStatus::Rejected;
}

std::string_view to_string(Outcome o) noexcept {
    switch (o) {
        case Outcome::Executed: return "executed";
        case Outcome::Pending: return "pending";
        case Outcome::NotExecuted: return "not_executed";
        case Outcome::Superseded: return "superseded";
        case Outcome::Unknown: return "unknown";
    }
    return "unknown";
}

namespace {
Resolution res(Outcome o, std::string why, std::uint64_t height = 0, std::uint64_t time_ms = 0) {
    Resolution r;
    r.outcome = o;
    r.reason = std::move(why);
    r.observed_height = height;
    r.observed_time_ms = time_ms;
    return r;
}
Resolution unknown(std::string why) { return res(Outcome::Unknown, std::move(why)); }
Resolution with_exec(Resolution r, std::string tx_id, std::uint64_t h) {
    r.executed_tx_id = std::move(tx_id);
    r.executed_height = h;
    return r;
}

struct Step {
    std::optional<Resolution> done;
    std::optional<NeedQuery> need;
};

Step step(const SignedTransaction& tx, const Observations& o) {
    if (!o.tx) return {std::nullopt, NeedQuery::Tx};
    if (o.tx->tx_id != tx.tx_id) return {unknown("/tx answer for another tx_id"), std::nullopt};
    if (!o.chain) return {std::nullopt, NeedQuery::Chain};
    const auto& c = *o.chain;
    if (c.chain_id != tx.chain_id) {
        return {unknown("the transaction is signed for chain '" + tx.chain_id + "' but the node is on '" + c.chain_id +
                        "': nothing about it can be concluded here"),
                std::nullopt};
    }
    if (o.tx->executed) {  // final; the chain view above ties it to the transaction's network
        auto r = with_exec(res(Outcome::Executed, "executed (application history /tx)", o.tx->height), tx.tx_id, 0);
        for (const auto& inc : o.tx->inclusions) {
            if (inc.code == 0) r.executed_height = inc.height;
        }
        return {r, std::nullopt};
    }
    if (c.height < o.tx->height) return {unknown("/chain observed below the /tx observation (different nodes?)"), std::nullopt};
    if (c.last_block_time_ms <= tx.expires_at_ms) {
        // T == expires_at_ms is still open: a block at that time may execute it (§6.3 step 3).
        return {res(Outcome::Pending,
                    "not executed yet; the admission window is open (consensus time " +
                        std::to_string(c.last_block_time_ms) + " <= expires_at_ms " + std::to_string(tx.expires_at_ms) + ")",
                    c.height, c.last_block_time_ms),
                std::nullopt};
    }
    if (!o.account) return {std::nullopt, NeedQuery::Account};
    const auto& a = *o.account;
    if (a.address != tx.sender.str()) return {unknown("/account answer for another address"), std::nullopt};
    if (a.height < c.height) return {unknown("account observed below the chain height H (§6.3 step 5)"), std::nullopt};
    if (a.nonce <= tx.nonce) {
        return {res(Outcome::NotExecuted,
                    "final non-execution (§6.2): consensus time " + std::to_string(c.last_block_time_ms) +
                        " > expires_at_ms " + std::to_string(tx.expires_at_ms) + " and the sender's nonce " +
                        std::to_string(a.nonce) + " <= " + std::to_string(tx.nonce),
                    a.height, c.last_block_time_ms),
                std::nullopt};
    }
    if (!o.executed) return {std::nullopt, NeedQuery::Executed};
    const auto& e = *o.executed;
    if (e.sender != tx.sender.str() || e.nonce != tx.nonce) return {unknown("/executed answer for another sender or nonce"), std::nullopt};
    if (e.height < a.height) return {unknown("/executed observed below the account observation"), std::nullopt};
    if (!e.exists) return {unknown("the sender's nonce is past this one but the executed index has no entry (inconsistent node)"), std::nullopt};
    if (e.tx_id == tx.tx_id) {
        return {with_exec(res(Outcome::Executed, "executed (application index /executed)", e.height, c.last_block_time_ms),
                          e.tx_id, e.executed_height),
                std::nullopt};
    }
    return {with_exec(res(Outcome::Superseded,
                          "nonce " + std::to_string(tx.nonce) + " was used by another transaction " + e.tx_id +
                              " signed by the same key; if that was an earlier attempt of this payment, it is done — "
                              "never sign a replacement before checking",
                          e.height, c.last_block_time_ms),
                      e.tx_id, e.executed_height),
            std::nullopt};
}
}  // namespace

Resolution decide(const SignedTransaction& tx, const Observations& obs) {
    auto s = step(tx, obs);
    if (s.done) return *s.done;
    return unknown("incomplete observations");
}

std::optional<NeedQuery> next_query(const SignedTransaction& tx, const Observations& obs) { return step(tx, obs).need; }

}  // namespace yap::sdk
