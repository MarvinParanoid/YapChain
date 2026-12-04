// SPDX-License-Identifier: Apache-2.0
//
// WebAssembly interface of the portable SDK (M2.11a; contract: docs/sdk-wasm.md, version 1). One entry point:
//
//   call(method: string, args: JSON string) -> JSON string
//
// Every result is {"ok":true, ...} or {"ok":false,"code":<stable code>,"error":<message>}. Every u64 crosses the
// boundary as a canonical decimal string, never as a JS number. No cryptography, encoding or decision logic lives
// here: each method delegates to yap::sdk (core.hpp, observe.hpp) and through it to the production wallet, tx,
// crypto and codec code and libsodium.
//
// Session pin: `configure_network` stores the pinned chain id + genesis hash, the address prefix, the network
// heartbeat and the local fee limits. Signing, fee and expiry helpers, identity checks and the outcome decision use
// only this configuration; signing enforces the fee limits and the contract §5 window itself, and `observe` checks the
// identity of every /chain answer it is given (an answer that fails it ends the call with identity_mismatch).
//
// Secrets: unlocked accounts stay inside this module, addressed by integer handles (at most kMaxHandles live);
// `destroy` / `destroy_all` drop them (libsodium guarded memory). The module zeroes its own copies of the argument
// text and of `password`; copies made by the embind string marshalling and by the JSON parser are NOT wiped, and JS
// strings cannot be. This does NOT protect keys from JavaScript running in the same origin.
//
// YAP_WASM_TEST_API (test builds only): `from_seed_for_tests`, `sign_vector_for_tests` and the INTERACTIVE_TEST_ONLY
// keystore preset.
#include <emscripten/bind.h>
#include <sodium.h>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "yap/common/checked.hpp"
#include "yap/common/hex.hpp"
#include "yap/sdk/core.hpp"
#include "yap/sdk/observe.hpp"
#include "yap/tx/chain_id.hpp"
#include "yap/wallet/amount.hpp"

namespace {
using Json = nlohmann::json;
namespace sdk = yap::sdk;

constexpr int kWasmApiVersion = 1;
constexpr std::size_t kMaxHandles = 64;

/// A usage error of the interface itself (unknown method, missing or malformed argument): code "bad_argument".
struct BadArgument : std::runtime_error {
    using std::runtime_error::runtime_error;
};
/// A failure with its own stable code that is not an SDK error code.
struct CodedError : std::runtime_error {
    CodedError(std::string c, const std::string& what) : std::runtime_error(what), code(std::move(c)) {}
    std::string code;
};

/// A string that is zeroed when it goes out of scope.
struct Wiped {
    std::string s;
    ~Wiped() { sodium_memzero(s.data(), s.size()); }
};

struct NetworkConfig {
    sdk::ChainIdentity pin;
    std::string hrp;
    std::uint64_t heartbeat_s = 0;
    sdk::FeeLimits limits;
};
std::optional<NetworkConfig> g_net;

std::map<std::uint32_t, std::unique_ptr<sdk::Account>>& accounts() {
    static std::map<std::uint32_t, std::unique_ptr<sdk::Account>> m;
    return m;
}
std::uint32_t g_next_handle = 1;

const Json& arg(const Json& a, const char* k) {
    if (!a.contains(k)) throw BadArgument(std::string("missing argument '") + k + "'");
    return a[k];
}
std::string str(const Json& a, const char* k) {
    const auto& v = arg(a, k);
    if (!v.is_string()) throw BadArgument(std::string("argument '") + k + "' must be a string");
    return v.get<std::string>();
}
std::string str_or(const Json& a, const char* k, std::string def) { return a.contains(k) ? str(a, k) : std::move(def); }
std::uint64_t u64(const Json& a, const char* k) {
    const auto v = yap::wallet::parse_decimal_u64(str(a, k));
    if (!v) throw BadArgument(std::string("argument '") + k + "' must be a canonical decimal u64 string");
    return *v;
}
bool flag(const Json& a, const char* k) {
    const auto& v = arg(a, k);
    if (!v.is_boolean()) throw BadArgument(std::string("argument '") + k + "' must be a boolean");
    return v.get<bool>();
}

const NetworkConfig& net() {
    if (!g_net) throw CodedError("not_configured", "call configure_network first (pinned chain id, genesis hash, limits)");
    return *g_net;
}
/// The address prefix: the configured one, else the test networks' "tyap".
std::string hrp() { return g_net ? g_net->hrp : std::string(sdk::kTestnetHrp); }

yap::wallet::KdfParams preset(const std::string& name) {
    if (name == "MODERATE") return {crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE};
    if (name == "SENSITIVE") return {crypto_pwhash_OPSLIMIT_SENSITIVE, crypto_pwhash_MEMLIMIT_SENSITIVE};
#ifdef YAP_WASM_TEST_API
    if (name == "INTERACTIVE_TEST_ONLY") return yap::wallet::KdfParams::interactive();
#endif
    throw BadArgument("kdf must be MODERATE or SENSITIVE");
}

std::uint32_t handle_arg(const Json& a) {
    const auto& h = arg(a, "handle");
    if (!h.is_number_unsigned() || h.get<std::uint64_t>() > UINT32_MAX) {
        throw BadArgument("argument 'handle' must be an unsigned 32-bit integer");
    }
    return static_cast<std::uint32_t>(h.get<std::uint64_t>());
}
const sdk::Account& account(const Json& a) {
    const auto it = accounts().find(handle_arg(a));
    if (it == accounts().end()) throw BadArgument("unknown or destroyed account handle");
    return *it->second;
}
std::uint32_t keep(sdk::Account a) {
    if (accounts().size() >= kMaxHandles) {
        throw CodedError("too_many_handles", "at most " + std::to_string(kMaxHandles) + " unlocked accounts; destroy some");
    }
    const auto h = g_next_handle++;
    accounts().emplace(h, std::make_unique<sdk::Account>(std::move(a)));
    return h;
}

Json tx_out(const sdk::SignedTransaction& t) {
    return Json{{"hex", t.hex()}, {"tx_id", t.tx_id}, {"comet_hash", t.comet_hash}, {"chain_id", t.chain_id},
                {"sender", t.sender.str()}, {"nonce", std::to_string(t.nonce)}, {"fee", std::to_string(t.fee)},
                {"expires_at_ms", std::to_string(t.expires_at_ms)}};
}
sdk::SignedTransaction tx_in(const Json& a) {
    const auto b = yap::from_hex(str(a, "tx_hex"));
    if (!b) throw BadArgument("argument 'tx_hex' must be hex");
    return sdk::SignedTransaction::from_bytes(b.value(), hrp());
}
std::string memo(const Json& a) {
    const auto m = yap::from_hex(str_or(a, "memo_hex", ""));
    if (!m) throw BadArgument("argument 'memo_hex' must be hex");
    return {m.value().begin(), m.value().end()};
}
/// {"height": "<u64>", "value": "<the abci_query value as UTF-8 JSON text>"}
std::pair<std::uint64_t, std::string> answer(const Json& a, const char* k) {
    const auto& v = arg(a, k);
    if (!v.is_object()) throw BadArgument(std::string("argument '") + k + "' must be {height, value}");
    return {u64(v, "height"), str(v, "value")};
}
Json chain_out(const sdk::ChainView& c) {
    return Json{{"height", std::to_string(c.height)}, {"chain_id", c.chain_id}, {"genesis_hash", c.genesis_hash},
                {"last_block_time_ms", std::to_string(c.last_block_time_ms)},
                {"total_supply", std::to_string(c.total_supply)}, {"total_minted", std::to_string(c.total_minted)},
                {"total_burned", std::to_string(c.total_burned)}, {"query_api", c.query_api}};
}
/// A /chain answer that passed the identity check against the session pin.
sdk::ChainView checked_chain(const Json& a) {
    const auto [h, v] = answer(a, "chain");
    auto c = sdk::parse_chain(h, v);
    sdk::check_identity(net().pin, str(a, "comet_network"), c);
    return c;
}

/// Contract §4/§5 enforced at signing: the fee within the local limits and the expiry inside the admission window
/// measured from the consensus time `chain_time_ms` of an identity-checked /chain answer.
void check_signing_bounds(const Json& a, std::uint64_t fee, std::uint64_t expires_at_ms, bool may_create_account) {
    const auto& n = net();
    const auto cap = may_create_account ? yap::checked_add(n.limits.max_fee, n.limits.max_creation_fee) : n.limits.max_fee;
    if (!cap || fee > *cap) {
        throw sdk::Error(sdk::ErrorCode::FeeAboveLimit, "fee " + std::to_string(fee) + " exceeds the local limit");
    }
    const auto chain_time = u64(a, "chain_time_ms");
    const auto ttl = u64(a, "max_tx_ttl_ms");
    const auto floor_s = yap::checked_add(n.heartbeat_s, 60);
    const auto earliest = floor_s && *floor_s <= UINT64_MAX / 1000 ? yap::checked_add(chain_time, *floor_s * 1000)
                                                                   : std::nullopt;
    if (!earliest || expires_at_ms < *earliest) {
        throw sdk::Error(sdk::ErrorCode::WindowTooShort, "expires_at_ms is less than heartbeat + 60 s after chain time (§5)");
    }
    if (expires_at_ms - chain_time > ttl) throw sdk::Error(sdk::ErrorCode::WindowTooLong, "expires_at_ms beyond max_tx_ttl_ms");
}

// ------------------------------------------------------------------ methods

Json m_info(const Json&) {
    return Json{{"wasm_api_version", kWasmApiVersion},
                {"sdk_api_version", sdk::kSdkApiVersion},
                {"sodium_version", sodium_version_string()},
                {"randombytes", randombytes_implementation_name()},
#ifdef YAP_WASM_TEST_API
                {"test_api", true},
#else
                {"test_api", false},
#endif
                {"configured", g_net.has_value()},
                {"kdf", {{"MODERATE", {{"opslimit", std::to_string(crypto_pwhash_OPSLIMIT_MODERATE)},
                                       {"memlimit", std::to_string(crypto_pwhash_MEMLIMIT_MODERATE)}}},
                         {"SENSITIVE", {{"opslimit", std::to_string(crypto_pwhash_OPSLIMIT_SENSITIVE)},
                                        {"memlimit", std::to_string(crypto_pwhash_MEMLIMIT_SENSITIVE)}}}}}};
}
Json m_configure_network(const Json& a) {
    NetworkConfig c;
    c.pin = {str(a, "chain_id"), str(a, "genesis_hash")};
    if (!yap::tx::is_valid_chain_id(c.pin.chain_id)) throw BadArgument("argument 'chain_id' is not a valid chain id");
    if (c.pin.genesis_hash.size() != 64 || c.pin.genesis_hash.find_first_not_of("0123456789abcdef") != std::string::npos) {
        throw BadArgument("argument 'genesis_hash' must be 64 lower-case hex characters");
    }
    c.hrp = str_or(a, "hrp", std::string(sdk::kTestnetHrp));
    if (c.hrp.empty() || c.hrp.size() > 16 || c.hrp.find_first_not_of("abcdefghijklmnopqrstuvwxyz") != std::string::npos) {
        throw BadArgument("argument 'hrp' must be 1..16 lower-case letters");
    }
    c.heartbeat_s = u64(a, "heartbeat_s");
    if (a.contains("max_fee")) c.limits.max_fee = u64(a, "max_fee");
    if (a.contains("max_creation_fee")) c.limits.max_creation_fee = u64(a, "max_creation_fee");
    g_net = std::move(c);
    return Json{{"chain_id", g_net->pin.chain_id}, {"genesis_hash", g_net->pin.genesis_hash}, {"hrp", g_net->hrp},
                {"heartbeat_s", std::to_string(g_net->heartbeat_s)}, {"max_fee", std::to_string(g_net->limits.max_fee)},
                {"max_creation_fee", std::to_string(g_net->limits.max_creation_fee)}};
}
Json m_create_keystore(const Json& a) {
    Wiped pw{str(a, "password")};
    auto k = sdk::create_keystore(pw.s, preset(str_or(a, "kdf", "MODERATE")), hrp());
    return Json{{"keystore", k.json}, {"address", k.address.str()}};
}
Json m_keystore_address(const Json& a) { return Json{{"address", sdk::keystore_address(str(a, "keystore"), hrp()).str()}}; }
Json m_unlock(const Json& a) {
    Wiped pw{str(a, "password")};
    auto acct = sdk::Account::unlock(str(a, "keystore"), pw.s);
    const auto addr = acct.address(hrp()).str();
    return Json{{"handle", keep(std::move(acct))}, {"address", addr}};
}
#ifdef YAP_WASM_TEST_API
Json m_from_seed_for_tests(const Json& a) {
    auto s = yap::from_hex_fixed<yap::crypto::kSeedSize>(str(a, "seed_hex"));
    if (!s) throw BadArgument("argument 'seed_hex' must be 32 bytes of hex");
    auto acct = sdk::Account::from_seed(s.value());
    sodium_memzero(s.value().data(), s.value().size());
    const auto addr = acct.address(hrp()).str();
    return Json{{"handle", keep(std::move(acct))}, {"address", addr}};
}
/// Reference vectors only: signs exactly the given body (chain id, fee and expiry included) without the session pin
/// or the signing bounds, so that vectors with arbitrary values can be reproduced byte for byte.
Json m_sign_vector_for_tests(const Json& a) {
    const auto chain_id = str(a, "chain_id");
    if (a.contains("to")) {
        return tx_out(sdk::sign_transfer(account(a),
                                         sdk::TransferSpec{.chain_id = chain_id,
                                                           .to = sdk::Address::parse(str(a, "to"), hrp()),
                                                           .amount = sdk::Amount{u64(a, "amount_yip")},
                                                           .nonce = u64(a, "nonce"),
                                                           .fee = u64(a, "fee"),
                                                           .expires_at_ms = u64(a, "expires_at_ms"),
                                                           .memo = memo(a)},
                                         hrp()));
    }
    return tx_out(sdk::sign_burn(account(a),
                                 sdk::BurnSpec{.chain_id = chain_id,
                                               .amount = sdk::Amount{u64(a, "amount_yip")},
                                               .nonce = u64(a, "nonce"),
                                               .fee = u64(a, "fee"),
                                               .expires_at_ms = u64(a, "expires_at_ms"),
                                               .memo = memo(a)},
                                 hrp()));
}
#endif
Json m_address_of(const Json& a) { return Json{{"address", account(a).address(hrp()).str()}}; }
Json m_destroy(const Json& a) { return Json{{"destroyed", accounts().erase(handle_arg(a)) == 1}}; }
Json m_destroy_all(const Json&) {
    const auto n = accounts().size();
    accounts().clear();
    return Json{{"destroyed", n}};
}
Json m_address_parse(const Json& a) {
    const auto addr = sdk::Address::parse(str(a, "address"), hrp());
    return Json{{"address", addr.str()}, {"account_id", yap::to_hex(addr.account_id())}};
}
Json m_address_from_account_id(const Json& a) {
    const auto id = yap::from_hex_fixed<32>(str(a, "account_id"));
    if (!id) throw BadArgument("argument 'account_id' must be 32 bytes of hex");
    return Json{{"address", sdk::Address::from_account_id(id.value(), hrp()).str()}};
}
Json m_amount_parse(const Json& a) {
    const auto v = sdk::Amount::parse(str(a, "text"));
    return Json{{"yip", std::to_string(v.yip)}, {"formatted", v.format()}};
}
Json m_amount_format(const Json& a) { return Json{{"formatted", sdk::Amount{u64(a, "yip")}.format()}}; }
Json m_transfer_fee(const Json& a) {
    const auto fee = sdk::transfer_fee({u64(a, "min_fee"), u64(a, "account_creation_fee")}, flag(a, "recipient_exists"),
                                       net().limits);
    return Json{{"fee", std::to_string(fee)}};
}
Json m_expiry_from_chain_time(const Json& a) {
    return Json{{"expires_at_ms", std::to_string(sdk::expiry_from_chain_time(u64(a, "last_block_time_ms"), u64(a, "window_s"),
                                                                             net().heartbeat_s, u64(a, "max_tx_ttl_ms")))}};
}
Json m_sign_transfer(const Json& a) {
    const sdk::TransferSpec spec{.chain_id = net().pin.chain_id,
                                 .to = sdk::Address::parse(str(a, "to"), hrp()),
                                 .amount = sdk::Amount{u64(a, "amount_yip")},
                                 .nonce = u64(a, "nonce"),
                                 .fee = u64(a, "fee"),
                                 .expires_at_ms = u64(a, "expires_at_ms"),
                                 .memo = memo(a)};
    check_signing_bounds(a, spec.fee, spec.expires_at_ms, true);
    return tx_out(sdk::sign_transfer(account(a), spec, hrp()));
}
Json m_sign_burn(const Json& a) {
    const sdk::BurnSpec spec{.chain_id = net().pin.chain_id,
                             .amount = sdk::Amount{u64(a, "amount_yip")},
                             .nonce = u64(a, "nonce"),
                             .fee = u64(a, "fee"),
                             .expires_at_ms = u64(a, "expires_at_ms"),
                             .memo = memo(a)};
    check_signing_bounds(a, spec.fee, spec.expires_at_ms, false);
    return tx_out(sdk::sign_burn(account(a), spec, hrp()));
}
Json m_decode(const Json& a) { return tx_out(tx_in(a)); }
/// The status of one broadcast_tx_sync of `tx_hex`, from exactly one of: `result` {code (decimal u32 string), hash}
/// (the JSON-RPC result), `rpc_error` (the JSON-RPC error message + data text), or `transport` {request_sent}.
/// A status is never a final outcome (use observe).
Json m_broadcast_status(const Json& a) {
    const auto t = tx_in(a);
    const int given = int(a.contains("result")) + int(a.contains("rpc_error")) + int(a.contains("transport"));
    if (given != 1) throw BadArgument("give exactly one of 'result', 'rpc_error', 'transport'");
    sdk::BroadcastStatus st{};
    if (a.contains("result")) {
        const auto& r = arg(a, "result");
        if (!r.is_object()) throw BadArgument("argument 'result' must be {code, hash}");
        const auto code = u64(r, "code");
        if (code > UINT32_MAX) throw BadArgument("result code out of range");
        st = sdk::classify_check_tx(static_cast<std::uint32_t>(code), str(r, "hash"), t.comet_hash);
    } else if (a.contains("rpc_error")) {
        st = sdk::classify_rpc_error(str(a, "rpc_error"));
    } else {
        const auto& tr = arg(a, "transport");
        if (!tr.is_object()) throw BadArgument("argument 'transport' must be {request_sent}");
        st = flag(tr, "request_sent") ? sdk::BroadcastStatus::Unknown : sdk::BroadcastStatus::NotSent;
    }
    return Json{{"status", std::string(sdk::to_string(st))}, {"tx_id", t.tx_id}};
}
Json m_parse_chain(const Json& a) {
    const auto [h, v] = answer(a, "chain");
    return chain_out(sdk::parse_chain(h, v));
}
Json m_parse_params(const Json& a) {
    const auto [h, v] = answer(a, "params");
    const auto p = sdk::parse_params(h, v);
    return Json{{"height", std::to_string(p.height)}, {"min_fee", std::to_string(p.min_fee)},
                {"account_creation_fee", std::to_string(p.account_creation_fee)},
                {"max_tx_ttl_ms", std::to_string(p.max_tx_ttl_ms)}, {"max_memo_bytes", std::to_string(p.max_memo_bytes)},
                {"max_tx_bytes", std::to_string(p.max_tx_bytes)}};
}
Json m_parse_account(const Json& a) {
    const auto [h, v] = answer(a, "account");
    const auto acc = sdk::parse_account(h, v, sdk::Address::parse(str(a, "address"), hrp()));
    return Json{{"height", std::to_string(acc.height)}, {"address", acc.address}, {"exists", acc.exists},
                {"balance", std::to_string(acc.balance)}, {"nonce", std::to_string(acc.nonce)}};
}
Json m_check_identity(const Json& a) { return chain_out(checked_chain(a)); }
/// The §6.2/§6.3 decision on one node's answers. Args: tx_hex, comet_network, and the answers gathered so far:
/// tx, chain, account, executed — each {height, value}. Every /chain answer is identity-checked against the session pin
/// here. Returns the outcome and the next query needed (or null).
Json m_observe(const Json& a) {
    const auto t = tx_in(a);
    if (t.chain_id != net().pin.chain_id) {
        throw sdk::Error(sdk::ErrorCode::IdentityMismatch,
                         "the transaction is signed for chain '" + t.chain_id + "', pinned '" + net().pin.chain_id + "'");
    }
    sdk::Observations o;
    if (a.contains("tx")) {
        const auto [h, v] = answer(a, "tx");
        o.tx = sdk::parse_tx(h, v, t.tx_id);
    }
    if (a.contains("chain")) o.chain = checked_chain(a);
    if (a.contains("account")) {
        const auto [h, v] = answer(a, "account");
        o.account = sdk::parse_account(h, v, t.sender);
    }
    if (a.contains("executed")) {
        const auto [h, v] = answer(a, "executed");
        o.executed = sdk::parse_executed(h, v, t.sender, t.nonce);
    }
    const auto r = sdk::decide(t, o);
    Json next = nullptr;
    if (const auto q = sdk::next_query(t, o)) {
        switch (*q) {
            case sdk::NeedQuery::Tx: next = Json{{"path", "/tx/" + t.tx_id}}; break;
            case sdk::NeedQuery::Chain: next = Json{{"path", "/chain"}}; break;
            case sdk::NeedQuery::Account: next = Json{{"path", "/account/" + t.sender.str()}}; break;
            case sdk::NeedQuery::Executed:
                next = Json{{"path", "/executed/" + t.sender.str() + "/" + std::to_string(t.nonce)}};
                break;
        }
    }
    return Json{{"outcome", std::string(sdk::to_string(r.outcome))}, {"reason", r.reason},
                {"executed_tx_id", r.executed_tx_id}, {"executed_height", std::to_string(r.executed_height)},
                {"observed_height", std::to_string(r.observed_height)},
                {"observed_time_ms", std::to_string(r.observed_time_ms)}, {"next_query", next}};
}

using Method = Json (*)(const Json&);
const std::map<std::string, Method, std::less<>>& methods() {
    static const std::map<std::string, Method, std::less<>> m{
        {"info", m_info},
        {"configure_network", m_configure_network},
        {"create_keystore", m_create_keystore},
        {"keystore_address", m_keystore_address},
        {"unlock", m_unlock},
#ifdef YAP_WASM_TEST_API
        {"from_seed_for_tests", m_from_seed_for_tests},
        {"sign_vector_for_tests", m_sign_vector_for_tests},
#endif
        {"address_of", m_address_of},
        {"destroy", m_destroy},
        {"destroy_all", m_destroy_all},
        {"address_parse", m_address_parse},
        {"address_from_account_id", m_address_from_account_id},
        {"amount_parse", m_amount_parse},
        {"amount_format", m_amount_format},
        {"transfer_fee", m_transfer_fee},
        {"expiry_from_chain_time", m_expiry_from_chain_time},
        {"sign_transfer", m_sign_transfer},
        {"sign_burn", m_sign_burn},
        {"decode", m_decode},
        {"broadcast_status", m_broadcast_status},
        {"parse_chain", m_parse_chain},
        {"parse_params", m_parse_params},
        {"parse_account", m_parse_account},
        {"check_identity", m_check_identity},
        {"observe", m_observe},
    };
    return m;
}

/// Never throws: invalid UTF-8 in a message is replaced.
std::string fail(std::string_view code, const std::string& message) noexcept {
    try {
        return Json{{"ok", false}, {"code", code}, {"error", message}}.dump(-1, ' ', false, Json::error_handler_t::replace);
    } catch (...) {
        return R"({"ok":false,"code":"internal","error":"unreportable error"})";
    }
}

/// Zeroes the argument text and any "password" string of the parsed arguments on every exit path.
struct ArgsWiper {
    std::string& text;
    Json& args;
    ~ArgsWiper() {
        sodium_memzero(text.data(), text.size());
        if (args.is_object() && args.contains("password") && args["password"].is_string()) {
            auto& pw = args["password"].get_ref<std::string&>();
            sodium_memzero(pw.data(), pw.size());
        }
    }
};

std::string call(const std::string& method, std::string args_json) {
    Json args;
    ArgsWiper wipe{args_json, args};
    try {
        const auto it = methods().find(method);
        if (it == methods().end()) return fail("bad_argument", "unknown method");
        args = Json::parse(args_json, nullptr, false);
        if (args.is_discarded() || !args.is_object()) return fail("bad_argument", "arguments must be a JSON object");
        auto out = it->second(args);
        out["ok"] = true;
        return out.dump(-1, ' ', false, Json::error_handler_t::replace);
    } catch (const sdk::Error& e) {
        return fail(sdk::code_name(e.code()), e.what());
    } catch (const CodedError& e) {
        return fail(e.code, e.what());
    } catch (const BadArgument& e) {
        return fail("bad_argument", e.what());
    } catch (const std::exception& e) {
        return fail("internal", e.what());
    }
}
}  // namespace

EMSCRIPTEN_BINDINGS(yap_sdk) { emscripten::function("call", &call); }
