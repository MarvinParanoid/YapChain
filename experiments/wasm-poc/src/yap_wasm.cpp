// SPDX-License-Identifier: Apache-2.0
// EXPERIMENT (M2.11c wasm PoC, disposable). Thin embind layer over yap::sdk. No cryptography and no encoding here:
// every call delegates to yap::sdk -> yap::wallet / yap::tx / yap::crypto / yap::codec and libsodium (all compiled to
// WebAssembly). Convention at the JS boundary: every call returns a JSON *string* ({"ok":true,...} or
// {"ok":false,"code":...,"error":...}); every u64 crosses as a decimal string, never as a JS Number.
#include <emscripten/bind.h>
#include <sodium.h>

#include <cstdint>
#include <map>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include "yap/common/hex.hpp"
#include "yap/sdk/core.hpp"
#include "yap/sdk/observe.hpp"
#include "yap/tx/transaction.hpp"

namespace {
using nlohmann::json;
namespace sdk = yap::sdk;

std::map<std::uint32_t, std::unique_ptr<sdk::Account>> g_accounts;
std::uint32_t g_next_handle = 1;

std::string ok(json j = json::object()) {
    j["ok"] = true;
    return j.dump();
}
std::string fail(const std::string& code, const std::string& msg) {
    return json{{"ok", false}, {"code", code}, {"error", msg}}.dump();
}
template <class F>
std::string guarded(F&& f) {
    try {
        return f();
    } catch (const sdk::Error& e) {
        return fail(std::string(sdk::to_string(e.code())), e.what());
    } catch (const std::exception& e) {
        return fail("exception", e.what());
    }
}
std::uint64_t u64(const std::string& s, const char* what) {
    if (s.empty() || s.size() > 20 || s.find_first_not_of("0123456789") != std::string::npos ||
        (s.size() > 1 && s[0] == '0'))
        throw std::invalid_argument(std::string(what) + ": not a canonical decimal u64");
    std::uint64_t v = 0;
    for (char c : s) {
        const auto d = static_cast<std::uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10) throw std::invalid_argument(std::string(what) + ": u64 overflow");
        v = v * 10 + d;
    }
    return v;
}
yap::wallet::KdfParams preset(const std::string& name) {
    if (name == "INTERACTIVE")
        return {crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE};
    if (name == "MODERATE") return {crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE};
    if (name == "SENSITIVE") return {crypto_pwhash_OPSLIMIT_SENSITIVE, crypto_pwhash_MEMLIMIT_SENSITIVE};
    throw std::invalid_argument("unknown KDF preset (INTERACTIVE|MODERATE|SENSITIVE)");
}
const sdk::Account& get(std::uint32_t h) {
    auto it = g_accounts.find(h);
    if (it == g_accounts.end()) throw std::invalid_argument("invalid or destroyed account handle");
    return *it->second;
}
std::uint32_t put(sdk::Account a) {
    const auto h = g_next_handle++;
    g_accounts.emplace(h, std::make_unique<sdk::Account>(std::move(a)));
    return h;
}
yap::Bytes memo_from_hex(const std::string& memo_hex) {
    auto m = yap::from_hex(memo_hex);
    if (!m) throw std::invalid_argument("memo_hex is not hex");
    return *m;
}
json tx_json(const sdk::SignedTransaction& t) {
    return json{{"hex", t.hex()}, {"tx_id", t.tx_id}, {"comet_hash", t.comet_hash}, {"chain_id", t.chain_id},
                {"sender", t.sender.str()}, {"nonce", std::to_string(t.nonce)}, {"fee", std::to_string(t.fee)},
                {"expires_at_ms", std::to_string(t.expires_at_ms)}};
}

// ---- API ----
std::string api_info() {
    return json{{"ok", true}, {"sdk_api_version", sdk::kSdkApiVersion}, {"sodium_version", sodium_version_string()},
                {"randombytes_implementation", randombytes_implementation_name()},
                {"pwhash_moderate", {{"ops", crypto_pwhash_OPSLIMIT_MODERATE}, {"mem", crypto_pwhash_MEMLIMIT_MODERATE}}},
                {"pwhash_interactive", {{"ops", crypto_pwhash_OPSLIMIT_INTERACTIVE}, {"mem", crypto_pwhash_MEMLIMIT_INTERACTIVE}}},
                {"pwhash_sensitive", {{"ops", crypto_pwhash_OPSLIMIT_SENSITIVE}, {"mem", crypto_pwhash_MEMLIMIT_SENSITIVE}}}}
        .dump();
}
std::string api_create_keystore(const std::string& password, const std::string& preset_name, const std::string& hrp) {
    return guarded([&] {
        auto k = sdk::create_keystore(password, preset(preset_name), hrp);
        return ok({{"keystore", k.json}, {"address", k.address.str()}});
    });
}
std::string api_keystore_address(const std::string& ks, const std::string& hrp) {
    return guarded([&] { return ok({{"address", sdk::keystore_address(ks, hrp).str()}}); });
}
std::string api_unlock(const std::string& ks, const std::string& password, const std::string& hrp) {
    return guarded([&] {
        auto a = sdk::Account::unlock(ks, password);
        const auto addr = a.address(hrp).str();
        return ok({{"handle", put(std::move(a))}, {"address", addr}});
    });
}
std::string api_from_seed(const std::string& seed_hex, const std::string& hrp) {
    return guarded([&] {
        auto s = yap::from_hex_fixed<yap::crypto::kSeedSize>(seed_hex);
        if (!s) throw std::invalid_argument("seed must be 32 bytes of hex");
        auto a = sdk::Account::from_seed(*s);
        const auto addr = a.address(hrp).str();
        return ok({{"handle", put(std::move(a))}, {"address", addr}});
    });
}
std::string api_address_of(std::uint32_t h, const std::string& hrp) {
    return guarded([&] { return ok({{"address", get(h).address(hrp).str()}}); });
}
std::string api_destroy(std::uint32_t h) {
    return guarded([&] { return ok({{"destroyed", g_accounts.erase(h) == 1}}); });
}
std::string api_address_parse(const std::string& text, const std::string& hrp) {
    return guarded([&] {
        auto a = sdk::Address::parse(text, hrp);
        return ok({{"address", a.str()}, {"account_id", yap::to_hex(a.account_id())}});
    });
}
std::string api_address_from_account_id(const std::string& hex, const std::string& hrp) {
    return guarded([&] {
        auto id = yap::from_hex_fixed<32>(hex);
        if (!id) throw std::invalid_argument("account id must be 32 bytes of hex");
        return ok({{"address", sdk::Address::from_account_id(*id, hrp).str()}});
    });
}
std::string api_amount_parse(const std::string& text) {
    return guarded([&] {
        auto a = sdk::Amount::parse(text);
        return ok({{"yip", std::to_string(a.yip)}, {"formatted", a.format()}});
    });
}
std::string api_transfer_fee(const std::string& min_fee, const std::string& creation_fee, bool recipient_exists,
                             const std::string& max_fee, const std::string& max_creation_fee) {
    return guarded([&] {
        sdk::FeeSchedule s{u64(min_fee, "min_fee"), u64(creation_fee, "account_creation_fee")};
        sdk::FeeLimits l{u64(max_fee, "max_fee"), u64(max_creation_fee, "max_creation_fee")};
        return ok({{"fee", std::to_string(sdk::transfer_fee(s, recipient_exists, l))}});
    });
}
std::string api_expiry(const std::string& last_block_time_ms, const std::string& window_s, const std::string& heartbeat_s,
                       const std::string& max_tx_ttl_ms) {
    return guarded([&] {
        return ok({{"expires_at_ms",
                    std::to_string(sdk::expiry_from_chain_time(u64(last_block_time_ms, "last_block_time_ms"),
                                                              u64(window_s, "window_s"), u64(heartbeat_s, "heartbeat_s"),
                                                              u64(max_tx_ttl_ms, "max_tx_ttl_ms")))}});
    });
}
std::string api_sign_transfer(std::uint32_t h, const std::string& chain_id, const std::string& to,
                              const std::string& amount, const std::string& nonce, const std::string& fee,
                              const std::string& expires_ms, const std::string& memo_hex, const std::string& hrp) {
    return guarded([&] {
        const auto& acct = get(h);
        sdk::TransferSpec s{chain_id, sdk::Address::parse(to, hrp), sdk::Amount::parse(amount), u64(nonce, "nonce"),
                            u64(fee, "fee"), u64(expires_ms, "expires_at_ms"), {}};
        const auto m = memo_from_hex(memo_hex);
        s.memo.assign(m.begin(), m.end());
        auto t = sdk::sign_transfer(acct, s, hrp);
        return ok(tx_json(t));
    });
}
std::string api_sign_burn(std::uint32_t h, const std::string& chain_id, const std::string& amount,
                          const std::string& nonce, const std::string& fee, const std::string& expires_ms,
                          const std::string& memo_hex, const std::string& hrp) {
    return guarded([&] {
        const auto& acct = get(h);
        sdk::BurnSpec s{chain_id, sdk::Amount::parse(amount), u64(nonce, "nonce"), u64(fee, "fee"),
                        u64(expires_ms, "expires_at_ms"), {}};
        const auto m = memo_from_hex(memo_hex);
        s.memo.assign(m.begin(), m.end());
        return ok(tx_json(sdk::sign_burn(acct, s, hrp)));
    });
}
std::string api_decode(const std::string& hex, const std::string& hrp) {
    return guarded([&] {
        auto raw = yap::from_hex(hex);
        if (!raw) throw std::invalid_argument("not hex");
        auto t = sdk::SignedTransaction::from_bytes(*raw, hrp);
        json j = tx_json(t);
        auto st = yap::tx::decode_signed_tx(*raw);
        if (!st) throw sdk::Error(sdk::ErrorCode::InvalidTransaction, "decode failed");
        const auto& b = st.value().body;
        j["memo_hex"] = yap::to_hex(b.memo);
        j["signature"] = yap::to_hex(st.value().signature);
        if (const auto* tr = std::get_if<yap::tx::Transfer>(&b.payload)) {
            j["type"] = "transfer";
            j["to"] = sdk::Address::from_account_id(tr->to, hrp).str();
            j["amount"] = std::to_string(tr->amount);
        } else if (const auto* bu = std::get_if<yap::tx::Burn>(&b.payload)) {
            j["type"] = "burn";
            j["amount"] = std::to_string(bu->amount);
        } else {
            j["type"] = "other";
        }
        return ok(std::move(j));
    });
}

// ---- observation model (observe.hpp): raw abci_query answers in, typed views / decisions out ----
std::uint64_t h64(const json& j) { return u64(j.at("height").get<std::string>(), "height"); }
json chain_json(const sdk::ChainView& c) {
    return json{{"height", std::to_string(c.height)}, {"chain_id", c.chain_id}, {"genesis_hash", c.genesis_hash},
                {"last_block_time_ms", std::to_string(c.last_block_time_ms)}, {"query_api", c.query_api}};
}
std::string api_parse_chain(const std::string& height, const std::string& body) {
    return guarded([&] { return ok(chain_json(sdk::parse_chain(u64(height, "height"), body))); });
}
std::string api_parse_params(const std::string& height, const std::string& body) {
    return guarded([&] {
        auto p = sdk::parse_params(u64(height, "height"), body);
        return ok({{"height", std::to_string(p.height)}, {"min_fee", std::to_string(p.min_fee)},
                   {"account_creation_fee", std::to_string(p.account_creation_fee)},
                   {"max_tx_ttl_ms", std::to_string(p.max_tx_ttl_ms)}, {"max_memo_bytes", std::to_string(p.max_memo_bytes)},
                   {"max_tx_bytes", std::to_string(p.max_tx_bytes)}});
    });
}
std::string api_parse_account(const std::string& height, const std::string& body, const std::string& asked,
                              const std::string& hrp) {
    return guarded([&] {
        auto a = sdk::parse_account(u64(height, "height"), body, sdk::Address::parse(asked, hrp));
        return ok({{"height", std::to_string(a.height)}, {"address", a.address}, {"exists", a.exists},
                   {"balance", std::to_string(a.balance)}, {"nonce", std::to_string(a.nonce)}});
    });
}
std::string api_check_identity(const std::string& pin_chain, const std::string& pin_genesis, const std::string& comet_network,
                               const std::string& height, const std::string& chain_body) {
    return guarded([&] {
        auto c = sdk::parse_chain(u64(height, "height"), chain_body);
        sdk::check_identity({pin_chain, pin_genesis}, comet_network, c);
        return ok({{"identity", "matches"}});
    });
}
// obs = {"tx":{"height":"..","json":".."}, "chain":{..}, "account":{..}, "executed":{..}} (each optional; raw answers).
std::string api_observe(const std::string& tx_hex, const std::string& obs_json, const std::string& hrp) {
    return guarded([&] {
        auto raw = yap::from_hex(tx_hex);
        if (!raw) throw std::invalid_argument("not hex");
        const auto st = sdk::SignedTransaction::from_bytes(*raw, hrp);
        const json o = json::parse(obs_json);
        sdk::Observations obs;
        if (o.contains("tx")) obs.tx = sdk::parse_tx(h64(o["tx"]), o["tx"].at("json").get<std::string>(), st.tx_id);
        if (o.contains("chain")) obs.chain = sdk::parse_chain(h64(o["chain"]), o["chain"].at("json").get<std::string>());
        if (o.contains("account"))
            obs.account = sdk::parse_account(h64(o["account"]), o["account"].at("json").get<std::string>(), st.sender);
        if (o.contains("executed"))
            obs.executed = sdk::parse_executed(h64(o["executed"]), o["executed"].at("json").get<std::string>(), st.sender, st.nonce);
        const auto r = sdk::decide(st, obs);
        json j{{"outcome", std::string(sdk::to_string(r.outcome))}, {"reason", r.reason}, {"executed_tx_id", r.executed_tx_id},
               {"executed_height", std::to_string(r.executed_height)}, {"observed_height", std::to_string(r.observed_height)},
               {"observed_time_ms", std::to_string(r.observed_time_ms)}};
        if (const auto n = sdk::next_query(st, obs)) {
            switch (*n) {
                case sdk::NeedQuery::Tx: j["next_query"] = "tx"; break;
                case sdk::NeedQuery::Chain: j["next_query"] = "chain"; break;
                case sdk::NeedQuery::Account: j["next_query"] = "account"; break;
                case sdk::NeedQuery::Executed: j["next_query"] = "executed"; break;
            }
        } else {
            j["next_query"] = nullptr;
        }
        return ok(std::move(j));
    });
}
}  // namespace

EMSCRIPTEN_BINDINGS(yap_wasm) {
    emscripten::function("info", &api_info);
    emscripten::function("create_keystore", &api_create_keystore);
    emscripten::function("keystore_address", &api_keystore_address);
    emscripten::function("unlock", &api_unlock);
    emscripten::function("from_seed", &api_from_seed);
    emscripten::function("address_of", &api_address_of);
    emscripten::function("destroy", &api_destroy);
    emscripten::function("address_parse", &api_address_parse);
    emscripten::function("address_from_account_id", &api_address_from_account_id);
    emscripten::function("amount_parse", &api_amount_parse);
    emscripten::function("transfer_fee", &api_transfer_fee);
    emscripten::function("expiry_from_chain_time", &api_expiry);
    emscripten::function("sign_transfer", &api_sign_transfer);
    emscripten::function("sign_burn", &api_sign_burn);
    emscripten::function("decode", &api_decode);
    emscripten::function("parse_chain", &api_parse_chain);
    emscripten::function("parse_params", &api_parse_params);
    emscripten::function("parse_account", &api_parse_account);
    emscripten::function("check_identity", &api_check_identity);
    emscripten::function("observe", &api_observe);
}
