// SPDX-License-Identifier: Apache-2.0
//
// yap network (alias: yap net) — the CLI's network mode (M2.6): talks to a CometBFT node over its RPC.
// Local dev mode (yap dev / query / tx) is untouched and never contacts a node.
//
// Trust: answers of the RPC node are not verified (no light client, no state proofs). Signatures
// protect the authorization of transactions; a node can still hide data or lie about state and
// finality. The chain id signed for is the user's expected one, never the node's.
#include <CLI11.hpp>

#include <unistd.h>

#include <cctype>
#include <chrono>
#include <memory>
#include <nlohmann/json.hpp>
#include <thread>
#include <utility>

#include "commands.hpp"
#include "network_config.hpp"
#include "yap/common/checked.hpp"
#include "yap/common/hex.hpp"
#include "yap/chain/history.hpp"
#include "yap/chain/store_layout.hpp"
#include "yap/crypto/address.hpp"
#include "yap/crypto/hash.hpp"
#include "yap/rpc/comet.hpp"
#include "yap/sdk/observe.hpp"
#include "yap/storage/lmdb_store.hpp"
#include "yap/crypto/domains.hpp"
#include "yap/crypto/ed25519.hpp"
#include "yap/tx/codes.hpp"
#include "yap/tx/transaction.hpp"
#include "yap/wallet/amount.hpp"

namespace yap::cli {
namespace {

using Json = nlohmann::ordered_json;

/// Human ("key: value" lines, like the rest of the CLI) or one stable JSON object. In JSON, every
/// u64 is a decimal string (heights, amounts in yip, nonces): no floating point anywhere.
class Report {
public:
    explicit Report(bool json) : json_(json) {}
    void str(const std::string& k, const std::string& v) {
        j_[k] = utf8_safe(v);
        if (!json_) out(k, v);
    }
    void u64(const std::string& k, std::uint64_t v) {
        j_[k] = std::to_string(v);
        if (!json_) out(k, v);
    }
    void flag(const std::string& k, bool v) {
        j_[k] = v;
        if (!json_) out(k, v ? "yes" : "no");
    }
    void raw(const std::string& k, Json v, const std::string& human) {
        j_[k] = std::move(v);
        if (!json_) out(k, human);
    }
    void finish() {
        if (finished_) return;
        finished_ = true;
        if (json_) std::cout << j_.dump(2) << "\n";
    }
    [[nodiscard]] bool json() const { return json_; }
    [[nodiscard]] bool finished() const { return finished_; }

private:
    bool json_;
    bool finished_ = false;
    Json j_ = Json::object();
};

struct NetState {
    NetworkFlags flags;
};

/// Runs a network command: maps transport/RPC failures to exit codes and, with --json, also reports
/// the error as JSON on stdout (the message always goes to stderr).
/// `sending`: a command that broadcasts. Its broadcast step converts its own failures; any RPC
/// failure that reaches this point happened before the broadcast, so nothing was sent.
template <class F>
void guarded(const NetState& st, F&& f, bool sending = false) {
    const std::string note = sending ? " (the transaction was not sent)" : "";
    try {
        try {
            f();
        } catch (const rpc::TransportError& e) {
            throw CliError(kExitNetwork, std::string(e.what()) + note);
        } catch (const rpc::MalformedResponse& e) {
            throw CliError(kExitNetwork, std::string(e.what()) + note);
        } catch (const rpc::RpcError& e) {
            throw CliError(kExitNetwork, std::string(e.what()) + note);
        }
    } catch (const ReportedError&) {
        throw;
    } catch (const CliError& e) {
        if (st.flags.json) {
            Json j;
            j["error"] = utf8_safe(e.what());
            j["exit_code"] = e.code();
            std::cout << j.dump(2) << "\n";
        }
        throw;
    }
}

struct Session {
    NetworkConfig cfg;
    std::unique_ptr<rpc::Client> client;
};

/// Plain http to a host that is not this machine: anyone on the path can read and forge every answer (audit
/// M2.8.1 L12). Allowed (a private network may be trusted), but never silently.
void warn_plain_http(const std::string& url) {
    if (!url.starts_with("http://")) return;
    std::string host = url.substr(7, url.find_first_of("/?#", 7) - 7);
    if (host.starts_with('[')) {
        host = host.substr(1, host.find(']') - 1);
    } else if (const auto colon = host.rfind(':'); colon != std::string::npos) {
        host = host.substr(0, colon);
    }
    const bool loopback = host == "localhost" || host == "::1" || host.starts_with("127.");
    if (!loopback) {
        std::cerr << "warning: " << terminal_safe(url) << " is plain http to another host: answers can be read and "
                  << "forged in transit (use https, or a node on this machine)\n";
    }
}

Session open_session(const Context& ctx, const NetState& st) {
    Session s;
    s.cfg = resolve_network_config(ctx, st.flags);
    warn_plain_http(s.cfg.rpc.value);
    s.client = std::make_unique<rpc::Client>(s.cfg.rpc.value, s.cfg.http());
    return s;
}

/// Latest-committed-height answer of the application's Query path (ADR-0028: latest only), as the raw JSON text
/// plus the response height. A non-zero query code is a CLI error (2 for "invalid input", else 6).
std::pair<std::uint64_t, std::string> app_query_raw(rpc::Client& c, const std::string& path) {
    const auto q = c.abci_query(path);
    if (q.code != 0) {
        throw CliError(q.code == 2 ? static_cast<int>(kExitRejected) : static_cast<int>(kExitNetwork),
                       "query " + path + " failed: code " + std::to_string(q.code) + " " + q.log);
    }
    return {q.height, std::string(q.value.begin(), q.value.end())};
}

std::pair<std::uint64_t, Json> app_query(rpc::Client& c, const std::string& path) {
    auto [height, value] = app_query_raw(c, path);
    bool too_deep = false;
    const Json::parser_callback_t limit = [&too_deep](int depth, Json::parse_event_t, Json&) {
        if (depth > rpc::kMaxJsonDepth) too_deep = true;
        return depth <= rpc::kMaxJsonDepth;
    };
    Json j = Json::parse(value.begin(), value.end(), limit, false);
    if (too_deep || j.is_discarded() || !j.is_object())
        throw CliError(kExitNetwork, "query " + path + ": the answer is not a bounded JSON object");
    return {height, std::move(j)};
}

std::string jstr(const Json& j, const char* k) {
    if (!j.contains(k) || !j[k].is_string()) throw CliError(kExitNetwork, std::string("query answer lacks '") + k + "'");
    return j[k].get<std::string>();
}

std::uint64_t ju64(const Json& j, const char* k) {
    const auto v = wallet::parse_decimal_u64(jstr(j, k));
    if (!v) throw CliError(kExitNetwork, std::string("query answer: '") + k + "' is not a decimal");
    return *v;
}

/// Chain identity (ADR-0029 item 7): the node's CometBFT network and the application's chain id must
/// both equal the expected chain id. `require` = an expected chain id must be configured (signing,
/// sending); otherwise read-only commands proceed with a warning.
rpc::Status check_identity(Session& s, bool require) {
    const auto status = s.client->status();
    if (!s.cfg.has_chain_id()) {
        if (require) {
            throw CliError(kExitUsage, "no expected chain id: pass --chain-id or run `yap network config set --chain-id <id>` "
                                       "(the chain id is never taken from the RPC node)");
        }
        std::cerr << "warning: chain identity not checked (no expected chain id configured); the node says '"
                  << status.chain_id << "'\n";
        return status;
    }
    if (status.chain_id != s.cfg.chain_id.value) {
        throw CliError(kExitChainMismatch, "the node at " + s.cfg.rpc.value + " is on chain '" + status.chain_id +
                                               "', expected '" + s.cfg.chain_id.value + "'");
    }
    const auto [h, chain] = app_query(*s.client, "/chain");
    if (jstr(chain, "chain_id") != s.cfg.chain_id.value) {
        throw CliError(kExitChainMismatch, "the application at " + s.cfg.rpc.value + " reports chain '" +
                                               jstr(chain, "chain_id") + "', expected '" + s.cfg.chain_id.value + "'");
    }
    if (!s.cfg.genesis_hash.value.empty() && jstr(chain, "genesis_hash") != s.cfg.genesis_hash.value) {
        throw CliError(kExitChainMismatch, "the application at " + s.cfg.rpc.value + " has genesis hash " +
                                               jstr(chain, "genesis_hash") + ", expected " + s.cfg.genesis_hash.value +
                                               " (a different network with the same chain id)");
    }
    return status;
}

void amount(Report& r, const std::string& k, std::uint64_t yip) {
    r.u64(k + "_yip", yip);
    r.str(k, wallet::format_amount(yip));
}

void add_network_flags(CLI::App* app, NetState& st) {
    app->add_option("--rpc", st.flags.rpc, "CometBFT RPC endpoint, http(s)://host:port (default: config, $YAP_RPC, " +
                                               std::string(kDefaultRpc) + ")");
    app->add_option("--chain-id", st.flags.chain_id, "Expected chain id (default: config, $YAP_CHAIN_ID)");
    app->add_option("--genesis-hash", st.flags.genesis_hash,
                    "Expected genesis hash, 64 hex (default: config, $YAP_GENESIS_HASH; unset = not pinned)");
    app->add_option("--connect-timeout-ms", st.flags.connect_timeout_ms, "TCP/TLS connect timeout");
    app->add_option("--read-timeout-ms", st.flags.read_timeout_ms, "Abort when no data arrives for this long");
    app->add_option("--timeout-ms", st.flags.timeout_ms, "Timeout of one RPC request");
    app->add_option("--max-response-bytes", st.flags.max_response_bytes, "Largest accepted RPC response");
    app->add_option("--ca-file", st.flags.ca_file,
                    "Trusted CA certificate(s) (PEM) for https endpoints; replaces the system CA store for these calls");
    app->add_option("--rpc-token-file", st.flags.rpc_token_file,
                    "File (mode 600) with the bearer token of an authenticating RPC gateway (default: config, "
                    "$YAP_RPC_TOKEN_FILE); sent only over https or to this machine, never shown");
    app->add_option("--max-fee", st.flags.max_fee,
                    "Local fee limit: never sign a fee above it, --yes included (integer yip or e.g. 0.5YAP; default: "
                    "config, then " + wallet::format_amount(kDefaultMaxFee) + ")");
    app->add_flag("--json", st.flags.json, "Print one JSON object (u64 values as decimal strings)");
}

void cmd_config_show(const Context& ctx, const NetState& st) {
    const auto c = resolve_network_config(ctx, st.flags);
    Report r(st.flags.json);
    r.str("config_file", network_config_path(ctx).string());
    r.str("rpc", c.rpc.value);
    r.str("rpc_source", c.rpc.source);
    r.str("chain_id", c.chain_id.value.empty() ? "(unset)" : c.chain_id.value);
    r.str("chain_id_source", c.chain_id.source);
    r.str("genesis_hash", c.genesis_hash.value.empty() ? "(not pinned)" : c.genesis_hash.value);
    r.str("genesis_hash_source", c.genesis_hash.source);
    r.str("address_prefix", c.hrp());
    r.u64("connect_timeout_ms", static_cast<std::uint64_t>(c.connect_timeout_ms.value));
    r.u64("read_timeout_ms", static_cast<std::uint64_t>(c.read_timeout_ms.value));
    r.u64("timeout_ms", static_cast<std::uint64_t>(c.timeout_ms.value));
    r.u64("max_response_bytes", c.max_response_bytes.value);
    r.str("ca_file", c.ca_file.value.empty() ? "(system CA store)" : c.ca_file.value);
    r.str("rpc_token_file", c.rpc_token_file.value.empty() ? "(none)" : c.rpc_token_file.value);
    r.str("rpc_token", c.rpc_token.empty() ? "(none)" : "(set; not shown)");
    amount(r, "max_fee", c.max_fee.value);
    r.str("max_fee_source", c.max_fee.source);
    r.finish();
}

void cmd_status(const Context& ctx, const NetState& st) {
    auto s = open_session(ctx, st);
    const auto status = check_identity(s, false);
    Report r(st.flags.json);
    r.str("rpc", s.cfg.rpc.value);
    r.str("chain_id", status.chain_id);
    r.str("expected_chain_id", s.cfg.has_chain_id() ? s.cfg.chain_id.value : "(unset)");
    r.flag("chain_id_verified", s.cfg.has_chain_id());
    r.str("node_id", status.node_id);
    r.str("moniker", status.moniker);
    r.str("version", status.version);
    r.u64("latest_height", status.latest_height);
    r.str("latest_block_hash", status.latest_block_hash);
    r.str("latest_app_hash", status.latest_app_hash);  // state root after latest_height - 1
    r.str("latest_block_time", status.latest_block_time);
    r.u64("earliest_height", status.earliest_height);
    r.flag("catching_up", status.catching_up);
    r.u64("voting_power", status.voting_power);
    r.str("trust", "unverified RPC answer (no light client)");
    r.finish();
}

void cmd_info(const Context& ctx, const NetState& st) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    const auto ni = s.client->net_info();
    Report r(st.flags.json);
    r.flag("listening", ni.listening);
    r.u64("peers", ni.n_peers);
    Json peers = Json::array();
    for (const auto& p : ni.peers) {
        peers.push_back({{"node_id", p.node_id}, {"moniker", p.moniker}, {"remote_ip", p.remote_ip}, {"outbound", p.outbound}});
        if (!r.json()) out("peer", p.node_id + " " + p.moniker + " " + p.remote_ip + (p.outbound ? " out" : " in"));
    }
    if (r.json()) r.raw("peer_list", peers, "");
    r.finish();
}


// ------------------------------------------------------------------ remote queries (M2.6c)

crypto::AccountId parse_address(const NetworkConfig& cfg, const std::string& text) {
    auto id = crypto::decode_address(text, cfg.hrp());
    if (!id) throw CliError(kExitRejected, "invalid address '" + text + "': " + std::string(crypto::to_string(id.error())));
    return *id;
}

Hash32 parse_hash(const std::string& text) {
    std::string lower = text;
    if (lower.rfind("0x", 0) == 0 || lower.rfind("0X", 0) == 0) lower = lower.substr(2);
    for (auto& c : lower) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    auto h = from_hex_fixed<32>(lower);
    if (!h) throw CliError(kExitRejected, "invalid transaction hash '" + text + "' (64 hex characters)");
    return *h;
}

std::string upper_hex(ByteView b) {
    std::string s = to_hex(b);
    for (auto& c : s) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

void latest_only(Report& r, std::uint64_t h) {
    r.u64("height", h);
    r.str("state", "latest committed state at this height (no historical queries; unverified RPC answer)");
}

void cmd_query_chain(const Context& ctx, const NetState& st) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    const auto [h, j] = app_query(*s.client, "/chain");
    Report r(st.flags.json);
    r.str("chain_id", jstr(j, "chain_id"));
    latest_only(r, h);
    r.str("state_root", jstr(j, "state_root"));
    r.str("genesis_hash", jstr(j, "genesis_hash"));
    r.u64("last_block_time_ms", ju64(j, "last_block_time_ms"));
    r.u64("last_change_height", ju64(j, "last_change_height"));
    amount(r, "total_supply", ju64(j, "total_supply"));
    amount(r, "total_minted", ju64(j, "total_minted"));
    amount(r, "total_burned", ju64(j, "total_burned"));
    r.u64("closed_periods", ju64(j, "closed_periods"));
    r.u64("skipped_periods", ju64(j, "skipped_periods"));
    r.finish();
}

void cmd_query_params(const Context& ctx, const NetState& st) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    const auto [h, j] = app_query(*s.client, "/params");
    Report r(st.flags.json);
    latest_only(r, h);
    amount(r, "min_fee", ju64(j, "min_fee"));
    amount(r, "account_creation_fee", ju64(j, "account_creation_fee"));
    amount(r, "issuance_per_period", ju64(j, "issuance_per_period"));
    r.u64("settlement_period_ms", ju64(j, "settlement_period_ms"));
    r.u64("max_catchup_periods", ju64(j, "max_catchup_periods"));
    amount(r, "max_issuance", ju64(j, "max_issuance"));
    r.u64("max_tx_ttl_ms", ju64(j, "max_tx_ttl_ms"));
    r.u64("epoch_length_ms", ju64(j, "epoch_length_ms"));
    for (const char* k : {"fee_burn_bps", "reward_validators_bps", "reward_pool_bps", "reward_treasury_bps",
                          "max_tx_bytes", "max_memo_bytes"}) {
        if (!j.contains(k) || !j[k].is_number_unsigned()) throw CliError(kExitNetwork, std::string("query answer lacks '") + k + "'");
        r.u64(k, j[k].get<std::uint64_t>());
    }
    r.finish();
}

struct RemoteAccount {
    std::uint64_t height = 0;
    bool exists = false;
    std::uint64_t balance = 0;
    std::uint64_t nonce = 0;
    std::string account_id;
};

RemoteAccount remote_account(Session& s, const std::string& address) {
    (void)parse_address(s.cfg, address);
    const auto [h, j] = app_query(*s.client, "/account/" + address);
    if (jstr(j, "address") != address) throw CliError(kExitNetwork, "the node answered for another address");
    if (!j.contains("exists") || !j["exists"].is_boolean()) throw CliError(kExitNetwork, "query answer lacks 'exists'");
    return {h, j["exists"].get<bool>(), ju64(j, "balance"), ju64(j, "nonce"), jstr(j, "account_id")};
}

void cmd_query_account(const Context& ctx, const NetState& st, const std::string& address, bool full) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    const auto a = remote_account(s, address);
    Report r(st.flags.json);
    r.str("address", address);
    if (full) r.str("account_id", a.account_id);
    r.flag("exists", a.exists);  // an absent account is a valid answer: balance 0, nonce 0
    amount(r, "balance", a.balance);
    if (full) r.u64("nonce", a.nonce);
    latest_only(r, a.height);
    r.finish();
}

void cmd_query_block(const Context& ctx, const NetState& st, std::optional<std::uint64_t> height) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    const auto b = s.client->block(height);
    if (!b) throw CliError(kExitNotFound, "the node has no block at height " + std::to_string(height.value_or(0)));
    if (s.cfg.has_chain_id() && b->chain_id != s.cfg.chain_id.value) {
        throw CliError(kExitChainMismatch, "block of chain '" + b->chain_id + "', expected '" + s.cfg.chain_id.value + "'");
    }
    Report r(st.flags.json);
    r.u64("height", b->height);
    r.str("block_hash", b->block_hash);
    r.str("chain_id", b->chain_id);
    r.str("time", b->time);
    r.str("app_hash", b->app_hash);
    r.str("app_hash_meaning", "state root after height " + std::to_string(b->height - 1));
    r.str("proposer_address", b->proposer_address);
    r.u64("last_commit_signatures", b->last_commit_signatures);
    r.u64("txs", b->txs.size());
    Json hashes = Json::array();
    for (const auto& t : b->txs) {
        const auto h = upper_hex(crypto::sha256(t));
        hashes.push_back(h);
        if (!r.json()) out("tx_hash", h);
    }
    if (r.json()) r.raw("tx_hashes", hashes, "");
    r.finish();
}

/// The transaction fields worth showing, if the bytes decode as a YapChain transaction.
void describe_tx(Report& r, const NetworkConfig& cfg, ByteView bytes) {
    const auto stx = tx::decode_signed_tx(bytes);
    if (!stx) {
        r.str("decoded", "no");
        return;
    }
    const auto& b = stx->body;
    const auto tag = tx::payload_tag(b.payload);
    r.str("type", tag == tx::PayloadTag::Transfer ? "transfer" : tag == tx::PayloadTag::Burn ? "burn" : "claim_achievement");
    r.str("tx_chain_id", b.chain_id);
    r.str("sender", crypto::encode_address(cfg.hrp(), b.sender()));
    r.u64("nonce", b.nonce);
    amount(r, "fee", b.fee);
    r.u64("expires_at_ms", b.expires_at_ms);
    if (const auto* t = std::get_if<tx::Transfer>(&b.payload)) {
        r.str("to", crypto::encode_address(cfg.hrp(), t->to));
        amount(r, "amount", t->amount);
    } else if (const auto* bn = std::get_if<tx::Burn>(&b.payload)) {
        amount(r, "amount", bn->amount);
    }
    r.str("tx_id", to_hex(tx::tx_id(bytes)));
}

/// Finalized result of a transaction (exit 0 when executed OK, 9 when executed with an error code).
void report_finalized(Report& r, const NetworkConfig& cfg, const rpc::TxResult& t) {
    r.str("status", t.code == 0 ? "finalized" : "finalized_failed");
    r.str("hash", t.hash);
    r.u64("height", t.height);
    r.u64("index", t.index);
    r.u64("code", t.code);
    r.str("result", t.code == 0 ? "OK" : std::string(tx::to_string(static_cast<tx::TxCode>(t.code))));
    if (!t.log.empty()) r.str("log", t.log);
    describe_tx(r, cfg, t.tx);
    r.str("trust", "unverified RPC answer (no light client)");
}

void cmd_query_tx(const Context& ctx, const NetState& st, const std::string& hash_text) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    const auto hash = parse_hash(hash_text);
    const auto t = s.client->tx(hash);
    if (!t) {
        throw CliError(kExitNotFound, "transaction " + upper_hex(hash) + " is not in this node's transaction index; "
                                      "that is not proof either way: it may not be executed yet, never be executed, "
                                      "or the index may lag, be incomplete or belong to another node behind this endpoint");
    }
    Report r(st.flags.json);
    report_finalized(r, s.cfg, *t);
    r.finish();
    if (t->code != 0) throw ReportedError(kExitTxFailed, "the transaction was finalized with execution code " + std::to_string(t->code));
}

/// The application's transaction history (D17) by the YapChain tx_id (integration contract v1). Exit 0 whenever
/// the node answered; the outcome is in the fields (executed, inclusions).
void cmd_query_tx_id(const Context& ctx, const NetState& st, const std::string& text) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    std::string id = text;
    if (id.size() != 64 || !std::all_of(id.begin(), id.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) {
        throw CliError(kExitRejected, "a tx_id is 64 lower-case hex characters (the YapChain transaction id, not the "
                                      "CometBFT hash; `yap tx sign` and `network transfer` print both)");
    }
    const auto [h, j] = app_query(*s.client, "/tx/" + id);
    if (jstr(j, "tx_id") != id) throw CliError(kExitNetwork, "the node answered for another tx_id");
    if (!j.contains("executed") || !j["executed"].is_boolean() || !j.contains("inclusions") || !j["inclusions"].is_array()) {
        throw CliError(kExitNetwork, "query answer lacks 'executed' or 'inclusions'");
    }
    Report r(st.flags.json);
    r.str("tx_id", id);
    r.flag("executed", j["executed"].get<bool>());
    Json incs = Json::array();
    std::string human;
    for (const auto& inc : j["inclusions"]) {
        if (!inc.is_object()) throw CliError(kExitNetwork, "malformed inclusion");
        const auto code = inc.value("code", Json()).is_number_unsigned() ? inc["code"].get<std::uint64_t>() : 1u << 31;
        if (code >= (1u << 31) || !inc.value("index", Json()).is_number_unsigned()) {
            throw CliError(kExitNetwork, "malformed inclusion");
        }
        incs.push_back({{"height", jstr(inc, "height")}, {"index", std::to_string(inc["index"].get<std::uint64_t>())},
                        {"code", std::to_string(code)}, {"code_name", jstr(inc, "code_name")}});
        human += (human.empty() ? "" : ", ") + jstr(inc, "height") + "/" + std::to_string(inc["index"].get<std::uint64_t>()) +
                 " " + jstr(inc, "code_name");
    }
    r.raw("inclusions", incs, human.empty() ? "none" : human);
    r.str("note", j["executed"].get<bool>()
                      ? "executed: final (an executed transaction is never undone)"
                      : "not executed at this height; not final while its admission window is open — never conclude "
                        "non-execution before the node's last block time is past expires_at_ms");
    latest_only(r, h);
    r.finish();
}

/// Which transaction executed nonce `nonce` of `address` (D17; integration contract v1).
void cmd_query_executed(const Context& ctx, const NetState& st, const std::string& address, std::uint64_t nonce) {
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    (void)parse_address(s.cfg, address);
    const auto [h, j] = app_query(*s.client, "/executed/" + address + "/" + std::to_string(nonce));
    if (jstr(j, "sender") != address || jstr(j, "nonce") != std::to_string(nonce)) {
        throw CliError(kExitNetwork, "the node answered for another sender or nonce");
    }
    if (!j.contains("exists") || !j["exists"].is_boolean()) throw CliError(kExitNetwork, "query answer lacks 'exists'");
    Report r(st.flags.json);
    r.str("sender", address);
    r.u64("nonce", nonce);
    r.flag("exists", j["exists"].get<bool>());
    if (j["exists"].get<bool>()) {
        r.str("tx_id", jstr(j, "tx_id"));
        r.str("executed_height", jstr(j, "height"));
        if (!j["index"].is_number_unsigned()) throw CliError(kExitNetwork, "query answer lacks 'index'");
        r.u64("index", j["index"].get<std::uint64_t>());
    }
    latest_only(r, h);
    r.finish();
}

// ------------------------------------------------------------------ broadcast (M2.6d)

struct SendOptions {
    bool wait = false;
    long wait_timeout_s = 60;
    long poll_ms = 1'000;
    bool skip_signature_check = false;  ///< diagnostics only: see --skip-signature-check
};

/// Checks a signed transaction before it leaves this machine: it decodes, it is for the expected
/// chain (never skippable) and its signature is valid (skippable only for testing a node's checks).
tx::SignedTx check_local(const NetworkConfig& cfg, ByteView bytes, bool skip_signature) {
    auto stx = tx::decode_signed_tx(bytes);
    if (!stx) throw CliError(kExitRejected, "not a signed transaction: " + std::string(ycs::to_string(stx.error())));
    if (stx->body.chain_id != cfg.chain_id.value) {
        throw CliError(kExitChainMismatch, "the transaction is signed for chain '" + stx->body.chain_id + "', expected '" +
                                               cfg.chain_id.value + "'; not sent");
    }
    const bool sig_ok = crypto::verify_prefixed(stx->body.sender_pubkey, crypto::sign_prefix::kTx,
                                                ycs::encode(stx->body), stx->signature);
    if (!sig_ok && !skip_signature) {
        throw CliError(kExitRejected, "the transaction signature is invalid; not sent "
                                      "(diagnostics: --skip-signature-check lets the node judge it)");
    }
    return std::move(*stx);
}

/// `sent`: the signed bytes when called right after this command broadcast them (empty for `network wait`).
void wait_final(Session& s, Report& r, const Hash32& hash, std::optional<std::uint64_t> expires, const SendOptions& o,
                ByteView sent = {});

/// Recovery advice for every uncertain outcome, keyed to the ORIGINAL transaction (audit M7): look it
/// up by hash, and if it must be retried, re-send these exact signed bytes — a re-send can never execute
/// twice (same nonce), a newly signed replacement can.
void recovery_advice(Report& r, const std::string& hx, ByteView bytes) {
    r.str("signed_tx", to_hex(bytes));
    r.str("recovery", "check `yap network tx " + hx + "` (or `yap network wait " + hx + "`) before doing anything else; "
                      "to retry, re-send exactly signed_tx with `yap network send` — never sign a new transaction for "
                      "the same payment while this one may still be executed");
}

/// Everything after broadcast_tx_sync may have reached the node: an error there must never be reported
/// as "not sent" or exit 6 (audit M7). Any RPC failure or local error becomes an explicit unknown
/// outcome (exit 8) that keeps the status already established (accepted_mempool, already_known).
template <class F>
void after_broadcast(Report& r, const std::string& hx, ByteView bytes, F&& f) {
    const auto unknown = [&](const std::string& what) {
        if (r.finished()) throw ReportedError(kExitUnknown, what + "; the transaction may have reached the node");
        r.str("execution", "unknown");
        r.str("last_rpc_error", what);
        recovery_advice(r, hx, bytes);
        r.finish();
        throw ReportedError(kExitUnknown, what + "; the transaction may have reached the node — outcome unknown, "
                                                 "not sent again (check `yap network tx " + hx + "`)");
    };
    try {
        f();
    } catch (const ReportedError&) {
        throw;
    } catch (const rpc::TransportError& e) {
        unknown(e.what());
    } catch (const rpc::MalformedResponse& e) {
        unknown(e.what());
    } catch (const rpc::RpcError& e) {
        unknown(e.what());
    } catch (const CliError& e) {
        unknown(e.what());
    } catch (const std::exception& e) {  // any local failure after sending (audit M2.8.5 CLI-7)
        unknown(std::string("local error after sending: ") + e.what());
    }
}

/// Sends once with broadcast_tx_sync and reports what is known. Never re-sends. Outcomes:
/// not sent (exit 6, only when the request provably never left), rejected (2), accepted_mempool (0),
/// finalized (0 / 9) and unknown (8, with the hash and the signed bytes for recovery).
void broadcast_and_report(Session& s, Report& r, ByteView bytes, std::optional<std::uint64_t> expires,
                          const SendOptions& o) {
    const Hash32 hash = crypto::sha256(bytes);
    const std::string hx = upper_hex(hash);
    r.str("hash", hx);
    r.str("tx_id", to_hex(tx::tx_id(bytes)));
    const std::string recheck = " — not sent again; check it with `yap network tx " + hx + "`";
    rpc::BroadcastResult br;
    try {
        br = s.client->broadcast_tx_sync(bytes);
    } catch (const rpc::TransportError& e) {
        if (!e.request_sent()) throw CliError(kExitNetwork, std::string(e.what()) + " (the transaction was not sent)");
        r.str("status", "unknown");
        recovery_advice(r, hx, bytes);
        r.finish();
        throw ReportedError(kExitUnknown, std::string(e.what()) + ": the node may or may not have accepted it" + recheck);
    } catch (const rpc::MalformedResponse& e) {
        r.str("status", "unknown");
        recovery_advice(r, hx, bytes);
        r.finish();
        throw ReportedError(kExitUnknown, std::string(e.what()) + recheck);
    } catch (const rpc::RpcError& e) {
        // The SDK's classification of a broadcast_tx_sync error (CometBFT rpc/core/mempool.go): only an error raised
        // BEFORE CheckTx proves the transaction was not accepted (exit 2). Anything else, e.g. "broadcast confirmation
        // not received", may follow CheckTx: the bytes may be in the mempool, so the outcome is unknown (exit 8).
        const auto kind = sdk::classify_rpc_error(e.message() + " " + e.data());
        if (kind == sdk::BroadcastStatus::Rejected) {
            r.str("status", "not_accepted");
            r.str("node_error", e.data().empty() ? e.message() : e.data());
            r.finish();
            throw ReportedError(kExitRejected, "the node did not accept the transaction: " + std::string(e.what()));
        }
        if (kind != sdk::BroadcastStatus::AlreadyKnown) {
            r.str("status", "unknown");
            r.str("node_error", e.data().empty() ? e.message() : e.data());
            recovery_advice(r, hx, bytes);
            r.finish();
            throw ReportedError(kExitUnknown, std::string("the node's answer does not show whether it accepted the "
                                                          "transaction: ") + e.what() + recheck);
        }
        // The node has seen these exact bytes before (executed, or still in a mempool somewhere).
        r.str("status", "already_known");
        after_broadcast(r, hx, bytes, [&] {
            if (o.wait) return wait_final(s, r, hash, expires, o, bytes);
            if (const auto t = s.client->tx(hash)) {
                report_finalized(r, s.cfg, *t);
                r.finish();
                if (t->code != 0) throw ReportedError(kExitTxFailed, "finalized with execution code " + std::to_string(t->code));
                return;
            }
            r.str("execution", "unknown");
            recovery_advice(r, hx, bytes);
            r.finish();
            throw ReportedError(kExitUnknown, "the node already received this transaction earlier and it is not final yet" + recheck);
        });
        return;
    }
    if (br.hash != hx) {
        r.str("status", "unknown");
        recovery_advice(r, hx, bytes);
        r.finish();
        throw ReportedError(kExitUnknown, "the node answered for another hash " + br.hash + recheck);
    }
    if (br.code == std::to_underlying(tx::TxCode::ErrNonce)) {
        // The sender's nonce is already used — possibly by this very transaction. Never report that as
        // "not executed": look it up, and say so when it cannot be established.
        std::optional<rpc::TxResult> t;
        try {
            t = s.client->tx(hash);
        } catch (const std::exception&) {  // the lookup is best effort; the rejection stands either way
        }
        if (t) {
            r.str("broadcast", "rejected by CheckTx with ERR_NONCE: this transaction was already executed");
            report_finalized(r, s.cfg, *t);
            r.finish();
            if (t->code != 0) throw ReportedError(kExitTxFailed, "finalized with execution code " + std::to_string(t->code));
            return;
        }
        // Not in the CometBFT index (lagging, disabled, another node): ask the application which transaction
        // executed this (sender, nonce) — the D17 index, written in the same commit as the state. Only a
        // positive answer settles the outcome; anything else stays unknown (exit 8), never "rejected".
        // The answer is parsed by the SDK's strict parser (integration contract §8): an answer that is malformed or
        // is for another sender/nonce settles nothing (unknown), exactly like a failed lookup.
        std::optional<sdk::ExecutedView> ex;
        std::string sender_addr;
        std::uint64_t nonce = 0;
        try {
            if (const auto stx = tx::decode_signed_tx(bytes)) {
                sender_addr = crypto::encode_address(s.cfg.hrp(), stx->body.sender());
                nonce = stx->body.nonce;
                const auto [qh, qv] = app_query_raw(*s.client, "/executed/" + sender_addr + "/" + std::to_string(nonce));
                ex = sdk::parse_executed(qh, qv, sdk::Address::parse(sender_addr, s.cfg.hrp()), nonce);
            }
        } catch (const std::exception&) {  // the lookup is best effort; without it the outcome stays unknown
        }
        const std::string own_id = to_hex(tx::tx_id(bytes));
        if (ex && ex->exists) {
            const std::string& executed_id = ex->tx_id;
            if (executed_id == own_id) {
                r.str("broadcast", "rejected by CheckTx with ERR_NONCE: this transaction was already executed");
                r.str("status", "finalized");
                r.str("execution", "executed (application index /executed/" + sender_addr + "/" + std::to_string(nonce) + ")");
                r.str("height", std::to_string(ex->executed_height));
                r.finish();
                return;
            }
            r.str("status", "superseded");
            r.u64("check_tx_code", br.code);
            r.str("result", std::string(tx::to_string(static_cast<tx::TxCode>(br.code))));
            r.str("executed_tx_id", executed_id);
            r.str("execution", "not executed and never will be: nonce " + std::to_string(nonce) +
                                   " of the sender was used by another transaction (executed_tx_id) signed with the "
                                   "same key — if that is an earlier attempt of the same payment, the payment is done");
            r.finish();
            // Exit 8, not 2: known for this transaction (never executes), ambiguous for the payment (the executing
            // one may be an earlier attempt of it). Nothing here may read as "rejected, sign again" (M2.8.5, CLI-1).
            throw ReportedError(kExitUnknown, "superseded: the sender's nonce was used by transaction " + executed_id +
                                                  "; if that was an earlier attempt of this payment it is done — do not "
                                                  "sign a replacement before checking");
        }
        r.str("status", "unknown");
        r.u64("check_tx_code", br.code);
        r.str("result", std::string(tx::to_string(static_cast<tx::TxCode>(br.code))));
        r.str("execution", "unknown: ERR_NONCE means the sender's nonce is already used, possibly by this very "
                           "transaction; neither the transaction index nor the application's executed index of this "
                           "node settles it — check `yap network tx " + hx + "` before re-sending");
        recovery_advice(r, hx, bytes);
        r.finish();
        throw ReportedError(kExitUnknown, "ERR_NONCE without a known executing transaction: outcome unknown" + recheck);
    }
    if (br.code != 0) {
        r.str("status", "rejected");
        r.u64("check_tx_code", br.code);
        r.str("result", std::string(tx::to_string(static_cast<tx::TxCode>(br.code))));
        if (!br.log.empty()) r.str("log", br.log);
        r.finish();
        throw ReportedError(kExitRejected, "rejected by CheckTx: " + std::string(tx::to_string(static_cast<tx::TxCode>(br.code))));
    }
    r.str("status", "accepted_mempool");
    if (!o.wait) {
        after_broadcast(r, hx, bytes, [&] {
            r.str("note", "accepted into the mempool of " + s.cfg.rpc.value + "; NOT final — confirm with `yap network wait " + hx + "`");
            r.finish();
        });
        return;
    }
    after_broadcast(r, hx, bytes, [&] { wait_final(s, r, hash, expires, o, bytes); });
}

struct NewTxArgs {
    std::string from;
    std::string to;
    std::string amount;
    std::string fee;
    std::string nonce;
    std::string expires;
    std::uint64_t ttl_s = 600;  ///< admission window when --expires is not given (capped by max_tx_ttl_ms)
    /// Local limit of the account-creation part of the fee (protocol v2 §6.5). The node's account_creation_fee and its
    /// "recipient absent" answer are untrusted input, like its min_fee (audit M8): nothing above this is signed.
    std::string max_creation_fee = "1YAP";
    std::string memo;
    std::string out;
    bool yes = false;
};

std::optional<std::uint64_t> opt_decimal(const std::string& text, const char* what) {
    if (text.empty()) return std::nullopt;
    const auto v = wallet::parse_decimal_u64(text);
    if (!v) throw CliError(kExitUsage, std::string("invalid ") + what + " '" + text + "' (decimal digits only)");
    return v;
}

std::uint64_t parse_yip(const std::string& text, const char* what) {
    const auto v = wallet::parse_amount(text);
    if (!v) throw CliError(kExitUsage, std::string("invalid ") + what + " '" + text + "' (integer yip, or e.g. 1.5YAP)");
    return *v;
}

/// Asks before signing on a terminal; elsewhere --yes is required (documented automation mode).
void confirm(const NewTxArgs& a, const std::string& summary) {
    std::cerr << summary;
    if (a.yes) return;
    if (::isatty(STDIN_FILENO) == 0) {
        throw CliError(kExitUsage, "confirmation needed: run on a terminal, or pass --yes for non-interactive use");
    }
    std::cerr << "Sign and send this transaction? [y/N] " << std::flush;
    std::string answer;
    std::getline(std::cin, answer);
    if (answer != "y" && answer != "Y" && answer != "yes") throw CliError(kExitRejected, "not signed");
}

void check_wait_options(const SendOptions& o);

void cmd_new_tx(const Context& ctx, const NetState& st, const std::string& kind, const NewTxArgs& a, const SendOptions& o) {
    check_wait_options(o);
    auto s = open_session(ctx, st);
    const auto status = check_identity(s, /*require=*/true);
    const auto [ph, params] = app_query(*s.client, "/params");
    const std::uint64_t min_fee = ju64(params, "min_fee");
    const std::uint64_t creation_fee = ju64(params, "account_creation_fee");
    const std::uint64_t max_ttl_ms = ju64(params, "max_tx_ttl_ms");
    // The chain's own consensus time T(A) (the node's last block), never the local clock (ADR-0034).
    const auto [ch, chain] = app_query(*s.client, "/chain");
    const std::uint64_t chain_time_ms = ju64(chain, "last_block_time_ms");

    tx::TxBody b;
    b.chain_id = s.cfg.chain_id.value;  // the expected chain id, never the node's answer
    b.sender_pubkey = load_key_info(ctx.key_path(a.from), wallet::KeyPurpose::Account).public_key;
    const std::string sender = crypto::encode_address(s.cfg.hrp(), b.sender());
    const auto acc = remote_account(s, sender);
    const auto nonce = opt_decimal(a.nonce, "--nonce");
    b.nonce = nonce.value_or(acc.nonce);
    const auto expires = opt_decimal(a.expires, "--expires");
    // Safe construction after idle periods (integration contract §5, M2.8.5; YapBet M1.5 regression): the newest
    // block's time T(A) is the commit time of the block before it, so the next block's time can be T(A) + heartbeat
    // + commit time (301 s measured at the 5 min heartbeat) even when the transaction arrives at once. A window that
    // short expires before any block can include it. 360 s = the 5 min heartbeat + 60 s.
    if (a.ttl_s < kMinSafeWindowS || a.ttl_s > 86'400) {
        throw CliError(kExitUsage, "--ttl-s must be " + std::to_string(kMinSafeWindowS) + "..86400: a shorter window can "
                                   "close before the next block after an idle heartbeat (docs/integration-contract.md §5); "
                                   "use --expires for an explicit absolute expiry");
    }
    const auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                       std::chrono::system_clock::now().time_since_epoch()).count());
    if (expires) {
        b.expires_at_ms = *expires;
    } else {
        // Audit M2.8.5 CLI-8: T(A) comes from an unverified node. A chain time well ahead of this machine's clock
        // would make a post-dated window (valid only later); refused. A chain time behind the clock is normal for an
        // idle chain (up to about two heartbeats) and only shortens the effective window (reported below).
        if (chain_time_ms > now_ms + kMaxChainAheadMs) {
            throw CliError(kExitRejected, "the node's chain time " + std::to_string(chain_time_ms) + " is " +
                                              std::to_string((chain_time_ms - now_ms) / 1000) + " s ahead of this "
                                              "machine's clock: a window from it would open later than now; nothing was "
                                              "signed (check the clock, or use another node, or give --expires)");
        }
        // Every later block has T >= T(A): the window is open now and within max_tx_ttl_ms (T2).
        const auto t = checked_add(chain_time_ms, std::min(a.ttl_s * 1'000, max_ttl_ms));
        if (!t) throw CliError(kExitRejected, "expiry time overflows");
        b.expires_at_ms = *t;
    }
    (void)status;
    bool new_recipient = false;
    if (kind == "transfer") new_recipient = !remote_account(s, a.to).exists;
    const auto default_fee = checked_add(min_fee, new_recipient ? creation_fee : 0);
    if (!default_fee) throw CliError(kExitNetwork, "min_fee + account_creation_fee reported by the node overflows");
    b.fee = a.fee.empty() ? *default_fee : parse_yip(a.fee, "--fee");
    // Audit M8: the node's min_fee is untrusted input. Nothing above the local limit is signed, whether
    // the fee came from the node or from --fee, and --yes changes nothing; only an explicit --max-fee
    // (or max_fee in network.json) raises the limit.
    // Protocol v2: when the node says the recipient does not exist, the fee carries the account-creation part,
    // which has its own local limit; the rest of the fee stays under max_fee as before.
    const std::uint64_t creation_part = new_recipient ? creation_fee : 0;
    const std::uint64_t max_creation = parse_yip(a.max_creation_fee, "--max-creation-fee");
    if (creation_part > max_creation) {
        throw CliError(kExitRejected, "account_creation_fee " + wallet::format_amount(creation_part) + " reported by " +
                                          s.cfg.rpc.value + " exceeds the local limit " +
                                          wallet::format_amount(max_creation) +
                                          " (--max-creation-fee); nothing was signed");
    }
    if (b.fee < creation_part) throw CliError(kExitRejected, "--fee does not cover the account-creation fee; nothing was signed");
    if (b.fee - creation_part > s.cfg.max_fee.value) {
        throw CliError(kExitRejected,
                       "fee " + wallet::format_amount(b.fee - creation_part) +
                           (a.fee.empty() ? " (min_fee reported by " + s.cfg.rpc.value + ")" : std::string(" (--fee)")) +
                           " exceeds the local fee limit " + wallet::format_amount(s.cfg.max_fee.value) + " (" +
                           s.cfg.max_fee.source + "); nothing was signed. If this fee is intended, allow it explicitly "
                           "with --max-fee");
    }
    if (a.memo.size() > tx::kMemoCeiling) throw CliError(kExitUsage, "memo longer than 1024 bytes");
    b.memo.assign(a.memo.begin(), a.memo.end());
    const std::uint64_t amt = parse_yip(a.amount, "--amount");
    if (amt == 0) throw CliError(kExitRejected, "amount must be >= 1 yip");
    std::string summary = "chain_id: " + b.chain_id + "\nfrom: " + sender + "\n";
    if (kind == "transfer") {
        const auto to = parse_address(s.cfg, a.to);
        if (to == b.sender()) throw CliError(kExitRejected, "the recipient must differ from the sender");
        b.payload = tx::Transfer{to, amt};
        summary += "to: " + a.to + "\n";
    } else {
        b.payload = tx::Burn{amt};
    }
    const auto debit = checked_add(amt, b.fee);
    if (!debit) throw CliError(kExitRejected, "amount + fee overflows a u64; nothing was signed");
    summary += kind + " amount: " + wallet::format_amount(amt) + "\nfee: " + wallet::format_amount(b.fee) +
               " (limit " + wallet::format_amount(s.cfg.max_fee.value) + ", " + s.cfg.max_fee.source + ")" +
               "\ntotal debit: " + wallet::format_amount(*debit) +
               "\nnonce: " + std::to_string(b.nonce) + (nonce ? " (given)" : " (from the node)") +
               (new_recipient ? "\nnew account: the recipient does not exist yet; the fee includes the account-creation "
                                "fee " + wallet::format_amount(creation_fee) + " (burned). If it is created first by "
                                "another transaction, the whole signed fee is still charged as an ordinary fee"
                              : std::string()) +
               "\nexpires_at_ms: " + std::to_string(b.expires_at_ms) +
               " (consensus time; chain time now " + std::to_string(chain_time_ms) +
               (now_ms > chain_time_ms ? ", " + std::to_string((now_ms - chain_time_ms) / 1000) +
                                             " s behind this machine's clock (idle or stalled chain)"
                                       : std::string()) +
               "; the window does not prove when this was signed)\nrpc: " + s.cfg.rpc.value + "\n";
    confirm(a, summary);

    const auto key = unlock_key(ctx, ctx.key_path(a.from), wallet::KeyPurpose::Account);  // stays local
    if (key.public_key() != b.sender_pubkey) throw CliError(kExitRejected, "key '" + a.from + "' is not the sender");
    const Bytes bytes = ycs::encode(tx::sign_tx(b, key));
    (void)check_local(s.cfg, bytes, false);
    if (!a.out.empty()) write_file_bytes(a.out, as_bytes(to_hex(bytes) + "\n"), ctx.force);

    Report r(st.flags.json);
    r.str("type", kind);
    r.str("from", sender);
    if (kind == "transfer") r.str("to", a.to);
    amount(r, "amount", amt);
    amount(r, "fee", b.fee);
    amount(r, "total_debit", amt + b.fee);  // checked above
    r.u64("nonce", b.nonce);
    r.u64("expires_at_ms", b.expires_at_ms);
    if (new_recipient) amount(r, "account_creation_fee", creation_fee);
    if (!a.out.empty()) r.str("tx_file", a.out);
    broadcast_and_report(s, r, bytes, b.expires_at_ms, o);
}

void check_wait_options(const SendOptions& o);

void cmd_send(const Context& ctx, const NetState& st, const std::string& file, const SendOptions& o) {
    check_wait_options(o);
    auto s = open_session(ctx, st);
    if (!s.cfg.has_chain_id()) (void)check_identity(s, true);  // explains how to set it
    const Bytes bytes = read_hex_file(file);
    const auto stx = check_local(s.cfg, bytes, o.skip_signature_check);
    (void)check_identity(s, true);
    Report r(st.flags.json);
    describe_tx(r, s.cfg, bytes);
    broadcast_and_report(s, r, bytes, stx.body.expires_at_ms, o);
}

// ------------------------------------------------------------------ confirmation (M2.6e)

/// Polls the node's transaction index until the transaction is found or the time is up. It never
/// concludes that a transaction was NOT executed: a CometBFT index is written asynchronously after the
/// block store (IndexerService), can miss heights (indexer enabled later, reset) and can differ between
/// nodes behind one endpoint, so "not in the index" proves nothing about the chain.
/// What the node's last block time does prove: once a final block has consensus time > expires_at_ms the
/// transaction can no longer be executed in any later block (protocol T1; block time never decreases).
/// It proves nothing about earlier blocks (ADR-0034). The index is then re-checked (immediately, closing the
/// race between tx() and status(), and for a short grace period for a lagging indexer) and the result
/// is "unknown" with both facts. The mempool is never relied upon; nothing is ever re-sent.
void wait_final(Session& s, Report& r, const Hash32& hash, std::optional<std::uint64_t> expires, const SendOptions& o,
                ByteView sent) {
    using Clock = std::chrono::steady_clock;
    const std::string hx = upper_hex(hash);
    const auto deadline = Clock::now() + std::chrono::seconds(o.wait_timeout_s);
    std::optional<Clock::time_point> grace_end;  // set once the inclusion window is seen closed
    std::uint64_t closed_at = 0;                  // node height whose block time proved the window closed
    std::uint64_t closed_at_ms = 0;               // that block's consensus time
    std::uint64_t last_height = 0;
    auto last_change = Clock::now();
    bool stall_noted = false;
    std::size_t errors = 0;
    std::string last_error;
    const auto finalized = [&](const rpc::TxResult& t) {
        report_finalized(r, s.cfg, t);
        r.finish();
        if (t.code != 0) {
            throw ReportedError(kExitTxFailed, "included at height " + std::to_string(t.height) +
                                                   " with execution code " + std::to_string(t.code) +
                                                   " — a failed attempt consumes no nonce and is not a final outcome "
                                                   "while its admission window is open; the node's index may also hide "
                                                   "an earlier success of the same bytes (check the history)");
        }
    };
    for (;;) {
        try {
            if (const auto t = s.client->tx(hash)) return finalized(*t);
            const auto st = s.client->status();
            if (st.latest_height != last_height) {
                last_height = st.latest_height;
                last_change = Clock::now();
            } else if (!stall_noted && Clock::now() - last_change > std::chrono::seconds(10)) {
                std::cerr << "note: no new block on the node for 10 s (consensus may be stalled); still waiting\n";
                stall_noted = true;
            }
            if (expires && !grace_end) {
                const auto [ch, chain] = app_query(*s.client, "/chain");
                const std::uint64_t block_ms = ju64(chain, "last_block_time_ms");
                if (block_ms > *expires) {
                    closed_at = ch;
                    closed_at_ms = block_ms;
                    // Executed between the tx() and the /chain calls above? Ask again now.
                    if (const auto t = s.client->tx(hash)) return finalized(*t);
                    const auto grace =
                        std::max(std::chrono::milliseconds(3 * o.poll_ms), std::chrono::milliseconds(3'000));
                    grace_end = std::min(deadline, Clock::now() + grace);
                }
            }
        } catch (const rpc::RpcError& e) {
            if (e.data().contains("transaction indexing is disabled")) {
                // `network wait`: exit 6 (nothing was sent). Right after a broadcast, after_broadcast()
                // turns this into an unknown outcome (exit 8): the transaction was sent.
                throw CliError(kExitNetwork, "the node does not index transactions (tx_index.indexer = \"null\"); "
                                             "confirmation needs a node with the \"kv\" indexer");
            }
            ++errors;
            last_error = e.what();
        } catch (const rpc::TransportError& e) {
            ++errors;
            last_error = e.what();
        } catch (const rpc::MalformedResponse& e) {
            ++errors;
            last_error = e.what();
        }
        const auto now = Clock::now();
        if (now >= deadline || (grace_end && now >= *grace_end)) {
            r.str("status", "unknown");
            r.str("execution", "unknown");
            if (grace_end) {
                r.str("inclusion_window", "closed");
                r.u64("node_height", closed_at);
                r.u64("node_block_time_ms", closed_at_ms);
                r.u64("expires_at_ms", *expires);
                r.str("note", "it can no longer be executed (the node's last block time is past expires_at_ms), but "
                              "whether it was executed earlier is unknown: it is not in this node's transaction index, "
                              "which can lag, be incomplete or differ between nodes. This is NOT proof that it was not "
                              "executed — check `yap network tx " + hx + "` later or on another node before sending "
                              "anything again");
            } else {
                r.u64("waited_s", static_cast<std::uint64_t>(o.wait_timeout_s));
                if (last_height != 0) r.u64("node_height", last_height);
                r.str("note", "not final within the timeout; this does NOT mean rejected — check again with "
                              "`yap network tx " + hx + "` or `yap network wait " + hx + "`");
            }
            if (errors != 0) r.str("last_rpc_error", last_error);
            if (!sent.empty()) recovery_advice(r, hx, sent);
            r.finish();
            throw ReportedError(kExitUnknown, grace_end ? "outcome unknown: the inclusion window is closed (block time " +
                                                              std::to_string(closed_at_ms) + " > expires_at_ms " +
                                                              std::to_string(*expires) + "), past execution not established"
                                                        : "not finalized within " + std::to_string(o.wait_timeout_s) +
                                                              " s (outcome unknown)");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(o.poll_ms));
    }
}

void check_wait_options(const SendOptions& o) {
    if (o.wait_timeout_s < 1 || o.wait_timeout_s > 3600) throw CliError(kExitUsage, "the wait timeout must be 1..3600 s");
    if (o.poll_ms < 100 || o.poll_ms > 60'000) throw CliError(kExitUsage, "the poll interval must be 100..60000 ms");
}

void cmd_wait(const Context& ctx, const NetState& st, const std::string& hash_text, const std::string& expires_text,
              const SendOptions& o) {
    check_wait_options(o);
    auto s = open_session(ctx, st);
    (void)check_identity(s, false);
    const auto hash = parse_hash(hash_text);
    Report r(st.flags.json);
    r.str("hash", upper_hex(hash));
    wait_final(s, r, hash, opt_decimal(expires_text, "--expires"), o);
}

/// D16 level 1 (ADR-0036): the CometBFT block store read through this RPC endpoint (a running node or
/// `cometbft inspect` over a stopped node's data).
class RpcHistorySource final : public chain::HistorySource {
public:
    explicit RpcHistorySource(rpc::Client& c) : c_(&c) {}
    std::optional<chain::HistoryBlock> block(std::uint64_t height) override {
        const auto b = c_->block(height);
        if (!b) return std::nullopt;
        chain::HistoryBlock out;
        out.height = b->height;
        out.chain_id = b->chain_id;
        const auto t = rpc::rfc3339_to_ms(b->time);
        if (!t) throw CliError(kExitNetwork, "block " + std::to_string(height) + ": malformed time " + b->time);
        out.time_ms = *t;
        out.app_hash = hash_of(b->app_hash);
        out.last_results_hash = hash_of(b->last_results_hash);
        out.txs = b->txs;
        return out;
    }
    std::optional<std::vector<chain::HistoryResult>> results(std::uint64_t height) override {
        const auto r = c_->block_results(height);
        if (!r) return std::nullopt;
        std::vector<chain::HistoryResult> out;
        for (const auto& e : r->txs) out.push_back({e.code, e.data, e.gas_wanted, e.gas_used});
        return out;
    }

private:
    static Hash32 hash_of(const std::string& upper) {
        Hash32 h{};
        if (upper.empty()) return h;
        std::string lower = upper;
        for (auto& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const auto v = from_hex_fixed<32>(lower);
        if (!v) throw CliError(kExitNetwork, "malformed hash in a block header");
        return *v;
    }
    rpc::Client* c_;
};

void cmd_verify_history(const Context& ctx, const NetState& st, const std::string& data_dir, std::uint64_t from,
                        std::uint64_t to) {
    // No /status call: `cometbft inspect` serves only the block-store routes. The network identity is checked by
    // the database's chain id against the expected one, and by every block's chain id against the database's.
    auto s = open_session(ctx, st);
    if (!s.cfg.has_chain_id()) throw CliError(kExitUsage, "verify-history needs the expected --chain-id");
    storage::LmdbStore::Options o{data_dir};
    o.read_only = true;
    o.create = false;
    storage::LmdbStore store(o);
    const auto meta = chain::read_meta(store);
    if (!meta) throw CliError(kExitRejected, data_dir + " holds no chain");
    if (meta->chain_id != s.cfg.chain_id.value) {
        throw CliError(kExitChainMismatch, "the database is chain " + meta->chain_id + ", expected " + s.cfg.chain_id.value);
    }
    RpcHistorySource source(*s.client);
    chain::HistoryReport rep;
    try {
        rep = chain::verify_history(store, source, from, to);
    } catch (const std::invalid_argument& e) {
        throw CliError(kExitUsage, e.what());
    } catch (const chain::HistoryMismatch& e) {
        throw CliError(kExitRejected, std::string("history mismatch with the block store: ") + e.what());
    }
    Report r(st.flags.json);
    r.str("status", "consistent");
    r.u64("from", rep.from);
    r.u64("to", rep.to);
    r.u64("blocks", rep.blocks);
    r.u64("transactions", rep.transactions);
    r.flag("next_block_checked", rep.next_block_checked);
    if (!rep.next_block_checked) {  // audit M2.8.5 ST-4: say what the last height was not compared with
        r.str("last_height", "the block store has no block above " + std::to_string(rep.to) + ": its state root and "
                             "result codes were compared only with the block store's results, not with a later header");
    }
    r.str("note", "consistency with this endpoint's block store only (headers, results, and the executed index of every "
                  "successful transaction); NOT an authenticated history (commit signatures are not verified, level 2 "
                  "is deferred)");
    r.finish();
}

void fallthrough_all(CLI::App* app) {
    for (auto* sub : app->get_subcommands({})) {
        sub->fallthrough();
        fallthrough_all(sub);
    }
}

}  // namespace

void register_network(CLI::App& app, Context& ctx) {
    auto st = std::make_shared<NetState>();
    auto* net = app.add_subcommand("network", "Talk to a YapChain network through a CometBFT RPC endpoint "
                                              "(exit codes 6 network, 7 not found, 8 unknown outcome, "
                                              "9 execution failed, 10 chain mismatch)");
    net->alias("net");
    net->require_subcommand(1);
    add_network_flags(net, *st);

    auto* cfg = net->add_subcommand("config", "Show or set the network configuration (<home>/network.json)");
    cfg->require_subcommand(1);
    auto* show = cfg->add_subcommand("show", "Effective settings and where each comes from");
    show->callback([&ctx, st] { guarded(*st, [&] { cmd_config_show(ctx, *st); }); });
    auto* set = cfg->add_subcommand("set", "Store --rpc / --chain-id / timeouts / --ca-file / --max-fee in the config file");
    set->callback([&ctx, st] {
        guarded(*st, [&] {
            save_network_config(ctx, st->flags);
            NetState shown;  // show the stored file values, not the flags
            shown.flags.json = st->flags.json;
            cmd_config_show(ctx, shown);
        });
    });

    auto vh_dir = std::make_shared<std::string>();
    auto vh_from = std::make_shared<std::uint64_t>(0);
    auto vh_to = std::make_shared<std::uint64_t>(0);
    auto* vh = net->add_subcommand("verify-history",
                                   "Compare a stopped yapd database with the node's CometBFT block store (read-only, "
                                   "level-1 consistency; not an authenticated history)");
    vh->add_option("--data-dir", *vh_dir, "yapd data directory (the node must not write to it meanwhile)")->required();
    vh->add_option("--from", *vh_from, "First height (default 1)");
    vh->add_option("--to", *vh_to, "Last height (default: the database's durable height)");
    vh->callback([&ctx, st, vh_dir, vh_from, vh_to] {
        guarded(*st, [&] { cmd_verify_history(ctx, *st, *vh_dir, *vh_from, *vh_to); });
    });

    net->add_subcommand("status", "Node status: chain id, height, hashes, catching_up")->callback([&ctx, st] {
        guarded(*st, [&] { cmd_status(ctx, *st); });
    });
    net->add_subcommand("info", "Node network information: peers")->callback([&ctx, st] {
        guarded(*st, [&] { cmd_info(ctx, *st); });
    });

    auto* q = net->add_subcommand("query", "Query the latest committed state through the node (unverified)");
    q->require_subcommand(1);
    q->add_subcommand("chain", "Chain summary: height, state root, supply")->callback([&ctx, st] {
        guarded(*st, [&] { cmd_query_chain(ctx, *st); });
    });
    q->add_subcommand("params", "Chain parameters: fees, emission, limits")->callback([&ctx, st] {
        guarded(*st, [&] { cmd_query_params(ctx, *st); });
    });
    auto qaddr = std::make_shared<std::string>();
    auto* qb = q->add_subcommand("balance", "Balance of an address");
    qb->add_option("address", *qaddr, "Address")->required();
    qb->callback([&ctx, st, qaddr] { guarded(*st, [&] { cmd_query_account(ctx, *st, *qaddr, false); }); });
    auto qaddr2 = std::make_shared<std::string>();
    auto* qa = q->add_subcommand("account", "Account: balance and nonce");
    qa->add_option("address", *qaddr2, "Address")->required();
    qa->callback([&ctx, st, qaddr2] { guarded(*st, [&] { cmd_query_account(ctx, *st, *qaddr2, true); }); });
    auto qheight = std::make_shared<std::optional<std::uint64_t>>();
    auto* qbl = q->add_subcommand("block", "A block by height (default: the latest)");
    qbl->add_option("height", *qheight, "Height");
    qbl->callback([&ctx, st, qheight] { guarded(*st, [&] { cmd_query_block(ctx, *st, *qheight); }); });
    auto qhash = std::make_shared<std::string>();
    auto* qt = q->add_subcommand("tx", "A finalized transaction by hash (needs the node's tx index)");
    qt->add_option("hash", *qhash, "Transaction hash (CometBFT: SHA-256 of the bytes, hex)")->required();
    qt->callback([&ctx, st, qhash] { guarded(*st, [&] { cmd_query_tx(ctx, *st, *qhash); }); });
    auto qtxid = std::make_shared<std::string>();
    auto* qti = q->add_subcommand("tx-id", "Inclusions and execution of a transaction by its YapChain tx_id (the "
                                           "application's history index; not the CometBFT hash)");
    qti->add_option("tx_id", *qtxid, "YapChain tx_id (64 lower-case hex)")->required();
    qti->callback([&ctx, st, qtxid] { guarded(*st, [&] { cmd_query_tx_id(ctx, *st, *qtxid); }); });
    auto qexa = std::make_shared<std::string>();
    auto qexn = std::make_shared<std::uint64_t>(0);
    auto* qex = q->add_subcommand("executed", "Which transaction executed a sender's nonce (application history index)");
    qex->add_option("address", *qexa, "Sender address")->required();
    qex->add_option("nonce", *qexn, "Nonce")->required();
    qex->callback([&ctx, st, qexa, qexn] { guarded(*st, [&] { cmd_query_executed(ctx, *st, *qexa, *qexn); }); });
    auto thash = std::make_shared<std::string>();
    auto* tq = net->add_subcommand("tx", "Same as `query tx`: result of a transaction by hash");
    tq->add_option("hash", *thash, "Transaction hash")->required();
    tq->callback([&ctx, st, thash] { guarded(*st, [&] { cmd_query_tx(ctx, *st, *thash); }); });

    auto sfile = std::make_shared<std::string>();
    auto sopts = std::make_shared<SendOptions>();
    auto* snd = net->add_subcommand("send", "Broadcast a signed transaction file (hex) once; never re-sent automatically");
    snd->add_option("file", *sfile, "Signed transaction (hex), e.g. from `yap tx transfer --out`")->required();
    // Diagnostics only: lets a node's own CheckTx judge a transaction whose signature does not verify
    // here. Only the local signature check is skipped; decoding and the chain id check always apply.
    // A node accepts nothing through it that a raw RPC request could not send. Old name kept as alias.
    snd->add_flag("--skip-signature-check,--skip-local-checks", sopts->skip_signature_check,
                  "Diagnostics: send even if the signature does not verify locally (only that check is skipped; "
                  "the chain id is always checked). Alias: --skip-local-checks");
    const auto add_wait = [](CLI::App* c, SendOptions& o) {
        c->add_flag("--wait", o.wait, "Wait until the transaction is final (bounded by --wait-timeout)");
        c->add_option("--wait-timeout", o.wait_timeout_s, "Seconds to wait for finalization (1..3600)")->capture_default_str();
        c->add_option("--poll-ms", o.poll_ms, "Polling interval while waiting (100..60000 ms)")->capture_default_str();
    };
    add_wait(snd, *sopts);
    snd->callback([&ctx, st, sfile, sopts] { guarded(*st, [&] { cmd_send(ctx, *st, *sfile, *sopts); }, true); });
    for (const char* kind : {"transfer", "burn"}) {
        auto a = std::make_shared<NewTxArgs>();
        auto o = std::make_shared<SendOptions>();
        auto* c = net->add_subcommand(kind, std::string("Build a ") + kind +
                                                " (nonce, fee, expiry from the node), sign it with a local key, send it");
        c->add_option("--from", a->from, "Sender key name (local keystore; the key never leaves this machine)")->required();
        if (std::string(kind) == "transfer") c->add_option("--to", a->to, "Recipient address")->required();
        c->add_option("--amount", a->amount, "Amount: integer yip, or decimal YAP like 1.5YAP")->required();
        c->add_option("--fee", a->fee, "Signed fee (default: min_fee from the node, plus account_creation_fee when the "
                                       "recipient does not exist yet)");
        c->add_option("--nonce", a->nonce, "Nonce (default: the sender's committed nonce from the node)");
        c->add_option("--expires", a->expires,
                      "expires_at_ms: end of the admission window in consensus time, Unix ms (default: the node's "
                      "last block time + --ttl-s); the window does not prove when the transaction was signed");
        c->add_option("--max-creation-fee", a->max_creation_fee,
                      "Local limit for the account-creation part of the fee (default 1YAP; the node's value is "
                      "untrusted)")
            ->capture_default_str();
        c->add_option("--ttl-s", a->ttl_s, "Admission window in seconds when --expires is not given (capped by "
                                           "max_tx_ttl_ms)")
            ->capture_default_str();
        c->add_option("--memo", a->memo, "Memo text");
        c->add_option("--out", a->out, "Also write the signed transaction (hex) to this file");
        c->add_flag("--yes", a->yes, "Do not ask for confirmation (required when not on a terminal)");
        add_wait(c, *o);
        const std::string k = kind;
        c->callback([&ctx, st, a, o, k] { guarded(*st, [&] { cmd_new_tx(ctx, *st, k, *a, *o); }, true); });
    }

    auto whash = std::make_shared<std::string>();
    auto wexp = std::make_shared<std::string>();
    auto wopts = std::make_shared<SendOptions>();
    auto* w = net->add_subcommand("wait", "Wait until a transaction is final (by hash; nothing is sent). A timeout "
                                          "means unknown, not rejected (exit 8)");
    w->add_option("hash", *whash, "Transaction hash")->required();
    w->add_option("--expires", *wexp, "Its expires_at_ms: once the node's last block time is past it, the wait stops "
                                      "early and reports that it can no longer be executed (its earlier execution stays "
                                      "unknown unless found)");
    w->add_option("--timeout", wopts->wait_timeout_s, "Seconds to wait (1..3600)")->capture_default_str();
    w->add_option("--poll-ms", wopts->poll_ms, "Polling interval (100..60000 ms)")->capture_default_str();
    w->callback([&ctx, st, whash, wexp, wopts] { guarded(*st, [&] { cmd_wait(ctx, *st, *whash, *wexp, *wopts); }); });

    fallthrough_all(net);  // network options may also follow the subcommand
}

}  // namespace yap::cli
