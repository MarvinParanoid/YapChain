// SPDX-License-Identifier: Apache-2.0
// yap tx build|sign|inspect|transfer|burn — offline transaction tooling (never broadcasts).
#include <CLI11.hpp>
#include <nlohmann/json.hpp>

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <memory>

#include "commands.hpp"
#include "local_chain.hpp"
#include "yap/common/checked.hpp"
#include "yap/common/hex.hpp"
#include "yap/tx/chain_id.hpp"
#include "yap/crypto/domains.hpp"
#include "yap/crypto/hash.hpp"
#include "yap/tx/stateless.hpp"
#include "yap/wallet/amount.hpp"

namespace yap::cli {
namespace {

constexpr std::uint64_t kDefaultExpiryWindowMs = 600'000;  // 10 min of consensus time (capped by max_tx_ttl_ms)
constexpr std::uint64_t kOfflineMaxFee = 100'000;           // 0.1 YAP, as `network` (audit M2.8.5 CLI-9)

struct BuildArgs {
    std::string type = "transfer";
    std::string from;          // key name
    std::string from_pubkey;   // or a raw public key (hex)
    std::string to;
    std::string amount;
    std::string fee;
    std::string nonce;    // strict decimal; empty = from the local chain
    std::string expires;  // strict decimal; empty = from the local chain
    std::string memo;
    std::string chain_id;
    std::string out;
    std::string max_fee;  // empty = kOfflineMaxFee
    bool yes = false;
};

std::uint64_t amount_or_fail(const std::string& text, const char* what) {
    const auto v = wallet::parse_amount(text);
    if (!v) {
        throw CliError(kExitRejected, std::string("invalid ") + what + " '" + text +
                                          "' (use an integer number of yip, or e.g. 1.5YAP)");
    }
    return *v;
}

crypto::AccountId address_or_fail(const std::string& text) {
    auto id = crypto::decode_address(text, crypto::kTestnetHrp);
    if (!id) throw CliError(kExitRejected, "invalid address '" + text + "': " + std::string(crypto::to_string(id.error())));
    return *id;
}

std::optional<std::uint64_t> decimal_opt(const std::string& text, const char* what) {
    if (text.empty()) return std::nullopt;
    const auto v = wallet::parse_decimal_u64(text);
    if (!v) throw CliError(kExitRejected, std::string("invalid ") + what + " '" + text + "' (decimal digits only)");
    return v;
}

tx::TxBody build_body(const Context& ctx, const BuildArgs& a) {
    struct Parsed {
        std::optional<std::uint64_t> nonce, expires;
    };
    const Parsed n{decimal_opt(a.nonce, "--nonce"), decimal_opt(a.expires, "--expires")};
    tx::TxBody b;
    if (!a.from.empty() == !a.from_pubkey.empty()) throw CliError(kExitUsage, "give exactly one of --from / --from-pubkey");
    if (!a.from.empty()) {
        b.sender_pubkey = load_key_info(ctx.key_path(a.from), wallet::KeyPurpose::Account).public_key;
    } else {
        auto pk = from_hex_fixed<32>(a.from_pubkey);
        if (!pk) throw CliError(kExitRejected, "--from-pubkey must be 64 lowercase hex characters");
        b.sender_pubkey = *pk;
    }

    // Missing chain id / nonce / expiry / fee come from the local chain, if there is one.
    const bool need_local = a.chain_id.empty() || !n.nonce || !n.expires;
    std::optional<LocalChain> local = open_local_chain(ctx, /*read_only=*/true, /*required=*/false);
    if (need_local && !local) {
        throw CliError(kExitRejected, "no local chain: pass --chain-id, --nonce and --expires explicitly");
    }
    if (!a.chain_id.empty() && !tx::is_valid_chain_id(a.chain_id)) {
        throw CliError(kExitRejected, "invalid --chain-id (allowed: [a-z0-9-], 1..32, no leading/trailing '-')");
    }
    b.chain_id = a.chain_id.empty() ? local->engine->info().chain_id : a.chain_id;
    if (n.nonce) {
        b.nonce = *n.nonce;
    } else {
        b.nonce = local->account(b.sender()).value_or(state::AccountState{}).nonce;
    }
    if (n.expires) {
        b.expires_at_ms = *n.expires;
    } else {
        // From the chain's own consensus time T(A), never from the local clock (ADR-0034). Every later block has
        // T >= T(A), so the window is open now and stays within max_tx_ttl_ms (T2).
        const auto t = checked_add(local->engine->meta().last_block_time_ms,
                                   std::min<std::uint64_t>(kDefaultExpiryWindowMs, local->params().max_tx_ttl_ms));
        if (!t) throw CliError(kExitRejected, "expiry time overflows");
        b.expires_at_ms = *t;
    }
    if (a.memo.size() > tx::kMemoCeiling) throw CliError(kExitRejected, "memo longer than 1024 bytes");
    b.memo.assign(a.memo.begin(), a.memo.end());

    if (a.type == "transfer") {
        if (a.to.empty() || a.amount.empty()) throw CliError(kExitUsage, "transfer needs --to and --amount");
        b.payload = tx::Transfer{address_or_fail(a.to), amount_or_fail(a.amount, "amount")};
    } else if (a.type == "burn") {
        if (!a.to.empty()) throw CliError(kExitUsage, "burn takes no --to");
        if (a.amount.empty()) throw CliError(kExitUsage, "burn needs --amount");
        b.payload = tx::Burn{amount_or_fail(a.amount, "amount")};
    } else {
        throw CliError(kExitUsage, "--type must be transfer or burn");
    }
    // Catch obvious mistakes before signing (the chain re-checks everything anyway).
    if (auto* t = std::get_if<tx::Transfer>(&b.payload); t && (t->amount == 0 || t->to == b.sender())) {
        throw CliError(kExitRejected, "transfer amount must be >= 1 yip and the recipient must differ from the sender");
    }
    if (auto* bn = std::get_if<tx::Burn>(&b.payload); bn && bn->amount == 0) {
        throw CliError(kExitRejected, "burn amount must be >= 1 yip");
    }
    if (!a.fee.empty()) {
        b.fee = amount_or_fail(a.fee, "fee");
    } else if (local) {
        // §6.5: a transfer to an account absent on the local chain needs min_fee + account_creation_fee (the
        // surcharge is part of the signed fee and is burned). Accounts are never deleted, so "exists" stays true.
        const auto p = local->params();
        const auto* t = std::get_if<tx::Transfer>(&b.payload);
        b.fee = (t && !local->account(t->to)) ? p.min_fee + p.account_creation_fee : p.min_fee;
    } else {
        b.fee = tx::testnet_params().min_fee;
    }
    return b;
}

void print_body(const tx::TxBody& b) {
    out("type", tx::payload_tag(b.payload) == tx::PayloadTag::Transfer ? "transfer"
                : tx::payload_tag(b.payload) == tx::PayloadTag::Burn  ? "burn"
                                                                       : "claim_achievement");
    out("chain_id", b.chain_id);
    out("version", b.version);
    out("sender", crypto::encode_address(crypto::kTestnetHrp, b.sender()));
    out("sender_pubkey", to_hex(b.sender_pubkey));
    out("nonce", b.nonce);
    out("fee", wallet::format_amount(b.fee));
    out("expires_at_ms", b.expires_at_ms);
    if (const auto* t = std::get_if<tx::Transfer>(&b.payload)) {
        out("to", crypto::encode_address(crypto::kTestnetHrp, t->to));
        out("amount", wallet::format_amount(t->amount));
    } else if (const auto* bn = std::get_if<tx::Burn>(&b.payload)) {
        out("amount", wallet::format_amount(bn->amount));
    } else {  // every signed field of the attestation is shown before signing
        const auto& c = std::get<tx::ClaimAchievement>(b.payload).attestation;
        const auto& a = c.attestation;
        out("attestation_version", a.version);
        out("attestation_chain_id", a.chain_id);
        out("issuer_id", a.issuer_id);
        out("key_id", a.key_id);
        out("achievement_id", a.achievement_id);
        out("subject", crypto::encode_address(crypto::kTestnetHrp, a.subject));
        out("claim_id", to_hex(a.claim_id));
        out("evidence_hash", to_hex(a.evidence_hash));
        out("issued_at_s", a.issued_at_s);
        out("expires_at_s", a.expires_at_s);
        out("issuer_signature", to_hex(c.issuer_signature));
    }
    out("memo_hex", to_hex(b.memo));
}

void write_hex(const Context& ctx, const std::string& path, ByteView data) {
    const std::string h = to_hex(data) + "\n";
    write_file_bytes(path, as_bytes(h), ctx.force);
}

/// Never sign a fee above the local limit (audit M2.8.5 CLI-9): --max-fee (default 0.1 YAP), plus the
/// account-creation part when the local chain shows that the recipient does not exist yet.
void enforce_fee_limit(const Context& ctx, const tx::TxBody& b, const std::string& max_fee_text) {
    const std::uint64_t limit = max_fee_text.empty() ? kOfflineMaxFee : amount_or_fail(max_fee_text, "--max-fee");
    std::uint64_t creation = 0;
    if (const auto* t = std::get_if<tx::Transfer>(&b.payload)) {
        if (const auto local = open_local_chain(ctx, true, false); local && !local->account(t->to)) {
            creation = local->params().account_creation_fee;
        }
    }
    if (b.fee > limit && b.fee - limit > creation) {
        throw CliError(kExitRejected, "fee " + wallet::format_amount(b.fee) + " exceeds the local fee limit " +
                                          wallet::format_amount(limit) +
                                          (creation ? " plus the account-creation part " + wallet::format_amount(creation)
                                                    : std::string()) +
                                          "; nothing was signed (allow it explicitly with --max-fee)");
    }
}

/// Both identifiers of a signed transaction (integration contract §3): the YapChain tx_id (history index,
/// `network query tx-id`) and the CometBFT hash (SHA-256 of the bytes; `network tx`, `network wait`).
void print_ids(ByteView bytes) {
    out("tx_id", to_hex(tx::tx_id(bytes)));
    std::string h = to_hex(crypto::sha256(bytes));
    for (auto& c : h) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    out("hash", h);
}

tx::SignedTx sign_body(const Context& ctx, const tx::TxBody& body, const std::string& key_name, bool yes) {
    if (!yes) {
        // Off a terminal (scripts, services) signing needs an explicit --yes, as for `network` (audit M2.8.5 CLI-9).
        if (::isatty(STDIN_FILENO) == 0 || !ctx.password_file.empty()) {
            throw CliError(kExitUsage, "not signed: confirm with --yes when not asked on a terminal");
        }
        std::cerr << "Sign this transaction? [y/N] " << std::flush;
        std::string answer;
        std::getline(std::cin, answer);
        if (answer != "y" && answer != "Y" && answer != "yes") throw CliError(kExitRejected, "not signed");
    }
    const auto key = unlock_key(ctx, ctx.key_path(key_name), wallet::KeyPurpose::Account);
    if (key.public_key() != body.sender_pubkey) {
        throw CliError(kExitRejected, "key '" + key_name + "' is not the sender of this transaction");
    }
    return tx::sign_tx(body, key);
}

void add_build_options(CLI::App* c, BuildArgs& a, bool with_type) {
    if (with_type) c->add_option("--type", a.type, "transfer | burn")->capture_default_str();
    c->add_option("--from", a.from, "Sender key name");
    c->add_option("--from-pubkey", a.from_pubkey, "Sender public key (hex), instead of --from");
    if (a.type == "transfer" || with_type) c->add_option("--to", a.to, "Recipient address (tyap1...)");
    c->add_option("--amount", a.amount, "Amount: integer yip, or decimal YAP like 1.5YAP")->required();
    c->add_option("--fee", a.fee,
                  "Signed fee (default: min_fee of the local chain, plus account_creation_fee for a new recipient; "
                  "else 1000 yip)");
    c->add_option("--nonce", a.nonce, "Sender nonce (default: from the local chain)");
    c->add_option("--expires", a.expires,
                  "expires_at_ms: end of the admission window in consensus time, Unix ms (default: the local chain's "
                  "last block time + 10 min, capped by max_tx_ttl_ms; the window does not prove the signature's age)");
    c->add_option("--memo", a.memo, "Memo text (stored as bytes)");
    c->add_option("--chain-id", a.chain_id, "Chain id (default: from the local chain)");
    c->add_option("--out", a.out, "Output file (hex)")->required();
}

/// `tx decode --json`: one signed transaction as a JSON object. u64 values are decimal strings, hashes and ids are
/// hex (tx_id lower case, CometBFT hash upper case as everywhere else), addresses use the testnet HRP. Nothing is
/// read from a chain: decoding and the signature check are offline.
using Json = nlohmann::ordered_json;

Json decode_report(ByteView bytes) {
    Json j = Json::object();
    const auto stx = tx::decode_signed_tx(bytes);
    if (!stx) {
        j["decoded"] = false;
        j["error"] = "not a signed transaction";
        return j;
    }
    const auto& b = stx->body;
    const auto u = [](std::uint64_t v) { return std::to_string(v); };
    std::string hash = to_hex(crypto::sha256(bytes));
    for (auto& c : hash) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    j["decoded"] = true;
    j["tx_id"] = to_hex(tx::tx_id(bytes));
    j["hash"] = hash;
    j["version"] = std::to_string(b.version);
    j["chain_id"] = b.chain_id;
    j["sender"] = crypto::encode_address(crypto::kTestnetHrp, b.sender());
    j["sender_account_id"] = to_hex(b.sender());
    j["sender_pubkey"] = to_hex(b.sender_pubkey);
    j["nonce"] = u(b.nonce);
    j["fee_yip"] = u(b.fee);
    j["expires_at_ms"] = u(b.expires_at_ms);
    j["memo_hex"] = to_hex(b.memo);
    Json p = Json::object();
    if (const auto* t = std::get_if<tx::Transfer>(&b.payload)) {
        p["type"] = "transfer";
        p["to"] = crypto::encode_address(crypto::kTestnetHrp, t->to);
        p["to_account_id"] = to_hex(t->to);
        p["amount_yip"] = u(t->amount);
    } else if (const auto* bn = std::get_if<tx::Burn>(&b.payload)) {
        p["type"] = "burn";
        p["amount_yip"] = u(bn->amount);
    } else {
        const auto& c = std::get<tx::ClaimAchievement>(b.payload).attestation;
        const auto& a = c.attestation;
        p["type"] = "claim_achievement";
        p["attestation_version"] = u(a.version);
        p["attestation_chain_id"] = a.chain_id;
        p["issuer_id"] = u(a.issuer_id);
        p["key_id"] = u(a.key_id);
        p["achievement_id"] = u(a.achievement_id);
        p["subject"] = crypto::encode_address(crypto::kTestnetHrp, a.subject);
        p["subject_account_id"] = to_hex(a.subject);
        p["claim_id"] = to_hex(a.claim_id);
        p["evidence_hash"] = to_hex(a.evidence_hash);
        p["issued_at_s"] = u(a.issued_at_s);
        p["expires_at_s"] = u(a.expires_at_s);
        p["issuer_signature"] = to_hex(c.issuer_signature);
    }
    j["payload"] = std::move(p);
    j["signature"] = to_hex(stx->signature);
    j["signature_valid"] = crypto::verify_prefixed(b.sender_pubkey, crypto::sign_prefix::kTx, ycs::encode(b), stx->signature);
    return j;
}

/// Hex strings to decode: arguments, `-` (stdin) and --file contribute one transaction per non-empty line.
void collect_hex_lines(std::istream& in, std::vector<std::string>& dst) {
    std::string line;
    while (std::getline(in, line)) {
        std::string hex;
        for (const char c : line) {
            if (c != ' ' && c != '\t' && c != '\r') hex.push_back(c);
        }
        if (!hex.empty()) dst.push_back(std::move(hex));
    }
}

struct DecodeArgs {
    std::vector<std::string> inputs;
    std::string file;
    bool json = false;
};

}  // namespace

void register_tx(CLI::App& app, Context& ctx) {
    auto* txc = app.add_subcommand("tx", "Build, sign and inspect transactions (offline, never broadcast)");
    txc->require_subcommand(1);

    auto build = std::make_shared<BuildArgs>();
    auto* b = txc->add_subcommand("build", "Build an unsigned transaction body");
    add_build_options(b, *build, true);
    b->callback([&ctx, build] {
        const auto body = build_body(ctx, *build);
        write_hex(ctx, build->out, ycs::encode(body));
        print_body(body);
        out("body_file", build->out);
    });

    auto sign = std::make_shared<std::tuple<std::string, std::string, std::string, bool>>();
    auto sign_max_fee = std::make_shared<std::string>();
    auto* s = txc->add_subcommand("sign", "Show an unsigned body and sign it with an account key");
    s->add_option("--key", std::get<0>(*sign), "Key name")->required();
    s->add_option("--in", std::get<1>(*sign), "Unsigned body file (hex)")->required();
    s->add_option("--out", std::get<2>(*sign), "Signed transaction file (hex)")->required();
    s->add_flag("--yes", std::get<3>(*sign), "Sign without asking (required when not on a terminal)");
    s->add_option("--max-fee", *sign_max_fee, "Local fee limit (default 0.1 YAP; integer yip or e.g. 2YAP)");
    s->callback([&ctx, sign, sign_max_fee] {
        auto body = ycs::decode<tx::TxBody>(read_hex_file(std::get<1>(*sign)));
        if (!body) throw CliError(kExitRejected, "not a transaction body: " + std::string(ycs::to_string(body.error())));
        print_body(*body);  // shown before signing
        enforce_fee_limit(ctx, *body, *sign_max_fee);
        const auto stx = sign_body(ctx, *body, std::get<0>(*sign), std::get<3>(*sign));
        const Bytes bytes = ycs::encode(stx);
        write_hex(ctx, std::get<2>(*sign), bytes);
        print_ids(bytes);
        out("tx_file", std::get<2>(*sign));
    });

    auto inspect_file = std::make_shared<std::string>();
    auto* i = txc->add_subcommand("inspect", "Decode a signed transaction or an unsigned body");
    i->add_option("file", *inspect_file, "File with hex")->required();
    i->callback([&ctx, inspect_file] {
        const Bytes bytes = read_hex_file(*inspect_file);
        if (auto stx = tx::decode_signed_tx(bytes)) {
            out("kind", "signed_transaction");
            print_body(stx->body);
            print_ids(bytes);
            const bool sig_ok = crypto::verify_prefixed(stx->body.sender_pubkey, crypto::sign_prefix::kTx,
                                                         ycs::encode(stx->body), stx->signature);
            out("signature", sig_ok ? "valid" : "INVALID");
            const auto local = open_local_chain(ctx, true, false);
            if (local) {
                const auto r = tx::check_stateless(bytes, local->engine->info().chain_id, local->params());
                out("stateless_check", tx::to_string(r.code));
            }
            if (!sig_ok) throw CliError(kExitRejected, "the transaction signature is invalid");
            return;
        }
        if (auto body = ycs::decode<tx::TxBody>(bytes)) {
            out("kind", "unsigned_body");
            print_body(*body);
            return;
        }
        throw CliError(kExitRejected, "neither a signed transaction nor a transaction body");
    });

    auto dec = std::make_shared<DecodeArgs>();
    auto* d = txc->add_subcommand("decode", "Decode signed transactions offline into JSON (hex from arguments, --file or '-' for stdin)");
    d->add_option("hex", dec->inputs, "Signed transaction hex (lowercase); '-' reads one hex per line from stdin");
    d->add_option("--file", dec->file, "File with one signed transaction hex per line");
    d->add_flag("--json", dec->json, "Print one JSON object {transactions: [...]} (required)");
    d->callback([dec] {
        if (!dec->json) throw CliError(kExitUsage, "tx decode prints JSON only: add --json");
        std::vector<std::string> hexes;
        for (const auto& a : dec->inputs) {
            if (a == "-") {
                collect_hex_lines(std::cin, hexes);
            } else {
                hexes.push_back(a);
            }
        }
        if (!dec->file.empty()) {
            std::ifstream f(dec->file);
            if (!f) throw CliError(kExitStorage, "cannot read " + dec->file);
            collect_hex_lines(f, hexes);
        }
        if (hexes.empty()) throw CliError(kExitUsage, "give at least one transaction (hex argument, --file or '-')");
        Json arr = Json::array();
        bool all_ok = true;
        for (const auto& h : hexes) {
            const auto bytes = from_hex(h);
            Json r;
            if (!bytes) {
                r = Json::object();
                r["decoded"] = false;
                r["error"] = "not lowercase hex";
            } else {
                r = decode_report(*bytes);
            }
            all_ok = all_ok && r["decoded"].get<bool>();
            arr.push_back(std::move(r));
        }
        Json o = Json::object();
        o["count"] = std::to_string(arr.size());
        o["transactions"] = std::move(arr);
        std::cout << o.dump(2) << "\n";
        if (!all_ok) throw CliError(kExitRejected, "at least one input is not a signed transaction (see the JSON)");
    });

    for (const char* type : {"transfer", "burn"}) {
        auto args = std::make_shared<BuildArgs>();
        args->type = type;
        auto* c = txc->add_subcommand(type, std::string("Build and sign a ") + type + " in one step");
        add_build_options(c, *args, false);
        c->add_flag("--yes", args->yes, "Sign without asking (required when not on a terminal)");
        c->add_option("--max-fee", args->max_fee, "Local fee limit (default 0.1 YAP, plus the account-creation part "
                                                   "for a recipient absent on the local chain)");
        c->callback([&ctx, args] {
            if (args->from.empty()) throw CliError(kExitUsage, "--from <key name> is required to sign");
            const auto body = build_body(ctx, *args);
            print_body(body);
            enforce_fee_limit(ctx, body, args->max_fee);
            const auto stx = sign_body(ctx, body, args->from, args->yes);
            const Bytes bytes = ycs::encode(stx);
            write_hex(ctx, args->out, bytes);
            print_ids(bytes);
            out("tx_file", args->out);
        });
    }
}

}  // namespace yap::cli
