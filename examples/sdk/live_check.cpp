// SPDX-License-Identifier: Apache-2.0
// yap::sdk on a live network (M2.11a; driven by tests/integration/test_live_sdk.py). Each command prints one JSON line.
//
//   live_check <rpc> <chain_id> <genesis_hash> <command> [args]
//     identity
//     transfer <keystore> <password_file> <journal> <to> <amount> <window_s> <heartbeat_s> [nonce_offset]
//         prepare → sign → journal → broadcast (once); prints the broadcast status and the ids
//     resend <journal> <tx_id>        the SAME bytes from the journal, once
//     resolve <journal> <tx_id>       §6.2/§6.3 outcome on this node; journal updated
//     sign-same-nonce <keystore> <password_file> <journal> <to> <amount> <nonce> <window_s> <heartbeat_s>
//     balance <address>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>

#include "yap/common/hex.hpp"
#include "yap/sdk/journal.hpp"
#include "yap/sdk/node.hpp"

using namespace yap;
using namespace yap::sdk;
using Json = nlohmann::json;

namespace {
std::string slurp(const std::string& path) {
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}
std::string trim(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}
SignedTransaction from_journal(const TxJournal& j, const std::string& tx_id) {
    const auto* e = j.find(tx_id);
    if (e == nullptr) throw std::runtime_error("not in the journal: " + tx_id);
    return SignedTransaction::from_bytes(from_hex(e->hex).value());
}
Json broadcast_json(const SignedTransaction& tx, const BroadcastReport& b) {
    return Json{{"status", std::string(to_string(b.status))}, {"code", b.check_tx_code}, {"detail", b.detail},
                {"tx_id", tx.tx_id}, {"comet_hash", tx.comet_hash}, {"nonce", std::to_string(tx.nonce)},
                {"fee", std::to_string(tx.fee)}, {"expires_at_ms", std::to_string(tx.expires_at_ms)}};
}
}  // namespace

int main(int argc, char** argv) {
    if (argc < 5) {
        std::cerr << "usage: live_check <rpc> <chain_id> <genesis_hash> <command> [args]\n";
        return 64;
    }
    const std::vector<std::string> a(argv, argv + argc);
    try {
        Node node(a[1], ChainIdentity{a[2], a[3]});
        const std::string& cmd = a[4];
        Json out;
        if (cmd == "identity") {
            const auto c = node.verify_identity();
            out = {{"height", std::to_string(c.height)}, {"time_ms", std::to_string(c.last_block_time_ms)}};
        } else if (cmd == "transfer" || cmd == "sign-same-nonce") {
            const bool same = cmd == "sign-same-nonce";
            const auto acct = Account::unlock(slurp(a[5]), trim(slurp(a[6])));
            TxJournal journal(a[7]);
            const auto to = Address::parse(a[8]);
            PrepareOptions o;
            o.window_s = std::stoull(a[same ? 11 : 10]);
            o.heartbeat_s = std::stoull(a[same ? 12 : 11]);
            const auto from = acct.address();
            if (same) {
                o.nonce = std::stoull(a[10]);
            } else if (a.size() > 12) {
                o.nonce = node.account(from).nonce + std::stoull(a[12]);
            }
            const auto p = node.prepare_transfer(from, to, Amount::parse(a[9]), o);
            const auto tx = sign_transfer(acct, p.spec);
            journal.record(tx);  // durable before it leaves this process (R1)
            const auto b = node.broadcast(tx);
            journal.update(tx.tx_id, std::string(to_string(b.status)), b.detail);
            out = broadcast_json(tx, b);
            out["recipient_exists"] = p.recipient_exists;
        } else if (cmd == "resend") {
            TxJournal journal(a[5]);
            const auto tx = from_journal(journal, a[6]);
            const auto b = node.broadcast(tx);
            journal.update(tx.tx_id, std::string(to_string(b.status)), b.detail);
            out = broadcast_json(tx, b);
        } else if (cmd == "resolve") {
            TxJournal journal(a[5]);
            const auto tx = from_journal(journal, a[6]);
            const auto r = node.resolve(tx);
            if (r.outcome != Outcome::Pending) journal.update(tx.tx_id, std::string(to_string(r.outcome)), r.reason);
            out = {{"outcome", std::string(to_string(r.outcome))}, {"reason", r.reason},
                   {"executed_tx_id", r.executed_tx_id}, {"executed_height", std::to_string(r.executed_height)},
                   {"observed_height", std::to_string(r.observed_height)},
                   {"observed_time_ms", std::to_string(r.observed_time_ms)},
                   {"unresolved", journal.unresolved().size()}};
        } else if (cmd == "balance") {
            const auto acc = node.account(Address::parse(a[5]));
            out = {{"exists", acc.exists}, {"balance", std::to_string(acc.balance)}, {"nonce", std::to_string(acc.nonce)},
                   {"height", std::to_string(acc.height)}};
        } else {
            std::cerr << "unknown command " << cmd << "\n";
            return 64;
        }
        std::cout << out.dump() << "\n";
        return 0;
    } catch (const Error& e) {
        std::cout << Json{{"error", std::string(to_string(e.code()))}, {"message", e.what()}}.dump() << "\n";
        return 3;
    } catch (const std::exception& e) {
        std::cout << Json{{"error", "exception"}, {"message", e.what()}}.dump() << "\n";
        return 4;
    }
}
