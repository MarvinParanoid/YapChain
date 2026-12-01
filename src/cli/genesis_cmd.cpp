// SPDX-License-Identifier: Apache-2.0
// yap genesis new|validate|hash
#include <CLI11.hpp>

#include <fstream>
#include <limits>
#include <map>
#include <type_traits>
#include <utility>
#include <memory>
#include <sstream>

#include "commands.hpp"
#include "yap/chain/engine.hpp"
#include "yap/chain/genesis.hpp"
#include "yap/common/hex.hpp"
#include "yap/state/state.hpp"
#include "yap/wallet/amount.hpp"

namespace yap::cli {

chain::Genesis load_genesis(const std::filesystem::path& path) {
    std::ifstream in(path);
    if (!in) throw CliError(kExitUsage, "cannot read " + path.string());
    std::stringstream ss;
    ss << in.rdbuf();
    auto g = chain::parse_genesis_json(ss.str());
    if (!g) throw CliError(kExitRejected, "invalid genesis " + path.string() + ": " + g.error());
    return std::move(g).value();
}

namespace {

struct NewArgs {
    std::string chain_id = "yapchain-dev-1";
    std::string time_ms = "1767225600000";  // fixed default: reproducible genesis files
    std::vector<std::string> accounts;
    std::vector<std::string> validators;
    std::vector<std::string> params;      ///< NAME=VALUE overrides of the testnet parameters (test networks)
    std::string testnet_allocation;       ///< faucet address: add the economics.md §3 allocation
    std::string out;
};

/// Applies one NAME=VALUE parameter override (decimal; every ChainParams v2 field).
void set_param(tx::ChainParams& p, const std::string& spec) {
    const auto eq = spec.find('=');
    if (eq == std::string::npos) throw CliError(kExitUsage, "--param expects NAME=VALUE, got '" + spec + "'");
    const std::string name = spec.substr(0, eq);
    const auto v = wallet::parse_decimal_u64(spec.substr(eq + 1));
    if (!v) throw CliError(kExitRejected, "invalid value in --param '" + spec + "' (decimal digits only)");
    auto narrow = [&](auto& field) {
        using T = std::remove_reference_t<decltype(field)>;
        if (*v > std::numeric_limits<T>::max()) throw CliError(kExitRejected, "--param '" + spec + "' out of range");
        field = static_cast<T>(*v);
    };
    if (name == "min_fee") narrow(p.min_fee);
    else if (name == "fee_burn_bps") narrow(p.fee_burn_bps);
    else if (name == "account_creation_fee") narrow(p.account_creation_fee);
    else if (name == "issuance_per_period") narrow(p.issuance_per_period);
    else if (name == "settlement_period_ms") narrow(p.settlement_period_ms);
    else if (name == "max_catchup_periods") narrow(p.max_catchup_periods);
    else if (name == "reward_validators_bps") narrow(p.reward_validators_bps);
    else if (name == "reward_pool_bps") narrow(p.reward_pool_bps);
    else if (name == "reward_treasury_bps") narrow(p.reward_treasury_bps);
    else if (name == "max_issuance") narrow(p.max_issuance);
    else if (name == "max_tx_bytes") narrow(p.max_tx_bytes);
    else if (name == "max_memo_bytes") narrow(p.max_memo_bytes);
    else if (name == "max_tx_ttl_ms") narrow(p.max_tx_ttl_ms);
    else if (name == "epoch_length_ms") narrow(p.epoch_length_ms);
    else if (name == "max_attestation_validity_s") narrow(p.max_attestation_validity_s);
    else if (name == "attestation_clock_skew_s") narrow(p.attestation_clock_skew_s);
    else if (name == "max_claims_per_subject_per_epoch") narrow(p.max_claims_per_subject_per_epoch);
    else throw CliError(kExitRejected, "unknown parameter in --param '" + spec + "'");
}

constexpr std::uint64_t kYap = 1'000'000;

chain::Genesis build_genesis(const NewArgs& a) {
    chain::Genesis g;
    g.chain_id = a.chain_id;
    const auto t = wallet::parse_decimal_u64(a.time_ms);
    if (!t) throw CliError(kExitRejected, "invalid --time-ms '" + a.time_ms + "' (decimal digits only)");
    g.genesis_time_ms = *t;
    g.params = tx::testnet_params();  // economics.md §8 (testnet only)
    for (const auto& spec : a.params) set_param(g.params, spec);
    for (const auto& spec : a.accounts) {
        const auto eq = spec.find('=');
        if (eq == std::string::npos) throw CliError(kExitUsage, "--account expects ADDRESS=AMOUNT, got '" + spec + "'");
        auto id = crypto::decode_address(spec.substr(0, eq), crypto::kTestnetHrp);
        if (!id) throw CliError(kExitRejected, "invalid address in --account '" + spec + "'");
        const auto amount = wallet::parse_amount(spec.substr(eq + 1));
        if (!amount) throw CliError(kExitRejected, "invalid amount in --account '" + spec + "'");
        g.accounts.push_back({*id, *amount});
    }
    std::sort(g.accounts.begin(), g.accounts.end(), [](const auto& x, const auto& y) { return x.account_id < y.account_id; });
    for (const auto& spec : a.validators) {
        // PUBKEY_HEX:POWER:REWARD_ADDRESS:NAME (the name may contain ':')
        std::vector<std::string> parts;
        std::size_t start = 0;
        for (int i = 0; i < 3; ++i) {
            const auto c = spec.find(':', start);
            if (c == std::string::npos) throw CliError(kExitUsage, "--validator expects PUBKEY:POWER:REWARD_ADDRESS:NAME");
            parts.push_back(spec.substr(start, c - start));
            start = c + 1;
        }
        parts.push_back(spec.substr(start));
        auto pk = from_hex_fixed<32>(parts[0]);
        if (!pk) throw CliError(kExitRejected, "validator public key must be 64 lowercase hex characters");
        const auto power = wallet::parse_decimal_u64(parts[1]);  // a plain integer, never a YAP amount
        auto reward = crypto::decode_address(parts[2], crypto::kTestnetHrp);
        if (!power || !reward) throw CliError(kExitRejected, "invalid --validator '" + spec + "'");
        g.validators.push_back({*pk, *power, *reward, parts[3]});
    }
    std::sort(g.validators.begin(), g.validators.end(), [](const auto& x, const auto& y) {
        return state::consensus_address(x.consensus_pubkey) < state::consensus_address(y.consensus_pubkey);
    });
    if (!a.testnet_allocation.empty()) {
        // economics.md §3: Treasury 80 M, Rewards Pool 60 M, faucet 50 M, initial operators 10 M split by power
        // (largest remainders, ties by consensus address; protocol.md §11.5). Genesis only, never repeated.
        const auto faucet = crypto::decode_address(a.testnet_allocation, crypto::kTestnetHrp);
        if (!faucet) throw CliError(kExitRejected, "invalid faucet address in --testnet-allocation");
        std::map<crypto::AccountId, std::uint64_t> add{
            {crypto::system_account_id(crypto::kTreasuryAccountName), 80'000'000 * kYap},
            {crypto::system_account_id(crypto::kRewardsPoolAccountName), 60'000'000 * kYap},
            {*faucet, 50'000'000 * kYap}};
        std::vector<std::pair<state::ConsensusAddress, std::uint64_t>> powers;
        std::map<state::ConsensusAddress, crypto::AccountId> reward_of;
        for (const auto& v : g.validators) {
            powers.emplace_back(state::consensus_address(v.consensus_pubkey), v.power);
            reward_of[state::consensus_address(v.consensus_pubkey)] = v.reward_account;
        }
        if (powers.empty()) throw CliError(kExitUsage, "--testnet-allocation needs at least one --validator");
        for (const auto& [addr, amount] : chain::operator_allocation(10'000'000 * kYap, powers)) {
            add[reward_of.at(addr)] += amount;
        }
        for (auto& acc : g.accounts) {
            if (const auto it = add.find(acc.account_id); it != add.end()) {
                acc.balance += it->second;  // validate_genesis checks the sums
                add.erase(it);
            }
        }
        for (const auto& [id, amount] : add) g.accounts.push_back({id, amount});
        std::sort(g.accounts.begin(), g.accounts.end(),
                  [](const auto& x, const auto& y) { return x.account_id < y.account_id; });
    }
    if (auto err = chain::validate_genesis(g); !err.empty()) throw CliError(kExitRejected, "genesis invalid: " + err);
    return g;
}

Hash32 initial_root(const chain::Genesis& g) {
    storage::MemoryStore store;
    chain::Engine e(store);
    return e.init_chain(g);
}

}  // namespace

void register_genesis(CLI::App& app, Context& /*ctx*/) {
    auto* gen = app.add_subcommand("genesis", "Create and check genesis files (protocol.md §11)");
    gen->require_subcommand(1);

    auto a = std::make_shared<NewArgs>();
    auto* n = gen->add_subcommand("new", "Write a genesis file with testnet parameters");
    n->add_option("--chain-id", a->chain_id, "Chain id")->capture_default_str();
    n->add_option("--time-ms", a->time_ms, "Genesis time, unix ms")->capture_default_str();
    n->add_option("--account", a->accounts, "ADDRESS=AMOUNT (repeatable)");
    n->add_option("--validator", a->validators, "PUBKEY_HEX:POWER:REWARD_ADDRESS:NAME (repeatable)")->required();
    n->add_option("--param", a->params, "NAME=VALUE: override one testnet parameter (repeatable; test networks)");
    n->add_option("--testnet-allocation", a->testnet_allocation,
                  "FAUCET_ADDRESS: add the testnet genesis allocation (economics.md §3: Treasury 80 M, Rewards Pool "
                  "60 M, faucet 50 M, initial operators 10 M by power to their reward accounts)");
    n->add_option("--out", a->out, "Output file")->required();
    n->callback([a] {
        const auto g = build_genesis(*a);
        const auto text = chain::to_genesis_json(g);
        write_file_bytes(a->out, as_bytes(text));  // never overwrites (O_EXCL)
        out("genesis_file", a->out);
        out("genesis_hash", to_hex(chain::genesis_hash(g)));
    });

    auto file = std::make_shared<std::string>();
    auto* v = gen->add_subcommand("validate", "Strictly parse and validate a genesis file");
    v->add_option("file", *file, "Genesis JSON")->required();
    v->callback([file] {
        const auto g = load_genesis(*file);
        std::uint64_t supply = 0;
        for (const auto& acc : g.accounts) supply += acc.balance;  // validated: no overflow
        out("valid", "yes");
        out("chain_id", g.chain_id);
        out("accounts", g.accounts.size());
        out("validators", g.validators.size());
        out("issuers", g.issuers.size());
        out("total_supply", wallet::format_amount(supply));
        out("genesis_hash", to_hex(chain::genesis_hash(g)));
    });

    auto hfile = std::make_shared<std::string>();
    auto* h = gen->add_subcommand("hash", "Print the genesis hash and the initial state root");
    h->add_option("file", *hfile, "Genesis JSON")->required();
    h->callback([hfile] {
        const auto g = load_genesis(*hfile);
        out("genesis_hash", to_hex(chain::genesis_hash(g)));
        out("initial_state_root", to_hex(initial_root(g)));
    });
}

}  // namespace yap::cli
