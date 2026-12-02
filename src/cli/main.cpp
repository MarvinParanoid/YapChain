// SPDX-License-Identifier: Apache-2.0
//
// yap — YapChain command-line tool: local wallet, transactions and dev-chain (M1) and, with
// YAP_WITH_NETWORK, the network mode `yap network` (M2.6). Local commands never contact a node.
#include <CLI11.hpp>

#include <sys/resource.h>

#include <iostream>

#include "commands.hpp"
#include "yap/chain/store_layout.hpp"
#include "yap/common/fail_stop.hpp"
#include "yap/dev/dev_chain.hpp"
#include "yap/merkle/persistent_smt.hpp"
#include "yap/storage/store.hpp"
#include "yap/tx/transaction.hpp"

int main(int argc, char** argv) {
    using namespace yap::cli;
    // Never write secrets (decrypted seeds, passwords) to a core dump.
    const rlimit no_core{0, 0};
    ::setrlimit(RLIMIT_CORE, &no_core);
    CLI::App app{"yap — YapChain local tool. The economy is real, the value is questionable.\n"
                 "Exit codes: 0 ok, 1 usage, 2 rejected/invalid, 3 storage, 4 authentication, 5 internal;\n"
                 "network commands also: 6 network error, 7 not found, 8 unknown outcome, 9 execution failed,\n"
                 "10 chain mismatch."};
    app.require_subcommand(1);
    Context ctx;
    std::string home;
    std::string password_file;
    app.add_option("--home", home, "Data directory (default: $YAP_HOME or ~/.yapchain)");
    app.add_option("--password-file", password_file,
                   "Read the password from this file (mode 0600) instead of the terminal/stdin");
    app.add_flag("--force", ctx.force, "Allow overwriting existing output files");
    app.parse_complete_callback([&] {
        ctx.home = home.empty() ? default_home() : std::filesystem::path(home);
        ctx.password_file = password_file;
    });
    // Version discovery (integration contract v1, docs/integration-contract.md).
    const std::string commit = YAP_SOURCE_COMMIT;
    const std::string version_line = std::string("yap ") + YAP_VERSION + " (source commit " +
                                     (commit.empty() ? "not recorded" : commit) + ", transaction version " +
                                     std::to_string(yap::tx::kTxVersion) + ", integration contract " +
                                     std::to_string(kIntegrationContractVersion) + ")";
    app.set_version_flag("--version", version_line);
    bool version_json = false;
    auto* ver = app.add_subcommand("version", "Versions this yap implements (also: --version)");
    ver->add_flag("--json", version_json, "One JSON object");
    ver->callback([&] {
        if (!version_json) {
            std::cout << version_line << "\n";
            return;
        }
        std::cout << "{\n  \"yap\": \"" << YAP_VERSION << "\",\n  \"source_commit\": \"" << commit
                  << "\",\n  \"transaction_version\": \"" << yap::tx::kTxVersion
                  << "\",\n  \"integration_contract\": \"" << kIntegrationContractVersion
                  << "\",\n  \"cometbft\": \"v0.40.0\"\n}\n";
    });
    register_keys(app, ctx);
    register_tx(app, ctx);
    register_genesis(app, ctx);
    register_dev(app, ctx);
    register_query(app, ctx);
    register_storage(app, ctx);
#ifdef YAP_WITH_NETWORK
    register_network(app, ctx);
#endif

    try {
        app.parse(argc, argv);
        return kExitOk;
    } catch (const CLI::ParseError& e) {
        return app.exit(e) == 0 ? kExitOk : kExitUsage;
    } catch (const CliError& e) {
        std::cerr << "error: " << terminal_safe(e.what()) << "\n";
        return e.code();
    } catch (const yap::dev::BlockRejected& e) {
        std::cerr << "error: block rejected: " << terminal_safe(e.what()) << "\n";
        return kExitRejected;
    } catch (const yap::merkle::SmtCorruption& e) {
        std::cerr << "storage error: " << terminal_safe(e.what()) << "\n";
        return kExitStorage;
    } catch (const std::filesystem::filesystem_error& e) {
        std::cerr << "storage error: " << terminal_safe(e.what()) << "\n";
        return kExitStorage;
    } catch (const yap::chain::IncompatibleSchema& e) {
        std::cerr << "storage error: " << terminal_safe(e.what()) << "\n";
        return kExitStorage;
    } catch (const yap::storage::StorageError& e) {
        std::cerr << "storage error: " << terminal_safe(e.what()) << "\n";
        return kExitStorage;
    } catch (const yap::FailStop& e) {
        std::cerr << "fatal: " << terminal_safe(e.what()) << "\n";
        return kExitStorage;
    } catch (const std::exception& e) {
        std::cerr << "internal error: " << terminal_safe(e.what()) << "\n";
        return kExitInternal;
    }
}
