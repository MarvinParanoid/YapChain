// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

#include "yap/sdk/journal.hpp"

using namespace yap::sdk;
namespace fs = std::filesystem;

namespace {
struct TempDir {
    fs::path p;
    TempDir() {
        std::string tmpl = (fs::temp_directory_path() / "yap-sdk-journal-XXXXXX").string();
        p = ::mkdtemp(tmpl.data());
    }
    ~TempDir() { fs::remove_all(p); }
};
SignedTransaction tx(std::uint64_t nonce) {
    const auto a = Account::from_seed(yap::crypto::Seed{});
    return sign_transfer(a, TransferSpec{.chain_id = "yapchain-testnet-2", .to = a.address(), .amount = Amount{1},
                                         .nonce = nonce, .fee = 1000, .expires_at_ms = 5, .memo = {}});
}
}  // namespace

TEST_CASE("journal persists signed bytes and states across reopen", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    const auto t1 = tx(1), t2 = tx(2);
    {
        TxJournal j(path);
        j.record(t1);
        j.record(t2);
        j.update(t1.tx_id, "executed");
        CHECK_THROWS(j.update(std::string(64, 'f'), "executed"));
    }
    struct stat st {};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    TxJournal j(path);
    REQUIRE(j.find(t1.tx_id) != nullptr);
    CHECK(j.find(t1.tx_id)->state == "executed");
    CHECK(j.find(t2.tx_id)->hex == t2.hex());
    const auto u = j.unresolved();
    REQUIRE(u.size() == 1);
    CHECK(u[0].tx_id == t2.tx_id);
}

TEST_CASE("journal tolerates a torn last line but not corruption elsewhere", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    {
        TxJournal j(path);
        j.record(tx(1));
    }
    { std::ofstream(path, std::ios::app) << "{\"tx_id\": \"ab"; }
    CHECK_NOTHROW(TxJournal(path));
    { std::ofstream(path, std::ios::app) << "\n" << "{}" << "\n" << "garbage\n" << "{\"x\":1}\n"; }
    CHECK_THROWS(TxJournal(path));
}

TEST_CASE("journal refuses a group/other-readable file", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    { std::ofstream(path) << ""; }
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read);
    CHECK_THROWS(TxJournal(path));
}
