// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <chrono>
#include <functional>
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
void append_raw(const fs::path& p, const std::string& s) { std::ofstream(p, std::ios::app | std::ios::binary) << s; }
ErrorCode code_of(const std::function<void()>& f) {
    try {
        f();
    } catch (const Error& e) {
        return e.code();
    }
    FAIL("no yap::sdk::Error thrown");
    return ErrorCode::InvalidAmount;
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
        CHECK(j.update(t1.tx_id, "executed"));
        CHECK(code_of([&] { (void)j.update(std::string(64, 'f'), "executed"); }) == ErrorCode::JournalCorrupt);
    }
    struct stat st {};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    TxJournal j(path);
    REQUIRE(j.find(t1.tx_id) != nullptr);
    CHECK(j.find(t1.tx_id)->state == "executed");
    CHECK(j.signed_transaction(t2.tx_id).bytes == t2.bytes);
    const auto u = j.unresolved();
    REQUIRE(u.size() == 1);
    CHECK(u[0].tx_id == t2.tx_id);
}

TEST_CASE("record is idempotent and final states are terminal", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    const auto t = tx(1);
    TxJournal j(path);
    j.record(t);
    CHECK(j.update(t.tx_id, "accepted"));
    j.record(t);  // no new "signed" record, the state stays
    CHECK(j.find(t.tx_id)->state == "accepted");
    CHECK(j.update(t.tx_id, "not_executed", "proof"));
    CHECK_FALSE(j.update(t.tx_id, "unknown"));
    CHECK(TxJournal(path).find(t.tx_id)->state == "not_executed");
}

TEST_CASE("a torn last line is repaired, also when appending after it", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    const auto t1 = tx(1), t2 = tx(2);
    { TxJournal(path).record(t1); }
    append_raw(path, "{\"tx_id\": \"ab");  // crash inside an append
    {
        TxJournal j(path);
        j.record(t2);  // appends after the repaired tail
    }
    TxJournal j(path);  // reopening must work (review finding H1)
    CHECK(j.find(t1.tx_id) != nullptr);
    CHECK(j.find(t2.tx_id) != nullptr);
}

TEST_CASE("corruption is reported, never skipped", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    const auto t = tx(1);
    { TxJournal(path).record(t); }
    const std::string good = [&] {
        std::ifstream in(path);
        std::string l;
        std::getline(in, l);
        return l;
    }();
    auto replace = [&](const std::string& from, const std::string& to) {
        auto bad = good;
        bad.replace(bad.find(from), from.size(), to);
        std::ofstream(path, std::ios::trunc) << good << "\n" << bad << "\n";
        ::chmod(path.c_str(), 0600);
    };
    append_raw(path, "garbage\n");
    CHECK(code_of([&] { TxJournal j(path); }) == ErrorCode::JournalCorrupt);
    replace("\"nonce\":\"1\"", "\"nonce\":\"-1\"");
    CHECK(code_of([&] { TxJournal j(path); }) == ErrorCode::JournalCorrupt);
    replace("\"nonce\":\"1\"", "\"nonce\":\"2\"");  // disagrees with the signed bytes
    CHECK(code_of([&] { TxJournal j(path); }) == ErrorCode::JournalCorrupt);
    replace("\"expires_at_ms\":\"5\"", "\"expires_at_ms\":\"5abc\"");
    CHECK(code_of([&] { TxJournal j(path); }) == ErrorCode::JournalCorrupt);
    std::ofstream(path, std::ios::trunc) << "{}\n";
    CHECK(code_of([&] { TxJournal j(path); }) == ErrorCode::JournalCorrupt);
}

TEST_CASE("two journal objects on one file see each other's records", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    const auto t1 = tx(1), t2 = tx(2);
    TxJournal a(path), b(path);
    a.record(t1);
    b.record(t2);
    CHECK(b.find(t1.tx_id) != nullptr);  // b re-read the file under the lock before appending
    CHECK(a.update(t1.tx_id, "executed"));
    CHECK_FALSE(b.update(t1.tx_id, "unknown"));  // b's stale view cannot move a final state back
    a.refresh();
    CHECK(a.find(t1.tx_id)->state == "executed");
    CHECK(a.find(t2.tx_id) != nullptr);
}

TEST_CASE("journal refuses unsafe files", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    { std::ofstream(path) << ""; }
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read);
    CHECK(code_of([&] { TxJournal j(path); }) == ErrorCode::JournalIo);
    const auto link = d.p / "link.jsonl";
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write);
    fs::create_symlink(path, link);
    CHECK(code_of([&] { TxJournal j(link); }) == ErrorCode::JournalIo);
    CHECK(code_of([&] { TxJournal j(d.p / "missing-dir" / "j.jsonl"); }) == ErrorCode::JournalIo);
}

TEST_CASE("final states stay final on read (review M-E)", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    const auto t = tx(1);
    {
        TxJournal j(path);
        j.record(t);
        CHECK(j.update(t.tx_id, "executed"));
    }
    std::string first;
    {
        std::ifstream in(path);
        std::getline(in, first);  // the "signed" record
    }
    append_raw(path, first + "\n");  // an old writer re-appends the non-final record
    CHECK(TxJournal(path).find(t.tx_id)->state == "executed");
    auto other_final = first;
    other_final.replace(other_final.find("\"state\":\"signed\""), 16, "\"state\":\"superseded\"");
    append_raw(path, other_final + "\n");
    CHECK(code_of([&] { TxJournal j(path); }) == ErrorCode::JournalCorrupt);  // two different final states
}

TEST_CASE("journal loads incrementally (review M-D) and refuses hard links", "[sdk][journal]") {
    TempDir d;
    const auto path = d.p / "j.jsonl";
    TxJournal j(path);
    const auto start = std::chrono::steady_clock::now();
    for (std::uint64_t n = 0; n < 1500; ++n) j.record(tx(n));
    const auto secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    CHECK(TxJournal(path).unresolved().size() == 1500);
    CHECK(secs < 60.0);  // quadratic re-verification took minutes for this size
    fs::create_hard_link(path, d.p / "hard.jsonl");
    CHECK(code_of([&] { TxJournal x(path); }) == ErrorCode::JournalIo);
}

TEST_CASE("an unreadable directory is a journal error, not a filesystem exception (review L1)", "[sdk][journal]") {
    if (::geteuid() == 0) SKIP("root ignores directory permissions");
    TempDir d;
    const auto dir = d.p / "locked";
    fs::create_directory(dir);
    fs::permissions(dir, fs::perms::none);
    CHECK(code_of([&] { TxJournal j(dir / "j.jsonl"); }) == ErrorCode::JournalIo);
    fs::permissions(dir, fs::perms::owner_all);
}
