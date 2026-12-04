// SPDX-License-Identifier: Apache-2.0
#include "yap/sdk/journal.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace yap::sdk {

namespace {
using Json = nlohmann::json;

[[noreturn]] void sys_fail(const std::string& what) { throw std::runtime_error(what + ": " + std::strerror(errno)); }

Json to_json(const JournalEntry& e) {
    return Json{{"tx_id", e.tx_id}, {"comet_hash", e.comet_hash}, {"hex", e.hex}, {"chain_id", e.chain_id},
                {"sender", e.sender}, {"nonce", std::to_string(e.nonce)}, {"expires_at_ms", std::to_string(e.expires_at_ms)},
                {"state", e.state}, {"note", e.note}};
}
JournalEntry from_json(const Json& j) {
    JournalEntry e;
    e.tx_id = j.at("tx_id").get<std::string>();
    e.comet_hash = j.at("comet_hash").get<std::string>();
    e.hex = j.at("hex").get<std::string>();
    e.chain_id = j.at("chain_id").get<std::string>();
    e.sender = j.at("sender").get<std::string>();
    e.nonce = std::stoull(j.at("nonce").get<std::string>());
    e.expires_at_ms = std::stoull(j.at("expires_at_ms").get<std::string>());
    e.state = j.at("state").get<std::string>();
    e.note = j.at("note").get<std::string>();
    return e;
}
}  // namespace

TxJournal::TxJournal(std::filesystem::path path) : path_(std::move(path)) {
    const int fd = ::open(path_.c_str(), O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) sys_fail("cannot open the journal " + path_.string());
    struct stat st {};
    const bool ok = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == ::getuid() && (st.st_mode & 077) == 0;
    ::close(fd);
    if (!ok) throw std::runtime_error("the journal " + path_.string() + " must be a regular 0600 file owned by the user");
    std::ifstream in(path_);
    std::string line;
    std::size_t n = 0;
    while (std::getline(in, line)) {
        ++n;
        if (line.empty()) continue;
        const auto j = Json::parse(line, nullptr, false);
        if (j.is_discarded() || !j.is_object()) {
            // A torn last line (crash during append) is ignored; corruption elsewhere is an error.
            if (in.peek() == EOF) break;
            throw std::runtime_error("the journal " + path_.string() + " is corrupt at line " + std::to_string(n));
        }
        auto e = from_json(j);
        entries_[e.tx_id] = std::move(e);
    }
}

void TxJournal::append(const JournalEntry& e) {
    const std::string line = "\n" + to_json(e).dump() + "\n";  // leading newline isolates a torn previous line
    const int fd = ::open(path_.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) sys_fail("cannot open the journal " + path_.string());
    std::size_t off = 0;
    while (off < line.size()) {
        const auto w = ::write(fd, line.data() + off, line.size() - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            sys_fail("journal write");
        }
        off += static_cast<std::size_t>(w);
    }
    if (::fsync(fd) != 0) {
        ::close(fd);
        sys_fail("journal fsync");
    }
    ::close(fd);
    entries_[e.tx_id] = e;
}

void TxJournal::record(const SignedTransaction& tx) {
    append(JournalEntry{.tx_id = tx.tx_id,
                        .comet_hash = tx.comet_hash,
                        .hex = tx.hex(),
                        .chain_id = tx.chain_id,
                        .sender = tx.sender.str(),
                        .nonce = tx.nonce,
                        .expires_at_ms = tx.expires_at_ms,
                        .state = "signed",
                        .note = {}});
}

void TxJournal::update(const std::string& tx_id, const std::string& state, const std::string& note) {
    const auto it = entries_.find(tx_id);
    if (it == entries_.end()) throw std::runtime_error("journal: unknown tx_id " + tx_id);
    auto e = it->second;
    e.state = state;
    e.note = note;
    append(e);
}

const JournalEntry* TxJournal::find(const std::string& tx_id) const {
    const auto it = entries_.find(tx_id);
    return it == entries_.end() ? nullptr : &it->second;
}

bool TxJournal::is_final(const std::string& state) noexcept {
    return state == "executed" || state == "not_executed" || state == "superseded";
}

std::vector<JournalEntry> TxJournal::unresolved() const {
    std::vector<JournalEntry> out;
    for (const auto& [id, e] : entries_) {
        if (!is_final(e.state)) out.push_back(e);
    }
    return out;
}

}  // namespace yap::sdk
