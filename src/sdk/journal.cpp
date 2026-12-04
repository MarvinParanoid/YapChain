// SPDX-License-Identifier: Apache-2.0
#include "yap/sdk/journal.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <nlohmann/json.hpp>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "yap/common/hex.hpp"
#include "yap/wallet/amount.hpp"

namespace yap::sdk {

namespace {
using Json = nlohmann::json;

[[noreturn]] void io_fail(const std::string& what) {
    throw Error(ErrorCode::JournalIo, what + ": " + std::strerror(errno));
}

/// An open file descriptor with an exclusive flock, closed (and unlocked) on scope exit.
class LockedFd {
public:
    LockedFd(const std::filesystem::path& p, int flags) : fd_(::open(p.c_str(), flags | O_CLOEXEC | O_NOFOLLOW, 0600)) {
        if (fd_ < 0) io_fail("cannot open the journal " + p.string());
        while (::flock(fd_, LOCK_EX) != 0) {
            if (errno != EINTR) {
                const int e = errno;
                ::close(fd_);
                errno = e;
                io_fail("cannot lock the journal " + p.string());
            }
        }
        struct stat st {};
        if (::fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::getuid() || (st.st_mode & 077) != 0 ||
            st.st_nlink != 1) {
            ::close(fd_);
            throw Error(ErrorCode::JournalIo,
                        "the journal " + p.string() + " must be a regular 0600 file owned by the user with one link");
        }
    }
    ~LockedFd() { ::close(fd_); }
    LockedFd(const LockedFd&) = delete;
    LockedFd& operator=(const LockedFd&) = delete;
    [[nodiscard]] int fd() const noexcept { return fd_; }

private:
    int fd_;
};

std::string read_from(int fd, off_t off) {
    std::string out;
    char buf[65536];
    for (;;) {
        const auto n = ::pread(fd, buf, sizeof buf, off);
        if (n < 0) {
            if (errno == EINTR) continue;
            io_fail("journal read");
        }
        if (n == 0) break;
        out.append(buf, static_cast<std::size_t>(n));
        off += n;
    }
    return out;
}

void sync_dir(const std::filesystem::path& file) {
    const auto dir = file.has_parent_path() ? file.parent_path() : std::filesystem::path(".");
    const int d = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (d < 0) io_fail("cannot open the journal directory " + dir.string());
    const int rc = ::fsync(d);
    ::close(d);
    if (rc != 0) io_fail("journal directory fsync");
}

Json to_json(const JournalEntry& e) {
    return Json{{"tx_id", e.tx_id}, {"comet_hash", e.comet_hash}, {"hex", e.hex}, {"chain_id", e.chain_id},
                {"sender", e.sender}, {"nonce", std::to_string(e.nonce)}, {"expires_at_ms", std::to_string(e.expires_at_ms)},
                {"state", e.state}, {"note", e.note}};
}

[[noreturn]] void corrupt(std::size_t line, const std::string& why) {
    throw Error(ErrorCode::JournalCorrupt, "journal line " + std::to_string(line) + ": " + why);
}

std::string jstr(const Json& j, const char* k, std::size_t line) {
    if (!j.contains(k) || !j[k].is_string()) corrupt(line, std::string("missing string '") + k + "'");
    return j[k].get<std::string>();
}
std::uint64_t ju64(const Json& j, const char* k, std::size_t line) {
    const auto v = wallet::parse_decimal_u64(jstr(j, k, line));
    if (!v) corrupt(line, std::string("'") + k + "' is not a decimal u64");
    return *v;
}

/// Parses and verifies one record: every identifying field must agree with the signed bytes.
JournalEntry parse_entry(const std::string& text, std::size_t line, std::string_view hrp) {
    const auto j = Json::parse(text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) corrupt(line, "not a JSON object");
    JournalEntry e;
    e.tx_id = jstr(j, "tx_id", line);
    e.comet_hash = jstr(j, "comet_hash", line);
    e.hex = jstr(j, "hex", line);
    e.chain_id = jstr(j, "chain_id", line);
    e.sender = jstr(j, "sender", line);
    e.nonce = ju64(j, "nonce", line);
    e.expires_at_ms = ju64(j, "expires_at_ms", line);
    e.state = jstr(j, "state", line);
    e.note = jstr(j, "note", line);
    const auto bytes = from_hex(e.hex);
    if (!bytes) corrupt(line, "'hex' is not hex");
    try {
        const auto t = SignedTransaction::from_bytes(bytes.value(), hrp);
        if (t.tx_id != e.tx_id || t.comet_hash != e.comet_hash || t.chain_id != e.chain_id || t.sender.str() != e.sender ||
            t.nonce != e.nonce || t.expires_at_ms != e.expires_at_ms) {
            corrupt(line, "fields disagree with the signed bytes");
        }
    } catch (const Error& err) {
        if (err.code() == ErrorCode::JournalCorrupt) throw;
        corrupt(line, std::string("signed bytes: ") + err.what());
    }
    return e;
}
}  // namespace

TxJournal::TxJournal(std::filesystem::path path, std::string hrp) : path_(std::move(path)), hrp_(std::move(hrp)) {
    LockedFd f(path_, O_RDWR | O_CREAT);
    // Always: the creating process may have crashed before syncing the new directory entry (cheap).
    if (::fsync(f.fd()) != 0) io_fail("journal fsync");
    sync_dir(path_);
    load_from(f.fd(), true);
}

void TxJournal::load_from(int fd, bool repair_tail) {
    struct stat st {};
    if (::fstat(fd, &st) != 0) io_fail("journal fstat");
    if (static_cast<std::uint64_t>(st.st_size) < parsed_bytes_) {
        // Shorter than what was already parsed: not this journal's append-only history any more. Parse it all again.
        parsed_bytes_ = 0;
        parsed_lines_ = 0;
        entries_.clear();
    }
    // Only bytes appended since the last load are read and verified (lines before parsed_bytes_ never change: a tail
    // repair removes only an incomplete line after the last newline).
    std::string data = read_from(fd, static_cast<off_t>(parsed_bytes_));
    if (!data.empty() && data.back() != '\n') {
        // A torn last record (crash inside an append). Only a missing final newline identifies it; drop it.
        if (!repair_tail) throw Error(ErrorCode::JournalCorrupt, "journal has a torn tail");
        const auto keep = data.rfind('\n');
        const auto len = keep == std::string::npos ? 0 : keep + 1;
        if (::ftruncate(fd, static_cast<off_t>(parsed_bytes_ + len)) != 0 || ::fsync(fd) != 0) io_fail("journal tail repair");
        data.resize(len);
    }
    auto entries = entries_;
    std::size_t line = parsed_lines_, pos = 0;
    while (pos < data.size()) {
        const auto nl = data.find('\n', pos);
        const std::string text = data.substr(pos, nl - pos);
        pos = nl + 1;
        ++line;
        if (text.empty()) continue;
        auto e = parse_entry(text, line, hrp_);
        const auto it = entries.find(e.tx_id);
        if (it != entries.end()) {
            if (it->second.hex != e.hex) corrupt(line, "another transaction under the same tx_id");
            if (is_final(it->second.state)) {
                // Final states are terminal on read too: a later record may only repeat the same final state.
                if (is_final(e.state) && e.state != it->second.state) corrupt(line, "a second, different final state");
                continue;
            }
        }
        entries[e.tx_id] = std::move(e);
    }
    entries_ = std::move(entries);
    parsed_bytes_ += data.size();
    parsed_lines_ = line;
}

void TxJournal::refresh() {
    LockedFd f(path_, O_RDWR);
    load_from(f.fd(), true);
}

void TxJournal::append(const JournalEntry& e, bool only_if_new) {
    LockedFd f(path_, O_RDWR | O_APPEND);
    load_from(f.fd(), true);  // see what other writers appended; repair a torn tail before writing after it
    if (const auto it = entries_.find(e.tx_id); it != entries_.end()) {
        if (only_if_new) return;
        if (is_final(it->second.state)) return;
    } else if (!only_if_new) {
        throw Error(ErrorCode::JournalCorrupt, "journal: unknown tx_id " + e.tx_id);
    }
    const std::string line = to_json(e).dump() + "\n";
    std::size_t off = 0;
    while (off < line.size()) {
        const auto w = ::write(f.fd(), line.data() + off, line.size() - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            io_fail("journal write");
        }
        off += static_cast<std::size_t>(w);
    }
    if (::fsync(f.fd()) != 0) io_fail("journal fsync");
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
                        .note = {}},
           true);
}

bool TxJournal::update(const std::string& tx_id, const std::string& state, const std::string& note) {
    if (entries_.find(tx_id) == entries_.end()) refresh();
    const auto it = entries_.find(tx_id);
    if (it == entries_.end()) throw Error(ErrorCode::JournalCorrupt, "journal: unknown tx_id " + tx_id);
    JournalEntry e = it->second;
    e.state = state;
    e.note = note;
    append(e, false);
    const auto& now = entries_.at(tx_id);
    return now.state == state && now.note == note;
}

const JournalEntry* TxJournal::find(const std::string& tx_id) const {
    const auto it = entries_.find(tx_id);
    return it == entries_.end() ? nullptr : &it->second;
}

SignedTransaction TxJournal::signed_transaction(const std::string& tx_id) const {
    const auto* e = find(tx_id);
    if (e == nullptr) throw Error(ErrorCode::JournalCorrupt, "journal: unknown tx_id " + tx_id);
    return SignedTransaction::from_bytes(from_hex(e->hex).value(), hrp_);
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
