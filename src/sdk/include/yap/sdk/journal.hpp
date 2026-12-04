// SPDX-License-Identifier: Apache-2.0
//
// Durable transaction journal (yap::sdk_fs, M2.11a; SDK requirements R1): the signed bytes are on disk (file and
// directory entry fsync'ed) BEFORE they are broadcast, so a crash or an unknown outcome can always be resolved and only
// the identical bytes re-sent. Append-only JSON lines in a 0600 file; the last record of a tx_id wins. POSIX only (not
// in the portable core; a browser keeps the same records in IndexedDB).
//
// Concurrency: every append takes an exclusive flock(2) on the file and re-reads it first, so several processes (or
// several TxJournal objects) may share one journal; a TxJournal object itself is not thread-safe.
// Crash safety: a record is one write(2) of "<json>\n" followed by fsync; a torn last line (crash during an append,
// recognisable by the missing final newline) is truncated away under the lock before the next append. Any other
// unparsable or inconsistent line is corruption: Error(JournalCorrupt), never skipped silently. A record that would
// move a finally resolved entry back to a non-final state is ignored on read as well as on write.
// Cost: each load reads and verifies only the records appended since the previous load of this object.
#pragma once

#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include "yap/sdk/core.hpp"

namespace yap::sdk {

struct JournalEntry {
    std::string tx_id;
    std::string comet_hash;
    std::string hex;  ///< the exact signed bytes; every other identifying field is checked against them on load
    std::string chain_id;
    std::string sender;
    std::uint64_t nonce = 0;
    std::uint64_t expires_at_ms = 0;
    /// "signed" (persisted, not yet sent), then the latest broadcast status or outcome (accepted, unknown, pending,
    /// ...). Final states — executed, not_executed, superseded — are terminal: later updates are ignored.
    std::string state;
    std::string note;
};

class TxJournal {
public:
    /// Opens or creates the journal (the directory must exist; it is fsync'ed when the file is created). Rejects
    /// anything but a regular 0600 file owned by the user (no symlinks). Throws Error(JournalIo | JournalCorrupt).
    explicit TxJournal(std::filesystem::path path, std::string hrp = std::string(kTestnetHrp));

    /// Persists the signed transaction with state "signed" (fsync) unless the tx_id is already recorded (idempotent).
    /// Call before Node::broadcast.
    void record(const SignedTransaction& tx);
    /// Appends a state change (fsync). Throws Error(JournalCorrupt) if the tx_id was never recorded. A final state is
    /// never left: an update of a finally resolved entry is ignored and returns false.
    bool update(const std::string& tx_id, const std::string& state, const std::string& note = {});

    /// Re-reads the file (other processes may have appended).
    void refresh();
    [[nodiscard]] const JournalEntry* find(const std::string& tx_id) const;
    /// The verified signed transaction of an entry (decoded from its bytes). Throws Error(JournalCorrupt) if unknown.
    [[nodiscard]] SignedTransaction signed_transaction(const std::string& tx_id) const;
    /// Entries whose state is not final: to resolve (and, if still open, re-send the SAME bytes) after a restart.
    [[nodiscard]] std::vector<JournalEntry> unresolved() const;
    [[nodiscard]] static bool is_final(const std::string& state) noexcept;

private:
    void append(const JournalEntry& e, bool only_if_new);
    void load_from(int fd, bool repair_tail);
    std::filesystem::path path_;
    std::string hrp_;
    std::map<std::string, JournalEntry> entries_;
    std::uint64_t parsed_bytes_ = 0;  ///< verified prefix of the file (complete lines only)
    std::size_t parsed_lines_ = 0;
};

}  // namespace yap::sdk
