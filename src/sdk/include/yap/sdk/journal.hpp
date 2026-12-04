// SPDX-License-Identifier: Apache-2.0
//
// Durable transaction journal (yap::sdk_fs, M2.11a; SDK requirements R1): the signed bytes are on disk (fsync)
// BEFORE they are broadcast, so a crash or an unknown outcome can always be resolved and only the identical bytes
// re-sent. Append-only JSON lines in a 0600 file; the last record of a tx_id wins. POSIX only (not in the portable
// core; a browser keeps the same records in IndexedDB).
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
    std::string hex;  ///< the exact signed bytes
    std::string chain_id;
    std::string sender;
    std::uint64_t nonce = 0;
    std::uint64_t expires_at_ms = 0;
    /// "signed" (persisted, not yet sent), then the latest broadcast status or outcome
    /// (accepted, unknown, executed, not_executed, superseded, ...). Only executed / not_executed / superseded are final.
    std::string state;
    std::string note;
};

class TxJournal {
public:
    /// Opens or creates the journal; the directory must exist. Rejects a file readable by group/others.
    explicit TxJournal(std::filesystem::path path);

    /// Persists the signed transaction with state "signed" (fsync). Call before Node::broadcast.
    void record(const SignedTransaction& tx);
    /// Appends a state change (fsync). Throws if the tx_id was never recorded.
    void update(const std::string& tx_id, const std::string& state, const std::string& note = {});

    [[nodiscard]] const JournalEntry* find(const std::string& tx_id) const;
    /// Entries whose state is not final: to resolve (and, if still open, re-send the SAME bytes) after a restart.
    [[nodiscard]] std::vector<JournalEntry> unresolved() const;
    [[nodiscard]] static bool is_final(const std::string& state) noexcept;

private:
    void append(const JournalEntry& e);
    std::filesystem::path path_;
    std::map<std::string, JournalEntry> entries_;
};

}  // namespace yap::sdk
