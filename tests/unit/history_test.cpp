// SPDX-License-Identifier: Apache-2.0
//
// Schema 2 (ADR-0036): exact invariants I1–I7 at start-up and in verify-state, the transaction history indexes,
// and the level-1 history check against a block store (D16).
#include <catch2/catch_test_macros.hpp>

#include <algorithm>

#include "temp_dir.hpp"
#include "testnet.hpp"
#include "yap/chain/history.hpp"
#include "yap/crypto/hash.hpp"
#include "yap/storage/lmdb_store.hpp"

using namespace yap;
using namespace yap::test;
using storage::Table;

namespace {

void raw_put(storage::KvStore& s, Table t, Bytes k, Bytes v) {
    storage::WriteBatch b;
    b.put(t, std::move(k), std::move(v));
    s.write(b);
}
void raw_erase(storage::KvStore& s, Table t, Bytes k) {
    storage::WriteBatch b;
    b.erase(t, std::move(k));
    s.write(b);
}

/// A chain with transactions, an hour boundary (settlement) and unchanged blocks, in a MemoryStore.
struct Chain {
    TestNet net = TestNet::make(10);
    storage::MemoryStore store;
    std::vector<state::BlockContext> blocks;
    std::vector<std::vector<state::TxResult>> results;

    Chain() {
        chain::Engine e(store);
        e.init_chain(net.genesis);
        auto journal = net.journal(6, 4, 9);
        // Height 7: an empty block at the first hour boundary (a settlement), height 8: empty, unchanged.
        for (const std::uint64_t extra : {std::uint64_t{7}, std::uint64_t{8}}) {
            chain::ReplayBlock rb;
            rb.ctx.chain_id = net.genesis.chain_id;
            rb.ctx.height = extra;
            rb.ctx.time_ms = net.genesis.genesis_time_ms + 3'600'000 + (extra - 7) * 2'000;
            rb.ctx.last_commit = journal[5].ctx.last_commit;
            journal.push_back(rb);
        }
        for (const auto& rb : journal) {
            const auto r = e.finalize_block(rb.ctx);
            e.commit();
            blocks.push_back(rb.ctx);
            results.push_back(r.tx_results);
        }
    }
    [[nodiscard]] chain::StoreMeta meta() const { return *chain::read_meta(store); }
    [[nodiscard]] chain::BlockRecord record(std::uint64_t h) const {
        return ycs::decode<chain::BlockRecord>(*store.get(Table::Results, chain::results_key(h))).value();
    }
};

/// The chain's blocks as a CometBFT block store would serve them (with optional mutations).
class FakeSource final : public chain::HistorySource {
public:
    explicit FakeSource(const Chain& c) : c_(&c) {}
    std::function<void(chain::HistoryBlock&)> mutate_block;
    std::function<void(std::uint64_t, std::vector<chain::HistoryResult>&)> mutate_results;

    std::optional<chain::HistoryBlock> block(std::uint64_t h) override {
        if (h == 0 || h > c_->blocks.size()) return std::nullopt;
        const auto& ctx = c_->blocks[h - 1];
        chain::HistoryBlock b;
        b.height = h;
        b.chain_id = ctx.chain_id;
        b.time_ms = ctx.time_ms;
        b.app_hash = c_->record(h - 1).state_root;
        b.last_results_hash = h >= 2 ? chain::results_hash(results_of(h - 1)) : chain::results_hash({});
        b.txs = ctx.txs;
        if (mutate_block) mutate_block(b);
        return b;
    }
    std::optional<std::vector<chain::HistoryResult>> results(std::uint64_t h) override {
        if (h == 0 || h > c_->blocks.size()) return std::nullopt;
        auto r = results_of(h);
        if (mutate_results) mutate_results(h, r);
        return r;
    }

private:
    [[nodiscard]] std::vector<chain::HistoryResult> results_of(std::uint64_t h) const {
        std::vector<chain::HistoryResult> out;
        for (const auto& r : c_->results[h - 1]) out.push_back({static_cast<std::uint32_t>(r.code), {}, 0, 0});
        return out;
    }
    const Chain* c_;
};

}  // namespace

TEST_CASE("schema 2: records, flags, settlement and history of a mixed chain", "[history]") {
    Chain c;
    const auto rep = chain::verify_state(c.store);
    CHECK(rep.height == 8);
    CHECK(rep.block_records == 9);
    CHECK(rep.inclusions > 10);
    const auto m = c.meta();
    CHECK(c.record(7).changed);   // settlement
    CHECK_FALSE(c.record(8).changed);
    CHECK(m.last_change_height == 7);
    CHECK(m.last_block_time_ms == c.blocks.back().time_ms);
    chain::Engine e(c.store);  // start-up checks pass
    // The history answers both questions: every inclusion of a tx_id, and the execution of (sender, nonce).
    const auto& tx0 = c.blocks[1].txs.empty() ? c.blocks[0].txs.front() : c.blocks[1].txs.front();
    const auto incs = e.inclusions(tx::tx_id(tx0));
    REQUIRE_FALSE(incs.empty());
    const auto body = tx::decode_signed_tx(tx0).value().body;
    if (incs.front().code == 0) {
        const auto ex = e.executed(body.sender(), body.nonce);
        REQUIRE(ex.has_value());
        CHECK(ex->tx_id == tx::tx_id(tx0));
    }
}

TEST_CASE("start-up checks refuse inconsistent schema-2 metadata and records (I1–I5)", "[history][recovery]") {
    Chain c;
    const auto m = c.meta();
    SECTION("a record above the durable height, anywhere above") {
        auto rec = c.record(8);
        rec.height = 13;
        raw_put(c.store, Table::Results, chain::results_key(13), ycs::encode(rec));
        CHECK_THROWS_AS(chain::Engine(c.store), chain::StoreCorruption);
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("metadata mirror of the state version") {
        auto bad = m;
        bad.last_change_height = 8;
        raw_put(c.store, Table::Meta, chain::meta_key(), ycs::encode(bad));
        CHECK_THROWS_AS(chain::Engine(c.store), chain::StoreCorruption);
    }
    SECTION("last block time") {
        auto bad = m;
        bad.last_block_time_ms += 1;
        raw_put(c.store, Table::Meta, chain::meta_key(), ycs::encode(bad));
        CHECK_THROWS_AS(chain::Engine(c.store), chain::StoreCorruption);
    }
    SECTION("change flag of the head record") {
        auto rec = c.record(8);
        rec.changed = true;
        raw_put(c.store, Table::Results, chain::results_key(8), ycs::encode(rec));
        CHECK_THROWS_AS(chain::Engine(c.store), chain::StoreCorruption);
    }
    SECTION("record of the last change carries another time") {
        auto rec = c.record(7);
        rec.time_ms += 1;
        raw_put(c.store, Table::Results, chain::results_key(7), ycs::encode(rec));
        CHECK_THROWS_AS(chain::Engine(c.store), chain::StoreCorruption);
    }
    SECTION("a period closed before it completed (invariant 6, EI2; audit M2.8.5 SS-1)") {
        // closed and skipped both + 1: the issuance schedule (invariant 5) still holds, only EI2 is broken
        const Bytes k = state::key::chain_state();
        auto cs = ycs::decode<state::ChainState>(*c.store.get(Table::State, k)).value();
        cs.closed_periods += 1;
        cs.skipped_periods += 1;
        raw_put(c.store, Table::State, k, ycs::encode(cs));
        CHECK_THROWS_AS(chain::Engine(c.store), chain::StoreCorruption);
    }
    SECTION("genesis supply of the schedule invariant") {
        auto bad = m;
        bad.genesis_supply += 1;
        raw_put(c.store, Table::Meta, chain::meta_key(), ycs::encode(bad));
        CHECK_THROWS_AS(chain::Engine(c.store), chain::StoreCorruption);
    }
}

TEST_CASE("verify-state refuses damaged history and records in the middle (I1, I3, I5, I6, indexes)", "[history][recovery]") {
    Chain c;
    REQUIRE_NOTHROW((void)chain::verify_state(c.store));
    SECTION("a missing record in the middle") {
        raw_erase(c.store, Table::Results, chain::results_key(3));
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("a flipped change flag in the middle") {
        auto rec = c.record(2);
        rec.changed = !rec.changed;
        raw_put(c.store, Table::Results, chain::results_key(2), ycs::encode(rec));
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("block times going backwards") {
        auto rec = c.record(4);
        rec.time_ms = c.record(3).time_ms - 1;
        raw_put(c.store, Table::Results, chain::results_key(4), ycs::encode(rec));
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("an extra inclusion entry") {
        raw_put(c.store, Table::Inclusions, chain::inclusion_key(Hash32{}, 3, 0), ycs::encode(chain::InclusionValue{0}));
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("a missing inclusion entry") {
        const auto rec = c.record(2);
        REQUIRE_FALSE(rec.txs.empty());
        raw_erase(c.store, Table::Inclusions, chain::inclusion_key(rec.txs[0].tx_id, 2, 0));
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("an executed entry for a nonce the account never consumed") {
        const auto rec = c.record(2);
        crypto::AccountId nobody{};
        nobody.fill(0x42);
        raw_put(c.store, Table::Executed, chain::executed_key(nobody, 0),
                ycs::encode(chain::Execution{rec.txs[0].tx_id, 2, 0}));
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("an executed entry redirected to an earlier success of the same sender (audit M2.8.5 ST-1)") {
        std::vector<std::pair<Bytes, Bytes>> ex;
        c.store.for_each(Table::Executed, [&](const Bytes& k, const Bytes& v) { ex.emplace_back(k, v); });
        bool done = false;
        for (std::size_t i = 0; i + 1 < ex.size() && !done; ++i) {
            if (std::equal(ex[i].first.begin(), ex[i].first.begin() + 32, ex[i + 1].first.begin())) {
                raw_put(c.store, Table::Executed, ex[i + 1].first, ex[i].second);  // (s, n+1) -> (s, n)'s tx
                done = true;
            }
        }
        REQUIRE(done);
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
    SECTION("a missing executed entry") {
        bool erased = false;
        std::vector<Bytes> keys;
        c.store.for_each(Table::Executed, [&](const Bytes& k, const Bytes&) { keys.push_back(k); });
        REQUIRE_FALSE(keys.empty());
        raw_erase(c.store, Table::Executed, keys.front());
        erased = true;
        CHECK(erased);
        CHECK_THROWS_AS((void)chain::verify_state(c.store), chain::StoreCorruption);
    }
}

TEST_CASE("level-1 history check against the block store (D16)", "[history][d16]") {
    Chain c;
    FakeSource ok(c);
    const auto rep = chain::verify_history(c.store, ok, 0, 0);
    CHECK(rep.from == 1);
    CHECK(rep.to == 8);
    CHECK(rep.blocks == 8);
    CHECK_FALSE(rep.next_block_checked);  // the fake store ends at the database's height
    struct Case {
        const char* name;
        std::function<void(FakeSource&)> setup;
    };
    const std::vector<Case> cases = {
        {"app hash", [](FakeSource& s) { s.mutate_block = [](auto& b) { if (b.height == 5) b.app_hash[0] ^= 1; }; }},
        {"time", [](FakeSource& s) { s.mutate_block = [](auto& b) { if (b.height == 3) b.time_ms += 1; }; }},
        {"chain id", [](FakeSource& s) { s.mutate_block = [](auto& b) { b.chain_id = "yapchain-testnet-1"; }; }},
        {"tx bytes", [](FakeSource& s) {
             s.mutate_block = [](auto& b) { if (b.height == 2 && !b.txs.empty()) b.txs[0].back() ^= 1; };
         }},
        {"results hash", [](FakeSource& s) {
             s.mutate_block = [](auto& b) { if (b.height == 4) b.last_results_hash[0] ^= 1; };
         }},
        {"result code", [](FakeSource& s) {
             s.mutate_results = [](std::uint64_t h, auto& r) { if (h == 2 && !r.empty()) r[0].code ^= 1; };
         }},
        {"result data", [](FakeSource& s) {
             s.mutate_results = [](std::uint64_t h, auto& r) { if (h == 2 && !r.empty()) r[0].data = {1}; };
         }},
    };
    for (const auto& k : cases) {
        INFO(k.name);
        FakeSource s(c);
        k.setup(s);
        CHECK_THROWS_AS((void)chain::verify_history(c.store, s, 0, 0), chain::HistoryMismatch);
    }
    CHECK_THROWS_AS((void)chain::verify_history(c.store, ok, 5, 9), std::invalid_argument);
}

TEST_CASE("D16 binds the executed index to each transaction's own sender and nonce (audit M2.8.5 ST-1)",
          "[history][d16]") {
    Chain c;
    std::vector<std::pair<Bytes, Bytes>> ex;
    c.store.for_each(Table::Executed, [&](const Bytes& k, const Bytes& v) { ex.emplace_back(k, v); });
    std::size_t j = 1;
    while (j < ex.size() && std::equal(ex[0].first.begin(), ex[0].first.begin() + 32, ex[j].first.begin())) ++j;
    REQUIRE(j < ex.size());
    // Two senders' entries swapped: every success is still named exactly once, so only the transaction
    // bytes can show that the keys are wrong.
    raw_put(c.store, Table::Executed, ex[0].first, ex[j].second);
    raw_put(c.store, Table::Executed, ex[j].first, ex[0].second);
    FakeSource ok(c);
    CHECK_THROWS_AS((void)chain::verify_history(c.store, ok, 0, 0), chain::StoreCorruption);
}

TEST_CASE("results hash: protobuf encoding of the deterministic fields and RFC 6962", "[history][d16]") {
    CHECK(chain::encode_deterministic_result({0, {}, 0, 0}).empty());
    CHECK(chain::encode_deterministic_result({10, {}, 0, 0}) == Bytes{0x08, 0x0a});
    CHECK(chain::encode_deterministic_result({300, {0xAB}, 5, 6}) == Bytes{0x08, 0xac, 0x02, 0x12, 0x01, 0xab, 0x28, 0x05, 0x30, 0x06});
    CHECK(chain::encode_deterministic_result({0, {}, -1, 0}).size() == 11);  // int64 -1: 10-byte varint
    CHECK(chain::results_hash({}) == crypto::sha256({}));  // CometBFT: empty list -> SHA-256 of nothing
}
