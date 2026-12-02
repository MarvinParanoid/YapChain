// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include "ledger_fixture.hpp"
#include "temp_dir.hpp"
#include "yap/chain/engine.hpp"
#include "yap/chain/recovery.hpp"
#include "yap/storage/lmdb_store.hpp"
#include "yap/state/state.hpp"
#include "yap/state/state_root.hpp"

using namespace yap;
using namespace yap::test;
using tx::TxCode;

namespace {
const auto kAlice = key_of(31);
const auto kBob = key_of(32);

chain::Genesis genesis() {
    chain::Genesis g;
    g.chain_id = kTestChain;
    g.genesis_time_ms = kTestTime;
    g.params = tx::testnet_params();
    g.accounts = {{id_of(kAlice), 1'000'000}, {id_of(kBob), 5'000}};
    std::sort(g.accounts.begin(), g.accounts.end(),
              [](const auto& a, const auto& b) { return a.account_id < b.account_id; });
    for (Byte i = 0; i < 4; ++i) {
        g.validators.push_back({key_of(static_cast<Byte>(40 + i)).public_key(), 10, id_of(key_of(50)), "val"});
    }
    std::sort(g.validators.begin(), g.validators.end(), [](const auto& a, const auto& b) {
        return state::consensus_address(a.consensus_pubkey) < state::consensus_address(b.consensus_pubkey);
    });
    return g;
}

state::BlockContext ctx(const chain::Genesis& g, std::uint64_t height, std::vector<Bytes> txs) {
    state::BlockContext c;
    c.chain_id = kTestChain;
    c.height = height;
    c.time_ms = kTestTime + (height - 1) * 2'000;  // block 1 carries the genesis time (protocol v2 §9.2)
    if (height > 1) {
        for (const auto& v : g.validators) c.last_commit.push_back({state::consensus_address(v.consensus_pubkey), 10, 2});
    }
    c.txs = std::move(txs);
    return c;
}
}  // namespace

TEST_CASE("engine lifecycle: init, finalize, commit, info", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    const Hash32 genesis_root = e.init_chain(g);
    CHECK(e.info().last_height == 0);
    CHECK(e.info().last_state_root == genesis_root);
    CHECK_THROWS_AS(e.init_chain(g), std::logic_error);

    const auto r = e.finalize_block(ctx(g, 1, {transfer_tx(kAlice, id_of(kBob), 10, 0)}));
    REQUIRE(r.tx_results.size() == 1);
    CHECK(r.tx_results[0].code == TxCode::Ok);
    CHECK(e.info().last_height == 0);  // nothing committed yet
    CHECK_THROWS_AS(e.finalize_block(ctx(g, 1, {})), std::logic_error);
    CHECK(e.commit() == r.state_root);
    CHECK(e.info().last_height == 1);
    CHECK(state::state_root(e.committed()) == r.state_root);
    CHECK_NOTHROW(state::check_invariants(e.committed()));
    CHECK_THROWS_AS(e.commit(), std::logic_error);
}

TEST_CASE("process_proposal rejects a block with any invalid tx and never mutates state", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    e.init_chain(g);
    const auto good = transfer_tx(kAlice, id_of(kBob), 10, 0);
    const auto bad = transfer_tx(kBob, id_of(kAlice), 1'000'000, 0);  // insufficient funds
    const auto before = dump(e.committed());

    CHECK(e.process_proposal(ctx(g, 1, {good})));
    CHECK_FALSE(e.process_proposal(ctx(g, 1, {good, bad})));
    CHECK(dump(e.committed()) == before);

    // FinalizeBlock of the rejected proposal still executes deterministically, skipping the bad tx.
    const auto r = e.finalize_block(ctx(g, 1, {good, bad}));
    CHECK(r.tx_results[0].code == TxCode::Ok);
    CHECK(r.tx_results[1].code == TxCode::ErrInsufficientFunds);
}

TEST_CASE("process_proposal ACCEPT implies all-OK finalize_block", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    e.init_chain(g);
    std::vector<Bytes> txs;
    for (std::uint64_t n = 0; n < 10; ++n) txs.push_back(transfer_tx(kAlice, id_of(kBob), 1 + n, n));
    const auto c = ctx(g, 1, txs);
    REQUIRE(e.process_proposal(c));
    for (const auto& r : e.finalize_block(c).tx_results) CHECK(r.code == TxCode::Ok);
}

TEST_CASE("prepare_proposal keeps valid txs in order within the byte budget", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    e.init_chain(g);
    const auto t0 = transfer_tx(kAlice, id_of(kBob), 1, 0);
    const auto dup = t0;                                       // replay: nonce already used
    const auto t1 = transfer_tx(kAlice, id_of(kBob), 1, 1);
    const auto gap = transfer_tx(kAlice, id_of(kBob), 1, 5);   // nonce gap
    const auto t2 = transfer_tx(kAlice, id_of(kBob), 1, 2);
    const auto c = ctx(g, 1, {});
    CHECK(e.prepare_proposal(c, {t0, dup, t1, gap, t2}, 1'000'000) == std::vector<Bytes>{t0, t1, t2});
    // The budget counts CometBFT's protobuf framing per transaction (audit M1.5).
    const auto cost = [](const Bytes& t) { return chain::proposal_tx_cost(t.size()); };
    CHECK(e.prepare_proposal(c, {t0, t1, t2}, cost(t0) + cost(t1)) == std::vector<Bytes>{t0, t1});
    CHECK(e.prepare_proposal(c, {t0, t1}, cost(t0) + cost(t1) - 1) == std::vector<Bytes>{t0});
    CHECK(e.prepare_proposal(c, {t0}, t0.size() + 1).empty());  // raw size fits, framed size does not
    CHECK(chain::proposal_tx_cost(0) == 2);
    CHECK(chain::proposal_tx_cost(127) == 129);
    CHECK(chain::proposal_tx_cost(128) == 131);
    CHECK(chain::proposal_tx_cost(16384) == 16388);
    auto wrong_height = c;
    wrong_height.height = 5;
    CHECK_THROWS_AS((void)e.prepare_proposal(wrong_height, {t0}, 1'000'000), FailStop);
    auto prepared = c;
    prepared.txs = e.prepare_proposal(c, {t0, dup, t1, gap, t2}, 1'000'000);
    CHECK(e.process_proposal(prepared));
}

TEST_CASE("check_tx tracks the mempool state and resets on commit", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    e.init_chain(g);
    CHECK(e.check_tx(transfer_tx(kAlice, id_of(kBob), 1, 0)).code == TxCode::Ok);
    CHECK(e.check_tx(transfer_tx(kAlice, id_of(kBob), 1, 1)).code == TxCode::Ok);   // follows the accepted one
    CHECK(e.check_tx(transfer_tx(kAlice, id_of(kBob), 1, 0)).code == TxCode::ErrNonce);
    CHECK(e.check_tx(Bytes{1}).code == TxCode::ErrDecode);
    // A block that includes only the first tx; after commit the check-state restarts from it.
    e.finalize_block(ctx(g, 1, {transfer_tx(kAlice, id_of(kBob), 1, 0)}));
    e.commit();
    CHECK(e.check_tx(transfer_tx(kAlice, id_of(kBob), 1, 1)).code == TxCode::Ok);
}

TEST_CASE("invalid block context is fail-stop and leaves nothing pending", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    e.init_chain(g);
    auto wrong_height = ctx(g, 2, {});
    CHECK_THROWS_AS(e.finalize_block(wrong_height), FailStop);
    auto wrong_chain = ctx(g, 1, {});
    wrong_chain.chain_id = "other-chain";
    CHECK_THROWS_AS(e.finalize_block(wrong_chain), FailStop);
    auto backwards = ctx(g, 1, {});
    backwards.time_ms = kTestTime - 1;  // before the genesis time
    CHECK_THROWS_AS(e.finalize_block(backwards), FailStop);
    auto commit_at_1 = ctx(g, 1, {});
    commit_at_1.last_commit.push_back({state::consensus_address(g.validators[0].consensus_pubkey), 10, 2});
    CHECK_THROWS_AS(e.process_proposal(commit_at_1), FailStop);
    // After the failures a correct block still works: no partial pending state was kept.
    CHECK_NOTHROW(e.finalize_block(ctx(g, 1, {})));
    CHECK_NOTHROW(e.commit());
}

TEST_CASE("init_chain rejects an invalid genesis", "[engine]") {
    auto g = genesis();
    g.validators.clear();
    storage::MemoryStore store;
    chain::Engine e(store);
    CHECK_THROWS_AS(e.init_chain(g), std::invalid_argument);
}

// ------------------------------------------------------------------ durability (M1.3b)

namespace {
state::ChainState chain_state_of(const chain::Engine& e) {
    state::Overlay view(&e.committed());
    return state::State(view).chain_state();
}
}  // namespace

TEST_CASE("committed heights survive reopening the LMDB store", "[engine][lmdb]") {
    const auto g = genesis();
    test::TempDir dir;
    Hash32 root3{};
    {
        storage::LmdbStore store({dir.path()});
        chain::Engine e(store);
        e.init_chain(g);
        for (std::uint64_t h = 1; h <= 3; ++h) {
            e.finalize_block(ctx(g, h, {transfer_tx(kAlice, id_of(kBob), h, h - 1)}));
            root3 = e.commit();
        }
        // A finalized but uncommitted block is not durable.
        e.finalize_block(ctx(g, 4, {transfer_tx(kAlice, id_of(kBob), 9, 3)}));
    }
    storage::LmdbStore store({dir.path()});
    chain::Engine e(store);
    REQUIRE(e.initialized());
    CHECK(e.info().last_height == 3);
    CHECK(e.info().last_state_root == root3);
    CHECK(state::state_root(e.committed()) == root3);
    CHECK_NOTHROW(state::check_invariants(e.committed()));
    const auto rec = e.block_record(3);
    REQUIRE(rec.has_value());
    CHECK(rec->state_root == root3);
    CHECK(rec->codes() == std::vector<std::uint32_t>{0});
    CHECK_FALSE(e.block_record(4).has_value());
}

TEST_CASE("a committed height cannot be applied again (no double emission)", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    e.init_chain(g);
    e.finalize_block(ctx(g, 1, {}));
    e.commit();
    const auto minted = chain_state_of(e).total_minted;
    CHECK_THROWS_AS(e.commit(), std::logic_error);           // second Commit without FinalizeBlock
    CHECK_THROWS_AS(e.finalize_block(ctx(g, 1, {})), FailStop);  // replaying height 1
    chain::Engine restarted(store);
    CHECK_THROWS_AS(restarted.finalize_block(ctx(g, 1, {})), FailStop);
    CHECK(chain_state_of(restarted).total_minted == minted);
}

TEST_CASE("a failing commit keeps the previous height and the pending block", "[engine]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    const auto genesis_root = e.init_chain(g);
    const auto r = e.finalize_block(ctx(g, 1, {transfer_tx(kAlice, id_of(kBob), 5, 0)}));
    const auto before = dump(e.committed());

    storage::set_fault_hook([](std::string_view p) {
        if (p == "after_chain_state") throw std::runtime_error("disk on fire");
    });
    CHECK_THROWS_AS(e.commit(), std::runtime_error);
    storage::set_fault_hook({});
    CHECK(e.info().last_height == 0);
    CHECK(e.info().last_state_root == genesis_root);
    CHECK(dump(e.committed()) == before);

    CHECK(e.commit() == r.state_root);  // retry of the same pending block succeeds once
    CHECK(e.info().last_height == 1);
    CHECK_THROWS_AS(e.commit(), std::logic_error);
}

TEST_CASE("MAP_FULL during commit is reported and recoverable", "[engine][lmdb]") {
    test::TempDir dir;
    std::uint64_t committed_height = 0;
    Hash32 committed_root{};
    state::BlockContext failed_block;
    auto g = genesis();
    for (auto& a : g.accounts) {
        if (a.account_id == id_of(kAlice)) a.balance = 10'000'000'000'000;  // pays the account-creation fees
    }
    {
        storage::LmdbStore::Options small{dir.path()};
        small.map_size = 256 * 1024;
        storage::LmdbStore store(small);
        chain::Engine e(store);
        e.init_chain(g);
        bool full = false;
        for (std::uint64_t h = 1; h <= 200 && !full; ++h) {
            std::vector<Bytes> txs;
            for (std::uint64_t i = 0; i < 20; ++i) {
                const auto nonce = (h - 1) * 20 + i;
                txs.push_back(transfer_tx(kAlice, crypto::system_account_id("sink-" + std::to_string(nonce)), 1, nonce,
                                          g.params.min_fee + g.params.account_creation_fee));
            }
            auto c = ctx(g, h, txs);
            e.finalize_block(c);
            try {
                e.commit();
            } catch (const storage::StorageFull&) {
                full = true;
                failed_block = c;
                CHECK(e.info().last_height == h - 1);
                CHECK(state::state_root(e.committed()) == e.info().last_state_root);
            }
        }
        REQUIRE(full);
        committed_height = e.info().last_height;
        committed_root = e.info().last_state_root;
    }
    storage::LmdbStore::Options big{dir.path()};
    big.map_size = 64 * 1024 * 1024;
    storage::LmdbStore store(big);
    chain::Engine e(store);
    CHECK(e.info().last_height == committed_height);
    CHECK(e.info().last_state_root == committed_root);
    e.finalize_block(failed_block);
    CHECK_NOTHROW(e.commit());
    CHECK(e.info().last_height == committed_height + 1);
    CHECK_NOTHROW(state::check_invariants(e.committed()));
}

// ------------------------------------------------------------------ concurrent writers (audit M1.5)

TEST_CASE("a commit computed from an outdated view is refused", "[engine][audit]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine a(store);
    a.init_chain(g);
    chain::Engine b(store);  // e.g. a second process on the same database
    a.finalize_block(ctx(g, 1, {transfer_tx(kAlice, id_of(kBob), 10, 0)}));
    b.finalize_block(ctx(g, 1, {transfer_tx(kAlice, id_of(key_of(77)), 99, 0)}));  // a different block
    const auto root = a.commit();
    CHECK_THROWS_AS(b.commit(), storage::StorageConflict);  // nothing of B's block is written
    CHECK(chain::read_meta(store)->last_state_root == root);
    CHECK_NOTHROW((void)chain::verify_state(store));
    b.abort_pending();
    CHECK_THROWS_AS(b.finalize_block(ctx(g, 2, {})), storage::StorageConflict);  // stale engine detected early
    CHECK_THROWS_AS((void)b.process_proposal(ctx(g, 2, {})), storage::StorageConflict);
    CHECK_THROWS_AS(b.check_tx(transfer_tx(kAlice, id_of(kBob), 1, 1)), storage::StorageConflict);
    chain::Engine reopened(store);
    CHECK_NOTHROW(reopened.finalize_block(ctx(g, 2, {})));
}

TEST_CASE("two concurrent initialisations cannot both succeed", "[engine][audit]") {
    storage::MemoryStore store;
    chain::Engine a(store);
    chain::Engine b(store);
    a.init_chain(genesis());
    auto other = genesis();
    other.genesis_time_ms += 1;
    CHECK_THROWS_AS(b.init_chain(other), storage::StorageConflict);
    CHECK(chain::read_meta(store)->genesis_hash == chain::genesis_hash(genesis()));
}

TEST_CASE("a store stays readable after a block with more than 100 000 transactions", "[engine][lmdb][audit]") {
    // Audit M1.5: the block-record decoder was capped at 100 000 codes, so a node could not restart
    // after committing a larger block (plausible with CometBFT's default block size).
    const auto g = genesis();
    test::TempDir dir;
    {
        storage::LmdbStore store({dir.path()});
        chain::Engine e(store);
        e.init_chain(g);
        e.finalize_block(ctx(g, 1, std::vector<Bytes>(100'001, Bytes{0})));
        e.commit();
    }
    storage::LmdbStore store({dir.path()});
    chain::Engine e(store);
    CHECK(e.info().last_height == 1);
    CHECK(e.block_record(1)->txs.size() == 100'001);
}

TEST_CASE("a damaged SMT node on the update path is detected, not used", "[engine][audit]") {
    // Audit M1.5: nodes were only decoded, not hash-checked, when loaded for an update; a decodable
    // bit flip produced wrong new nodes and a wrong committed root.
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    const Hash32 root = e.init_chain(g);
    auto raw = store.get(storage::Table::Smt, root).value();  // the root node is on every path
    raw[40] ^= 1;  // still 65 bytes with a valid tag: decodes fine
    storage::WriteBatch b;
    b.put(storage::Table::Smt, Bytes(root.begin(), root.end()), raw);
    store.write(b);
    CHECK_THROWS_AS(e.finalize_block(ctx(g, 1, {transfer_tx(kAlice, id_of(kBob), 1, 0)})), merkle::SmtCorruption);
    CHECK_FALSE(e.has_pending());
    CHECK(e.info().last_height == 0);
}

TEST_CASE("differential: CheckTx and block execution give the same code at the same consensus time (V6e)",
          "[engine][progress]") {
    // P8 / progress property: a transaction admitted by CheckTx at T(A) is never dropped by the proposal for a
    // reason CheckTx did not see. Random transactions, each judged by CheckTx and by a block at the same time.
    const auto g = genesis();
    std::uint64_t x = 0xC0FFEE;
    const auto rnd = [&x](std::uint64_t n) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        return x % n;
    };
    const auto p = g.params;
    for (int i = 0; i < 300; ++i) {
        storage::MemoryStore store;
        chain::Engine e(store);
        e.init_chain(g);
        const std::uint64_t t = e.meta().last_block_time_ms;  // T(A): the genesis time at A = 0
        const auto to = rnd(3) == 0 ? id_of(key_of(static_cast<Byte>(90 + rnd(5)))) : id_of(kBob);  // new or existing
        const std::uint64_t fee = std::vector<std::uint64_t>{999, 1'000, p.min_fee + p.account_creation_fee,
                                                             p.min_fee + p.account_creation_fee - 1}[rnd(4)];
        const std::uint64_t expires = t + std::vector<std::uint64_t>{0, 1, 600'000, p.max_tx_ttl_ms,
                                                                     p.max_tx_ttl_ms + 1}[rnd(5)] - (rnd(4) == 0 ? 2 : 0);
        const std::uint64_t nonce = rnd(4) == 0 ? 1 : 0;
        const std::uint64_t amount = rnd(5) == 0 ? 10'000'000 : 1 + rnd(1'000);
        const auto tx = transfer_tx(kAlice, to, amount, nonce, fee, expires);
        const auto checked = e.check_tx(tx).code;
        auto c = ctx(g, 1, {tx});
        c.time_ms = t;
        const auto executed = e.finalize_block(c).tx_results.at(0).code;
        e.abort_pending();
        INFO("fee " << fee << " expires " << expires << " nonce " << nonce << " amount " << amount);
        CHECK(checked == executed);
    }
}

// Integration contract §5 (M2.8.5; YapBet M1.5 regression): at an idle chain the newest block's time T(A) is the
// commit time of the block before it, so the next block's time is about T(A) + heartbeat + commit time even when a
// transaction arrives at once (301 s measured at the 5 min heartbeat). A window narrower than that closes before
// any block can include the transaction; consensus semantics stay as they are: the transaction is refused, never
// executed late, and its non-execution is final once a block time passes expires_at_ms.
TEST_CASE("expiry across an idle heartbeat jump and a quorum stall (integration contract §5)", "[engine][expiry]") {
    const auto g = genesis();
    storage::MemoryStore store;
    chain::Engine e(store);
    e.init_chain(g);
    (void)e.finalize_block(ctx(g, 1, {}));
    e.commit();
    const std::uint64_t t_a = kTestTime;  // T(A): the newest block's (stale) time a client sees during the idle interval
    const auto narrow = transfer_tx(kAlice, id_of(kBob), 1, 0, 1000, t_a + 300'000);  // a 300 s window
    const auto safe = transfer_tx(kBob, id_of(kAlice), 1, 0, 1000, t_a + 360'000);    // heartbeat + 60 s
    CHECK(e.check_tx(narrow).code == TxCode::Ok);  // admitted: its window is open at T(A)
    CHECK(e.check_tx(safe).code == TxCode::Ok);

    // The next block after the idle heartbeat: T(A) + 301 s.
    auto next = ctx(g, 2, {});
    next.time_ms = t_a + 301'000;
    CHECK(e.prepare_proposal(next, {narrow, safe}, 1'000'000) == std::vector<Bytes>{safe});
    next.txs = {narrow, safe};  // even if a proposer included it, it cannot execute
    const auto r = e.finalize_block(next);
    REQUIRE(r.tx_results.size() == 2);
    CHECK(r.tx_results[0].code == TxCode::ErrExpired);
    CHECK(r.tx_results[1].code == TxCode::Ok);
    e.commit();
    CHECK(e.check_tx(narrow).code == TxCode::ErrExpired);  // final: every later block time is later still

    // A quorum stall of three hours: the first block after it jumps past a one-hour window signed before the stall.
    const auto before_stall = transfer_tx(kAlice, id_of(kBob), 1, 0, 1000, next.time_ms + 3'600'000);
    CHECK(e.check_tx(before_stall).code == TxCode::Ok);
    auto resumed = ctx(g, 3, {before_stall});
    resumed.time_ms = next.time_ms + 3 * 3'600'000;
    const auto r3 = e.finalize_block(resumed);
    REQUIRE(r3.tx_results.size() == 1);
    CHECK(r3.tx_results[0].code == TxCode::ErrExpired);
    CHECK(r3.settled);  // the stall's periods are settled (bounded catch-up), independent of the transaction
    e.commit();

    // Consensus time never goes backwards: a block before T(A) is a fail-stop, nothing applied.
    auto backwards = ctx(g, 4, {});
    backwards.time_ms = resumed.time_ms - 1;
    CHECK_THROWS_AS((void)e.finalize_block(backwards), FailStop);
}
