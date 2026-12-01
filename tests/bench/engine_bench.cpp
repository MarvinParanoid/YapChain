// SPDX-License-Identifier: Apache-2.0
//
// End-to-end block cost on LMDB (M2.8.1a): genesis with N accounts, then a journal of signed blocks
// replayed through chain::Engine (execute, incremental SMT with the stored-value checks of audit M5, the
// per-block supply invariants of L1, one fsynced write transaction per block with the reader check of M6).
// Usage: yap_engine_bench <dir> [users] [blocks] [txs_per_block] [runs]   (Release build; <dir> on the
// file system to be measured; it must not exist)
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "testnet.hpp"
#include "yap/state/state.hpp"
#include "yap/storage/lmdb_store.hpp"

using namespace yap;
using Clock = std::chrono::steady_clock;

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <dir> [users] [blocks] [txs_per_block] [runs]\n", argv[0]);
        return 2;
    }
    const std::filesystem::path base = argv[1];
    const std::size_t users = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 200;
    const std::size_t blocks = argc > 3 ? std::strtoull(argv[3], nullptr, 10) : 300;
    const std::size_t txs = argc > 4 ? std::strtoull(argv[4], nullptr, 10) : 50;
    const int runs = argc > 5 ? std::atoi(argv[5]) : 3;
    if (std::filesystem::exists(base)) {
        std::fprintf(stderr, "%s exists\n", base.c_str());
        return 2;
    }
    const auto net = test::TestNet::make(users);
    const auto journal = net.journal(blocks, txs, 4242);
    std::vector<double> per_block_ms;
    for (int r = 0; r < runs; ++r) {
        const auto dir = base / ("run" + std::to_string(r));
        storage::LmdbStore store({dir});
        chain::Engine e(store);
        e.init_chain(net.genesis);
        const auto t0 = Clock::now();
        chain::replay(e, journal);
        const double ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        per_block_ms.push_back(ms / static_cast<double>(blocks));
    }
    std::sort(per_block_ms.begin(), per_block_ms.end());
    std::printf("users %zu, blocks %zu, txs/block %zu, runs %d: per block median %.3f ms (min %.3f, max %.3f)\n", users,
                blocks, txs, runs, per_block_ms[per_block_ms.size() / 2], per_block_ms.front(), per_block_ms.back());

    // Storage per table after one run (M2.8.4c: the cost of the schema-2 transaction history, ADR-0036).
    {
        storage::LmdbStore store({base / "run0"});
        const auto st = store.stats();
        std::uint64_t included = 0;
        store.for_each(storage::Table::Inclusions, [&included](const Bytes&, const Bytes&) { ++included; });
        std::printf("page size %u; inclusions %llu\n", static_cast<unsigned>(st.page_size),
                    static_cast<unsigned long long>(included));
        for (std::size_t i = 0; i < storage::kTableCount; ++i) {
            std::printf("table %-10s entries %10llu pages %8llu (%.1f B per inclusion)\n",
                        std::string(storage::table_name(static_cast<storage::Table>(i))).c_str(),
                        static_cast<unsigned long long>(st.tables[i].entries),
                        static_cast<unsigned long long>(st.tables[i].pages),
                        included ? static_cast<double>(st.tables[i].pages * st.page_size) / static_cast<double>(included)
                                 : 0.0);
        }
        // CheckTx cost at T(A) (rule C3: recheck_timeout >= 2 x mempool.size x p99): a mempool of sequential
        // transfers from every user, judged one after another against the growing check-state.
        chain::Engine e(store);
        std::vector<Bytes> pool;
        const std::uint64_t t = e.meta().last_block_time_ms;
        state::Overlay view(&e.committed());
        const state::State committed(view);
        for (std::size_t k = 0; k < 2'000; ++k) {
            const auto& from = net.users[k % net.users.size()];
            const auto& to = net.users[(k + 1) % net.users.size()];
            const auto acct = committed.account(test::id_of(from));
            const std::uint64_t nonce = (acct ? acct->nonce : 0) + k / net.users.size();
            pool.push_back(test::transfer_tx(from, test::id_of(to), 1, nonce, 1'000, t + 600'000));
        }
        std::vector<double> us;
        std::size_t ok = 0;
        for (const auto& tx : pool) {
            const auto t0 = Clock::now();
            if (e.check_tx(tx).code == tx::TxCode::Ok) ++ok;
            us.push_back(std::chrono::duration<double, std::micro>(Clock::now() - t0).count());
        }
        std::sort(us.begin(), us.end());
        std::printf("check_tx: %zu transactions (%zu OK): p50 %.1f us, p99 %.1f us, max %.1f us\n", us.size(), ok,
                    us[us.size() / 2], us[us.size() * 99 / 100], us.back());
    }
    std::filesystem::remove_all(base);
    return 0;
}
