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
#include <vector>

#include "testnet.hpp"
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
    std::filesystem::remove_all(base);
    return 0;
}
