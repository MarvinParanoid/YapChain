// SPDX-License-Identifier: Apache-2.0
#include "yap/chain/history.hpp"

#include <stdexcept>

#include "yap/chain/store_layout.hpp"
#include "yap/common/hex.hpp"
#include "yap/merkle/merkle.hpp"
#include "yap/tx/codes.hpp"
#include "yap/tx/transaction.hpp"

namespace yap::chain {

namespace {

void varint(Bytes& out, std::uint64_t v) {
    while (v >= 0x80) {
        out.push_back(static_cast<Byte>(v | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<Byte>(v));
}

[[noreturn]] void mismatch(std::uint64_t h, const std::string& what) {
    throw HistoryMismatch("height " + std::to_string(h) + ": " + what);
}

}  // namespace

Bytes encode_deterministic_result(const HistoryResult& r) {
    Bytes out;
    if (r.code != 0) {
        out.push_back(0x08);  // field 1, varint
        varint(out, r.code);
    }
    if (!r.data.empty()) {
        out.push_back(0x12);  // field 2, length-delimited
        varint(out, r.data.size());
        out.insert(out.end(), r.data.begin(), r.data.end());
    }
    if (r.gas_wanted != 0) {
        out.push_back(0x28);  // field 5, varint (int64: two's complement, 10 bytes if negative)
        varint(out, static_cast<std::uint64_t>(r.gas_wanted));
    }
    if (r.gas_used != 0) {
        out.push_back(0x30);  // field 6, varint
        varint(out, static_cast<std::uint64_t>(r.gas_used));
    }
    return out;
}

Hash32 results_hash(const std::vector<HistoryResult>& results) {
    std::vector<Bytes> leaves;
    leaves.reserve(results.size());
    for (const auto& r : results) leaves.push_back(encode_deterministic_result(r));
    return merkle::rfc6962_root(leaves);
}

HistoryReport verify_history(const storage::KvStore& live, HistorySource& source, std::uint64_t from, std::uint64_t to) {
    const auto snapshot = live.snapshot();
    const storage::KvStore& store = *snapshot;
    const auto meta = read_meta(store);
    if (!meta) throw StoreCorruption("verify_history: store has no metadata");
    if (to == 0) to = meta->last_height;
    if (from == 0) from = 1;
    if (from > to || to > meta->last_height) {
        throw std::invalid_argument("verify_history: range must lie in 1.." + std::to_string(meta->last_height));
    }
    auto record = [&store](std::uint64_t h) {
        const auto raw = store.get(storage::Table::Results, results_key(h));
        if (!raw) throw StoreCorruption("block record " + std::to_string(h) + " is missing");
        auto rec = ycs::decode<BlockRecord>(*raw);
        if (!rec || rec->height != h) throw StoreCorruption("block record " + std::to_string(h) + " is corrupted");
        return std::move(rec).value();
    };
    auto codes_as_results = [](const BlockRecord& r) {
        std::vector<HistoryResult> out;
        for (const auto& t : r.txs) out.push_back({t.code, {}, 0, 0});
        return out;
    };

    HistoryReport rep{from, to, 0, 0, false};
    BlockRecord prev = record(from - 1);
    for (std::uint64_t h = from; h <= to + 1; ++h) {
        const auto blk = source.block(h);
        if (!blk) {
            if (h <= to) mismatch(h, "the block store does not have this block");
            break;  // the block above the range is optional
        }
        if (blk->height != h) mismatch(h, "the block store answered for height " + std::to_string(blk->height));
        if (blk->chain_id != meta->chain_id) mismatch(h, "chain id " + blk->chain_id + " != " + meta->chain_id);
        // AppHash(h) is the root after h - 1; the results hash of h covers the results of h - 1 (h >= 2).
        if (blk->app_hash != prev.state_root) {
            mismatch(h, "header app_hash " + to_hex(blk->app_hash) + " != state root of height " + std::to_string(h - 1) +
                            " " + to_hex(prev.state_root));
        }
        if (h >= 2) {
            const auto from_db = results_hash(codes_as_results(prev));
            if (blk->last_results_hash != from_db) {
                mismatch(h, "last_results_hash differs from the database's result codes of height " + std::to_string(h - 1));
            }
            const auto node_results = source.results(h - 1);
            if (!node_results) mismatch(h - 1, "the block store has no results for this height");
            if (results_hash(*node_results) != blk->last_results_hash) {
                mismatch(h, "last_results_hash differs from the block store's own results of height " + std::to_string(h - 1));
            }
        }
        if (h > to) {
            rep.next_block_checked = true;
            break;
        }
        const auto rec = record(h);
        if (blk->time_ms != rec.time_ms) mismatch(h, "block time differs from the database record");
        if (blk->txs.size() != rec.txs.size()) mismatch(h, "transaction count differs from the database record");
        for (std::size_t i = 0; i < rec.txs.size(); ++i) {
            if (tx::tx_id(blk->txs[i]) != rec.txs[i].tx_id) mismatch(h, "transaction " + std::to_string(i) + " id differs");
            if (rec.txs[i].code != static_cast<std::uint32_t>(tx::TxCode::Ok)) continue;
            // D17 binding (audit M2.8.5 ST-1): the executed index entry of this transaction's own sender and
            // nonce names exactly this inclusion.
            const auto stx = tx::decode_signed_tx(blk->txs[i]);
            if (!stx) mismatch(h, "transaction " + std::to_string(i) + " executed but does not decode");
            const auto raw = store.get(storage::Table::Executed, executed_key(stx->body.sender(), stx->body.nonce));
            bool named = false;
            if (raw) {
                const auto e = ycs::decode<Execution>(*raw);
                named = e && *e == Execution{rec.txs[i].tx_id, h, static_cast<std::uint32_t>(i)};
            }
            if (!named) {
                throw StoreCorruption("executed index entry of the sender and nonce of transaction " + std::to_string(i) +
                                      " at height " + std::to_string(h) + " does not name it");
            }
        }
        const auto results = source.results(h);
        if (!results || results->size() != rec.txs.size()) mismatch(h, "results differ in count from the database record");
        for (std::size_t i = 0; i < rec.txs.size(); ++i) {
            const auto& r = (*results)[i];
            if (r.code != rec.txs[i].code || !r.data.empty() || r.gas_wanted != 0 || r.gas_used != 0) {
                mismatch(h, "result " + std::to_string(i) + " differs from the database record");
            }
        }
        rep.blocks += 1;
        rep.transactions += rec.txs.size();
        prev = rec;
    }
    return rep;
}

}  // namespace yap::chain
