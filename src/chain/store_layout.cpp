// SPDX-License-Identifier: Apache-2.0
#include "yap/chain/store_layout.hpp"

#include "yap/common/hex.hpp"

#include <algorithm>
#include <limits>

namespace yap::chain {

Bytes meta_key() {
    const ByteView k = as_bytes("yapchain/meta");
    return Bytes(k.begin(), k.end());
}

std::optional<StoreMeta> read_meta(const storage::KvStore& store) {
    auto raw = store.get(storage::Table::Meta, meta_key());
    if (!raw) return std::nullopt;
    if (raw->size() < 4) throw StoreCorruption("metadata record is truncated");
    const std::uint32_t version = static_cast<std::uint32_t>((*raw)[0]) | (static_cast<std::uint32_t>((*raw)[1]) << 8) |
                                  (static_cast<std::uint32_t>((*raw)[2]) << 16) |
                                  (static_cast<std::uint32_t>((*raw)[3]) << 24);
    if (version != kSchemaVersion) {
        throw IncompatibleSchema("store schema version " + std::to_string(version) + " is not supported (expected " +
                                 std::to_string(kSchemaVersion) + ")");
    }
    auto meta = ycs::decode<StoreMeta>(*raw);
    if (!meta) throw StoreCorruption("metadata record cannot be decoded");
    return std::move(meta).value();
}

void StoreMeta::encode_to(ycs::Writer& w) const {
    w.u32(schema_version);
    w.string(chain_id);
    w.fixed(genesis_hash);
    w.u64(last_height);
    w.fixed(last_state_root);
    w.u64(last_change_height);
    w.u64(last_block_time_ms);
    w.u64(genesis_time_ms);
    w.u64(genesis_supply);
}

StoreMeta StoreMeta::decode_from(ycs::Reader& r) {
    StoreMeta m;
    m.schema_version = r.u32();
    if (r.ok() && m.schema_version != kSchemaVersion) {
        // Refuse to interpret anything else: the layout of later fields may differ.
        r.fail(ycs::DecodeError::InvalidContent);
        return m;
    }
    m.chain_id = r.string(32);
    m.genesis_hash = r.fixed<32>();
    m.last_height = r.u64();
    m.last_state_root = r.fixed<32>();
    m.last_change_height = r.u64();
    m.last_block_time_ms = r.u64();
    m.genesis_time_ms = r.u64();
    m.genesis_supply = r.u64();
    return m;
}

void BlockRecord::encode_to(ycs::Writer& w) const {
    w.u64(height);
    w.fixed(state_root);
    w.boolean(changed);
    w.u64(time_ms);
    w.length(txs.size());
    for (const auto& t : txs) {
        w.fixed(t.tx_id);
        w.u32(t.code);
    }
}

BlockRecord BlockRecord::decode_from(ycs::Reader& r) {
    BlockRecord b;
    b.height = r.u64();
    b.state_root = r.fixed<32>();
    b.changed = r.boolean();
    b.time_ms = r.u64();
    // No artificial cap: the record was written by this node for a block it executed, and the
    // count is still bounded by the bytes present (audit M1.5).
    const auto n = r.vec_length(std::numeric_limits<std::uint32_t>::max(), 36);
    for (std::uint32_t i = 0; i < n && r.ok(); ++i) {
        TxRecord t;
        t.tx_id = r.fixed<32>();
        t.code = r.u32();
        b.txs.push_back(t);
    }
    return b;
}

std::vector<std::uint32_t> BlockRecord::codes() const {
    std::vector<std::uint32_t> out;
    out.reserve(txs.size());
    for (const auto& t : txs) out.push_back(t.code);
    return out;
}

namespace {
void put_be(Bytes& out, std::uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; --i) out.push_back(static_cast<Byte>(v >> (8 * i)));
}
std::uint64_t get_be(ByteView in, std::size_t off, int bytes) {
    std::uint64_t v = 0;
    for (int i = 0; i < bytes; ++i) v = (v << 8) | in[off + static_cast<std::size_t>(i)];
    return v;
}
}  // namespace

std::optional<std::uint64_t> parse_results_key(ByteView key) {
    if (key.size() != 8) return std::nullopt;
    return get_be(key, 0, 8);
}

Bytes inclusion_key(const Hash32& tx_id, std::uint64_t height, std::uint32_t index) {
    Bytes k(tx_id.begin(), tx_id.end());
    put_be(k, height, 8);
    put_be(k, index, 4);
    return k;
}

std::optional<Inclusion> parse_inclusion(ByteView key, ByteView value) {
    if (key.size() != 44) return std::nullopt;
    auto code = ycs::decode<InclusionValue>(value);
    if (!code) return std::nullopt;
    Inclusion inc;
    std::copy(key.begin(), key.begin() + 32, inc.tx_id.begin());
    inc.height = get_be(key, 32, 8);
    inc.index = static_cast<std::uint32_t>(get_be(key, 40, 4));
    inc.code = code->code;
    return inc;
}

Bytes executed_key(const crypto::AccountId& sender, std::uint64_t nonce) {
    Bytes k(sender.begin(), sender.end());
    put_be(k, nonce, 8);
    return k;
}

void InclusionValue::encode_to(ycs::Writer& w) const { w.u32(code); }

InclusionValue InclusionValue::decode_from(ycs::Reader& r) { return InclusionValue{r.u32()}; }

void Execution::encode_to(ycs::Writer& w) const {
    w.fixed(tx_id);
    w.u64(height);
    w.u32(index);
}

Execution Execution::decode_from(ycs::Reader& r) {
    Execution e;
    e.tx_id = r.fixed<32>();
    e.height = r.u64();
    e.index = r.u32();
    return e;
}

Bytes results_key(std::uint64_t height) {
    Bytes k(8);
    for (int i = 7; i >= 0; --i) {
        k[static_cast<std::size_t>(i)] = static_cast<Byte>(height);
        height >>= 8;
    }
    return k;
}

std::optional<merkle::SmtNode> StoreNodeReader::node(const Hash32& hash) const {
    auto raw = store_->get(storage::Table::Smt, hash);
    if (!raw) return std::nullopt;
    auto n = merkle::decode_node(*raw);
    if (!n) throw merkle::SmtCorruption("undecodable SMT node " + to_hex(hash));
    // LMDB has no page checksums (ADR-0022): a damaged node that still decodes must not be used to
    // build new nodes and a wrong state root. One hash per loaded node (O(depth) per update).
    if (merkle::node_hash(*n) != hash) throw merkle::SmtCorruption("SMT node does not match its hash " + to_hex(hash));
    return n;
}

Hash32 apply_state_changes(merkle::SmtUpdater& smt, const state::Overlay& block_state, bool check_committed) {
    // Every key the block changes is checked against its committed leaf before it is replaced (audit
    // M2.8.1 M5): the committed value read from the store (block_state's base) must hash to that leaf,
    // otherwise a corrupted stored value would be used and its corruption laundered into a new root.
    const state::KvReader* committed = block_state.base();
    for (const auto& [k, v] : block_state.changes()) {
        const auto vh = v ? std::optional<Hash32>(merkle::smt_value_hash(*v)) : std::nullopt;
        if (!check_committed) {
            smt.update(merkle::smt_key(k), vh);
            continue;
        }
        std::optional<Hash32> old;
        if (committed != nullptr) {
            if (const auto ov = committed->get(k)) old = merkle::smt_value_hash(*ov);
        }
        smt.update_checked(merkle::smt_key(k), old, vh);
    }
    return smt.root();
}

}  // namespace yap::chain
