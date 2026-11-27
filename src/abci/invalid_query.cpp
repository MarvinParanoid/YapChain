// SPDX-License-Identifier: Apache-2.0
#include "yap/abci/invalid_query.hpp"

namespace yap::abci {

bool valid_utf8(std::string_view s) noexcept {
    std::size_t i = 0;
    const std::size_t n = s.size();
    while (i < n) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t len = 0;
        unsigned char lo = 0x80;
        unsigned char hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF) {
            len = 2;
        } else if (c == 0xE0) {
            len = 3;
            lo = 0xA0;  // no overlong 3-byte forms
        } else if (c >= 0xE1 && c <= 0xEC) {
            len = 3;
        } else if (c == 0xED) {
            len = 3;
            hi = 0x9F;  // no surrogates
        } else if (c >= 0xEE && c <= 0xEF) {
            len = 3;
        } else if (c == 0xF0) {
            len = 4;
            lo = 0x90;  // no overlong 4-byte forms
        } else if (c >= 0xF1 && c <= 0xF3) {
            len = 4;
        } else if (c == 0xF4) {
            len = 4;
            hi = 0x8F;  // nothing above U+10FFFF
        } else {
            return false;  // 0x80..0xC1, 0xF5..0xFF
        }
        if (n - i < len) return false;
        const auto c1 = static_cast<unsigned char>(s[i + 1]);
        if (c1 < lo || c1 > hi) return false;
        for (std::size_t k = 2; k < len; ++k) {
            const auto ck = static_cast<unsigned char>(s[i + k]);
            if (ck < 0x80 || ck > 0xBF) return false;
        }
        i += len;
    }
    return true;
}

namespace {

/// Protobuf base-128 varint, at most 10 bytes, the 10th carrying only the top bit of a 64-bit value.
bool read_varint(std::string_view s, std::size_t& pos, std::uint64_t& out) {
    out = 0;
    for (int k = 0; k < 10; ++k) {
        if (pos >= s.size()) return false;
        const auto b = static_cast<unsigned char>(s[pos++]);
        if (k == 9 && b > 1) return false;
        out |= static_cast<std::uint64_t>(b & 0x7F) << (7 * k);
        if ((b & 0x80) == 0) return true;
    }
    return false;
}

bool read_bytes(std::string_view s, std::size_t& pos, std::string_view& out) {
    std::uint64_t len = 0;
    if (!read_varint(s, pos, len) || len > s.size() - pos) return false;
    out = s.substr(pos, static_cast<std::size_t>(len));
    pos += static_cast<std::size_t>(len);
    return true;
}

}  // namespace

std::optional<InvalidPathQuery> decode_invalid_path_query(std::string_view frame) {
    std::size_t pos = 0;
    std::uint64_t tag = 0;
    if (!read_varint(frame, pos, tag) || tag != ((6U << 3) | 2U)) return std::nullopt;  // Request.query
    std::string_view body;
    if (!read_bytes(frame, pos, body) || pos != frame.size()) return std::nullopt;     // nothing else

    InvalidPathQuery q;
    bool seen[5] = {false, false, false, false, false};
    std::size_t p = 0;
    while (p < body.size()) {
        if (!read_varint(body, p, tag)) return std::nullopt;
        const std::uint64_t field = tag >> 3;
        const std::uint64_t wire = tag & 7U;
        if (field < 1 || field > 4 || seen[field]) return std::nullopt;
        seen[field] = true;
        if (field == 1 || field == 2) {
            if (wire != 2) return std::nullopt;
            std::string_view v;
            if (!read_bytes(body, p, v)) return std::nullopt;
            (field == 1 ? q.data : q.path).assign(v);
        } else {
            std::uint64_t v = 0;
            if (wire != 0 || !read_varint(body, p, v)) return std::nullopt;
            if (field == 3) {
                q.height = static_cast<std::int64_t>(v);
            } else {
                if (v > 1) return std::nullopt;
                q.prove = v == 1;
            }
        }
    }
    if (valid_utf8(q.path)) return std::nullopt;  // the parse failure had another cause
    return q;
}

}  // namespace yap::abci
