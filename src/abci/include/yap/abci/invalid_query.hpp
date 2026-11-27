// SPDX-License-Identifier: Apache-2.0
//
// Recognises one specific malformed request: an ABCI Query whose `path` is not valid UTF-8 (audit
// M2.8.1 H1). `RequestQuery.path` is a proto3 `string`, so the C++ protobuf parser refuses such a
// request; CometBFT, however, forwards arbitrary bytes from an untrusted RPC client (the URI form
// `abci_query?path=0x…`). Answering that with ResponseException makes CometBFT stop, so the server
// asks the handler for an ordinary Query error instead.
//
// The decoder is deliberately strict: it accepts exactly one top-level field (Request.query = 6),
// only the four RequestQuery fields (data = 1, path = 2, height = 3, prove = 4), each at most once,
// canonical wire types, and a path that is NOT valid UTF-8. Anything else is still a malformed request
// (ResponseException, connection closed) — no other parse failure is turned into a reply.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace yap::abci {

struct InvalidPathQuery {
    std::string data;
    std::string path;  // raw bytes, not valid UTF-8
    std::int64_t height = 0;
    bool prove = false;
};

/// Strict UTF-8 (RFC 3629): no overlong forms, no surrogates (U+D800..U+DFFF), nothing above U+10FFFF.
/// The same rule protobuf applies to proto3 `string` fields.
[[nodiscard]] bool valid_utf8(std::string_view s) noexcept;

/// The fields of a serialized Request whose only defect is a non-UTF-8 query path, else nullopt.
[[nodiscard]] std::optional<InvalidPathQuery> decode_invalid_path_query(std::string_view frame);

}  // namespace yap::abci
