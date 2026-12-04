# YapChain client SDK (C++23)

Status: M2.11a, **pre-1.0** (`kSdkApiVersion = 1`, package version 0.1). Source compatibility is kept within one
minor version; **no ABI stability is promised** (static libraries only). The SDK implements the client side of the
integration contract (`docs/integration-contract.md`) and the submission/recovery requirements
(`docs/plans/m2.8.5-sdk-requirements.md`). It adds no protocol: every cryptographic and encoding operation is the
production code of `yap_crypto`, `yap_codec`, `yap_tx` and `yap_wallet` (libsodium 1.0.22).

## 1. Libraries

| Target (FetchContent / installed) | Header | Contents | Dependencies |
|---|---|---|---|
| `yap::sdk` / `YapChain::sdk` | `yap/sdk/core.hpp` | addresses, amounts, keystore create/unlock (ADR-0024 unchanged), fee limits (§4), expiry from consensus time (§5), signing, `SignedTransaction` | libsodium, nlohmann_json (private) |
| | `yap/sdk/observe.hpp` | strict parsers of the query answers (§8), identity check (§2), the §6.2/§6.3 decision | — |
| `yap::sdk_fs` / `YapChain::sdk_fs` | `yap/sdk/journal.hpp` | `TxJournal`: durable record of signed bytes before broadcast | POSIX |
| `yap::sdk_net` / `YapChain::sdk_net` | `yap/sdk/node.hpp` | `Node`: pinned network, typed queries, `prepare_transfer`, one broadcast, `resolve` | libcurl ≥ 7.85 |

The portable core (`yap::sdk`) has no filesystem, network, clock, LMDB, CometBFT or ABCI dependency and is also built
for WebAssembly (`docs/sdk-wasm.md`).

## 2. Consuming the SDK

**FetchContent (pinned commit).** As a subproject YapChain builds only the SDK (`YAP_SDK_ONLY` defaults to ON there),
without tests, `-Werror` or the network client (`YAP_WITH_NETWORK` defaults to OFF; set it ON for `yap::sdk_net`):

```cmake
include(FetchContent)
FetchContent_Declare(yapchain GIT_REPOSITORY <YapChain repository> GIT_TAG <full 40-hex commit id>)
FetchContent_MakeAvailable(yapchain)
target_link_libraries(app PRIVATE yap::sdk)
```

**Installed package.** From a top-level SDK-only build:

```sh
cmake -S YapChain -B build -G Ninja -DYAP_SDK_ONLY=ON -DYAP_BUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/opt/yapchain-sdk
cmake --build build && cmake --install build
```

```cmake
find_package(YapChainSDK 0.1 REQUIRED)        # CMAKE_PREFIX_PATH=/opt/yapchain-sdk
target_link_libraries(app PRIVATE YapChain::sdk YapChain::sdk_fs)
if(YapChainSDK_WITH_NETWORK)
  target_link_libraries(app PRIVATE YapChain::sdk_net)
endif()
```

The prefix is relocatable. It contains the headers, the static libraries, the pinned libsodium it was built with
(`lib/yapchain-sdk/libsodium.a`), nlohmann_json's package, and the licences. Both ways are tested by
`sdk:consumer` (GCC and Clang, including a moved prefix). Minimal examples: `tests/sdk/consumer/main.cpp`
(offline signing and decision) and `examples/sdk/live_check.cpp` (complete network flow with journal).

## 3. Errors

Every SDK failure is `yap::sdk::Error` (a `std::runtime_error`) carrying an `ErrorCode`. `code_name()` gives a
stable machine identifier, and `to_string()` gives a human message.

| Code | Thrown by | Meaning |
|---|---|---|
| `invalid_address`, `invalid_amount`, `invalid_chain_id` | parsing, signing | input rejected; nothing signed |
| `invalid_transaction` | signing (memo too long, zero amount), `from_bytes` (non-canonical bytes, bad signature) | nothing signed or sent |
| `fee_above_limit` | `transfer_fee`, `prepare_transfer` | the node's fee schedule (untrusted) exceeds the local limits |
| `window_too_short`, `window_too_long` | `expiry_from_chain_time` | window outside heartbeat + 60 s … max_tx_ttl |
| `keystore_wrong_password` | `Account::unlock` | wrong password **or** corrupted ciphertext (indistinguishable by design) |
| `keystore_invalid` | keystore functions | not an acceptable ADR-0024 keystore |
| `identity_mismatch` | `check_identity`, `Node` | wrong chain id or genesis hash, or a missing pin: fail closed |
| `network_unavailable` | `Node` queries | nothing could be observed; no state of any transaction changes |
| `inconsistent_answer` | parsers, `Node` | the node answered something impossible; nothing is concluded |
| `invalid_endpoint` | `Node` constructor | unusable RPC URL |
| `journal_io`, `journal_corrupt` | `TxJournal` | unsafe/unreadable file; a record that does not match its signed bytes |

Transaction outcomes are **values**, not exceptions. `Node::broadcast` returns a `BroadcastStatus`; the
classification is portable (`classify_check_tx`, `classify_rpc_error` in `observe.hpp`):

| Status | Meaning |
|---|---|
| `not_sent` | provably never left this machine |
| `accepted` | in the mempool, not final |
| `already_known` | |
| `nonce_mismatch` | ERR_NONCE: not a rejection |
| `rejected` | refused before or by CheckTx |
| `unknown` | the request may have reached the node |

`decide` and `Node::resolve` return an `Outcome`:

| Outcome | Meaning |
|---|---|
| `executed` | |
| `pending` | consensus time ≤ expires_at_ms |
| `not_executed` | proven by §6.3 on one node |
| `superseded` | reported together with `executed_tx_id` |
| `unknown` | the observations do not settle it |

Never treat `unknown` as failure. Never re-sign on any status. Re-send only the identical journalled bytes.

## 4. Ownership, lifetime, threads

| Type | Ownership and lifetime | Threads |
|---|---|---|
| `Account` | Move-only; owns the secret key in libsodium guarded memory. The secret is freed when the object is destroyed. `secret()` lends a reference that is valid while the `Account` lives. | |
| `SignedTransaction` | A value. `bytes` is the authority: `Node::broadcast`, `Node::resolve` and the journal re-derive every field from the bytes and never trust the other members. | |
| `Address`, `Amount`, `*View`, `Observations`, `Resolution` | Plain values. | |
| Free functions of `core.hpp` and `observe.hpp` | Stateless: no I/O, no clock. | Thread-safe |
| `Node` | Owns one HTTP client. | Not thread-safe: use one per thread |
| `TxJournal` | Each append takes an exclusive `flock` and reads only the records appended since the last load, so several processes or objects may share one journal. The directory entry is fsync'ed on open. Final states are terminal on write and on read: a later update is ignored and returns false, and two different final states are corruption. `record` is idempotent. | One object: not thread-safe |

## 5. What the SDK never does

- retry a broadcast;
- re-sign or pick a replacement nonce;
- sign a fee above the local limits;
- derive expiry or non-execution from the local clock;
- conclude anything from a failed query, a missing CometBFT index entry, `T = expires_at_ms`, observations below `H`,
  an answer for another address, or a node or transaction on another chain;
- take the chain id to sign from the node.

The node's answers are unverified RPC data: the rules only guarantee that the SDK never concludes more than one node's
observations support.
