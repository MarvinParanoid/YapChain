# SDK WebAssembly interface, version 1

Status: M2.11a, **frozen for the YapWallet MVP** (`wasm_api_version = 1`). Additive methods or fields keep version 1;
any change to an existing method's arguments, results or error codes requires version 2. The module is the portable
SDK (`yap::sdk`, `docs/sdk.md`) and libsodium 1.0.22, compiled by Emscripten 4.0.10. It contains no JavaScript
cryptography or encoding.

## Build

```sh
tools/wasm/build.sh <out-dir> [<deps-dir>]
```

The build runs in `tools/wasm/Dockerfile`: the pinned `emscripten/emsdk@sha256:90b757eb…60eb7` image plus CMake
3.31.6. It runs the ordinary CMake build (`-DYAP_SDK_ONLY=ON -DYAP_WITH_NETWORK=OFF -DYAP_BUILD_TESTS=OFF`). For
wasm32, libsodium is configured with its own Emscripten support (`--disable-asm --disable-ssp --without-pthreads`).

The build then runs `tools/wasm/test_wasm.mjs` under Node: reference vectors byte for byte, keystore, u64 limits,
fees and expiry, the §6.3 decision, and identity.

Output in `<out-dir>/dist`:

| File | Contents |
|---|---|
| `yap_sdk.mjs` | ES module factory `createYapSdk` |
| `yap_sdk.wasm` | the module |
| `SHA256SUMS` | hashes of both files |
| `BUILDINFO` | toolchain digest and source commit |

Consumers pin a YapChain commit and verify `SHA256SUMS`. CTest runs the same build with `-DYAP_TEST_WASM=ON`
(`sdk:wasm`, needs Docker).

Link properties:
- single-threaded: no SharedArrayBuffer, no COOP/COEP;
- `-sDYNAMIC_EXECUTION=0`: no `eval`/`new Function`, so a strict CSP needs only `script-src 'self' 'wasm-unsafe-eval'`;
- memory grows to 4 GiB: Argon2id MODERATE uses 256 MiB and SENSITIVE 1 GiB. Linear memory never shrinks, so run KDF
  work in a worker that can be terminated.

## Calling convention

```js
import createYapSdk from "./yap_sdk.mjs";
const sdk = await createYapSdk();
const r = JSON.parse(sdk.call("sign_transfer", JSON.stringify({ handle, chain_id, to, amount_yip: "1500000", ... })));
// r = { ok: true, hex, tx_id, ... }  or  { ok: false, code: "fee_above_limit", error: "..." }
```

- Arguments are one JSON object. Results are `{"ok": true, ...}` or `{"ok": false, "code", "error"}`.
- Every u64 is a canonical decimal string (no sign, no leading zeros, ≤ 18446744073709551615). A JS number is
  rejected.
- `hrp` is optional everywhere and defaults to `"tyap"`.
- Error codes are the SDK codes (`docs/sdk.md` §3), plus `bad_argument` (a malformed call) and `internal`.
- **Secrets.**
  - Unlocked accounts live inside the module behind integer handles; `destroy` and `destroy_all` drop them.
  - The module zeroes its copies of the argument text and of `password` after each call.
  - JavaScript strings cannot be wiped.
  - **The module does not protect keys from JavaScript running in the same origin**: such code can call these
    methods or read the module's memory.

## Methods

| Method | Arguments | Result |
|---|---|---|
| `info` | — | `wasm_api_version`, `sdk_api_version`, `sodium_version`, `randombytes` (must be `"js"`: `crypto.getRandomValues`), `kdf` parameters |
| `create_keystore` | `password`, `kdf?` (`MODERATE` default, `SENSITIVE`, `INTERACTIVE_TEST_ONLY`) | `keystore` (ADR-0024 JSON, interoperable with `yap keys`), `address` |
| `keystore_address` | `keystore` | `address` (public part, no password) |
| `unlock` | `keystore`, `password` | `handle`, `address` |
| `from_seed_for_tests` | `seed_hex` (32 bytes) | `handle`, `address` — reference vectors only, never a wallet feature |
| `address_of` | `handle` | `address` |
| `destroy` / `destroy_all` | `handle` / — | `destroyed` |
| `address_parse` | `address` | `address`, `account_id` |
| `address_from_account_id` | `account_id` | `address` |
| `amount_parse` / `amount_format` | `text` / `yip` | `yip`, `formatted` / `formatted` |
| `transfer_fee` | `min_fee`, `account_creation_fee` (from `/params`, untrusted), `recipient_exists`, `max_fee?`, `max_creation_fee?` | `fee` |
| `expiry_from_chain_time` | `last_block_time_ms` (from `/chain`), `window_s`, `heartbeat_s`, `max_tx_ttl_ms` | `expires_at_ms` |
| `sign_transfer` | `handle`, `chain_id` (the PINNED id), `to`, `amount_yip`, `nonce`, `fee`, `expires_at_ms`, `memo_hex?` | `hex`, `tx_id`, `comet_hash`, `chain_id`, `sender`, `nonce`, `fee`, `expires_at_ms` |
| `sign_burn` | as above without `to` | as above |
| `decode` | `tx_hex` | as above (strict: canonical bytes and a valid signature) |
| `parse_chain` / `parse_params` | `chain` / `params`: `{height, value}` | the parsed view |
| `parse_account` | `account`: `{height, value}`, `address` | `height`, `address`, `exists`, `balance`, `nonce` |
| `check_identity` | `chain`: `{height, value}`, `comet_network` (`status.node_info.network`), `pinned_chain_id`, `pinned_genesis_hash` | the chain view; `identity_mismatch` otherwise |
| `observe` | `tx_hex`, and any of `tx`, `chain`, `account`, `executed` as `{height, value}` | `outcome`, `reason`, `executed_tx_id`, `executed_height`, `observed_height`, `observed_time_ms`, `next_query` (`{path}` or `null`) |

`{height, value}` is one `abci_query` answer:
- `height` is `response.height`;
- `value` is the base64-decoded `response.value` as text.

`observe` is the contract §6.2/§6.3 decision (`yap::sdk::decide`). Use it as follows:
1. Start with only `tx_hex`.
2. Fetch the path in `next_query` **from the same node**.
3. Add the answer and call `observe` again, until `next_query` is `null`.
4. Pass every `/chain` answer through `check_identity` with your pin before using it.
5. To refresh a `pending` or `unknown` outcome, start again from an empty observation set.
