# YapChain integration contract, version 1

**Status:** v1, introduced in M2.8.5 (final core acceptance). It is the minimum stable surface for the closed testnet
and the YapBet beta. Normative protocol rules stay in [protocol.md](protocol.md) (v2). This document states what an
integrator may rely on and how to use it safely.

**Audience:** engineers of services that hold user funds on YapChain (deposits, withdrawals, wallets) and of
independently controlled wallets. They use the `yap` CLI, or the same CometBFT RPC and application queries directly.

**Out of scope:** a full SDK, a GUI wallet and an explorer (roadmap after the beta), and light-client verification.
Every RPC answer is unverified unless it comes from a node you operate.

## 1. Versions and discovery

| What | Value in v1 | Where to read it |
|---|---|---|
| Integration contract | `1` | `yap version --json` → `integration_contract`; `yap --version` |
| Application query paths | `1` | `/chain` query → `query_api` |
| Transaction format | version `2` | `yap version --json` → `transaction_version`; protocol.md §6.1 |
| Application protocol | `app_version` `2` | CometBFT `abci_info`; protocol.md §11.4 |
| Node software | semver `0.1.0` + source commit | `yapd --version`; `abci_info.version` (semver only) |
| CometBFT | v0.40.0 (reports `0.39.0+0880b4d3`, the tag archive's own string) | `network status` |

**Source commit.** Release artifacts embed their source commit: the images built by `yapnode.py build`, with the
OCI label `org.opencontainers.image.revision` and `-dirty` for local changes. A build without it reports
`not recorded`.

**Reproducibility.** The C++ build is bit-reproducible across build paths: the same commit and toolchain give
identical `yapd` and `yap` (M2.8.5 B-2). The CometBFT binary no longer embeds the YapChain revision (B-1).

**Compatibility rules within v1:**
- Existing JSON keys, status values, exit codes and query paths keep their meaning and types.
- New keys may be added to JSON objects. Consumers must ignore unknown keys.
- A new status value, a new exit code, a removed or retyped key, or a changed query path is a new contract version.
- A new transaction version or `app_version` is a new network (protocol.md §16); no in-place upgrade.

## 2. Network identity

A network is identified by its **chain id plus its genesis hash**. A reset network may reuse a chain id.

- Configure both: `yap network config set --chain-id <id> --genesis-hash <64 hex>`, or `--genesis-hash` per call,
  or `$YAP_GENESIS_HASH`. The genesis hash is the application's `genesis_hash` (`network query chain`; the hash of
  the canonical YapChain genesis, protocol.md). It is not the SHA-256 of the genesis file that
  `yapnode.py configure --genesis-sha256` checks.
- Before every command the CLI checks that the CometBFT network, the application's `/chain` chain id and, when
  pinned, the genesis hash all match. A mismatch is **exit 10**; nothing is signed or sent.
- The chain id signed into a transaction is always the configured one, never the node's answer.
- Addresses: Bech32m, HRP `tyap` on test networks (protocol.md §5.3).

## 3. Identifiers

| Identifier | Definition | Use |
|---|---|---|
| **tx_id** (YapChain) | `H_tag("YAP/txid/v1", tx_bytes)`, 64 lower-case hex (protocol.md §6) | application history: `network query tx-id`, `/tx/<tx_id>`, the executed index |
| **hash** (CometBFT) | SHA-256 of `tx_bytes`, 64 upper-case hex | CometBFT RPC: `network tx`, `network wait`, `broadcast_tx_*`, block `tx_hashes` |

- Both are computed locally from the signed bytes and printed by every signing command: `tx sign`, `tx transfer`,
  `tx burn`, `tx inspect`, `network transfer|burn|send`.
- `network query tx-id` refuses a CometBFT hash.
- The key holder can produce several valid signatures of one body, so several tx_ids for one (sender, nonce). At
  most one of them executes (nonce rule). **Key business state on (sender, nonce)**, which the executed index
  answers, not on tx_id alone.

## 4. Building and signing transactions

- **Fee bound.** Nothing is signed with a fee above the local limit. The limit is `--max-fee`, the config, or the
  default 0.1 YAP. Creating an account adds the creation part (1 YAP; its own cap `--max-creation-fee`). The limit
  applies to fees suggested by the node (an untrusted answer) and to explicit `--fee` alike; `--yes` does not lift
  it. Offline `tx sign` has no recipient knowledge and needs the whole fee within `--max-fee`.
- **Nonce.** By default the CLI takes the sender's committed nonce from the node. A service that sends several
  transactions per account should track its own next nonce and pass `--nonce`.
- **Confirmation.** Off a terminal every signing command needs `--yes`.
- **Expiry.** See §5.

## 5. Expiry and consensus time: safe construction

**Rule (protocol.md §6.3 T1, T2; ADR-0034).** A transaction executes only in a block whose consensus time `T` satisfies
`T ≤ expires_at_ms`. It is admitted only while `expires_at_ms − T ≤ max_tx_ttl_ms` (1 h). `T` is the block header's
BFT time, never a wall clock.

**What consensus time does after an idle period** (measured in M2.8.4e/E1 and M2.8.5):
- A block's time is the commit time of the block **before** it.
- At the production heartbeat (5 min), the newest block's time `T(A)` is therefore up to one heartbeat older than
  that block's creation, and up to about two heartbeats behind the wall clock (measured lag: median 439–461 s,
  max 602 s).
- The **next** block's time is `T(A) + heartbeat + commit time`: **301 s** at 5 min, however soon the transaction
  arrives.

**Concrete regression (YapBet M1.5).** A transaction built with `expires_at_ms = T(A) + 300 s` was admitted (its
window was open at `T(A)`) and expired before any block could include it: the next block time was `T(A) + 301 s`.
This is the protocol working as specified, not a fault, and consensus semantics are not changed for it.

The regression is reproduced:
- deterministically in `unit: expiry across an idle heartbeat jump and a quorum stall`;
- live, scaled to a 3 s heartbeat, in `integration:live_contract` C7. There the block time passed the expiry by
  1 002 ms, the commit time.

**Safe construction:**
1. **Derive the window from consensus time `T(A)`**, the node's `last_block_time_ms`, never from the local clock.
2. **Window ≥ heartbeat + 60 s.** With the production 5 min heartbeat that is **≥ 360 s**.
   - `yap` refuses `--ttl-s` below 360 and defaults to 600 s.
   - YapBet independently rejects gateway windows below 360 s; that is a downstream mitigation, not a protocol
     guarantee.
   - Use more margin when the mempool may be congested or rounds may fail: each failed round adds its timeouts to
     the next block time.
3. **Stale chain time.** If the node's chain time is more than about two heartbeats behind the local clock, the chain
   is stalled, not idle (the CLI shows the lag). A window from a stale `T(A)` may close at the first block after the
   chain resumes, because that block's time jumps to the commit time of the stalled height and the next one to the
   resume time. Either wait for progress, or accept that the outcome may be "expired, never executed". That outcome
   becomes provable once the chain advances (§6).
4. **Chain time ahead of the local clock** by more than 2 min is refused by the CLI: a window from it would be
   post-dated, valid only later. Check the host clock, or use another node.
5. **Quorum stalls.** No block, no execution, no settlement. After the stall the first blocks carry the old commit
   time, then jump forward. Windows signed before the stall can expire in that jump. Settlement catches up by at most
   `max_catchup_periods` periods (protocol.md §9.5).
6. **Never promise wall-clock expiry.** A transaction may still execute up to about two heartbeats of wall clock
   after `expires_at_ms` reads as passed on a wall clock, because consensus time lags. Equally, a transaction may
   expire before its `expires_at_ms` passes on a wall clock (point 2). Only consensus time decides, and only the
   chain's history proves non-execution (§6).

## 6. Finality, outcomes and proofs

**Finality.** CometBFT commits are final: a block included in the chain is never reverted. An **executed** transaction
(a successful inclusion) is final. The proof is `network query tx-id <tx_id>` → `executed: true`, or `network query
executed <sender> <nonce>` naming its tx_id.

**Failed inclusion.** A failed inclusion (code ≠ 0, e.g. `ERR_INSUFFICIENT_FUNDS`) does not consume the nonce, and the
same bytes may still execute later while the window is open. It is **not** final non-execution.

**Proof of non-execution** (protocol.md §6.4, normative). Let the transaction have sender `s`, nonce `n` and
`expires_at_ms = w1`. Read a trusted, consistent state at a height whose block time is past `w1`
(`network query chain` → `last_block_time_ms > w1`, together with `query account s` at that height), and let `N` be
the sender's nonce there:
- `N ≤ n`: no transaction of `s` with nonce `n` has executed, and this one never will (T1; block time never
  decreases). **Final non-execution.**
- `N > n`: exactly one transaction of `s` with nonce `n` executed. `network query executed s n` names it: this
  tx_id means executed; another tx_id means this one is **superseded** and never executes. Whether the *payment* is
  done then depends on whether that other transaction was an earlier attempt of it, so the CLI reports `superseded`
  with exit 8 and `executed_tx_id`, never as a rejection.

`network query tx-id` (`executed: false`, with the inclusions and their codes) is the application's history for the
same question. An empty answer of the CometBFT index (exit 7) proves nothing.

**Trust.** The application's history (D17) is written in the same commit as the state and is complete per node, but
answers through RPC are unverified. Decide on your own node, or require agreement of several nodes; D16
`verify-history` is consistency with the node's own block store, not authenticated history.

**Ambiguous outcomes (exit 8, `unknown`).** The CLI broadcasts once and never re-sends by itself. When the request may
have reached a node but the result is unknown (timeout, closed connection, malformed answer, ERR_NONCE without a known
executing transaction), the report keeps the locally computed `hash`, `tx_id` and the exact `signed_tx`. Then:
- **Never sign a new transaction for the same payment** while the old one may execute. This contract never replaces
  an ambiguous transaction automatically.
- Resolve it by querying (`query tx-id`, `query executed`), or wait until §6's proof of non-execution holds.
- Retry only with **identical bytes**: `network send` of `signed_tx`.
- A deliberate replacement must reuse the **same nonce**. Then at most one of the two executes, and the other is
  reported `superseded`.

**No exit code authorizes a replacement with a new nonce.** Only exit 6 proves that the request never left the
machine. After any other outcome, replace a payment only with the **same nonce** (at most one of the two executes), or
after the proof of non-execution above.

**Identical-byte resubmission** is always safe: a transaction executes at most once (its nonce), and a mempool
that already holds the bytes answers `already_known`. Verified live in `integration:live_contract` C5.

## 7. CLI machine interface

- `--json` prints **exactly one** JSON object on stdout for every outcome, including failures; messages go to stderr.
- u64 values (amounts in yip, heights, nonces, codes) are **decimal strings**. Amounts are also given formatted.
- Strings from nodes are valid UTF-8 in JSON. In human output, control bytes and invalid UTF-8 are escaped as `\xNN`.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | success: final success, or a query answered |
| 1 | usage |
| 2 | rejected or invalid: the node refused this broadcast. **Not** a proof of non-execution: the signed bytes stay valid until `expires_at_ms` |
| 3 | storage |
| 4 | authentication: keystore password |
| 5 | internal error before any broadcast |
| 6 | network error **before** sending ("not sent"), or a malformed or refused answer to a query |
| 7 | not found in the node's CometBFT index; this is **not** proof of non-execution |
| 8 | **unknown outcome** after a possible broadcast, or `superseded` (§6). Resolve before any replacement |
| 9 | executed with an error code (`finalized_failed`); not final while the window is open |
| 10 | chain identity mismatch: chain id or genesis hash |

**Statuses** of `transfer|burn|send|tx|wait`:
- `accepted_mempool`, `already_known`, `finalized`, `finalized_failed`;
- `rejected`, `not_accepted` (exit 2);
- `unknown`, `superseded`, and `unknown` + `inclusion_window: closed` (exit 8).

Their exact meaning is in [cli-network.md](cli-network.md). CheckTx and execution codes are protocol.md §13; they
are stable and never reused.

**Commands an integrator needs**

| Need | Command (all `yap network ... --json`) |
|---|---|
| identity, health | `status`; `query chain` (height, `last_block_time_ms`, supply, `genesis_hash`) |
| balance, nonce | `query account <address>` |
| withdrawal | `transfer --from KEY --to ADDR --amount A [--nonce N] [--max-fee F] --yes [--out file] [--wait]` |
| resend | `send <file> [--wait]` (identical bytes) |
| outcome by hash | `tx <hash>`, `wait <hash> [--expires ms]` |
| outcome by tx_id | `query tx-id <tx_id>` |
| who used a nonce | `query executed <address> <nonce>` |
| deposits | scan `query block <height>` from your last processed height; for each `tx_hashes[i]`, `tx <hash>` gives the decoded sender, recipient, amount, `tx_id` and code; count only code 0 (final) |

The existing CLI is sufficient for independently controlled user wallets (`keys create`, `network transfer`,
`query balance`) and for a service's deposits and withdrawals. It needs the CometBFT tx index (enabled by default)
for `tx`, `wait` and deposit scanning.

## 8. Application query paths (`abci_query`, latest committed height)

All answers are JSON with u64 as decimal strings. Unknown or malformed paths return a query error code.

| Path | Answer |
|---|---|
| `/chain` | `chain_id`, `height`, `state_root`, `genesis_hash`, `last_block_time_ms`, supply counters, `query_api` |
| `/params` | fees, emission, `max_tx_ttl_ms`, limits |
| `/account/<address>` | `exists`, `balance`, `nonce`, `account_id` |
| `/tx/<tx_id>` | `executed`; `inclusions[]` with `height`, `index`, `code`, `code_name` (every finalized inclusion) |
| `/executed/<address>/<nonce>` | `exists`; `tx_id`, `height`, `index` of the one successful execution |

## 9. Conformance

`integration:live_contract` checks this contract on a live network using only the surface above, with expected
values from the independent Python reference (`tools/refgen`). It runs in the mandatory CI (`live` and `tsan`
jobs). A downstream service should run its own equivalent against the network it uses.
