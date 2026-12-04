# YapChain integration contract, version 1

**Status:** v1, introduced in M2.8.5 (final core acceptance); **clarification revision 1** (M2.8.5a, 2026-12-03,
non-breaking, see "Revisions" at the end). It is the minimum stable surface for the closed testnet and the YapBet
beta. Normative protocol rules stay in [protocol.md](protocol.md) (v2). This document states what an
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
| Block and transaction events (observed, not committed) | `1` | `/chain` query → `events_api` |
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

### 2.1 Financial-service profile (normative, revision 1)

A service that moves or accounts for value (a faucet, a custodial gateway, a deposit or withdrawal service) MUST be
configured with **both** the expected chain id **and** the expected genesis hash. It MUST fail closed:
- it refuses to start, sign or initiate any financial operation when either value is absent;
- it validates the network identity (`query chain`: `chain_id`, `genesis_hash`) before signing or broadcasting, and
  refuses on any mismatch (the CLI reports exit 10 when the pin is passed to it).

The generic CLI is unchanged: for it the genesis pin stays optional.

## 3. Identifiers

| Identifier | Definition | Use |
|---|---|---|
| **tx_id** (YapChain) | `H_tag("YAP/txid/v1", tx_bytes)`, 64 lower-case hex (protocol.md §6) | application history: `network query tx-id`, `/tx/<tx_id>`, the executed index |
| **hash** (CometBFT) | SHA-256 of `tx_bytes`, 64 upper-case hex | CometBFT RPC: `network tx`, `network wait`, `broadcast_tx_*`, block `tx_hashes` |

- Both are computed locally from the signed bytes and printed by every signing command: `tx sign`, `tx transfer`,
  `tx burn`, `tx inspect`, `tx decode`, `network transfer|burn|send`.
- `yap tx decode [hex... | - | --file F] --json` decodes signed transactions **offline** (no node, no tx index) into one
  JSON object `{count, transactions[]}`: `tx_id`, `hash`, `version`, `chain_id`, `sender`, `sender_account_id`, `nonce`,
  `fee_yip`, `expires_at_ms`, `memo_hex`, `payload` (`type`, `to`/`to_account_id`, `amount_yip`), `signature_valid`
  (u64 as decimal strings). An undecodable input has `decoded: false` and the exit code is 2.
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

### 6.1 Fault assumptions behind finality (revision 1)

Everything in this section holds under these assumptions; outside them no finality claim is made:
- **less than one third of the voting power is Byzantine** (CometBFT's safety bound). With four equal-power
  validators that is **at most one** faulty or malicious validator;
- the nodes run the accepted software (protocol v2, `app_version` 2) and the network identity is pinned (§2);
- the observing node is trusted, synchronized and serves committed state that only moves forward (§6.3).

**One signing identity active in two places is Byzantine behaviour**, not redundancy: it can double-sign. H3 (validator
recovery) is open; peer observations, local `RETIRED` markers and archive consumption markers are **not** distributed
fencing (M2.8.5 report §3a). Operators must make sure that each validator key runs exactly once.

**Finality.** Under §6.1 CometBFT commits are final: a committed block is never reverted. An **executed** transaction
(a successful inclusion) is final. The proof is `network query tx-id <tx_id>` → `executed: true`, or `network query
executed <sender> <nonce>` naming its tx_id.

**Failed inclusions do not occur on an honest network.** A proposer includes only transactions that execute with
`OK` (`PrepareProposal`), and honest validators reject any proposal with a failing transaction (`ProcessProposal`;
protocol.md §10, ADR-0010). A transaction that would fail, for example one whose window closes before the next block,
is dropped and never included (verified live, `integration:live_contract` C7–C8). A committed inclusion with code ≠ 0
can therefore exist only beyond §6.1 (≥ 1/3 Byzantine power) or after an implementation defect. The history (D17)
records such inclusions faithfully: a failed inclusion does not consume the nonce, the same bytes may still execute
later while the window is open, and it is **not** final non-execution. Consumers must handle it anyway (§7.2).

### 6.2 Proof of non-execution

**Rule** (protocol.md §6.4, normative). Let the transaction have sender `s`, nonce `n` and `expires_at_ms = w1`. In a
committed state at a height whose block time is past `w1`, let `N` be the sender's nonce:
- `N ≤ n`: no transaction of `s` with nonce `n` has executed, and this one never will (T1; block time never
  decreases). **Final non-execution.**
- `N > n`: exactly one transaction of `s` with nonce `n` executed. `network query executed s n` names it: this
  tx_id means executed; another tx_id means this one is **superseded** and never executes. Whether the *payment* is
  done then depends on whether that other transaction was an earlier attempt of it, so the CLI reports `superseded`
  with exit 8 and `executed_tx_id`, never as a rejection.

`network query tx-id` (`executed: false`, with the inclusions and their codes) is the application's history for the
same question. An empty answer of the CometBFT index (exit 7) proves nothing.

### 6.3 Safe observation procedure (normative, revision 1)

The query API answers from the **latest** committed state only (§8); there are no historical queries. Two queries
are two observations, possibly at different heights. The proof of §6.2 is established only like this:
1. Query `network query chain` on **one** trusted, synchronized node.
2. Take its committed height `H` (`height`) and consensus time `T` (`last_block_time_ms`).
3. Require `T > w1`, **strictly**. `T = w1` is not a proof: a block at time `w1` may still execute the transaction (T1).
4. Query `network query account s` on **the same node**.
5. Require the account observation height (`height` of that answer) to be **≥ H**. Committed state only moves forward,
   so the nonce read at `H' ≥ H` lies in a state whose block time is ≥ `T > w1`.
6. Apply §6.2 to that nonce `N`: `N ≤ n` is final non-execution. If `N > n`, query `network query executed s n` on
   the same node, with an observation height ≥ the account's, and compare tx_ids.

Reject, and keep the outcome **UNKNOWN**: a missing or malformed height, time or nonce; an account observed below `H`;
an answer for another address or another network (chain id, genesis hash); a failed or refused query; observations
from different nodes (e.g. behind a load balancer) unless their consistency is established some other way.

Never infer non-execution from: a wall clock past `w1`; a missing CometBFT index entry (exit 7); a failed RPC request
or any exit 6; `ERR_EXPIRED` from CheckTx; `inclusion_window: closed` of `network wait`.

The procedure is implemented by the reference consumer (`tests/integration/contract_consumer.py`,
`observe_non_execution`) and tested live (`integration:live_contract` C7) and against a deterministic node model
(`cli:contract_consumer` N1).

**Trust.** The application's history (D17) is written in the same commit as the state and is complete per node, but
answers through RPC are unverified. Decide on your own node, or require agreement of several nodes; D16
`verify-history` is consistency with the node's own block store, not authenticated history.

### 6.4 Ambiguous outcomes

**Ambiguous outcomes (exit 8, `unknown`).** The CLI broadcasts once and never re-sends by itself. When the request may
have reached a node but the result is unknown (timeout, closed connection, malformed answer, ERR_NONCE without a known
executing transaction), the report keeps the locally computed `hash`, `tx_id` and the exact `signed_tx`. Then:
- **Never sign a new transaction for the same payment** while the old one may execute. This contract never replaces
  an ambiguous transaction automatically.
- Resolve it by querying (`query tx-id`, `query executed`), or wait until §6's proof of non-execution holds.
- Retry only with **identical bytes**: `network send` of `signed_tx`.
- A deliberate replacement must reuse the **same nonce**. Then at most one of the two executes, and the other is
  reported `superseded`.

**No exit code authorizes a replacement with a new nonce.** Exit 6 of a broadcasting command
(`transfer`, `burn`, `send`) proves only that **this** broadcast operation never left the machine (§7). It says nothing
about any earlier broadcast of the same payment. After any other outcome, replace a payment only with the **same
nonce** (at most one of the two executes), or after the proof of non-execution (§6.3).

**Identical-byte resubmission** is always safe: a transaction executes at most once (its nonce), and a mempool
that already holds the bytes answers `already_known`. Verified live in `integration:live_contract` C5.

## 7. CLI machine interface

- `--json` prints **exactly one** JSON object on stdout for every outcome, including failures; messages go to stderr.
- u64 values (amounts in yip, heights, nonces, codes) are **decimal strings**. Amounts are also given formatted.
- Strings from nodes are valid UTF-8 in JSON. In human output, control bytes and invalid UTF-8 are escaped as `\xNN`.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | the command completed. **Not by itself finality**: a broadcast without `--wait` exits 0 with `accepted_mempool`, and `already_known` may exit 0. Only `status: finalized` (or a query answer such as `executed: true`) is an executed transaction |
| 1 | usage |
| 2 | rejected or invalid: the node refused this broadcast before or by CheckTx (**proven not accepted**; errors that may follow CheckTx, such as "broadcast confirmation not received", are exit 8). **Not** a proof of non-execution: the signed bytes stay valid until `expires_at_ms` |
| 3 | storage |
| 4 | authentication: keystore password |
| 5 | internal error before any broadcast |
| 6 | network error. For a broadcasting command (`transfer`, `burn`, `send`): the failure happened **before** this operation sent anything ("not sent", for this operation only). For a query or `wait`: a failed, malformed or refused answer; it carries **no information** about any broadcast |
| 7 | not found in the node's CometBFT index; this is **not** proof of non-execution |
| 8 | **unknown outcome** (ambiguous: the bytes may be in the mempool) after a possible broadcast, including a `broadcast_tx_sync` error raised after CheckTx, or `superseded` (§6). Resolve before any replacement |
| 9 | executed with an error code (`finalized_failed`); not final while the window is open |
| 10 | chain identity mismatch: chain id or genesis hash |

**Statuses** of `transfer|burn|send|tx|wait`:
- `accepted_mempool`, `already_known`, `finalized`, `finalized_failed`;
- `rejected`, `not_accepted` (exit 2: proven not accepted; `not_accepted` only for errors raised before CheckTx);
- `unknown` (also a `broadcast_tx_sync` error that may follow CheckTx), `superseded`, and `unknown` + `inclusion_window: closed` (exit 8).

Their exact meaning is in [cli-network.md](cli-network.md). CheckTx and execution codes are protocol.md §13; they
are stable and never reused.

### 7.1 Reading exit codes and statuses (normative, revision 1)

A financial consumer decides on the structured `status` and on the application's execution record, never on the exit
code alone:
- **Final execution** only from `status: finalized`, `query tx-id` → `executed: true`, or `query executed` naming the
  tx_id. Mempool acceptance (`accepted_mempool`, `already_known` without a final result) never credits a deposit and
  never completes a withdrawal.
- **Exit 6 is scoped.** It means "not sent" only as the result of the broadcasting command that would have sent the
  bytes. Representative cases:

  | Sequence | What it proves |
  |---|---|
  | `transfer ... --yes` → exit 6 (node unreachable before broadcast) | these bytes were not sent by this command; if they were written with `--out` and sent elsewhere, that is separate |
  | `send f` → exit 8 (timeout after the request was written), then `network tx <hash>` → exit 6 | nothing about the broadcast: it stays **unknown** (exit 8) |
  | `transfer --wait` → exit 8, then `wait <hash>` → exit 6 (index disabled or node down) | nothing; resolve on a trusted node with `query tx-id` / `query executed` |
  | `query account` → exit 6 | the query failed; no state was observed |

  No consumer may authorize a replacement, release a reserved amount or close an obligation because of an exit 6 of
  an unrelated operation.
- **`tx` and `wait` read the CometBFT hash index**, which is not authoritative for an individual inclusion (§7.2). The
  authority for execution is the application's history (`query tx-id`, `query executed`).

Tested in `cli:contract_consumer` E1 and `cli:net_send`.

**Commands an integrator needs**

| Need | Command (all `yap network ... --json`) |
|---|---|
| identity, health | `status`; `query chain` (height, `last_block_time_ms`, supply, `genesis_hash`) |
| balance, nonce | `query account <address>` |
| withdrawal | `transfer --from KEY --to ADDR --amount A [--nonce N] [--max-fee F] --yes [--out file] [--wait]` |
| resend | `send <file> [--wait]` (identical bytes) |
| decode signed bytes (offline) | `yap tx decode [hex... \| - \| --file F] --json` (no `network`, no node) |
| outcome by hash | `tx <hash>`, `wait <hash> [--expires ms]` |
| outcome by tx_id | `query tx-id <tx_id>` |
| who used a nonce | `query executed <address> <nonce>` |
| deposits | §7.2 (by inclusion; the hash-only procedure of the first v1 text is superseded) |

The existing CLI is sufficient for independently controlled user wallets (`keys create`, `network transfer`,
`query balance`) and for a service's deposits and withdrawals. It needs the CometBFT tx index (enabled by default)
for `tx`, `wait` and procedure A of §7.2.

### 7.2 Deposit scanning (normative, revision 1)

**Superseded.** The first v1 text (published at `b5b5ecf`) said: "scan `query block <height>`; for each
`tx_hashes[i]`, `tx <hash>` gives the decoded sender, recipient, amount, `tx_id` and code; count only code 0". That
procedure is **unsafe** and must not be used. CometBFT v0.40.0 keys its transaction index by the hash of the bytes and
overwrites the entry with every later inclusion of the same bytes (`state/txindex/kv/kv.go`, `AddBatch`, called by
`state/txindex/indexer_service.go`). If identical bytes are included more than once, `tx <hash>` answers for the
**last** inclusion, whichever block is being scanned:
- failure at `h1`, success at `h2`: a scan of `h1` after `h2` reads code 0 and credits, and the scan of `h2` credits
  again (double credit);
- success at `h1`, failure at `h2`: `tx <hash>` reports `finalized_failed` for an executed transaction, and the deposit
  is missed.

Repeated inclusions exist only beyond the fault assumptions of §6.1 ("Failed inclusions do not occur on an honest network"); the
procedure must be safe regardless. Both cases are reproduced against the reference model in `cli:contract_consumer`
D1–D2 (negative control); they cannot be produced on an honest live network.

**Transaction identity vs inclusion identity.** A transaction is identified by its tx_id (or its bytes); an
**inclusion** by `(height, index)`. A deposit is credited for one successful inclusion, exactly once. A successful
result reported for another inclusion of the same bytes is no evidence about the inclusion being scanned. The
CometBFT hash index is not authoritative for individual inclusion results.

**Procedure A (CLI).** From the durable cursor, for each committed height `h` on one trusted node and each
`tx_hashes[i]` of `query block h`:
1. `network tx <hash>`: identity of the signed bytes. The CLI checks that SHA-256 of the returned bytes equals the
   hash and computes the tx_id from the bytes; it decodes sender, nonce, recipient, operation and amount. Exit 0 or 9
   are both usable here (only for identity and decoding; the code it shows is not used).
2. `network query tx-id <tx_id>`: the native inclusion record (D17). Require exactly one inclusion at `(h, i)`, and its
   code `0`. A non-zero code at `(h, i)` is never credited.
3. Validate operation (`transfer`), recipient (a watched address), amount and your attribution data.
4. Credit exactly once (below).

It needs the CometBFT tx index on that node (`tx_index.indexer = "kv"`, the default). If the index is disabled or an
entry is missing, use procedure B.

**Procedure B (RPC, height-based; used by YapBet).** For height `h`: `/block` gives the transactions, `/block_results`
gives `txs_results[i].code` for that height (exact per inclusion, not overwritten). Compute the tx_id from the bytes
(`H_tag("YAP/txid/v1", bytes)`), then cross-check with the application's history (`abci_query` path `/tx/<tx_id>`):
an inclusion at `(h, i)` with code `0` must exist. Disagreement stops processing.

**Exactly once.** Keep durable, transactional deduplication by **tx_id** and by **(sender, nonce)** (at most one
transaction executes per nonce). Write the credit, the deduplication keys and the scanner cursor in **one** database
transaction per block (or finer), so that a crash leaves either all or nothing. A credit whose tx_id or
(sender, nonce) already exists at the same inclusion is a no-op; any other conflict stops processing. Repeated scans,
overlapping ranges and restarts must not produce a second credit.

**Fail closed.** If any required evidence is unavailable or inconsistent (block, index entry, history, an inclusion
missing at `(h, i)`, bytes that do not decode, an observation below `h`), stop at that item without crediting it and
without moving the cursor past it.

Reference implementation: `tests/integration/contract_consumer.py` (`DepositScanner`), tested live
(`integration:live_contract` C9: exactly once under rescans, a crash inside a block transaction and a restart) and
deterministically (`cli:contract_consumer` D1–D4).

## 8. Application query paths (`abci_query`, latest committed height)

All answers are JSON with u64 as decimal strings. Unknown or malformed paths return a query error code.

| Path | Answer |
|---|---|
| `/chain` | `chain_id`, `height`, `state_root`, `genesis_hash`, `last_block_time_ms`, supply counters, `query_api`, `events_api` |
| `/params` | fees, emission, `max_tx_ttl_ms`, limits |
| `/account/<address>` | `exists`, `balance`, `nonce`, `account_id` |
| `/tx/<tx_id>` | `executed`; `inclusions[]` with `height`, `index`, `code`, `code_name` (every finalized inclusion) |
| `/executed/<address>/<nonce>` | `exists`; `tx_id`, `height`, `index` of the one successful execution |

### 8.1 Block and transaction events (`events_api` 1)

`yapd` reports ABCI events in `FinalizeBlock` (CometBFT `block_results`: `txs_results[i].events` and
`finalize_block_events`). Since `events_api` 1 their vocabulary is part of this contract: names, attribute keys and
value encodings below keep their meaning within v1 (new event types or attributes are additive; a rename, removal or
re-typing raises `events_api`). All attribute values are strings; amounts are decimal yip; account ids are 64
lower-case hex characters; validator keys are the CometBFT consensus address in lower-case hex.

| Event | Where | Attributes | Emitted when |
|---|---|---|---|
| `transfer` | transaction | `from`, `to` (account ids), `amount` | a transfer executes (code 0) |
| `burn` | transaction | `from`, `amount` | an explicit burn executes (amount only, not the fee) |
| `fee` | transaction | `amount` (the whole signed fee), `burned`, `treasury`, `account_creation` | every executed transaction; `burned + treasury = amount`; `account_creation` is the part of the fee that created the recipient account and is included in `burned` |
| `validator_misbehavior` | block | `validator`, `type`, `height` | evidence reported by CometBFT; first in the block's events |
| `validator_reward` | block | `validator`, `account`, `amount` | at settlement, one per validator in ascending address order |
| `settlement` | block | `minted`, `periods_paid`, `periods_skipped`, `closed_periods`, `validators`, `rewards_pool`, `treasury` | at a period boundary; `validators` is the validators' share **before** the rounding remainder and `treasury` **includes** that remainder, so `sum(validator_reward.amount) + rewards_pool + treasury = minted`, and `validators - sum(validator_reward.amount)` is the remainder, `0 <= remainder < number of validators` (not `validators + rewards_pool + treasury`, which exceeds `minted` by the remainder) |

Order within a transaction: the effect event (`transfer` or `burn`), then `fee`. Failed transactions emit no events.

**Trust.** Events are **observed data of one node, not committed**: they are not part of the AppHash and not covered by
`last_results_hash` (the deterministic result hash covers `code`, `data`, `gas_wanted` and `gas_used` only,
`src/chain/history.cpp`), and block-level events are not hashed at all. They are exact for what the node reported, but
a consumer cannot prove a past event against the state root. The tip totals in `/chain` are authenticated by the
state root; a consumer replaying events can compare its totals against them at the tip (as YapScan does). Events are
available for a block only while the node keeps its ABCI responses (CometBFT `discard_abci_responses = false`, the
default, and no pruning; the application itself asks CometBFT never to prune, `retain_height 0`).

**Consumer compatibility (reviewed in M2.11b).** In this repository the only consumers of the event attributes are the
test harness (`tests/integration/livenet.py`, which builds `{key: value}` dictionaries from `attributes`) and YapScan;
the `yap` CLI, the gateway/faucet scripts and the node never parse events. Every consumer must **look attributes up
by key** and ignore unknown keys and unknown event types it does not need; positional parsing is not supported
(attribute order is not part of the contract). A consumer that must be exact (an explorer) should fail closed on an
unknown `events_api` value, and on `events_api` absent should require an explicit opt-in (nodes older than the
versioned vocabulary emit the same shapes).

Tested live by `integration:live_events` (one validator, and four validators with an issuance that leaves a rounding
remainder).

## 9. Conformance

`integration:live_contract` checks this contract on a live network using only the surface above, with expected
values from the independent Python reference (`tools/refgen`). It runs in the mandatory CI (`live` and `tsan`
jobs). `cli:contract_consumer` checks the consumer procedures of revision 1 (§2.1, §6.3, §7.1, §7.2) with the real CLI
against a node model computed by the reference, including repeated inclusions that a live honest network cannot
produce. A downstream service should run its own equivalent against the network it uses.

## Revisions

| Revision | Date | Change |
|---|---|---|
| v1 | 2026-12-02 (M2.8.5, published `b5b5ecf`) | first version |
| v1, clarification revision 1 | 2026-12-03 (M2.8.5a) | non-breaking normative clarifications; protocol, encoding, identifiers, exit codes, statuses and query paths unchanged: C1 exit 0 is not finality (§7, §7.1); C2 exit 6 is scoped to the current broadcast (§6.4, §7, §7.1); C3 safe observation procedure for the non-execution proof (§6.3); C4 deposit scanning by inclusion, **superseding the hash-only procedure** (§7.2); C5 fault assumptions (§6.1); C6 mandatory identity pin for financial services (§2.1) |
| v1, additive revision 2 | 2026-12-04 (M2.11b) | additive only: `yap tx decode --json` (offline decoding of signed transactions, §3, §7); `events_api` `1` in the `/chain` answer and the event vocabulary of §8.1 |
