# YapChain v0.1.0-alpha.1

The first YapChain release label (owner-approved 2026-12-04). It is a **pre-release** for a closed testnet: it
labels the accepted protocol v2 core together with the M2.11 ecosystem tooling. The label does **not** change any
consensus, protocol, storage or transaction version:

| Item | Value |
|---|---|
| Project / SDK package version | 0.1.0 (`YapChainSDK` 0.1, no ABI promise) |
| Protocol, ABCI `app_version` | 2 |
| Transaction format version | 2 |
| Storage schema | 2 |
| Integration contract | v1, `events_api` "1" (additive) |
| SDK WASM interface | v1 |
| CometBFT | v0.40.0, pinned binary SHA-256 `f648f36e3cdad487c9565ae0dc28f8fb142cedfc0511a92f89c310d51d3c6e71` |

The annotated tag `v0.1.0-alpha.1` points at the `main` commit that passed the mandatory `ci` workflow, the
`containers` workflow and the release gate. It is created only after all three pass.

## 1. Contents (revisions on `main`)

| Component | Commits | Documentation |
|---|---|---|
| Accepted protocol v2 core, closed with M2.9.1a | up to `1e275d2` | `docs/protocol.md`, `docs/integration-contract.md`, `docs/closed-testnet-admission.md` |
| SDK (M2.11a) | `303cfe4` … `72dcb76` (fast-forward) | `docs/sdk.md`, `docs/sdk-wasm.md` |
| Read contract (M2.11b) | merge `59463d0` of `817ff00` | `docs/integration-contract.md` §8.1 |
| Public RPC gateway (M2.11d) | merge `04f70d5` of `3a2b800`, then `cfcbe04` (IPv6 refused), `346dc8b` (HTTP/0.9 refusal under Python 3.12) | `docs/public-rpc.md` |
| CLI convergence (M2.11e) | `fda06ae`, `b8d0fc7` (merged) | `docs/cli-network.md` |
| Security exceptions extension | `03dbd58` | `docs/security/m2.9.1-cometbft-dependencies.md` §10 |
| Release summary | `14fc93d` | `docs/research/m2.11-release-summary.md` |

**CLI behaviour change.** A `broadcast_tx_sync` RPC error that may follow CheckTx (for example "broadcast
confirmation not received", or any error the SDK cannot classify) now reports `status: unknown` with exit 8 instead
of `not_accepted` with exit 2. The ERR_NONCE `/executed` answer is parsed strictly: an answer for another sender or
nonce, a non-canonical `tx_id`, or a missing height settles nothing. The differential test against the previous CLI
diverges in exactly 13 approved scenarios. The CLI never re-signs, picks a replacement nonce or retries a broadcast.

**Consumers pinned to earlier revisions.** YapScan `v0.1.0-alpha.1` and YapWallet `v0.1.0-alpha.1` were published
earlier from their own repositories and keep their pins. YapScan pins `14fc93d` by source; YapWallet pins the WASM
SDK of `72dcb76` by hash. Neither is rebuilt for this label.

## 2. Supported deployment configuration

Only the following is supported. Anything else is **unsupported** and invalidates the configuration-dependent
security exceptions of §3.

- The images are built with `scripts/ops/yapnode.py build` from the tagged commit, from a clean tree (`yap version`
  shows no `-dirty`). The CometBFT image is started only through its own entrypoint.
- **CometBFT configuration**, enforced by `docker/cometbft-entrypoint.sh`:
  - `abci = "socket"`;
  - `rpc.grpc_laddr` empty;
  - `p2p.libp2p.enabled = false`;
  - `priv_validator_laddr` empty (file signer, ADR-0037);
  - no `CMT_*` environment overrides.

  `yapnode.py inventory --verify` reports any deviation.
- **Node RPC** is never public: only loopback and private Docker networks. Public access goes only through a
  gateway:
  - `yapgw.py`, with authentication;
  - `scripts/gateway/yappub.py`, the public, non-custodial gateway (`docs/public-rpc.md`).

  `yappub.py` details:
  - IPv4 only: an IPv6 listen address is refused unless it is marked `ipv6_experimental` (unsupported);
  - 300 requests and 20 broadcasts per minute per address;
  - 128 MiB memory bound.
- **Topology** for the closed testnet (owner decision O-2): a single VPS, with the limitations recorded in
  `docs/closed-testnet-admission.md` §C. Multi-host validation is deferred.
- **Architectures:** x86_64 and aarch64 (native builds in the `containers` workflow).

## 3. Security exceptions

The release gate (`tools/ci/sbom_scan.py gate`) blocks any Critical or High finding without an owner-approved,
unexpired exception. There are **20 active entries** in `deploy/security/exceptions.json`, all for Go modules
compiled into the pinned CometBFT v0.40.0 binary:

- 16 from M2.9.1 (2026-12-03);
- 4 from the M2.11 extension (2026-12-04) for `pion/dtls` GHSA-hhpj-h56m-9f2p and GHSA-cqhp-ggp7-58qj.

Each entry is one of two kinds:
- **code absent from the binary**;
- **reachable only through configuration the entrypoint refuses**: the gRPC listener or ABCI client, go-libp2p, a
  remote signer, or `CMT_*` overrides.

The entries expire on **2027-03-03**; review is due by **2027-02-17**, following
`docs/security/exception-maintenance.md`. After expiry the gate blocks again. Renewal is never automatic.

The `yapchain` and `services` images have no Critical or High finding.

## 4. Trust assumptions

- **RPC answers are unverified data.** No light client is implemented. Clients, the SDK and the CLI conclude only
  what one node's observations support (`docs/sdk.md` §5). `unknown` is never failure. Only identical signed bytes
  are ever re-sent.
- **ABCI events are observed, not committed.** `last_results_hash` does not cover them (integration contract §8.1).
  Indexers such as YapScan show node-reported history.
- **Network identity** is pinned by chain id plus genesis hash (integration contract §2). A missing pin fails
  closed.
- **Public gateway:** `forwarded` is the node's answer, never finality. Only a marked `refused` or `not-sent` proves
  that nothing was forwarded.
- **Single-VPS testnet:** host compromise exposes every validator identity. Container isolation is not independent
  Byzantine fault tolerance.

## 5. Known limitations and open items

- **Not authorised by this release:**
  - external deployment or testnet initialisation;
  - DNS/TLS;
  - faucet activation;
  - real network pins;
  - participant admission.

  Those follow `docs/closed-testnet-admission.md`, including the `extended` workflow, image checksums and the
  operational checks.
- **Container images are not published to any registry.** The `containers` workflow builds, tests and scans them
  (CI artifacts: SBOMs and scan reports). Operators build them with `yapnode.py build` from the tag.
- **Open:** H2, H3 and D-6. M2.9d is deferred.
- **Deferred:**
  - ERR_NONCE resolution through the SDK `decide`;
  - persisted economic flows (O1) and authenticated event history (O2);
  - historical state queries;
  - genesis-root verification in YapScan;
  - dual-stack IPv6;
  - distributed rate limiting and DDoS protection;
  - a second archive node;
  - the combined ecosystem soak;
  - multi-host validation.
- **YapWallet:** must pass real-device validation (Android Chrome, iOS Safari) before mobile admission. Assets of
  meaningful value need a separate security acceptance.
- **YapScan and YapWallet** have local acceptance evidence but **no remote CI workflows** yet. Remote CI for them is a
  future engineering task.
- **Development Python versions:** the development host uses Python 3.14 and CI uses Python 3.12. Gateway tests are
  run under both.
