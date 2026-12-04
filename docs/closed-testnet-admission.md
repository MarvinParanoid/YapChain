# Closed testnet admission checklist

**Status:** introduced by M2.8.5 (final core acceptance, accepted 2026-12-03 with limitations; report §13). It names the conditions under which the owner may start a
closed YapChain testnet for the YapBet closed beta. Starting one is an owner decision; M2.8.5 deploys nothing.

Each item is marked:
- **[core]** — satisfied by the core as accepted in M2.8.5 (evidence: [m2.8.5 report](research/m2.8.5-final-core-audit.md));
- **[ops]** — operator work on the testnet itself;
- **[owner]** — an owner decision or risk acceptance;
- **[next]** — work of the closed-testnet-readiness milestone.

An item is admitted only when it is checked, not when it is planned.

## A. Software and artifacts
- [ ] [core] Release: a pushed commit with green mandatory CI (15 jobs), `containers` (x86_64 + aarch64) and
  `extended`. M2.8.5 itself is local until the owner accepts it.
- [ ] [ops] Images built with `yapnode.py build` from that commit. Clean tree: `yap version` shows the commit
  without `-dirty`. Image SHA256SUMS recorded.
- [ ] [ops] Every node runs the same images. `yapd --version`, `abci_info` (`app_version` 2) and `network status`
  agree.
- [ ] [core] Reproducible: the commit rebuilds to the same `yapd` and `yap` (M2.8.5 B-2).
- [ ] [core] SBOM and vulnerability scan of the images on both architectures; release gate passed: no Critical/High
  finding without an owner-approved, unexpired exception. M2.9.1: 16 exceptions, plus 4 from the M2.11 extension (§10), until 2027-03-03 (review by
  2027-02-17); they hold only for the supported configuration (no gRPC listener or ABCI client, no libp2p, file signer,
  no CMT_* overrides; `inventory --verify` clean) — docs/security/m2.9.1-cometbft-dependencies.md.

## B. Network identity and genesis
- [ ] [owner] A new chain id (protocol v2 network, never reusing a test chain id) and its genesis. The genesis hash
  is published to integrators. They pin it with `--genesis-hash` (integration contract §2).
- [ ] [ops] `yapnode.py configure --genesis-sha256` on every node. The entrypoint refuses any other genesis file.
- [ ] [owner] Validator set, powers and reward accounts. The heartbeat profile is the production 5 min; the
  settlement period and issuance are per economics.md v2.

## C. Topology: single VPS (owner decision O-2, M2.9)
- [ ] [owner] Single-VPS topology accepted with its limitations (M2.9 plan O-4): one physical failure domain; host
  compromise exposes every validator identity; container isolation is not independent Byzantine fault tolerance; a
  VPS or provider failure stops the network; no independent financial observation node.
- [ ] [next] Single-host operational validation on the target VPS (M2.9 plan §9, S-1…S-14), including a complete VPS
  reboot and aggregate resource measurements. It does **not** demonstrate independent-host resilience; multi-host
  validation is a deferred milestone.
- [ ] [ops] Only the authenticated HTTPS gateway is public; validator and full-node RPC on private Docker networks or
  `127.0.0.1`; P2P not published; nftables default-drop; administration over SSH (WireGuard optional).
- [ ] [owner] Financial observation from the single full node (decision record
  [m2.9-single-host-financial-observation.md](decisions/m2.9-single-host-financial-observation.md)); YapBet's
  second-observer safeguard holds large deposits unless the owner decides otherwise.

## D. Validator safety (H3 is open, partially mitigated)
- [ ] [owner] On one VPS, losing the disk loses all four validator identities. Decided (O-15): the network halts
  safely; no stale signing state is restored and no identity regenerated; a replacement network needs explicit owner
  authorisation and a distinct chain id; with real YapBet testnet liabilities, network loss suspends YapBet's financial
  operations pending an incident decision (operations §22.1).
- [ ] [ops] One key, one running instance, ever. Moves only by handover (single-use archive, peers checked since the
  snapshot; M2.8.5 OPS-1, OPS-2). `RETIRED` is a **local** marker, not distributed fencing. Fencing a returning
  host (power off, revoke its credentials or disk) is an operator duty.
- [ ] [ops] Ordinary backups never restore a validator identity; the tools refuse it. Runbook operations.md §18
  rehearsed on the testnet hosts.
- [ ] [owner] Accept that host loss without a salvaged disk leaves that validator's identity offline. With 4
  validators the network continues on 3; with fewer, it halts until the owner starts a fresh network.

## E. Storage and monitoring (H2 is open, mitigated)
- [ ] [ops] The shared disk ≥ the projection for all five nodes plus YapBet, backups staging and logs, with 30 % free
  (M2.8.4e §8; recomputed for one disk in the M2.9 report). Early capacity warning before the 30 % reserve is used.
- [ ] [ops] Monitoring of `yapnode.py status`:
  - storage level (map and file system; warning 80 %, critical 90 %);
  - consensus progress: no block for heartbeat + 60 s is a stall;
  - process health.

  Alerts are wired to a person.
- [ ] [ops] LMDB map expansion procedure (`storage expand`, offline) rehearsed. Default map 16 GiB.
- [ ] [owner] The retention trigger: when projected growth reaches 50 % of the disk within 12 months, or the load
  exceeds 1 000 tx/day sustained, history retention or state sync must be designed (separate approval). Until then
  every node keeps full history.
- [ ] [ops] Backups: stopped full node only, daily, encrypted, off-site, retention 7 daily / 4 weekly / 3 monthly,
  restore rehearsed, monthly restore verification after deployment; faucet state backed up separately; validator
  keys and signing state never in ordinary backups (handover only).
- [ ] [ops] Alerts by Telegram, with an external dead man's switch independent of the VPS.

## F. Integration (YapBet beta)
- [ ] [core] Integration contract v1, clarification revision 1 (integration-contract.md, M2.8.5a) and its conformance
  tests (`integration:live_contract`, `cli:contract_consumer`) green in CI on the published revision.
- [ ] [next] YapBet runs its own conformance suite against the testnet RPC: identity pin, fee bounds, windows
  ≥ 360 s, the non-execution proof by the safe observation procedure (contract §6.3), deposit scanning by inclusion
  (§7.2), ambiguous outcomes resolved by query, never by re-signing.
- [ ] [next] Every financial service on the testnet (the faucet, YapBet's gateway) runs the financial-service
  profile: chain id and genesis hash both configured, fail closed otherwise (contract §2.1).
- [ ] [next] Minimal faucet (rate-limited, testnet funds only) and the operational tooling it needs.
- [ ] [owner] The beta's value at risk: testnet YAP only, no real-money convertibility.

## G. Explicitly not required for the closed testnet (blockers for public or production operation)
- authenticated history (light client, D16 level 2) and verified RPC answers;
- distributed fencing of validator identities, remote signer or HSM (H3 architecture);
- history retention or state sync (H2 architecture);
- an external security audit (baseline image vulnerability scanning and an SBOM are part of M2.9, section A; they
  are not an audit);
- governance, contracts, ClaimAchievement, the SDK, YapWallet, YapScan, YapLab;
- public RPC at scale (rate limiting, DoS hardening of CometBFT RPC).
