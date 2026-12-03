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
- [ ] [next] SBOM and baseline vulnerability scan of the images: severity, affected package, fix availability and
  exposure reported; nothing silently suppressed (I9, accepted for the core, addressed in M2.9).

## B. Network identity and genesis
- [ ] [owner] A new chain id (protocol v2 network, never reusing a test chain id) and its genesis. The genesis hash
  is published to integrators. They pin it with `--genesis-hash` (integration contract §2).
- [ ] [ops] `yapnode.py configure --genesis-sha256` on every node. The entrypoint refuses any other genesis file.
- [ ] [owner] Validator set, powers and reward accounts. The heartbeat profile is the production 5 min; the
  settlement period and issuance are per economics.md v2.

## C. Topology and independent-host validation
- [ ] [next] **Independent hosts.** Each validator on its own host (separate provider or region), with its own disk and
  keys. Every M2.8.x result so far is from one host (logical redundancy only). Before admission:
  - the E1/E2/E3 subsets on the real topology: 24 h idle; the mixed workload; restart, quorum loss and recovery,
    full-node catch-up;
  - measured cross-host latency. Local latency figures must not be used for it.
- [ ] [next] At least one non-validator full node serving RPC to integrators. Validators expose no public RPC.
- [ ] [ops] P2P reachable only as needed; RPC on loopback or behind a TLS reverse proxy with access control. `yapnode`
  warns otherwise (M2.8.5 OPS-L).

## D. Validator safety (H3 is open, partially mitigated)
- [ ] [ops] One key, one running instance, ever. Moves only by handover (single-use archive, peers checked since the
  snapshot; M2.8.5 OPS-1, OPS-2). `RETIRED` is a **local** marker, not distributed fencing. Fencing a returning
  host (power off, revoke its credentials or disk) is an operator duty.
- [ ] [ops] Ordinary backups never restore a validator identity; the tools refuse it. Runbook operations.md §18
  rehearsed on the testnet hosts.
- [ ] [owner] Accept that host loss without a salvaged disk leaves that validator's identity offline. With 4
  validators the network continues on 3; with fewer, it halts until the owner starts a fresh network.

## E. Storage and monitoring (H2 is open, mitigated)
- [ ] [ops] Per node: disk ≥ the projection for the expected load with 30 % free (M2.8.4e §8, corrected in M2.8.5).
  An 80 GB VPS lasts ≥ 5 years at ≤ 1 000 tx/day.
- [ ] [ops] Monitoring of `yapnode.py status`:
  - storage level (map and file system; warning 80 %, critical 90 %);
  - consensus progress: no block for heartbeat + 60 s is a stall;
  - process health.

  Alerts are wired to a person.
- [ ] [ops] LMDB map expansion procedure (`storage expand`, offline) rehearsed. Default map 16 GiB.
- [ ] [owner] The retention trigger: when projected growth reaches 50 % of the disk within 12 months, or the load
  exceeds 1 000 tx/day sustained, history retention or state sync must be designed (separate approval). Until then
  every node keeps full history.
- [ ] [ops] Backups: data backups off the host, daily, with restore rehearsed (`restore --as full`). Validator keys
  only via handover.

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
