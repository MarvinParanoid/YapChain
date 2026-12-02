# YapChain benchmarks (M2.8.2 resource and storage research)

Measurement tooling only. Nothing here changes production code, defaults or the protocol. Experiments run
real `yapd` + CometBFT processes from the localnet tooling (`scripts/localnet/localnet.py`) on loopback, each in
its own directory under `build/m282/` with its own chain id. Large raw data (node databases, logs, samples)
stays under `build/m282/` (gitignored); compact machine-readable summaries are committed in `bench/results/`.

The research report is [docs/research/m2.8.2-resource-report.md](../docs/research/m2.8.2-resource-report.md).

## Layout

| Path | Content |
|---|---|
| `lib/benchnet.py` | Local networks (1 or N validators, full nodes, fault proxy), config overrides, research genesis variants, provenance (git commit, binary sha256) |
| `lib/measure.py` | Per-component disk usage (logical / allocated), LMDB page accounting (`mdb_stat`), process CPU/RSS/IO, block scans and classification, host-suspend detection |
| `lib/manifest.py` | Persistent progress manifest: completed runs are never repeated; an interrupted run is restarted and its directory kept as `<run>.interrupted-<n>` |
| `lib/txgen.py` | Seed-derived test keys (never written to disk), transactions signed by the independent Python reference (`tools/refgen/tx_ref.py`) |
| `block-production/e1_idle.py` | E1: block production without user transactions; first-transaction latency after inactivity |
| `block-production/e5_idle_correctness.py` | E5: correctness of a transaction-triggered network (research build R-idle) |
| `storage/e2_events.py` | E2: storage cost per empty block, transfer, burn, new account, repeated update; indexer / ABCI-response variants |
| `storage/smt_census.py` | Current vs historical SMT nodes, state entries, per-block results of a yapd database |
| `resource/e4_profiles.py`, `resource/holder.py` | E4: deployment profiles under systemd user-scope limits (2 vCPU, 2 / 4 GiB) |
| `recovery/h3_double_sign_check.py` | `consensus.double_sign_check_height` and a peer-based duplicate-signer check in validator restores |
| `analysis/project.py` | Measured costs, block rates, EXTRAPOLATED projections (30 d / 1 y / 5 y), issuance |
| `acceptance/acc.py` | M2.8.4e: protocol v2 helpers on the live-test harness (profiles p1 / p1f / p4 / p4f, reference-signed v2 transactions registered with the independent model, block scanner, resource samples, final verification: same chain, reference roots, verify-state, D16) |
| `acceptance/e1_idle.py` | M2.8.4e E1: 24 h idle at heartbeat 5 min / settlement 1 h; first-transaction latency; settlement schedule; growth per component |
| `acceptance/e2_mixed.py` | M2.8.4e E2: mixed workload (idle, isolated, bursts, stream, settlement boundaries, conflicts, expiry, resends) checked against the model |
| `acceptance/e3_recovery.py` | M2.8.4e E3: the live recovery and full-node scenarios at the 5 min heartbeat (longer waits only; no step or check changed) |
| `acceptance/e5_integrated.py` | M2.8.4e E5: integrated acceptance on 4 validators + 1 full node (identity, v1 rejection, CLI, crashes, D17, storage expansion) |
| `acceptance/summarize.py` | M2.8.4e MEASURED summary and EXTRAPOLATED projections (`results/m2.8.4e-*.json`) |
| `results/` | Committed summaries (`m2.8.2-*.json`, `m2.8.4c-costs.json`, `m2.8.4e-*.json`) |

## Requirements

- A release build (`cmake --preset release && cmake --build --preset release`) and CometBFT from
  `scripts/localnet/localnet.py build-cometbft`.
- `mdb_stat` / `mdb_dump` (LMDB tools, distribution package `lmdb`).
- For E4: systemd user session with cgroup v2 `cpu` and `memory` delegated (`systemd-run --user --scope`).
- Long runs: keep the host awake (`systemd-inhibit --what=sleep:idle ...`); every runner detects a host suspend
  (`CLOCK_BOOTTIME` − `CLOCK_MONOTONIC`) and marks time-based runs invalid instead of reporting them.
- Disk: about 2 GB for the default runs (the 24 h production-default run grows ~0.3 GB per day per node).

## Commands

```sh
# E1 — idle block production (A–F0 production build; R* research build; T* cadences; A4/C4 four validators)
python3 -I bench/block-production/e1_idle.py --base build/m282/e1 --only A,B,C,D,E,F,F0,R,RH,RA --parallel
python3 -I bench/block-production/e1_idle.py --base build/m282/e1-cadence --only T2,T5,T10,T30,A4,C4 --parallel
python3 -I bench/block-production/e1_idle.py --base build/m282/e1x-24h --only A,R,RH5 --idle 86400 --post 600 \
    --sample-every 300 --parallel
# E2 — storage per event (accelerated: 2000 blocks at 300 ms, 10 tx/block)
python3 -I bench/storage/e2_events.py --base build/m282/e2 --parallel
# E4 — deployment profiles under limits
python3 -I bench/resource/e4_profiles.py --base build/m282/e4
# E5 — idle-network correctness (research build)
python3 -I bench/block-production/e5_idle_correctness.py --base build/m282/e5-v4 --validators 4 --idle 1800
python3 -I bench/block-production/e5_idle_correctness.py --base build/m282/e5-v1 --validators 1 --idle 1800
# H3 — double_sign_check_height behaviour
python3 -I bench/recovery/h3_double_sign_check.py --base build/m282/h3
# Analysis
python3 -I bench/analysis/project.py --m282 build/m282 --out bench/results
```

M2.8.4e acceptance (protocol v2, production cadence; report
[docs/research/m2.8.4e-integration-report.md](../docs/research/m2.8.4e-integration-report.md)):

```sh
inh() { systemd-inhibit --what=sleep:idle --who=yapchain-m284e --why=m284e --mode=block "$@"; }
for p in p1 p1f p4 p4f; do inh python3 -I bench/acceptance/e1_idle.py --profile $p --base build/m284e/e1 & done
for p in p1f p4f; do inh python3 -I bench/acceptance/e2_mixed.py --profile $p --base build/m284e/e2 --duration 11700 --seed 1 & done
for s in storage signing restore single; do inh python3 -I bench/acceptance/e3_recovery.py $s --base build/m284e/e3; done
inh python3 -I bench/acceptance/e3_recovery.py fullnode --base build/m284e/e3 --floor 1800
inh python3 -I bench/resource/e4_profiles.py --base build/m284e/e4
inh python3 -I bench/acceptance/e5_integrated.py --base build/m284e/e5
python3 -I bench/acceptance/summarize.py --base build/m284e --out bench/results
```

Re-running a command resumes: completed configurations are skipped (see `manifest.json` in each base).

## Research build R-idle (never merged)

E1 showed that the production protocol cannot stop producing blocks while idle (every block writes
`ChainState.height`/`last_time_ms`, so every block changes the AppHash and CometBFT must produce a proof block).
To measure an idle-capable chain, the isolated branch `research/m2.8.2-ridle` (local only, never pushed or merged;
worktree `build/m282/worktree-ridle`) changes three things: a block without transactions mints nothing and
leaves the state untouched; `ChainState.height` may lag the block height (block context, engine start-up,
verify-state). Its binaries print `RESEARCH BUILD` at start-up, are stored by commit under
`build/m282/bin/ridle-<commit>/`, and run only on chains named `yapres-*`. The variant is consensus-breaking
and is not a proposal by itself; it approximates the storage and idle behaviour of any rule that leaves the state
untouched in empty blocks.

Research genesis variants (`block_reward = 0`) are applied by `benchnet` to the experiment's own genesis only
(chain ids `yapres-*`).
