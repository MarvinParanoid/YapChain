#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.2 analysis: per-event storage costs (E2), block rates (E1), projections and issuance.

    project.py [--m282 build/m282] [--out bench/results]

Writes <out>/m2.8.2-costs.json (measured costs, incremental over the empty-block baseline) and
<out>/m2.8.2-projections.json (EXTRAPOLATED: linear projections for 30 days, 1 year, 5 years per deployment
profile, block-production mode and workload; time to LMDB MAP_FULL at the fixed 1 GiB map; issuance).
Every number in the projections file is derived from measured inputs listed in its "inputs" section.
"""
import argparse
import glob
import json
import os

YIP = 1_000_000
BLOCK_REWARD = 2 * YIP
SPLIT = {"validators": 0.60, "rewards_pool": 0.30, "treasury": 0.10}
MAX_ISSUANCE = 1_000_000_000 * YIP
WAL_CAP = 1 << 30                 # CometBFT autofile group total size limit (libs/autofile/group.go)
MAP_SIZE = 1 << 30                # yapd default --map-size-mib 1024
DAY = 86400
HORIZONS = {"30d": 30, "1y": 365, "5y": 5 * 365}
PROFILES = {"1v": 1, "1v1f": 2, "4v": 4, "4v1f": 5}
WORKLOADS = {"0/day": 0, "100/day": 100, "1k/day": 1_000, "10k/day": 10_000}
NEW_ACCOUNT_SHARE = {"typical (10% new accounts)": 0.10, "high account creation (100%)": 1.00}


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def e1_results(m282):
    """Latest valid result per configuration id (done in the manifest of its base)."""
    out = {}
    for man in sorted(glob.glob(os.path.join(m282, "e1*", "manifest.json"))):
        base = os.path.dirname(man)
        if base.endswith(tuple(f".suspended-{i}" for i in range(1, 9))):
            continue
        m = load(man) or {}
        for rid, v in m.get("runs", {}).items():
            if v.get("status") != "done":
                continue
            r = load(os.path.join(base, rid, "result.json"))
            if r:
                out.setdefault(rid, []).append((os.path.basename(base), r))
    return out


def costs(m282):
    e2 = {}
    for p in glob.glob(os.path.join(m282, "e2", "*", "result.json")):
        r = load(p)
        if r:
            e2[r["id"]] = r
    if "empty" not in e2:
        raise SystemExit("E2 empty-block baseline missing")
    base = e2["empty"]
    comps = ["yapd.data.mdb", "cometbft.blockstore.db", "cometbft.state.db", "cometbft.tx_index.db", "cometbft.cs.wal",
             "cometbft.data.total"]
    out = {"per_empty_block": {c: base["allocated_per_block"][c] for c in comps}, "per_tx_incremental": {},
           "lmdb_live_bytes_per_event": {}, "notes": []}
    ps = base["page_size"]
    for rid, r in e2.items():
        if rid == "empty" or not r.get("transactions"):
            continue
        ref = e2.get("empty_noindex" if rid.endswith("_noindex") else "empty_discard" if rid.endswith("_discard") else "empty")
        n = r["transactions"]
        inc = {}
        for c in comps:
            g = r["allocated_growth"][c] - ref["allocated_per_block"][c] * r["blocks"]
            inc[c] = round(g / n, 1)
        out["per_tx_incremental"][rid] = inc
        live = (r["lmdb_live_pages"][1] - r["lmdb_live_pages"][0]) - (base["lmdb_live_pages"][1] - base["lmdb_live_pages"][0])
        out["lmdb_live_bytes_per_event"][rid] = round(live * ps / n, 1)
    out["e2_inputs"] = {rid: {"blocks": r["blocks"], "transactions": r["transactions"], "seconds": r["seconds"],
                              "config": r["config"], "historical_smt_nodes": r["smt_census"]["smt_nodes_historical"]}
                        for rid, r in e2.items()}
    out["notes"].append("allocated = st_blocks*512 on a btrfs directory with compression disabled; CometBFT LevelDB "
                        "sizes move in compaction steps, so short-window per-event values are noisy (see snapshots)")
    return out


def block_rates(e1):
    """Measured blocks/day per mode from the idle phase of E1 runs (no user transactions)."""
    rates = {}
    for rid, runs in e1.items():
        base, r = runs[-1]
        w = (r.get("phases") or {}).get("idle")
        if not w or not w.get("seconds"):
            continue
        rates[rid] = {"blocks_per_day": round(w["blocks"] * DAY / w["seconds"], 1), "minted_per_day_yip": w["minted_per_day"],
                      "validators": r.get("validators"), "timeout_commit": r.get("timeout_commit"),
                      "description": r.get("description"), "source": f"{base}/{rid}", "research": r.get("research"),
                      "idle_seconds": w["seconds"]}
    return rates


COMPS = ("yapd.data.mdb", "cometbft.blockstore.db", "cometbft.state.db", "cometbft.tx_index.db", "cometbft.cs.wal")
HEADROOM = 0.30          # operational headroom on top of the projected data (compaction, backups in flight, logs)
RESERVE_GB = 10.0        # OS, container images, logs outside the data directories
DISK_GB = 80.0


def _per_block(base, r):
    w = r["phases"]["idle"]
    v = {c: round(w["allocated_growth_bytes"][c] / w["blocks"], 1) for c in COMPS}
    v["_source"] = f"{base}/{r.get('id', '?')} ({w['blocks']} blocks, {w['seconds']} s)"
    return v, w["seconds"]


def per_block_costs(e1):
    """Per-node bytes per empty block by validator-set size and reward events, from E1 idle windows (node 0):
    with rewards A (1 validator) / A4 (4); without reward events C / C4.

    CometBFT's LevelDB stores grow in compaction steps: a 10-minute window catches growth that later compaction
    removes. When a configuration has both a short window and a long (>= 12 h) one, the long one is used
    (MEASURED). The other configurations are scaled per component by the ratio long/short measured on A, the same
    stores under the same software (ESTIMATED, marked). The unscaled values are kept in "_short_window"."""
    raw = {}
    for key, rid in (("1v_rewards", "A"), ("1v_no_rewards", "C"), ("4v_rewards", "A4"), ("4v_no_rewards", "C4")):
        runs = [(b, r) for b, r in e1.get(rid, []) if (r.get("phases") or {}).get("idle", {}).get("blocks")]
        if not runs:
            continue
        wins = sorted((_per_block(b, r) for b, r in runs), key=lambda x: x[1])
        raw[key] = {"short": wins[0][0], "long": wins[-1][0] if wins[-1][1] >= 12 * 3600 else None}
    out = {}
    ratio = None
    a = raw.get("1v_rewards")
    if a and a["long"]:
        ratio = {c: (a["long"][c] / a["short"][c] if a["short"][c] else 1.0) for c in COMPS}
        out["_steady_state_ratio_from_A"] = {c: round(v, 3) for c, v in ratio.items()}
    for key, v in raw.items():
        if v["long"]:
            out[key] = dict(v["long"], _basis="MEASURED long window", _short_window=v["short"])
        elif ratio:
            out[key] = {c: round(v["short"][c] * ratio[c], 1) for c in COMPS}
            out[key].update(_basis="ESTIMATED: short window x A's long/short ratio", _short_window=v["short"])
        else:
            out[key] = dict(v["short"], _basis="MEASURED short window (upper bound for LevelDB stores)")
    return out


def project(c, rates, pbc):
    """EXTRAPOLATED projections for 1 node (1 validator) and 5 nodes (4 validators + 1 full node)."""
    tx_ex = c["per_tx_incremental"].get("transfer_existing", {})
    tx_new = c["per_tx_incremental"].get("transfer_new", {})
    share = 0.10
    interval_1v = {"1s": rates.get("A"), "2s": rates.get("T2"), "5s": rates.get("T5"), "10s": rates.get("T10"),
                   "30s": rates.get("T30")}
    # Four validators: measured at 1 s (A4); other cadences: 1v interval + the measured 4v overhead (labelled).
    over4 = (DAY / rates["A4"]["blocks_per_day"]) - (DAY / rates["A"]["blocks_per_day"]) if "A4" in rates and "A" in rates else 0.17
    modes = {}
    for t, r in interval_1v.items():
        if not r:
            continue
        bpd1 = r["blocks_per_day"]
        bpd4 = rates["A4"]["blocks_per_day"] if t == "1s" and "A4" in rates else DAY / (DAY / bpd1 + over4)
        modes[f"continuous {t} (production protocol)"] = {"1": bpd1, "5": bpd4, "empty_cost": "rewards", "tx_blocks": 0.0,
                                                          "estimated_4v": t != "1s"}
    modes["event-driven (R-idle research; <= 2 blocks per tx)"] = {"1": 0.0, "5": 0.0, "empty_cost": "no_rewards",
                                                                  "tx_blocks": 2.0, "estimated_4v": False}
    modes["hybrid: event-driven + 5 min heartbeat (R-idle research)"] = {"1": 288.0, "5": 288.0, "empty_cost": "no_rewards",
                                                                        "tx_blocks": 2.0, "estimated_4v": False}
    profiles = {"1 node (1 validator)": ("1", 1, "1v"), "5 nodes (4 validators + 1 full node)": ("5", 5, "4v")}
    out = {}
    for mname, m in modes.items():
        for pname, (key, nodes, vs) in profiles.items():
            empty = pbc.get(f"{vs}_{'rewards' if m['empty_cost'] == 'rewards' else 'no_rewards'}") or {}
            txblk = pbc.get(f"{vs}_rewards") or {}
            for wname, tpd in WORKLOADS.items():
                tx_blocks = min(tpd * m["tx_blocks"], DAY)
                per_node = {}
                for comp in COMPS:
                    per_node[comp] = (m[key] * empty.get(comp, 0) + tx_blocks * txblk.get(comp, 0)
                                      + tpd * ((1 - share) * tx_ex.get(comp, 0) + share * tx_new.get(comp, 0)))
                rec = {"blocks_per_day": round(m[key] + tx_blocks, 1), "estimated_4v_cadence": m["estimated_4v"] and nodes == 5,
                       "bytes_per_node_per_day": {k: round(max(0.0, v)) for k, v in per_node.items()}}
                for hname, days in HORIZONS.items():
                    node = sum(min(max(0.0, v) * days, WAL_CAP) if k == "cometbft.cs.wal" else max(0.0, v) * days
                               for k, v in per_node.items())
                    total = node * nodes / 1e9
                    need = total * (1 + HEADROOM) + RESERVE_GB
                    rec[hname] = {"data_gb": round(total, 2), "disk_needed_gb": round(need, 1), "fits_80gb": need <= DISK_GB}
                y = max(0.0, per_node["yapd.data.mdb"])
                rec["days_to_lmdb_map_full"] = round(MAP_SIZE / y) if y > 0 else None
                out[f"{mname} | {pname} | {wname}"] = rec
    return out


def issuance(rates):
    out = {}
    for rid, v in rates.items():
        bpd = v["blocks_per_day"]
        per_day = bpd * BLOCK_REWARD if v.get("minted_per_day_yip") else 0
        out[rid] = {"blocks_per_day": bpd, "measured_minted_per_day_yap": round((v.get("minted_per_day_yip") or 0) / YIP, 1),
                    "issuance_per_day_yap": round(per_day / YIP, 1), "issuance_per_year_yap": round(per_day * 365 / YIP),
                    "years_to_cap_from_zero": round(MAX_ISSUANCE / (per_day * 365), 1) if per_day else None,
                    "split_per_day_yap": {k: round(per_day * f / YIP, 1) for k, f in SPLIT.items()}}
    for name, bpd in (("event-driven: 100 tx-blocks/day", 100), ("event-driven: 1k tx-blocks/day", 1000),
                      ("event-driven: 10k tx-blocks/day", 10000), ("hybrid: 5 min heartbeat (288/day) issuing", 288)):
        per_day = bpd * BLOCK_REWARD
        out[name] = {"blocks_per_day": bpd, "issuance_per_day_yap": per_day / YIP, "issuance_per_year_yap": per_day * 365 / YIP,
                     "years_to_cap_from_zero": round(MAX_ISSUANCE / (per_day * 365), 1), "hypothetical": True}
    return out


def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.normpath(os.path.join(here, "..", ".."))
    ap.add_argument("--m282", default=os.path.join(root, "build", "m282"))
    ap.add_argument("--out", default=os.path.join(root, "bench", "results"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    c = costs(a.m282)
    e1 = e1_results(a.m282)
    rates = block_rates(e1)
    with open(os.path.join(a.out, "m2.8.2-costs.json"), "w") as f:
        json.dump({"kind": "MEASURED", "costs": c, "block_rates": rates}, f, indent=2, sort_keys=True)
    pbc = per_block_costs(e1)
    proj = {"kind": "EXTRAPOLATED (linear from measured per-event costs; not observed)",
            "inputs": {"per_empty_block_e2_1v": c["per_empty_block"], "per_block_by_validators_e1": pbc,
                       "per_tx_incremental": c["per_tx_incremental"], "new_account_share": 0.10,
                       "block_rates": rates, "wal_cap_bytes": WAL_CAP, "map_size_bytes": MAP_SIZE,
                       "headroom": HEADROOM, "reserve_gb": RESERVE_GB, "disk_gb": DISK_GB},
            "projections": project(c, rates, pbc), "issuance": issuance(rates)}
    with open(os.path.join(a.out, "m2.8.2-projections.json"), "w") as f:
        json.dump(proj, f, indent=2, sort_keys=True)
    print(f"wrote {a.out}/m2.8.2-costs.json and m2.8.2-projections.json ({len(proj['projections'])} projections)")


if __name__ == "__main__":
    main()
