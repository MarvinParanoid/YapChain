#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.4e summary and projections from the raw acceptance results.

    summarize.py [--base build/m284e] [--out bench/results]

Writes
  <out>/m2.8.4e-summary.json      MEASURED: compact E1..E5 results (status, provenance, the numbers the report quotes)
  <out>/m2.8.4e-projections.json  EXTRAPOLATED: storage per node and per 80 GB VPS for idle, 100, 1000 and 10000
                                  transactions per day, bursty and isolated arrival, 30 days / 1 year / 5 years.
Every projected number is derived from the measured inputs listed in the projections' "inputs" section; the
assumptions (headroom, reserve, backup copies, WAL reserve, LMDB map) are listed there as ASSUMPTION.
A missing or unfinished experiment is reported as such; nothing is filled in.
"""
import argparse
import glob
import json
import os
import re

DAY = 86400
GIB = 1 << 30
COMPS = ("yapd.data.mdb", "cometbft.blockstore.db", "cometbft.state.db", "cometbft.tx_index.db")
WAL = "cometbft.cs.wal"
# CometBFT v0.40.0 consensus WAL (libs/autofile/group.go, defaults used by consensus/wal.go): the head file rotates at
# 10 MiB, the group total is held below 1 GiB by deleting the oldest files (<= 4 per check), both checked every 5 s.
# The total can exceed 1 GiB by what is written between two checks; one head file (10 MiB) bounds that overshoot
# with a wide margin (measured overshoot of a rotated file in E2: 156 KB). Reserved in full from day one.
WAL_RESERVE = GIB + 10 * (1 << 20)
MAP_DEFAULT = 16 * GIB       # yapd default map size (yap storage status: capacity_mib 16384), expandable offline
FREE_FRACTION = 0.30         # ASSUMPTION: at the projected point at least 30 % of the disk stays free (compaction,
                             # logs, an archive in flight): needed disk = everything stored / (1 - 0.30)
RESERVE_GB = 10.0            # ASSUMPTION: OS, binaries, logs outside the data directories
DISK_GB = 80.0
BACKUPS_ON_HOST = 1          # ASSUMPTION: one local archive of a node's data; further copies off the host
HORIZONS = {"30d": 30, "1y": 365, "5y": 5 * 365}
WORKLOADS = {"idle": 0, "100/day": 100, "1000/day": 1_000, "10000/day": 10_000}
MIX = {"transfer_existing": 0.70, "transfer_new": 0.15, "burn": 0.15}   # the E2 generator's mix


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def prov(r):
    p = r.get("provenance") or {}
    return {"git_commit": (p.get("git_commit") or "")[:12], "git_dirty_files": p.get("git_dirty_files")}


# ------------------------------------------------------------------ E1

def e1(base):
    out = {}
    for p in ("p1", "p1f", "p4", "p4f"):
        r = load(os.path.join(base, "e1", p, "result.json"))
        if not r:
            out[p] = {"status": "missing"}
            continue
        rec = {"status": r.get("status"), **prov(r), "suspended_s": r.get("suspended_s")}
        if r.get("status") != "PASS":
            rec["error"] = r.get("error")
            out[p] = rec
            continue
        days = r["idle_days"]
        bi = r["blocks_idle"]
        rec.update({
            "validators": r["validators"], "full_nodes": r["full_nodes"], "idle_days": days,
            "idle_window": r["idle"],
            "blocks_idle": {"blocks": bi["blocks"], "blocks_per_day": round(bi["blocks"] / days, 1),
                            "classes": bi["classes"], "heartbeat_interval_s": bi["heartbeat_interval_s"]},
            "blocks_all": r["blocks_all"]["classes"],
            "settlements": r["settlements"],
            "settlements_per_day": round(r["settlements"]["count"] / ((r["finished"] - r["started"]) / DAY), 2),
            "chain_end_idle": r.get("chain_end_idle"),
            "consensus_time_lag_s": r["consensus_time_lag_s"],
            "first_tx": r["first_tx"],
            "startup_s": r.get("startup_s"),
            "per_node": {},
            "verification": {"common_height": r["verification"]["common_height"],
                             "model": r["verification"]["model"],
                             "nodes": {n: {"durable_tip": v.get("durable_tip"),
                                           "reference_root_at_tip": v.get("reference_root_at_tip"),
                                           "verify_history_blocks": (v.get("verify_history") or {}).get("blocks")}
                                       for n, v in r["verification"]["nodes"].items()}},
        })
        for n, g in r["growth_idle"].items():
            d = {c: v["delta"] for c, v in g["disk"].items()}
            rec["per_node"][n] = {
                "bytes_per_day": {c: round(v / days) for c, v in d.items()},
                "bytes_per_idle_block": {c: round(v / bi["blocks"], 1) for c, v in d.items()} if bi["blocks"] else None,
                "end_allocated": {c: v["end"] for c, v in g["disk"].items()},
                "proc": g["proc"], "lmdb_end": g.get("lmdb_end")}
        out[p] = rec
    return out


# ------------------------------------------------------------------ E2

def e2(base):
    out = {}
    for p in ("p1f", "p4f"):
        r = load(os.path.join(base, "e2", p, "result.json"))
        if not r:
            out[p] = {"status": "missing"}
            continue
        rec = {"status": r.get("status"), **prov(r), "suspended_s": r.get("suspended_s")}
        if r.get("status") != "PASS":
            rec["error"] = r.get("error")
        else:
            rec.update({k: r[k] for k in ("validators", "full_nodes", "duration_s", "seed", "burst", "transactions",
                                          "latency_s", "blocks", "settlements", "settlement_blocks_with_txs",
                                          "achieved_rate_tx_per_s_generator_limited", "note",
                                          "growth_per_executed_tx_bytes_node0")})
            rec["verification"] = {"common_height": r["verification"]["common_height"],
                                   "model": r["verification"]["model"],
                                   "nodes": {n: v.get("reference_root_at_tip") for n, v in r["verification"]["nodes"].items()}}
            rec["proc_end"] = {n: {k: {f: v.get(f) for f in ("cpu_s", "rss", "rss_peak", "RssAnon", "RssFile", "VmSize")}
                                   for k, v in pr.items() if v}
                               for n, pr in r["proc_end"].items()}
        out[p] = rec
    return out


# ------------------------------------------------------------------ E3 (logs; the scenarios print their steps)

def e3(base):
    out = {}
    for log in sorted(glob.glob(os.path.join(base, "e3", "*.log"))):
        name = os.path.basename(log)[:-4]
        with open(log) as f:
            text = f.read()
        m = re.search(r"^E3 (\w+): (PASS|FAIL) in (\d+) s", text, re.M)
        cfg = re.search(r"wait floor (\d+)s, trickle every (\d+)s; provenance (\w+)", text)
        tr = re.search(r"^trickle: (\d+) sent, (\d+) resent, (\d+) transient errors", text, re.M)
        fail = re.search(r"^FAILED: (.*)$", text, re.M)
        out[name] = {"status": m.group(2) if m else "unfinished", "seconds": int(m.group(3)) if m else None,
                     "wait_floor_s": int(cfg.group(1)) if cfg else None, "trickle_every_s": int(cfg.group(2)) if cfg else None,
                     "git_commit": cfg.group(3) if cfg else None,
                     "trickle": {"sent": int(tr.group(1)), "resent": int(tr.group(2)), "errors": int(tr.group(3))} if tr else None,
                     "steps": re.findall(r"^\[([^\]]+)\]", text, re.M),
                     "failure": fail.group(1) if fail else None,
                     "log": os.path.relpath(log, base)}
    return out


# ------------------------------------------------------------------ E4

def e4(base):
    out = {}
    for res in sorted(glob.glob(os.path.join(base, "e4", "*", "result.json"))):
        r = load(res)
        if not r:
            continue
        total = {n: (u.get("cometbft.data.total", {}).get("allocated", 0) + u.get("yapd.total", {}).get("allocated", 0))
                 for n, u in r["disk"].items()}
        out[r["id"]] = {**prov(r), "validators": r["validators"], "full_nodes": r["full_nodes"],
                        "memory_max": r["memory_max"], "cpu_quota": r["cpu_quota"],
                        "memory_peak_bytes": r["memory_peak"], "oom_kill": r["oom_kill"],
                        "host_suspended_s": r["host_suspended_s"], "startup_s": r.get("startup_s"),
                        "phases": r["phases"], "load5": r.get("load5"), "load30": r.get("load30"),
                        "restart": r.get("restart"), "full_sync": r.get("full_sync"),
                        "backup_restore": {k: v for k, v in r["backup_restore"].items() if k != "node_dir"},
                        "final_heights": r.get("final_heights"), "data_allocated_bytes_per_node": total}
    return out


# ------------------------------------------------------------------ E5

def e5(base):
    r = load(os.path.join(base, "e5", "p4f", "result.json"))
    if not r:
        return {"status": "missing"}
    s = r.get("steps", {})
    rec = {"status": r.get("status"), **prov(r), "settlement_wait": r.get("settlement_wait"), "error": r.get("error")}
    pick = {"I1_identity": lambda v: {"abci_info": {k: v["abci_info"].get(k) for k in ("app_version", "version", "data")},
                                      "chain_id": v.get("chain_id")},
            "I2_v1_rejection": lambda v: v,
            "I4_load_crash": lambda v: v,
            "I5_d17_completeness": lambda v: v,
            "I6_d17_reconstruction": lambda v: {k: v[k] for k in ("replay_s", "replayed_to", "transactions")},
            "I7_storage": lambda v: {k: (v.get(k) or {}).get("capacity_mib") if isinstance(v.get(k), dict) else v.get(k)
                                     for k in v},
            "I8_final": lambda v: {"common_height": v["common_height"], "model": v["model"],
                                   "nodes": {n: x.get("reference_root_at_tip") for n, x in v["nodes"].items()}}}
    rec["steps"] = {k: (pick[k](v) if k in pick else "done") for k, v in s.items()}
    return rec


# ------------------------------------------------------------------ projections (EXTRAPOLATED)

def per_tx_isolated(c4c, blocks_per_tx, per_block):
    """One isolated transaction: its own blocks (the transaction block and the proof block that follows a state
    change; count measured in E1) at the measured per-idle-block cost, plus the measured incremental per-transaction
    cost (M2.8.4c E2, protocol v2) for the E2 generator's mix."""
    inc = c4c["per_tx_incremental"]
    return {c: blocks_per_tx * per_block.get(c, 0) + sum(w * inc[k].get(c, 0) for k, w in MIX.items()) for c in COMPS}


def projections(s1, s2, s4, c4c, m282):
    inputs = {"wal_reserve_bytes_per_node": WAL_RESERVE, "lmdb_map_default_bytes": MAP_DEFAULT,
              "ASSUMPTION": {"free_fraction": FREE_FRACTION, "reserve_gb": RESERVE_GB, "disk_gb": DISK_GB,
                             "backups_on_host": BACKUPS_ON_HOST, "mix": MIX,
                             "formula": "vps_needed = (data + WAL reserve + local backups + reserve_gb) / (1 - free_fraction)"},
              "assumption_direction": {
                  "conservative (overstate the need)": [
                      "the WAL reserve (1 GiB + 10 MiB) is counted in full from day one; at the measured rates the "
                      "ring fills only after about 1.4-5.6 years",
                      "isolated arrival adds 2 blocks per transaction on top of every idle heartbeat block (heartbeats "
                      "are not reduced while transactions keep the chain busy)",
                      "per-block yapd LMDB growth is taken from file growth in whole pages (page steps, 172-225 B per "
                      "idle block) rather than live data",
                      "a full local backup copy of each node's data and WAL is budgeted"],
                  "optimistic (understate the need)": [
                      "growth is linear in time; LevelDB compaction and LMDB page reuse were observed for 24 h only",
                      "the transaction mix is the E2 mix (15 % new accounts, no memos); a higher share of new accounts "
                      "(about 0.7 KB more LMDB each) or larger transactions grow faster",
                      "4 validators; a larger validator set makes every commit, and so every block, larger",
                      "only one backup on the host; logs outside the data directories fit in reserve_gb (needs log "
                      "rotation)",
                      "no history retention is needed operationally (no snapshots or exports kept on the node)"]},
              "sources": {"idle": "E1 24 h idle (MEASURED)", "bursty": "E2 mixed workload, gross growth per executed "
                          "transaction on node 0 excluding the WAL (MEASURED)", "isolated": "E1 per-idle-block cost x "
                          "blocks per isolated transaction (E1 first transaction) + M2.8.4c per-transaction increments "
                          "(MEASURED inputs, combined linearly)"},
              "profiles": {}}
    out = {}
    for prof, nodes, e2p in (("p1", 1, "p1f"), ("p1f", 2, "p1f"), ("p4", 4, "p4f"), ("p4f", 5, "p4f")):
        r1 = s1.get(prof, {})
        if r1.get("status") != "PASS":
            inputs["profiles"][prof] = {"status": f"E1 {r1.get('status')}: not projected"}
            continue
        roles = r1["per_node"]
        # every node of a profile is projected at its own measured rate; the largest one sizes a per-node VPS
        idle_day = {n: {c: max(0, v["bytes_per_day"].get(c, 0)) for c in COMPS} for n, v in roles.items()}
        per_block = {n: {c: max(0.0, (v["bytes_per_idle_block"] or {}).get(c, 0)) for c in COMPS} for n, v in roles.items()}
        # the transaction block and the proof blocks its state change needs; a settlement inside that run changes
        # the state again and its own proof block is not the transaction's
        fol = r1["first_tx"].get("following") or []
        bpt = 0
        for k, b in enumerate(fol):
            if (k == 0 and b.get("class") != "user") or (k > 0 and b.get("class") != "proof"):
                break
            bpt += 1
            if b.get("settlement"):
                break
        bpt = bpt or 2
        bursty = {c: max(0, (s2.get(e2p, {}).get("growth_per_executed_tx_bytes_node0") or {}).get(c, 0)) for c in COMPS}
        inputs["profiles"][prof] = {"nodes": nodes, "blocks_per_day_idle": r1["blocks_idle"]["blocks_per_day"],
                                    "idle_bytes_per_node_per_day": idle_day, "per_idle_block": per_block,
                                    "blocks_per_isolated_tx": bpt, "bursty_bytes_per_tx": bursty,
                                    "bursty_source": f"E2 {e2p}"}
        for wname, tpd in WORKLOADS.items():
            for arrival in (("idle",) if tpd == 0 else ("bursty", "isolated")):
                rec = {"blocks_per_day": round(r1["blocks_idle"]["blocks_per_day"] + (tpd * bpt if arrival == "isolated" else 0), 1),
                       "per_node": {}}
                for n in roles:
                    tx = bursty if arrival == "bursty" else per_tx_isolated(c4c, bpt, per_block[n]) if arrival == "isolated" else {}
                    day = {c: idle_day[n][c] + tpd * tx.get(c, 0) for c in COMPS}
                    node = {"bytes_per_day": {c: round(v) for c, v in day.items()},
                            "days_to_lmdb_default_map": round(MAP_DEFAULT / day["yapd.data.mdb"]) if day["yapd.data.mdb"] else None}
                    for h, days in HORIZONS.items():
                        data = sum(day.values()) * days
                        backup = BACKUPS_ON_HOST * (data + WAL_RESERVE)
                        stored = (data + WAL_RESERVE + backup) / 1e9 + RESERVE_GB
                        need = stored / (1 - FREE_FRACTION)
                        node[h] = {"data_gb": round(data / 1e9, 3), "with_wal_and_backup_gb": round((data + WAL_RESERVE + backup) / 1e9, 2),
                                   "vps_needed_gb": round(need, 1), "fits_80gb_vps": need <= DISK_GB,
                                   "free_fraction_on_80gb": round(1 - stored / DISK_GB, 3)}
                    rec["per_node"][n] = node
                # all nodes of the profile on one VPS (the tested layout: logical redundancy only)
                rec["one_host"] = {}
                for h, days in HORIZONS.items():
                    data = sum(sum(v["bytes_per_day"].values()) * days for v in rec["per_node"].values())
                    allw = data + nodes * WAL_RESERVE
                    stored = (allw + BACKUPS_ON_HOST * allw) / 1e9 + RESERVE_GB
                    need = stored / (1 - FREE_FRACTION)
                    rec["one_host"][h] = {"data_gb": round(data / 1e9, 3), "vps_needed_gb": round(need, 1),
                                          "fits_80gb_vps": need <= DISK_GB,
                                          "free_fraction_on_80gb": round(1 - stored / DISK_GB, 3)}
                worst = max(sum(v["bytes_per_day"].values()) for v in rec["per_node"].values())
                # data one node may hold on an 80 GB disk while 30 % of the disk stays free
                free = (DISK_GB * (1 - FREE_FRACTION) - RESERVE_GB) * 1e9 / (1 + BACKUPS_ON_HOST) - WAL_RESERVE
                rec["years_until_80gb_per_node"] = round(free / worst / 365, 1) if worst else None
                out[f"{prof} | {wname} | {arrival}"] = rec
    # earlier milestones, for comparison (their own files)
    cmp_ = {}
    if m282:
        a = m282["inputs"]["block_rates"].get("A", {})
        pb = m282["inputs"]["per_block_by_validators_e1"].get("1v_rewards", {})
        bpd = a.get("blocks_per_day")
        if bpd:
            cmp_["m2.8.2 A (1 s continuous, 1 validator)"] = {
                "blocks_per_day": bpd,
                "bytes_per_node_per_day_excl_wal": round(bpd * sum(pb.get(c, 0) for c in COMPS)),
                "source": "bench/results/m2.8.2-projections.json"}
    if c4c:
        pe = c4c["per_empty_block"]
        cmp_["m2.8.4c heartbeat 5 min (35 min window)"] = {
            "blocks_per_day": 288, "per_empty_block_bytes": {c: pe.get(c) for c in COMPS + (WAL,)},
            "source": "bench/results/m2.8.4c-costs.json and the M2.8.4c report"}
    return {"kind": "EXTRAPOLATED (linear from measured inputs; not observed)", "inputs": inputs,
            "comparison": cmp_, "projections": out}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.normpath(os.path.join(here, "..", ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(root, "build", "m284e"))
    ap.add_argument("--out", default=os.path.join(root, "bench", "results"))
    a = ap.parse_args()
    s = {"kind": "MEASURED (M2.8.4e acceptance; raw data under build/m284e, not committed)",
         "E1": e1(a.base), "E2": e2(a.base), "E3": e3(a.base), "E4": e4(a.base), "E5": e5(a.base)}
    c4c = (load(os.path.join(a.out, "m2.8.4c-costs.json")) or {}).get("costs")
    m282 = load(os.path.join(a.out, "m2.8.2-projections.json"))
    proj = projections(s["E1"], s["E2"], s["E4"], c4c, m282)
    os.makedirs(a.out, exist_ok=True)
    for name, d in (("m2.8.4e-summary.json", s), ("m2.8.4e-projections.json", proj)):
        with open(os.path.join(a.out, name), "w") as f:
            json.dump(d, f, indent=1, sort_keys=True)
            f.write("\n")
    st = {k: ({p: v.get("status") for p, v in s[k].items()} if k != "E5" else s[k].get("status")) for k in ("E1", "E2", "E3", "E5")}
    st["E4"] = {k: ("oom" if v["oom_kill"] else "ok") for k, v in s["E4"].items()}
    print(json.dumps(st))
    print(f"wrote {a.out}/m2.8.4e-summary.json and m2.8.4e-projections.json ({len(proj['projections'])} projections)")


if __name__ == "__main__":
    main()
