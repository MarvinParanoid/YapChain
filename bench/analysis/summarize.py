#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compact, committed summary of every M2.8.2 experiment (raw data stays under build/m282/).

    summarize.py [--m282 build/m282] [--out bench/results]

Writes <out>/m2.8.2-summary.json: per experiment the measured facts the report cites, the validity of each run
(host suspend, manifest status) and the raw-data location. Invalid runs are listed, never silently used.
"""
import argparse
import glob
import json
import os


def load(p):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def rel(root, p):
    return os.path.relpath(p, root)


def e1(m282, root):
    out = {}
    for man in sorted(glob.glob(os.path.join(m282, "e1*", "manifest.json"))):
        base = os.path.dirname(man)
        m = load(man) or {}
        for rid, v in m.get("runs", {}).items():
            r = load(os.path.join(base, rid, "result.json"))
            key = f"{os.path.basename(base)}/{rid}"
            status = v.get("status")
            if ".suspended-" in os.path.basename(base) and status != "invalid":
                status = "invalid (run set aside after a host suspend)"
            if not r:
                out[key] = {"status": status, "error": v.get("error")}
                continue
            ph = r.get("phases") or {}
            idle = ph.get("idle") or {}
            out[key] = {
                "status": status, "error": v.get("error"), "description": r.get("description"),
                "research": r.get("research"), "validators": r.get("validators"), "timeout_commit": r.get("timeout_commit"),
                "config": r.get("config"), "genesis_overrides": r.get("genesis_overrides"),
                "host_suspended_s": r.get("host_suspended_s"),
                "idle": {k: idle.get(k) for k in ("seconds", "blocks", "blocks_per_hour", "classes", "reward_producing",
                                                   "app_hash_changes", "minted_per_day", "interval_s", "cpu_percent",
                                                   "rss_max", "allocated_growth_bytes")},
                "post_idle_classes": (ph.get("post_idle") or {}).get("classes"),
                "first_tx_latency_s": (r.get("first_tx") or {}).get("latency_s"),
                "first_tx_block": r.get("first_tx_block"),
                "burst_latencies_s": [t.get("latency_s") for t in r.get("burst") or []],
                "class_totals": r.get("class_totals"), "blocks_total": r.get("blocks_total"),
                "yapd_sha256_at_start": (load(os.path.join(base, rid, "net", "bench.json")) or {}).get("yapd_sha256"),
                "raw": rel(root, os.path.join(base, rid)),
            }
    return out


def simple(m282, root, pattern, pick):
    out = {}
    for p in sorted(glob.glob(os.path.join(m282, pattern))):
        r = load(p)
        if r:
            v = pick(r)
            name = os.path.basename(os.path.dirname(p))
            for tag in (".suspended-", ".failed-", ".interrupted-", ".old-"):
                if tag in name:
                    v["valid"] = False
                    v["set_aside_reason"] = tag.strip(".-")
            out[rel(root, os.path.dirname(p))] = v
    return out


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.normpath(os.path.join(here, "..", ".."))
    ap = argparse.ArgumentParser()
    ap.add_argument("--m282", default=os.path.join(root, "build", "m282"))
    ap.add_argument("--out", default=os.path.join(root, "bench", "results"))
    a = ap.parse_args()
    s = {
        "e1_block_production": e1(a.m282, root),
        "e2_storage": simple(a.m282, root, "e2/*/result.json", lambda r: {
            k: r.get(k) for k in ("kind", "config", "blocks", "transactions", "rejected", "seconds", "allocated_per_block",
                                  "allocated_per_tx", "lmdb_tables", "lmdb_live_pages", "lmdb_pages_used",
                                  "lmdb_free_pages_end", "map_size", "host_suspended_s")} | {
            "smt_census": r.get("smt_census")}),
        "e4_profiles": simple(a.m282, root, "e4/*/result.json", lambda r: {
            k: r.get(k) for k in ("validators", "full_nodes", "memory_max", "cpu_quota", "startup_s", "load5", "load30",
                                  "restart", "full_sync", "memory_peak", "oom_kill", "phases", "backup_restore",
                                  "host_suspended_s")}),
        "e5_idle_correctness": simple(a.m282, root, "e5-v*/result.json", lambda r: {
            k: r.get(k) for k in ("validators", "idle_s", "yapd_sha256", "facts", "findings", "error", "host_suspended_s")}),
        "h2_exhaustion": simple(a.m282, root, "h2/result.json", lambda r: r),
        "h3_double_sign_check": simple(a.m282, root, "h3/result.json", lambda r: {k: r.get(k) for k in ("window", "facts", "findings")}),
    }
    for k in ("h2_exhaustion",):
        for v in s[k].values():
            v.pop("provenance", None)
    for v in s["e4_profiles"].values():
        (v.get("backup_restore") or {}).pop("node_dir", None)  # a local absolute path
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "m2.8.2-summary.json"), "w") as f:
        json.dump(s, f, indent=1, sort_keys=True)
    print(f"wrote {a.out}/m2.8.2-summary.json: " + ", ".join(f"{k} {len(v)}" for k, v in s.items()))


if __name__ == "__main__":
    main()
