#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Aggregate resources of the complete single-host stack (M2.9c, M-6) and the shared-disk projection.

    measure.py run --dir NET --yap YAP --wallet HOME --password-file PW --from KEY --to ADDR
                   --idle-s 300 --load-s 600 --rate 1 --out results.json
    measure.py project --out projection.json [--disk-gb 160 80]

`run` samples every container of the deployment (`docker stats`: CPU and memory), host memory, load and PSI, and
the size of each node directory, first idle and then under a transfer load sent through the full node with the CLI.
The local rehearsal uses a 3 s heartbeat: its idle block rate is about 100x the production profile, so its disk
growth is NOT representative; memory and CPU are, as an upper bound.

`project` recomputes the shared-disk need of the five chain nodes from the measured M2.8.4e inputs
(bench/results/m2.8.4e-projections.json, profile p4f "one_host") plus the single-host extras, with 30 % kept free:
need = (chain data + WAL reserve x 5 + backup staging + PostgreSQL + logs + images + OS + 10 GB) / 0.7.
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
GIB = 2**30
# Single-host extras [A] (assumptions, stated): see the M2.9 report.
EXTRAS_GB = {"wal_reserve_5_nodes": 5 * (GIB + 10 * 2**20) / 1e9, "postgresql_yapbet": 10.0, "container_logs": 2.0,
             "images": 1.5, "os_and_packages": 6.0, "reserve": 10.0}


def sample(project):
    ids = subprocess.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}"],
                         capture_output=True, text=True).stdout.split()
    out = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", *ids], capture_output=True,
                         text=True).stdout
    rows = {}
    for line in out.splitlines():
        j = json.loads(line)
        used = j["MemUsage"].split(" / ")[0]
        unit = {"KiB": 2**10, "MiB": 2**20, "GiB": 2**30, "B": 1}
        num = float("".join(ch for ch in used if ch.isdigit() or ch == "."))
        mult = next(v for k, v in unit.items() if used.endswith(k))
        rows[j["Name"]] = {"cpu_pct": float(j["CPUPerc"].rstrip("%")), "mem_bytes": num * mult}
    mem = {k: int(v.split()[0]) * 1024 for k, v in (line.split(":") for line in open("/proc/meminfo"))}
    psi = {}
    for k in ("cpu", "memory", "io"):
        try:
            psi[k] = open(f"/proc/pressure/{k}").read().split("\n")[0]
        except OSError:
            pass
    return {"t": time.time(), "containers": rows, "host_mem_available": mem.get("MemAvailable"),
            "load1": float(open("/proc/loadavg").read().split()[0]), "psi": psi}


def dir_bytes(path):
    total = 0
    for root, _, files in os.walk(path, onerror=lambda e: None):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_blocks * 512
            except OSError:
                pass
    return total


def summarize(samples):
    names = sorted({n for s in samples for n in s["containers"]})
    per = {}
    for n in names:
        mem = [s["containers"][n]["mem_bytes"] for s in samples if n in s["containers"]]
        cpu = [s["containers"][n]["cpu_pct"] for s in samples if n in s["containers"]]
        per[n] = {"mem_mib_max": round(max(mem) / 2**20, 1), "mem_mib_mean": round(sum(mem) / len(mem) / 2**20, 1),
                  "cpu_pct_mean": round(sum(cpu) / len(cpu), 2), "cpu_pct_max": round(max(cpu), 2)}
    tot = [sum(c["mem_bytes"] for c in s["containers"].values()) for s in samples]
    cpu = [sum(c["cpu_pct"] for c in s["containers"].values()) for s in samples]
    return {"samples": len(samples), "containers": per, "total_mem_mib_max": round(max(tot) / 2**20, 1),
            "total_mem_mib_mean": round(sum(tot) / len(tot) / 2**20, 1), "total_cpu_pct_mean": round(sum(cpu) / len(cpu), 1),
            "total_cpu_pct_max": round(max(cpu), 1), "load1_max": max(s["load1"] for s in samples)}


def run(a):
    dep = json.load(open(os.path.join(a.dir, "deploy.json")))
    res = {"kind": "MEASURED (local rehearsal, one developer host; heartbeat of the deployment as configured)",
           "project": dep["project"], "host_cpus": os.cpu_count()}
    disk0 = {n: dir_bytes(i["dir"]) for n, i in dep["nodes"].items()}
    idle = []
    t_end = time.time() + a.idle_s
    while time.time() < t_end:
        idle.append(sample(dep["project"]))
        time.sleep(a.every)
    res["idle"] = summarize(idle)
    sent = {"ok": 0, "failed": 0}
    stop = threading.Event()

    def load():
        rpc = dep["nodes"]["fullnode0"]["rpc"]
        nonce = None
        while not stop.is_set():
            t0 = time.time()
            r = subprocess.run([a.yap, "--home", a.wallet, "--password-file", a.password_file, "network", "--rpc", rpc,
                                "--chain-id", dep["chain_id"], "transfer", "--from", a.sender, "--to", a.to, "--amount",
                                "1", "--yes", "--json"] + (["--nonce", str(nonce)] if nonce is not None else []),
                               capture_output=True, text=True)
            ok = r.returncode == 0
            sent["ok" if ok else "failed"] += 1
            if ok:
                body = json.loads(r.stdout)
                nonce = int(body.get("nonce", nonce or 0)) + 1 if "nonce" in body else None
            stop.wait(max(0, 1 / a.rate - (time.time() - t0)))
    th = threading.Thread(target=load, daemon=True)
    th.start()
    loadsamples = []
    t_end = time.time() + a.load_s
    while time.time() < t_end:
        loadsamples.append(sample(dep["project"]))
        time.sleep(a.every)
    stop.set()
    th.join(60)
    res["load"] = summarize(loadsamples)
    res["load"]["transactions"] = sent
    disk1 = {n: dir_bytes(i["dir"]) for n, i in dep["nodes"].items()}
    res["disk_growth_bytes"] = {n: disk1[n] - disk0[n] for n in disk0}
    res["disk_total_bytes"] = sum(disk1.values())
    with open(a.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps({k: res[k] for k in ("idle", "load")}, indent=2)[:3000])
    return 0


def project(a):
    src = json.load(open(os.path.join(ROOT, "bench", "results", "m2.8.4e-projections.json")))
    extras = sum(EXTRAS_GB.values())
    rows = {}
    for key, p in src["projections"].items():
        if not key.startswith("p4f | "):
            continue
        data5 = p["one_host"]["5y"]["data_gb"]
        per_year = data5 / 5
        largest_node_5y = max(n["5y"]["data_gb"] for n in p["per_node"].values())
        row = {"chain_data_gb_per_year": round(per_year, 2)}
        for disk in a.disk_gb:
            usable = disk * 0.7
            # backup staging: one plaintext and one encrypted copy of the full node's data at the time of the backup
            years = None
            for y10 in range(0, 501):
                y = y10 / 10
                need = per_year * y + extras + 2 * (largest_node_5y / 5) * y
                if need > usable:
                    years = round(y - 0.1, 1)
                    break
            row[f"years_until_{disk}gb_keeps_30pct_free"] = years if years is not None else ">50"
        row["disk_needed_for_5y_gb"] = round((data5 + extras + 2 * largest_node_5y) / 0.7, 1)
        rows[key.replace("p4f | ", "")] = row
    out = {"kind": "PROJECTION [X] from M2.8.4e measured inputs (p4f: 4 validators + 1 full node on one host) plus "
                   "single-host extras [A]", "extras_gb": EXTRAS_GB, "free_fraction_kept": 0.30, "rows": rows}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--dir", required=True)
    r.add_argument("--yap", required=True)
    r.add_argument("--wallet", required=True)
    r.add_argument("--password-file", required=True)
    r.add_argument("--from", dest="sender", required=True)
    r.add_argument("--to", required=True)
    r.add_argument("--idle-s", type=int, default=300)
    r.add_argument("--load-s", type=int, default=600)
    r.add_argument("--rate", type=float, default=1.0)
    r.add_argument("--every", type=float, default=10.0)
    r.add_argument("--out", required=True)
    p = sub.add_parser("project")
    p.add_argument("--out", required=True)
    p.add_argument("--disk-gb", type=int, nargs="+", default=[160, 80])
    a = ap.parse_args()
    return run(a) if a.cmd == "run" else project(a)


if __name__ == "__main__":
    sys.exit(main())
