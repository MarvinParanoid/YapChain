#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.4e E1 — 24 h idle at the production cadence (heartbeat 5 min, settlement period 1 h), protocol v2.

    e1_idle.py --profile p1|p1f|p4|p4f --base DIR [--idle 86400] [--post 900] [--sample-every 300]

Phases: start-up; idle (no user transaction) for --idle seconds, sampled every --sample-every seconds (heights,
every block's class and observation time, per-node disk usage per component, LMDB pages hourly, CPU/RSS/VSZ/anon
memory of every process, host suspend); one transaction after the idle period (first-transaction latency until it
is committed on every node); --post seconds idle again; final verification (acc.final_verify: same chain, the
independent model and reference roots at every height, issuance on the 1 h schedule, verify-state and D16
verify-history of every node). Results: <base>/<profile>/result.json, samples.jsonl, blocks.json.

A host suspend during the window (CLOCK_BOOTTIME − CLOCK_MONOTONIC grows by ≥ 2 s) makes the run INVALID; run
under `systemd-inhibit --what=sleep:idle` to prevent it.
"""
import argparse
import json
import os
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import acc  # noqa: E402
from acc import livenet, ln, check, Fail, Net, Model, wait_until, measure  # noqa: E402


def sample(net, scanner, phase, guard, lmdb, path):
    scanner.scan()
    s = {"t": time.time(), "phase": phase, "height": scanner.top, "suspended_s": guard.suspended(),
         "loadavg": os.getloadavg(), "nodes": {str(n): acc.node_sample(n, lmdb) for n in net.nodes}}
    try:
        h, chain = net.nodes[0].query("/chain")
        s["chain"] = {"height": h, **{k: chain[k] for k in ("total_minted", "total_burned", "total_supply",
                                                            "closed_periods", "skipped_periods") if k in chain}}
    except Exception as e:  # noqa: BLE001 — recorded, not fatal
        s["chain_error"] = str(e)[:200]
    try:
        s["lag_s"] = round(time.time() - acc.chain_time_ms(net.nodes[0]) / 1000, 3)
    except Exception:  # noqa: BLE001
        pass
    with open(path, "a") as f:
        f.write(json.dumps(s) + "\n")
    return s


def observe(net, scanner, phase, seconds, every, guard, path, lmdb_every=3600):
    t_end = time.time() + seconds
    nxt, nxt_lmdb, last = 0.0, 0.0, None
    while True:
        now = time.time()
        if now >= nxt:
            lm = now >= nxt_lmdb
            last = sample(net, scanner, phase, guard, lm, path)
            nxt = now + every
            if lm:
                nxt_lmdb = now + lmdb_every
            for n in net.nodes:
                check(n.alive("yapd") and n.alive("cometbft"), f"{n}: a process exited during {phase}")
        if now >= t_end:
            return sample(net, scanner, phase, guard, True, path)   # the window's last sample, with LMDB pages
        scanner.scan()
        time.sleep(min(5.0, max(0.5, t_end - time.time())))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True, choices=sorted(acc.PROFILES))
    ap.add_argument("--base", required=True)
    ap.add_argument("--idle", type=int, default=86400)
    ap.add_argument("--post", type=int, default=900)
    ap.add_argument("--sample-every", type=int, default=300)
    a = ap.parse_args()
    b = acc.binaries()
    validators, full = acc.PROFILES[a.profile]
    out = os.path.join(os.path.abspath(a.base), a.profile)
    acc.prepare_dir(out)
    d = os.path.join(out, "net")
    samples = os.path.join(out, "samples.jsonl")
    result = {"experiment": "E1", "profile": a.profile, "validators": validators, "full_nodes": full,
              "heartbeat": acc.HEARTBEAT, "settlement_period_ms": acc.PERIOD_MS, "idle_s": a.idle, "post_s": a.post,
              "provenance": acc.provenance(b), "started": time.time(), "status": "running"}
    acc.write_json(os.path.join(out, "result.json"), result)
    livenet.N = validators
    net = None
    guard = measure.SuspendGuard()
    try:
        sender = acc.Key("e1", a.profile)
        net = Net(d, b["yap"], b["yapd"], b["cometbft"], timeout_commit="1s", heartbeat=acc.HEARTBEAT,
                  extra_accounts={sender.addr: 1_000 * livenet.YIP})
        g = net.yap_genesis()
        check(int(g["params"]["settlement_period_ms"]) == acc.PERIOD_MS, f"genesis period {g['params']}")
        for _ in range(full):
            net.add_full_node()
        t_start = time.time()
        for n in net.nodes:
            n.start()
        net.wait_height(1, timeout=120)
        model = Model(net)
        scanner = acc.Scanner(net.nodes[0])
        result["startup_s"] = round(time.time() - t_start, 2)
        start = sample(net, scanner, "start", guard, True, samples)
        h_idle0 = scanner.top
        t_idle0 = time.time()
        end_idle = observe(net, scanner, "idle", a.idle, a.sample_every, guard, samples)
        h_idle1 = scanner.top
        result["idle"] = {"from_height": h_idle0, "to_height": h_idle1, "wall_s": round(time.time() - t_idle0, 1),
                          "suspended_s": guard.suspended()}

        # First transaction after the idle period: broadcast to the last node (the full node where there is one).
        entry = net.nodes[-1]
        to_id, to_addr = acc.new_account("e1", a.profile)
        tx_hex, th = acc.build(net, model, sender, "transfer", 1, to_id=to_id, to_addr=to_addr,
                               expires=acc.chain_time_ms(entry) + acc.TTL_MS, creates=True)
        h_before = scanner.scan()
        t0 = time.time()
        r = entry.broadcast(tx_hex)
        check(int(r["code"]) == 0, f"first transaction refused by CheckTx: {r}")
        seen = {}
        def everywhere():
            for n in net.nodes:
                if n.i not in seen:
                    f = net.find_tx(th, [n])
                    if f:
                        seen[n.i] = (time.time() - t0, f[n.i])
            return len(seen) == len(net.nodes)
        wait_until(everywhere, 120, "first transaction committed on every node", interval=0.05)
        incl = {v[1] for v in seen.values()}
        check(len(incl) == 1 and next(iter(incl))[1] == 0, f"first transaction results differ: {seen}")
        h_tx = next(iter(incl))[0]
        result["first_tx"] = {"height": h_tx, "previous_height": h_before, "latency_s":
                              {str(net.nodes[i]): round(v[0], 3) for i, v in sorted(seen.items())},
                              "max_latency_s": round(max(v[0] for v in seen.values()), 3), "entry": str(entry)}
        post = observe(net, scanner, "post", a.post, min(a.sample_every, 60), guard, samples)
        result["post"] = {"to_height": scanner.top}
        check(guard.ok(), f"host suspended {guard.suspended()} s during the run: INVALID")

        # Block classes and timing over the idle window and the whole run.
        result["blocks_idle"] = acc.block_stats(scanner, h_idle0 + 1, h_idle1)
        result["blocks_all"] = acc.block_stats(scanner, 1, scanner.top)
        cls = scanner.classify()
        result["first_tx"]["following"] = [{"height": h, **cls[h]} for h in range(h_tx, min(h_tx + 3, scanner.top + 1))]
        with open(os.path.join(out, "blocks.json"), "w") as f:
            json.dump({"blocks": scanner.blocks, "classes": cls}, f)

        # Settlement schedule: one settlement in exactly the blocks whose time crosses a period boundary.
        g0 = int(g["genesis_time_ms"])
        crosses = []
        for h in range(2, scanner.top + 1):
            t_prev = livenet.reference_chain.time_ms(scanner.blocks[h - 1]["time"])
            t_h = livenet.reference_chain.time_ms(scanner.blocks[h]["time"])
            if (t_h - g0) // acc.PERIOD_MS > (t_prev - g0) // acc.PERIOD_MS:
                crosses.append(h)
        sett = [h for h in range(1, scanner.top + 1) if scanner.blocks[h]["settlement"]]
        check(sett == crosses, f"settlement heights {sett} != boundary-crossing heights {crosses}")
        delays = [round((livenet.reference_chain.time_ms(scanner.blocks[h]["time"]) - g0) % acc.PERIOD_MS / 1000, 1)
                  for h in sett]
        result["settlements"] = {"heights": sett, "count": len(sett),
                                 "delay_after_boundary_s": acc.summary(delays),
                                 "minted": sum(int(scanner.blocks[h]["settlement"]["minted"]) for h in sett),
                                 "skipped": sum(int(scanner.blocks[h]["settlement"]["periods_skipped"]) for h in sett)}

        # Growth per node and component over the idle window; process CPU / memory.
        def usage(s, n, comp):
            return s["nodes"][n]["usage"][comp]["allocated"] if comp in s["nodes"][n]["usage"] else None
        days = (end_idle["t"] - start["t"]) / 86400
        growth = {}
        for n in start["nodes"]:
            g_n = {}
            for comp in start["nodes"][n]["usage"]:
                if isinstance(start["nodes"][n]["usage"][comp], dict):
                    a0, a1 = usage(start, n, comp), usage(end_idle, n, comp)
                    g_n[comp] = {"start": a0, "end": a1, "delta": a1 - a0}
            cpu = {}
            for p in ("yapd", "cometbft"):
                p0, p1 = start["nodes"][n]["proc"].get(p), end_idle["nodes"][n]["proc"].get(p)
                if p0 and p1:
                    cpu[p] = {"cpu_s_per_day": round((p1["cpu_s"] - p0["cpu_s"]) / days, 1),
                              "rss_end": p1["rss"], "rss_peak": p1["rss_peak"], "vsz_end": p1.get("VmSize"),
                              "anon_end": p1.get("RssAnon"), "file_end": p1.get("RssFile"),
                              "write_bytes_per_day": round((p1["write_bytes"] - p0["write_bytes"]) / days)
                              if p1.get("write_bytes") is not None else None}
            growth[n] = {"disk": g_n, "proc": cpu, "lmdb_end": end_idle["nodes"][n].get("lmdb") and {
                k: end_idle["nodes"][n]["lmdb"].get(k) for k in ("pages_used", "live_pages", "free_pages", "page_size")}}
        result["idle_days"] = round(days, 4)
        result["growth_idle"] = growth
        result["chain_end_idle"] = end_idle.get("chain")
        lags = []
        with open(samples) as f:
            for line in f:
                s = json.loads(line)
                if s["phase"] == "idle" and "lag_s" in s:
                    lags.append(s["lag_s"])
        result["consensus_time_lag_s"] = acc.summary(lags)

        result["verification"] = acc.final_verify(net, model, [sender.addr, to_addr])
        result["status"] = "PASS"
        print(f"E1 {a.profile}: PASS", flush=True)
        return 0
    except Exception as e:  # noqa: BLE001 — every failure is recorded in result.json
        result["status"] = "FAIL"
        result["error"] = f"{type(e).__name__}: {e}"[:2000]
        print(f"E1 {a.profile}: FAIL {e}", file=sys.stderr, flush=True)
        traceback.print_exc()
        return 1
    finally:
        result["finished"] = time.time()
        result["suspended_s"] = guard.suspended()
        if not guard.ok():
            result["status"] = "INVALID (host suspend)"
        acc.write_json(os.path.join(out, "result.json"), result)
        if net is not None:
            try:
                net.stop_all()
            except Exception as e:  # noqa: BLE001
                print(f"cleanup: {e}", file=sys.stderr)
            ln.kill_all(d)


if __name__ == "__main__":
    sys.exit(main())
