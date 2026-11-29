#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.2 E1 — block production without user transactions (the idle question).

    e1_idle.py [--base build/m282/e1] [--only A,B,...] [--idle S] [--post S] [--validators N]

Every configuration is a fresh local network of real yapd + CometBFT processes (release build) with its own
chain id. Phases: warm-up (height >= 3), idle (no transactions), one transaction (first-transaction latency
after inactivity), a burst of simultaneous transactions, then idle again. Every block is scanned
(header time, AppHash, transactions, yapd block_reward event) and classified (bench/lib/measure.classify);
disk usage per component, LMDB pages and CPU/RSS of both processes are sampled.

Resumable: build/<base>/manifest.json records each configuration's status; completed configurations are not
repeated, an interrupted one is restarted (its directory kept as <id>.interrupted-<n>).

Configurations C, E, F0 use the research genesis variant block_reward = 0 (chain id yapres-...; never a
production setting).
"""
import argparse
import json
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import benchnet  # noqa: E402
import measure  # noqa: E402
from manifest import Manifest  # noqa: E402

ZERO_REWARD = {"block_reward": "0"}
# id: (create_empty_blocks, create_empty_blocks_interval, genesis overrides, description)
CONFIGS = {
    "A": ("true", "0s", None, "production defaults: create_empty_blocks = true, current rewards"),
    "B": ("false", "0s", None, "create_empty_blocks = false, current rewards"),
    "C": ("false", "0s", ZERO_REWARD, "create_empty_blocks = false, research block_reward = 0"),
    "D": ("true", "60s", None, "periodic empty blocks (interval 60 s), current rewards"),
    "E": ("true", "60s", ZERO_REWARD, "periodic empty blocks (interval 60 s), research block_reward = 0"),
    "F": ("false", "60s", None, "transaction-triggered + heartbeat (interval 60 s), current rewards"),
    "F0": ("false", "60s", ZERO_REWARD, "transaction-triggered + heartbeat (interval 60 s), research block_reward = 0"),
    "D5": ("true", "5m", None, "periodic empty blocks (interval 5 min), current rewards"),
    "E5": ("true", "5m", ZERO_REWARD, "periodic empty blocks (interval 5 min), research block_reward = 0"),
    # Research build R-idle (branch research/m2.8.2-ridle, never merged): empty blocks leave the state untouched.
    "R": ("false", "0s", None, "R-idle research build, transaction-triggered (create_empty_blocks = false)"),
    "RH": ("false", "60s", None, "R-idle research build, transaction-triggered + heartbeat 60 s"),
    "RH5": ("false", "5m", None, "R-idle research build, transaction-triggered + heartbeat 5 min"),
    "RA": ("true", "0s", None, "R-idle research build, create_empty_blocks = true (control)"),
}
# Per-configuration overrides of the network shape (default: --validators, --timeout-commit).
CONFIGS.update({
    "T2": ("true", "0s", None, "production defaults, timeout_commit 2 s"),
    "T5": ("true", "0s", None, "production defaults, timeout_commit 5 s"),
    "T10": ("true", "0s", None, "production defaults, timeout_commit 10 s"),
    "T30": ("true", "0s", None, "production defaults, timeout_commit 30 s"),
    "A4": ("true", "0s", None, "production defaults, four validators"),
    "C4": ("false", "0s", ZERO_REWARD, "create_empty_blocks = false, research block_reward = 0, four validators"),
})
SHAPE = {"T2": {"timeout_commit": "2s"}, "T5": {"timeout_commit": "5s"}, "T10": {"timeout_commit": "10s"},
         "T30": {"timeout_commit": "30s"}, "A4": {"validators": 4}, "C4": {"validators": 4}}
RIDLE_YAPD = os.environ.get("YAP_BENCH_RIDLE_YAPD", os.path.join(benchnet.ROOT, "build", "m282", "worktree-ridle",
                                                                  "build", "release", "src", "node", "yapd"))
FEE = 1_000
BURST = 5


def interval_s(s):
    return float(s[:-1]) * (60 if s.endswith("m") else 1) if s not in ("0s", "0") else 0.0


class Run:
    def __init__(self, rid, base, args):
        self.rid, self.args = rid, args
        self.dir = os.path.join(base, rid)
        cee, cei, gen, desc = CONFIGS[rid]
        self.desc, self.interval = desc, interval_s(cei)
        self.config = {"consensus.create_empty_blocks": cee, "consensus.create_empty_blocks_interval": f'"{cei}"'}
        self.genesis = gen
        shape = SHAPE.get(rid, {})
        self.tc = shape.get("timeout_commit", args.timeout_commit)
        self.validators = shape.get("validators", args.validators)
        self.tc_s = float(self.tc.rstrip("ms").rstrip("s")) / (1000 if self.tc.endswith("ms") else 1)
        self.yapd = RIDLE_YAPD if rid.startswith("R") else None
        self.blocks, self.samples, self.events = {}, [], []
        self.scanned = 0
        self.lock = threading.Lock()

    def event(self, kind, **kw):
        rec = {"t": time.time(), "kind": kind, **kw}
        self.events.append(rec)
        print(f"[{self.rid}] {time.strftime('%H:%M:%S')} {kind} {json.dumps(kw)[:200]}", flush=True)

    def scan(self):
        h = self.net.height()
        if h is None:
            return None
        for k in range(self.scanned + 1, h + 1):
            self.blocks[k] = measure.block_info(self.net, k)
            self.blocks[k]["observed_at"] = time.time()
            self.scanned = k
        return h

    def sample(self, phase, lmdb=False):
        m = self.net.meta(0)
        pids = self.net.pids(0)
        s = {"t": time.time(), "phase": phase, "height": self.scanned, "usage": measure.node_usage(m),
             "proc": {k: measure.proc_stats(p) for k, p in pids.items()}}
        if lmdb:
            s["lmdb"] = measure.mdb_stat(m["yapd_home"])
        try:
            s["chain"] = self.net.chain()
        except Exception as e:  # noqa: BLE001 — a failed query is recorded, not fatal
            s["chain_error"] = str(e)[:200]
        self.samples.append(s)
        with open(os.path.join(self.dir, "samples.jsonl"), "a") as f:
            f.write(json.dumps(s) + "\n")

    def observe(self, phase, seconds):
        t_end = time.time() + seconds
        next_sample = 0
        while time.time() < t_end:
            self.scan()
            if time.time() >= next_sample:
                self.sample(phase)
                next_sample = time.time() + self.args.sample_every
            time.sleep(1.0)
        self.scan()
        self.sample(phase, lmdb=True)

    def send(self, k, sender="alice"):
        acct = self._account(sender)
        h = self.net.height() or 1
        out = os.path.join(self.dir, f"tx-{k}.hex")
        tx_hex, th = self.net.make_transfer(sender, "bob" if sender != "bob" else "alice", 1_000_000 + k,
                                            int(acct["nonce"]), FEE, h + 1800, out)
        t0 = time.time()
        r = self.net.broadcast(tx_hex)
        return {"hash": th, "submitted_at": t0, "check_code": int(r.get("code", 0)), "height_at_submit": h}

    def _account(self, name):
        import base64
        addr = self.net.meta(0)["addresses"][name]
        r = self.net.rpc("abci_query", 0, path=f'"/account/{addr}"')["response"]
        return json.loads(base64.b64decode(r["value"]))

    def wait_included(self, txs, timeout=900):
        """Finality = the block containing the transaction is committed (CometBFT has no reorgs)."""
        want = {t["hash"]: t for t in txs}
        import hashlib, base64
        deadline = time.time() + timeout
        while want and time.time() < deadline:
            self.scan()
            for h in range(max(1, min(t["height_at_submit"] for t in want.values())), self.scanned + 1):
                b = self.net.rpc("block", 0, height=str(h))["block"]
                for raw in b["data"].get("txs") or []:
                    th = hashlib.sha256(base64.b64decode(raw)).hexdigest().upper()
                    if th in want:
                        t = want.pop(th)
                        t["included_height"] = h
                        t["observed_final_at"] = self.blocks[h]["observed_at"]
                        t["latency_s"] = round(t["observed_final_at"] - t["submitted_at"], 3)
            time.sleep(0.25)
        return list(want)

    def run(self):
        os.makedirs(self.dir, exist_ok=True)
        chain_id = (f"yapres-e1-{self.rid.lower()}" if (self.genesis or self.yapd) else f"yapbench-e1-{self.rid.lower()}")
        self.net = benchnet.BenchNet.create(os.path.join(self.dir, "net"), validators=self.validators,
                                            timeout_commit=self.tc, chain_id=chain_id,
                                            config=self.config, genesis_params=self.genesis, yapd=self.yapd)
        self.event("created", chain_id=chain_id, config=self.config, genesis=self.genesis)
        t_start = time.time()
        self.guard = measure.SuspendGuard()
        self.net.start()
        try:
            deadline = time.time() + 120
            while (self.net.height() or 0) < 1 and time.time() < deadline:
                time.sleep(0.5)
            self.observe("warmup", 20)
            self.sample("idle_start", lmdb=True)
            idle = max(self.args.idle, 10 * self.interval, 40 * self.tc_s)
            self.event("idle", seconds=idle, height=self.scanned)
            self.observe("idle", idle)
            self.event("first_tx", height=self.scanned)
            t1 = self.send(0)
            missing = self.wait_included([t1], timeout=max(120, 3 * self.interval + 60))
            self.event("first_tx_final", **{k: t1.get(k) for k in ("hash", "included_height", "latency_s")},
                       missing=missing)
            self.observe("after_first_tx", max(30, 2 * self.interval))
            # Burst: BURST transfers from one sender with consecutive nonces, broadcast back to back.
            base_nonce = int(self._account("alice")["nonce"])
            h = self.net.height()
            burst = []
            hexes = []
            for k in range(BURST):
                out = os.path.join(self.dir, f"burst-{k}.hex")
                tx_hex, th = self.net.make_transfer("alice", "bob", 2_000_000 + k, base_nonce + k, FEE, h + 1800, out)
                hexes.append((tx_hex, th))
            for tx_hex, th in hexes:
                t0 = time.time()
                r = self.net.broadcast(tx_hex)
                burst.append({"hash": th, "submitted_at": t0, "check_code": int(r.get("code", 0)), "height_at_submit": h})
            missing_b = self.wait_included(burst, timeout=max(120, 3 * self.interval + 60))
            self.event("burst_final", heights=sorted({t.get("included_height") for t in burst}),
                       latencies=[t.get("latency_s") for t in burst], missing=missing_b)
            post = max(self.args.post, 5 * self.interval, 10 * self.tc_s)
            self.observe("post_idle", post)
        finally:
            self.net.stop()
        self.sample("stopped", lmdb=True)
        classes = measure.classify(self.blocks, self.interval or None)
        result = self.summarize(classes, t_start, t1, burst)
        benchnet.write_json_atomic(os.path.join(self.dir, "result.json"), result)
        with open(os.path.join(self.dir, "blocks.jsonl"), "w") as f:
            for h in sorted(self.blocks):
                f.write(json.dumps({**self.blocks[h], **classes[h]}) + "\n")
        return result

    def summarize(self, classes, t_start, t1, burst):
        phases = {}
        for s in self.samples:
            phases.setdefault(s["phase"], []).append(s)
        def window(phase):
            ss = phases.get(phase, [])
            if len(ss) < 2:
                return None
            a, b = ss[0], ss[-1]
            dt = b["t"] - a["t"]
            hs = [h for h in self.blocks if a["height"] < h <= b["height"]]
            cnt = {}
            for h in hs:
                cnt[classes[h]["class"]] = cnt.get(classes[h]["class"], 0) + 1
            minted = sum((self.blocks[h]["reward"] or {}).get("minted", 0) for h in hs)
            app_changes = sum(1 for h in hs if h - 1 in self.blocks and self.blocks[h]["app_hash"] != self.blocks[h - 1]["app_hash"])
            du = {k: b["usage"][k]["allocated"] - a["usage"][k]["allocated"]
                  for k in a["usage"] if isinstance(a["usage"][k], dict)}
            cpu = {k: (b["proc"][k]["cpu_s"] - a["proc"][k]["cpu_s"]) if a["proc"].get(k) and b["proc"].get(k) else None
                   for k in ("yapd", "cometbft")}
            rss = {k: max((s["proc"][k] or {}).get("rss") or 0 for s in ss) for k in ("yapd", "cometbft")}
            ivals = sorted(classes[h]["interval_s"] for h in hs if classes[h]["interval_s"] is not None)
            pct = lambda p: round(ivals[min(len(ivals) - 1, int(p * len(ivals)))], 3) if ivals else None
            return {"seconds": round(dt, 1), "heights": [a["height"], b["height"]], "blocks": len(hs),
                    "blocks_per_hour": round(len(hs) * 3600 / dt, 1) if dt else None, "classes": cnt,
                    "reward_producing": sum(1 for h in hs if classes[h]["reward_producing"]),
                    "app_hash_changes": app_changes, "minted": minted,
                    "minted_per_day": round(minted * 86400 / dt) if dt else None,
                    "interval_s": {"p50": pct(0.5), "p95": pct(0.95), "max": ivals[-1] if ivals else None},
                    "allocated_growth_bytes": du, "cpu_s": cpu,
                    "cpu_percent": {k: round(100 * v / dt, 2) if v is not None and dt else None for k, v in cpu.items()},
                    "rss_max": rss}
        lm = {p: phases[p][-1].get("lmdb") for p in ("idle_start", "idle", "post_idle", "stopped") if p in phases}
        return {"id": self.rid, "description": self.desc, "config": self.config, "genesis_overrides": self.genesis,
                "research": bool(self.genesis or self.yapd), "yapd_override": self.yapd, "validators": self.validators,
                "timeout_commit": self.tc, "provenance": benchnet.provenance(),
                "started_at": t_start, "blocks_total": len(self.blocks),
                "host_suspended_s": self.guard.suspended(),
                "phases": {p: window(p) for p in ("warmup", "idle", "after_first_tx", "post_idle")},
                "first_tx": t1, "burst": burst, "lmdb": lm, "events": self.events,
                "first_tx_block": classes.get(t1.get("included_height"), {}),
                "class_totals": {c: sum(1 for v in classes.values() if v["class"] == c)
                                 for c in ("user", "proof", "heartbeat", "empty", "unknown")}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(benchnet.ROOT, "build", "m282", "e1"))
    ap.add_argument("--only", default="A,B,C,D,E,F,F0")
    ap.add_argument("--idle", type=float, default=600)
    ap.add_argument("--post", type=float, default=300)
    ap.add_argument("--validators", type=int, default=1)
    ap.add_argument("--timeout-commit", default="1s")
    ap.add_argument("--sample-every", type=float, default=30)
    ap.add_argument("--parallel", action="store_true", help="run the configurations concurrently")
    args = ap.parse_args()
    ids = [x for x in args.only.split(",") if x]
    for x in ids:
        if x not in CONFIGS:
            sys.exit(f"unknown configuration {x}")
    base = os.path.abspath(args.base)
    man = Manifest(base, ids)
    for r in man.interrupted():
        net_dir = os.path.join(base, r, "net")
        if os.path.exists(os.path.join(net_dir, "bench.json")):
            try:
                benchnet.BenchNet(net_dir).stop()
            except Exception as e:  # noqa: BLE001
                print(f"[{r}] stopping leftovers: {e}")
        kept = man.keep_aside(r)
        man.set(r, "pending", interrupted_dir=kept)
    todo = [r for r in ids if man.status(r) != "done"]
    print(f"E1: {len(ids)} configurations, to run: {todo}", flush=True)
    results = {}

    def go(r):
        man.set(r, "running")
        try:
            results[r] = Run(r, base, args).run()
            if results[r]["host_suspended_s"] >= 2:
                man.set(r, "failed", error=f"host suspended {results[r]['host_suspended_s']} s during the run (data kept)")
            else:
                man.set(r, "done", result=os.path.join(base, r, "result.json"))
        except Exception as e:  # noqa: BLE001 — record and keep the evidence
            import traceback
            traceback.print_exc()
            man.set(r, "failed", error=str(e)[:500])

    if args.parallel:
        ts = [threading.Thread(target=go, args=(r,)) for r in todo]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    else:
        for r in todo:
            go(r)
    bad = [r for r in ids if man.status(r) != "done"]
    print(f"E1 done: {len(ids) - len(bad)} of {len(ids)} configurations complete; not complete: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
