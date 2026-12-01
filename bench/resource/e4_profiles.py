#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""E4 — deployment profiles under resource limits approximating a small VPS (M2.8.2; protocol v2 since M2.8.4e).

    e4_profiles.py [--base build/m284e/e4] [--only 1v-2g,...] [--idle 600] [--load 300]

Profiles: 1v, 1v1f, 4v, 4v1f (validators + full node; production economics and the protocol v2 production
cadence: hybrid production with heartbeat 5 min, timeout_commit 1 s, settlement period 1 h) under a systemd user
scope with CPUQuota=200 % (2 vCPU) and MemoryMax 2 GiB or 4 GiB (swap off). Native release binaries (the same
sources as the images); limits apply to the whole profile. The scope's cgroup gives aggregate CPU time, memory
(anon / page cache), peak memory and OOM events; every process's VSZ, RSS, anonymous and file-backed RSS are
sampled too.

Phases: start-up (to height 1 on every running validator), idle, load at 5 tx/s, load at 30 tx/s, restart of
validator 0 (10 s down: until its RPC serves the pre-restart height again, then the first transaction's inclusion),
full-node sync from empty storage (profiles with a full node: it stays down until then), shutdown, offline backup
(tar of one validator directory) and restore + verify-state. Disk usage per component at every phase start.
Approximations of a VPS, not capacity guarantees (no disk-latency limit, host NVMe). The load rates are set by the
single-threaded generator; they are not node maxima.
"""
import argparse
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import benchnet  # noqa: E402
import measure  # noqa: E402
import txgen  # noqa: E402
from manifest import Manifest  # noqa: E402

PROFILES = {"1v": (1, 0), "1v1f": (1, 1), "4v": (4, 0), "4v1f": (4, 1)}
MEM = {"2g": "2G", "4g": "4G"}
CG_ROOT = f"/sys/fs/cgroup/user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service/app.slice"


def mem_detail(pid):
    """VSZ and RSS split into anonymous / file-backed / shmem (bytes)."""
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("VmSize", "RssAnon", "RssFile", "RssShmem"):
                    out[k] = int(v.split()[0]) * 1024
    except (FileNotFoundError, ProcessLookupError):
        pass
    return out


def run_ids():
    return [f"{p}-{m}" for p in PROFILES for m in MEM]


def read(path, default=None):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return default


def cg_sample(cg):
    st = {}
    for line in (read(os.path.join(cg, "memory.stat"), "") or "").splitlines():
        k, _, v = line.partition(" ")
        if k in ("anon", "file", "kernel", "shmem", "file_dirty", "file_writeback"):
            st[k] = int(v)
    cpu = {}
    for line in (read(os.path.join(cg, "cpu.stat"), "") or "").splitlines():
        k, _, v = line.partition(" ")
        cpu[k] = int(v)
    ev = {}
    for line in (read(os.path.join(cg, "memory.events"), "") or "").splitlines():
        k, _, v = line.partition(" ")
        ev[k] = int(v)
    cur = read(os.path.join(cg, "memory.current"))
    peak = read(os.path.join(cg, "memory.peak"))
    return {"t": time.time(), "memory_current": int(cur) if cur else None, "memory_peak": int(peak) if peak else None,
            "memory_stat": st, "cpu_usage_usec": cpu.get("usage_usec"), "cpu_throttled_usec": cpu.get("throttled_usec"),
            "nr_throttled": cpu.get("nr_throttled"), "memory_events": ev}


class Run:
    def __init__(self, rid, base, a):
        self.rid, self.a = rid, a
        p, m = rid.split("-")
        self.validators, self.full = PROFILES[p]
        self.mem = MEM[m]
        self.dir = os.path.join(base, rid)
        self.unit = f"yapbench-e4-{rid}-{int(time.time())}"
        self.cg = os.path.join(CG_ROOT, f"{self.unit}.scope")
        self.samples, self.marks, self.disk = [], {}, {}
        self.ctl_n = 0
        self.stop_sampler = threading.Event()

    def log(self, msg):
        print(f"[{self.rid}] {time.strftime('%H:%M:%S')} {msg}", flush=True)

    def mark(self, name):
        self.marks[name] = time.time()
        self.disk[name] = {i: measure.node_usage(self.net.meta(i)) for i in self.net.nodes}
        self.log(name)

    def ctl(self, cmd, node=None, wait=True, timeout=120, **kw):
        self.ctl_n += 1
        name = f"{self.ctl_n:04d}"
        with open(os.path.join(self.ctldir, name + ".json.tmp"), "w") as f:
            json.dump({"cmd": cmd, "node": node, **kw}, f)
        os.rename(os.path.join(self.ctldir, name + ".json.tmp"), os.path.join(self.ctldir, name + ".json"))
        if wait:
            deadline = time.time() + timeout
            while time.time() < deadline:
                r = read(os.path.join(self.ctldir, name + ".done"))
                if r:
                    if not r.startswith("ok"):
                        raise RuntimeError(f"holder {cmd} {node}: {r.strip()}")
                    return
                time.sleep(0.1)
            raise RuntimeError(f"holder {cmd} {node}: timeout")

    def sampler(self):
        while not self.stop_sampler.is_set():
            s = cg_sample(self.cg)
            s["phase"] = self.phase
            s["heights"] = {i: self.net.height(i) for i in self.net.nodes}
            s["proc"] = {i: {k: {**(measure.proc_stats(p) or {}), **mem_detail(p)} if p else None
                             for k, p in self.net.pids(i).items()} for i in self.net.nodes}
            self.samples.append(s)
            with open(os.path.join(self.dir, "samples.jsonl"), "a") as f:
                f.write(json.dumps(s) + "\n")
            self.stop_sampler.wait(self.a.sample_every)

    def wait(self, cond, timeout, what):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if cond():
                return round(time.time() - (deadline - timeout), 2)
            time.sleep(0.2)
        raise RuntimeError(f"timeout: {what}")

    def load(self, rate, seconds, senders, rcpt):
        """Steady transfers at `rate` tx/s round-robin over the senders, to existing recipients."""
        t_end = time.time() + seconds
        k = sent = rejected = 0
        interval = 1.0 / rate
        nxt = time.time()
        exp, exp_t = None, 0.0
        while time.time() < t_end:
            j = k % len(senders)
            s = senders[j]
            if time.time() - exp_t > 5:   # the admission window from the node's last block time, refreshed every 5 s
                exp, exp_t = txgen.chain_time_ms(self.net, 0) + txgen.TTL_MS, time.time()
            tx_hex, _ = txgen.sign2(self.net, s, txgen.transfer(rcpt[k % len(rcpt)].id, 1), exp)
            # one sender's consecutive nonces always go to the same node
            r = self.net.broadcast(tx_hex, j % self.validators)
            if int(r.get("code", 0)) == 0:
                s.nonce += 1
                sent += 1
            else:
                rejected += 1
            k += 1
            nxt += interval
            time.sleep(max(0, nxt - time.time()))
        return {"rate": rate, "seconds": seconds, "sent": sent, "rejected": rejected}

    def run(self):
        os.makedirs(self.dir, exist_ok=True)
        self.ctldir = os.path.join(self.dir, "ctl")
        os.makedirs(self.ctldir, exist_ok=True)
        self.net = benchnet.BenchNet.create(os.path.join(self.dir, "net"), validators=self.validators,
                                            full_nodes=self.full, timeout_commit="1s", heartbeat="5m",
                                            chain_id=f"yapbench-e4-{self.rid}")
        V = list(range(self.validators))
        F = self.validators if self.full else None
        self.phase = "startup"
        self.guard = measure.SuspendGuard()
        self.mark("holder_start")
        holder = subprocess.Popen(["systemd-run", "--user", "--scope", "--quiet", f"--unit={self.unit}",
                                   "-p", "CPUQuota=200%", "-p", f"MemoryMax={self.mem}", "-p", "MemorySwapMax=0",
                                   sys.executable, "-I", os.path.join(HERE, "holder.py"), self.net.d, self.ctldir,
                                   ",".join(map(str, V))],
                                  stdout=open(os.path.join(self.dir, "holder.log"), "w"), stderr=subprocess.STDOUT)
        result = {"id": self.rid, "validators": self.validators, "full_nodes": self.full, "memory_max": self.mem,
                  "cpu_quota": "200%", "unit": self.unit, "provenance": benchnet.provenance()}
        sampler = threading.Thread(target=self.sampler, daemon=True)
        try:
            self.wait(lambda: os.path.exists(self.cg), 30, "scope cgroup")
            sampler.start()
            result["startup_s"] = self.wait(lambda: all((self.net.height(i) or 0) >= 1 for i in V), 180, "height 1")
            senders = [txgen.Key(f"e4-{self.rid}", f"s{k}") for k in range(10)]
            rcpt = [txgen.Key(f"e4-{self.rid}", f"r{k}") for k in range(20)]
            txgen.fund2(self.net, senders, 10_000 * 1_000_000, self.dir)
            exp = txgen.chain_time_ms(self.net, 0) + txgen.TTL_MS
            for k, r in enumerate(rcpt):
                s = senders[k % 10]
                tx_hex, _ = txgen.sign2(self.net, s, txgen.transfer(r.id, 1_000_000), exp,
                                        fee=txgen.FEE + txgen.CREATION_FEE)
                if int(self.net.broadcast(tx_hex).get("code", 0)) == 0:
                    s.nonce += 1
            time.sleep(5)
            self.phase = "idle"
            self.mark("idle")
            time.sleep(self.a.idle)
            self.phase = "load5"
            self.mark("load5")
            result["load5"] = self.load(5, self.a.load, senders, rcpt)
            self.phase = "load30"
            self.mark("load30")
            result["load30"] = self.load(30, self.a.load, senders, rcpt)
            self.phase = "settle"
            self.mark("settle")
            time.sleep(15)
            self.phase = "restart"
            self.mark("restart")
            h_before = self.net.height(0) if self.validators == 1 else max(self.net.height(i) or 0 for i in V[1:])
            t0 = time.time()
            self.ctl("restart", 0, down_s=10)
            t_up = time.time()
            # at the 5-min heartbeat an idle network makes no new block: "caught up" = validator 0 serves the
            # height the network had (single validator: its own pre-restart height) again
            ref = (lambda: self.net.height(1) or 0) if self.validators > 1 else (lambda: h_before)
            def caught_up():
                try:
                    return (self.net.height(0) or 0) >= ref() and not self.net.rpc("status", 0)["sync_info"]["catching_up"]
                except Exception:  # noqa: BLE001 — still starting
                    return False
            self.wait(caught_up, 180, "validator 0 caught up (consensus, not blocksync)")
            caught = time.time()
            s = senders[0]
            tx_hex, th = txgen.sign2(self.net, s, txgen.transfer(rcpt[0].id, 1),
                                     txgen.chain_time_ms(self.net, 0) + txgen.TTL_MS)
            h0 = self.net.height(0)
            t_tx = time.time()
            ok = int(self.net.broadcast(tx_hex, 0).get("code", 0)) == 0
            if ok:
                s.nonce += 1
                self.wait(lambda: (self.net.height(0) or 0) > h0, 120, "first transaction after the restart")
            result["restart"] = {"down_s": 10, "restart_command_s": round(t_up - t0, 2),
                                 "caught_up_after_s": round(caught - t0, 2),
                                 "first_tx_block_after_s": round(time.time() - t_tx, 2) if ok else None}
            if F is not None:
                self.phase = "fullsync"
                self.mark("fullsync")
                target = self.net.height(0)
                t0 = time.time()
                self.ctl("start", F)
                self.wait(lambda: (self.net.height(F) or 0) >= target, 600, "full node synced")
                result["full_sync"] = {"blocks": target, "seconds": round(time.time() - t0, 2),
                                       "blocks_per_s": round(target / max(0.001, time.time() - t0), 1)}
            self.phase = "end"
            self.mark("end")
            time.sleep(self.a.sample_every + 1)
        finally:
            try:
                self.ctl("quit", timeout=180)
            except Exception as e:  # noqa: BLE001
                self.log(f"holder quit: {e}")
                self.net.stop()
            self.stop_sampler.set()
            holder.wait(timeout=60)
        result["final_heights"] = self.samples[-1]["heights"] if self.samples else None
        result["phases"] = self.phase_summary()
        result["memory_peak"] = max((s["memory_peak"] or 0) for s in self.samples) if self.samples else None
        result["oom_kill"] = max((s["memory_events"].get("oom_kill", 0) for s in self.samples), default=0)
        result["disk"] = {i: measure.node_usage(self.net.meta(i)) for i in self.net.nodes}
        result["disk_by_phase"] = self.disk
        result["backup_restore"] = self.backup_restore()
        result["marks"] = self.marks
        result["host_suspended_s"] = self.guard.suspended()
        benchnet.write_json_atomic(os.path.join(self.dir, "result.json"), result)
        return result

    def phase_summary(self):
        out = {}
        by = {}
        for s in self.samples:
            by.setdefault(s["phase"], []).append(s)
        for ph, ss in by.items():
            if len(ss) < 2:
                continue
            a, b = ss[0], ss[-1]
            dt = b["t"] - a["t"]
            cpu = (b["cpu_usage_usec"] - a["cpu_usage_usec"]) / 1e6 if a["cpu_usage_usec"] is not None else None
            mem = [s["memory_current"] or 0 for s in ss]
            anon = [s["memory_stat"].get("anon", 0) for s in ss]
            hs = [h for h in (a["heights"].get(0), b["heights"].get(0)) if h is not None]
            out[ph] = {"seconds": round(dt, 1), "cpu_cores_avg": round(cpu / dt, 3) if cpu is not None and dt else None,
                       "memory_current_max": max(mem), "anon_max": max(anon),
                       "throttled_s": ((b["cpu_throttled_usec"] or 0) - (a["cpu_throttled_usec"] or 0)) / 1e6,
                       "blocks": (hs[1] - hs[0]) if len(hs) == 2 else None,
                       "block_interval_s": round(dt / (hs[1] - hs[0]), 3) if len(hs) == 2 and hs[1] > hs[0] else None}
        return out

    def backup_restore(self):
        """Offline copy of validator 0 (stopped): tar size and time, extraction + verify-state time. The production
        tool (`yapnode.py backup`) archives the same node directory; this measures the data-volume part."""
        m = self.net.meta(0)
        node = self.net.spec["node_dirs"][0]
        out = os.path.join(self.dir, "backup.tar")
        t0 = time.time()
        with tarfile.open(out, "w") as tf:
            tf.add(m["cometbft_home"], arcname="cometbft")
            tf.add(m["yapd_home"], arcname="yapd")
        t_backup = time.time() - t0
        size = os.path.getsize(out)
        rdir = tempfile.mkdtemp(prefix="restore-", dir=self.dir)
        t0 = time.time()
        with tarfile.open(out) as tf:
            tf.extractall(rdir, filter="data")
        t_extract = time.time() - t0
        t0 = time.time()
        r = subprocess.run([self.net.bin["yap"], "--home", os.path.join(rdir, "yapd"), "verify-state"],
                           capture_output=True, text=True)
        t_verify = time.time() - t0
        return {"tar_bytes": size, "backup_s": round(t_backup, 3), "extract_s": round(t_extract, 3),
                "verify_state_s": round(t_verify, 3), "verify_state_rc": r.returncode, "node_dir": node}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(ROOT, "build", "m284e", "e4"))
    ap.add_argument("--only", default=",".join(run_ids()))
    ap.add_argument("--idle", type=float, default=600)
    ap.add_argument("--load", type=float, default=300)
    ap.add_argument("--sample-every", type=float, default=5)
    a = ap.parse_args()
    ids = [x for x in a.only.split(",") if x]
    base = os.path.abspath(a.base)
    man = Manifest(base, ids)
    for r in man.interrupted():
        nd = os.path.join(base, r, "net")
        if os.path.exists(os.path.join(nd, "bench.json")):
            try:
                benchnet.BenchNet(nd).stop()
            except Exception as e:  # noqa: BLE001
                print(f"[{r}] stopping leftovers: {e}")
        man.set(r, "pending", interrupted_dir=man.keep_aside(r))
    for r in ids:
        if man.status(r) == "done":
            continue
        man.set(r, "running")
        try:
            res = Run(r, base, a).run()
            if res["host_suspended_s"] >= 2:
                man.set(r, "failed", error=f"host suspended {res['host_suspended_s']} s during the run (data kept)")
            else:
                man.set(r, "done", result=os.path.join(base, r, "result.json"))
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            man.set(r, "failed", error=str(e)[:500])
    bad = [r for r in ids if man.status(r) != "done"]
    print(f"E4 done: {len(ids) - len(bad)} of {len(ids)}; not complete: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
