#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The public gateway under adversarial load INSIDE the real Compose service definition (deploy/compose/public-gateway.yml:
mem_limit 128m, cpus 0.5, pids_limit, read-only root, no capabilities), local only. A stub node (rpc_fault_stub.py) is the
"fullnode0"; an attacker container on the edge network runs gw_attack.py (header flood, slowloris, connection flood, rate
flood, allowlist-bypass attempts) while a legitimate client on another address queries and broadcasts.

Verified: no OOM kill (cgroup memory.events, docker inspect), memory peak below the limit, no permanent slot leak
(connection counter back to 0, threads back to baseline), recovery without a restart, the legitimate client's success rate
and latency during the attack, every broadcast classified correctly, no allowlist bypass (the stub saw only allowed
methods). A second round runs with pids_limit 48 so that thread creation FAILS under attack.

Needs Docker and a local image with python3 as ENTRYPOINT `python3 -I` (default yapchain-services:local, or
$YAP_TEST_PY_IMAGE); skipped (exit 77) otherwise. Label "live;docker".
    test_public_gateway_compose.py [seconds-per-round (default 40)]
"""
import base64
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
FAILS = []
BASE = os.environ.get("YAP_TEST_PY_IMAGE", "yapchain-services:local")
ORIGIN = "https://wallet.example"


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        FAILS.append(msg)


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, **kw)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Rig:
    def __init__(self, d, image, pids_override=None, malloc_arena=None):
        self.d, self.image = d, image
        self.proj = "ygwt" + os.path.basename(d)[-6:].lower().replace("_", "x")
        self.port, self.stub_port = free_port(), free_port()
        net = os.path.join(d, "net")
        os.makedirs(os.path.join(net, "secrets", "public-gateway"), exist_ok=True)
        cert, key = os.path.join(net, "secrets/public-gateway/tls.crt"), os.path.join(net, "secrets/public-gateway/tls.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        os.chmod(key, 0o600)
        cfg = json.load(open(os.path.join(ROOT, "deploy/gateway/public-gateway.json.example")))
        cfg["allowed_origins"] = [ORIGIN]
        json.dump(cfg, open(os.path.join(net, "public-gateway.json"), "w"))
        ov = {"services": {"fullnode0": {"image": image, "entrypoint": ["/usr/bin/python3", "-I"],
                                         "command": ["/opt/ops/rpc_fault_stub.py", "26657", "15"],
                                         "user": "${YAP_UID}:${YAP_GID}", "networks": {"rpc": {}},
                                         "ports": [f"127.0.0.1:{self.stub_port}:26657"],
                                         "healthcheck": {"test": ["CMD", "/usr/bin/python3", "-I", "-c",
                                                                  "import socket; socket.create_connection(('127.0.0.1', 26657), 2).close()"],
                                                         "interval": "2s", "timeout": "3s", "retries": 10}},
                              "public-gateway": {"image": image}},
              "networks": {"rpc": {"name": f"{self.proj}-rpc"}, "edge": {"name": f"{self.proj}-edge"}}}
        if pids_override:
            ov["services"]["public-gateway"]["pids_limit"] = pids_override
        if malloc_arena is not None:  # allocator experiment (gw_soak_cycles.py); the shipped compose file sets 2
            ov["services"]["public-gateway"]["environment"] = {"MALLOC_ARENA_MAX": str(malloc_arena)}
        self.ovf = os.path.join(d, "override.json")
        json.dump(ov, open(self.ovf, "w"))
        self.env = dict(os.environ, NET_DIR=net, YAP_UID=str(os.getuid()), YAP_GID=str(os.getgid()),
                        PUBLIC_GATEWAY_BIND="127.0.0.1", PUBLIC_GATEWAY_PORT=str(self.port), SERVICES_IMAGE=image,
                        COMPOSE_PROJECT_NAME=self.proj)

    def compose(self, *a):
        return subprocess.run(["docker", "compose", "-f", os.path.join(ROOT, "deploy/compose/public-gateway.yml"), "-f", self.ovf, *a],
                              capture_output=True, text=True, env=self.env, cwd=self.d)

    def up(self):
        r = self.compose("up", "-d", "--wait", "--wait-timeout", "90")
        if r.returncode:
            raise RuntimeError(r.stderr)
        self.cid = self.compose("ps", "-q", "public-gateway").stdout.strip()
        self.cgroup = f"/sys/fs/cgroup/system.slice/docker-{self.cid}.scope"

    def down(self):
        self.compose("down", "-v", "--remove-orphans", "-t", "2")

    def mem(self, name):
        try:
            return int(open(os.path.join(self.cgroup, name)).read())
        except (OSError, ValueError):
            return -1

    def oom_kills(self):
        try:
            return int(re.search(r"oom_kill (\d+)", open(os.path.join(self.cgroup, "memory.events")).read()).group(1))
        except (OSError, AttributeError):
            return -1

    def stats_line(self):
        sh("docker", "kill", "-s", "USR1", self.cid)
        time.sleep(0.5)
        r = sh("docker", "logs", "--tail", "50", self.cid)
        lines = [x for x in (r.stdout + r.stderr).splitlines() if "stats connections=" in x]
        m = re.search(r"connections=(\d+) addresses=(\d+) threads=(\d+) rss_kib=(\d+)(?: fds=(\d+) gc_objects=(\d+))?", lines[-1]) if lines else None
        return dict(zip(("connections", "addresses", "threads", "rss_kib", "fds", "gc_objects"), (int(x) for x in m.groups() if x is not None))) if m else None

    def inspect(self):
        return json.loads(sh("docker", "inspect", self.cid).stdout)[0]

    def stub_stats(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.stub_port}/__stats", timeout=5) as r:
            return json.load(r)


class Legit(threading.Thread):
    """A legitimate wallet: a status query every 250 ms, a broadcast every 1 s cycling through the fault classes."""

    MODES = [0, 1, 2, 3, 6, 4, 5]

    def __init__(self, port, secs):
        super().__init__(daemon=True)
        self.port, self.end = port, time.monotonic() + secs
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname, self.ctx.verify_mode = False, ssl.CERT_NONE
        self.q, self.b = [], []  # (status, latency ms) / (mode, salt, status, marker)

    def req(self, body, timeout=15):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=timeout)
        try:
            c.request("POST", "/", json.dumps(body).encode(), {"Content-Type": "application/json", "Origin": ORIGIN})
            r = c.getresponse()
            r.read()
            return r.status, r.getheader("Yap-Gateway-Status")
        except (OSError, http.client.HTTPException):
            return 0, None
        finally:
            c.close()

    def broadcasts(self):
        i = 0
        while time.monotonic() < self.end:
            mode, salt = self.MODES[i % len(self.MODES)], f"c{i}"
            tx = bytes([mode]) + salt.encode() + b"\x00" * 60
            st, mark = self.req({"jsonrpc": "2.0", "id": f"b{i}", "method": "broadcast_tx_sync",
                                 "params": {"tx": base64.b64encode(tx).decode()}}, timeout=20)
            self.b.append((mode, tx.hex(), st, mark))
            i += 1
            time.sleep(1.0)

    def run(self):
        bt = threading.Thread(target=self.broadcasts, daemon=True)  # a slow broadcast must not stall the queries
        bt.start()
        while time.monotonic() < self.end:
            t0 = time.monotonic()
            st, _ = self.req({"jsonrpc": "2.0", "id": 1, "method": "status", "params": {}})
            self.q.append((st, (time.monotonic() - t0) * 1000))
            time.sleep(0.25)  # 4 req/s = 240/min: below the shipped per-address limit of 300/min (a faster client is rate limited)
        bt.join(30)


def round_(d, image, label, secs, pids_override=None):
    print(f"--- {label}", flush=True)
    rig = Rig(tempfile.mkdtemp(prefix="gw", dir=d), image, pids_override)
    try:
        rig.up()
        ins = rig.inspect()
        hc = ins["HostConfig"]
        check(hc["Memory"] == 128 * 1024 * 1024 and hc["PidsLimit"] == (pids_override or 320) and ins["HostConfig"]["ReadonlyRootfs"],
              f"{label}: the service runs with the compose limits (memory {hc['Memory'] >> 20} MiB, pids {hc['PidsLimit']}, read-only root)")
        base = rig.stats_line()
        check(base is not None and base["connections"] == 0, f"{label}: baseline {base}")
        started = ins["State"]["StartedAt"]
        legit = Legit(rig.port, secs)
        legit.start()
        time.sleep(2)
        edge = f"{rig.proj}-edge"
        atk = subprocess.Popen(["docker", "run", "--rm", "--network", edge, "--user", f"{os.getuid()}:{os.getgid()}",
                                "-v", f"{HERE}:/ops:ro", "--entrypoint", "/usr/bin/python3", image, "-I", "/ops/gw_attack.py",
                                "public-gateway", "8443", str(secs - 4)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        holders = [subprocess.Popen(["docker", "run", "--rm", "--network", edge, "--user", f"{os.getuid()}:{os.getgid()}",
                                     "-v", f"{HERE}:/ops:ro", "--entrypoint", "/usr/bin/python3", image, "-I", "/ops/gw_attack.py",
                                     "public-gateway", "8443", str(secs - 8), "hold"], stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True) for _ in range(24)]  # 24 source addresses x 16 = 384 > 256
        peak_threads = peak_conn = 0
        peak_mem = 0
        while atk.poll() is None or any(h.poll() is None for h in holders):
            peak_mem = max(peak_mem, rig.mem("memory.current"))
            time.sleep(0.5)
            if int(time.monotonic()) % 3 == 0:
                s = rig.stats_line()
                if s:
                    peak_threads, peak_conn = max(peak_threads, s["threads"]), max(peak_conn, s["connections"])
        for h in holders:
            h.communicate()
        out, err = atk.communicate()
        counters = json.loads(out.strip().splitlines()[-1]) if out.strip() else {}
        print(f"    attacker counters: {counters} {err.strip()[:200]}", flush=True)
        legit.join(secs + 30)
        peak = max(peak_mem, rig.mem("memory.peak"))
        during = rig.stats_line()
        # recovery without a restart: counters return to zero once the deadlines have passed
        deadline = time.monotonic() + 40
        after = rig.stats_line()
        while after and after["connections"] != 0 and time.monotonic() < deadline:
            time.sleep(2)
            after = rig.stats_line()
        ins2 = rig.inspect()
        check(rig.oom_kills() == 0 and not ins2["State"]["OOMKilled"], f"{label}: no OOM kill (cgroup oom_kill={rig.oom_kills()}, OOMKilled={ins2['State']['OOMKilled']})")
        check(ins2["State"]["Running"] and ins2["RestartCount"] == 0 and ins2["State"]["StartedAt"] == started and ins2["State"]["ExitCode"] == 0,
              f"{label}: no exit, no restart (StartedAt unchanged, RestartCount {ins2['RestartCount']})")
        check(0 < peak < 128 * 1024 * 1024, f"{label}: memory peak {peak / 2**20:.1f} MiB < 128 MiB (baseline RSS {base['rss_kib'] / 1024:.1f} MiB; peak threads {peak_threads}, peak connections {peak_conn})")
        check(after is not None and after["connections"] == 0 and after["threads"] <= base["threads"] + 3,
              f"{label}: no permanent slot leak: {after} (baseline {base})")
        # a fresh legitimate request works without a restart
        st, mark = Legit(rig.port, 0).req({"jsonrpc": "2.0", "id": 1, "method": "status", "params": {}})
        check((st, mark) == (200, "forwarded"), f"{label}: recovery without restart: {st} {mark}")
        # legitimate client during the attack
        ok = sum(1 for s, _ in legit.q if s == 200)
        lat = sorted(x for s, x in legit.q if s == 200)
        p50 = lat[len(lat) // 2] if lat else -1
        p95 = lat[int(len(lat) * 0.95)] if lat else -1
        rate = ok / max(1, len(legit.q))
        print(f"    legitimate client during the attack: {ok}/{len(legit.q)} status queries ok ({rate:.1%}), p50 {p50:.1f} ms, p95 {p95:.1f} ms", flush=True)
        if pids_override is None:
            check(rate >= 0.95, f"{label}: legitimate client success rate {rate:.1%} >= 95%")
        # broadcast classification
        stub = rig.stub_stats()
        bad, unmarked = [], 0
        for mode, tx, st, mark in legit.b:
            expect = (200, "forwarded") if mode == 0 else (504, "outcome-unknown")
            in_mempool = tx in stub["mempool"]
            if mark is None:  # no gateway marker: no gateway guarantee; the client must treat the outcome as unknown
                unmarked += 1
            elif (st, mark) == expect:
                if (mode in (0, 2, 3, 6)) != in_mempool:
                    bad.append((mode, st, mark, "mempool mismatch"))
            elif mark in ("refused", "not-sent") and st in (429, 503, 502):
                if in_mempool:
                    bad.append((mode, st, mark, "marked refused/not-sent but the node has it"))
            else:
                bad.append((mode, st, mark, "unexpected"))
        check(not bad, f"{label}: all {len(legit.b)} broadcasts classified correctly during the attack ({sum(1 for b in legit.b if b[2] in (429, 503))} rate-limited/busy, {unmarked} with no gateway marker = unknown to the client): {bad[:3]}")
        check(len(stub["mempool"]) == len(set(stub["mempool"])), f"{label}: no transaction submitted twice")
        allowed = {"status", "broadcast_tx_sync", "abci_query"}
        seen = set(stub["methods"])
        check(seen <= allowed and "net_info" not in seen and (counters.get("bypass_refused", 0) > 0 or pids_override)
              and not [k for k in counters if k.startswith("bypass_NOT")],
              f"{label}: no allowlist bypass: stub saw methods {sorted(seen)}, attacker refused {counters.get('bypass_refused', 0)}, not refused {[k for k in counters if k.startswith('bypass_NOT')]}")
        check((counters.get("rate_429", 0) > 0 or pids_override) and counters.get("header_flood_431", 0) + counters.get("header_flood_refused", 0) > 0,
              f"{label}: the attack was effective (429s {counters.get('rate_429', 0)}, 431s {counters.get('header_flood_431', 0)})")
        return {"label": label, "peak_mem_mib": round(peak / 2**20, 1), "baseline_rss_mib": round(base["rss_kib"] / 1024, 1),
                "peak_threads": peak_threads, "peak_connections": peak_conn, "legit_ok": f"{ok}/{len(legit.q)}",
                "legit_p50_ms": round(p50, 1), "legit_p95_ms": round(p95, 1), "after": after, "attacker": counters}
    finally:
        if os.environ.get("YGW_KEEP_RIG") != "1":
            rig.down()


def build_image(d, base):
    """A local image = `base` + the gateway scripts and the test helpers (no network)."""
    ctx = os.path.join(d, "ctx")
    os.makedirs(os.path.join(ctx, "gateway"))
    os.makedirs(os.path.join(ctx, "ops"))
    for f in ("yapgw.py", "yappub.py"):
        shutil.copy(os.path.join(ROOT, "scripts/gateway", f), os.path.join(ctx, "gateway", f))
    for f in ("rpc_fault_stub.py", "gw_attack.py"):
        shutil.copy(os.path.join(HERE, f), os.path.join(ctx, "ops", f))
    open(os.path.join(ctx, "Dockerfile"), "w").write(f"FROM {base}\nCOPY gateway/ /opt/yapchain/gateway/\nCOPY ops/ /opt/ops/\n")
    tag = "yap-pubgw-test:" + os.path.basename(d)[-8:].lower()
    r = sh("docker", "build", "-q", "-t", tag, ctx)
    return tag if r.returncode == 0 else None


def main():
    secs = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    if shutil.which("docker") is None or sh("docker", "image", "inspect", BASE).returncode:
        print(f"skip: no docker or image {BASE}")
        return 77
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        tag = build_image(d, BASE)
        if tag is None:
            print("image build failed")
            return 1
        results = []
        try:
            results.append(round_(d, tag, "compose limits (pids 320)", secs))
            results.append(round_(d, tag, "thread creation failure (pids 48)", secs, pids_override=48))
        finally:
            sh("docker", "rmi", "-f", tag)
        print(json.dumps(results, indent=1))
    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("public gateway compose adversarial: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
