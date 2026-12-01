# SPDX-License-Identifier: Apache-2.0
"""Shared tooling of the M2.8.4e integration acceptance (protocol v2, measurement and verification only).

Networks are the live-test networks of tests/integration/livenet.py (real yapd + CometBFT v0.40.0 processes on
loopback, localnet layout) at the production cadence: heartbeat 5 min, settlement period 1 h (the testnet genesis
defaults), commit timeout 1 s. Verification never trusts a node's application state: livenet.Model replays the
blocks of node 0 through the independent reference (tools/refgen) and every node is compared with it, by height.

Profiles (all on ONE host; logical redundancy only, never independent-host validation):
  p1   one validator
  p1f  one validator + one non-validator full node
  p4   four validators
  p4f  four validators + one non-validator full node
"""
import base64
import hashlib
import json
import os
import platform
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "integration"))
sys.path.insert(0, os.path.join(ROOT, "bench", "lib"))
import livenet  # noqa: E402
from livenet import ln, check, Fail, Net, Model, wait_until, COMMIT  # noqa: E402,F401
import reference_chain  # noqa: E402
import tx_ref  # noqa: E402
import ed25519_ref  # noqa: E402
import bech32m_ref  # noqa: E402
import measure  # noqa: E402

PROFILES = {"p1": (1, 0), "p1f": (1, 1), "p4": (4, 0), "p4f": (4, 1)}
HEARTBEAT = "5m"
HEARTBEAT_S = 300
PERIOD_MS = 3_600_000
FEE = livenet.FEE
CREATION_FEE = livenet.CREATION_FEE
TTL_MS = 1_800_000


def binaries():
    b = {"yap": os.environ.get("YAP_ACC_YAP", os.path.join(ROOT, "build", "release", "src", "cli", "yap")),
         "yapd": os.environ.get("YAP_ACC_YAPD", os.path.join(ROOT, "build", "release", "src", "node", "yapd")),
         "cometbft": os.environ.get("YAP_ACC_COMETBFT", os.path.join(ROOT, "build", "cometbft", "cometbft"))}
    for k, p in b.items():
        if not os.access(p, os.X_OK):
            raise SystemExit(f"acceptance: {k} not executable: {p}")
    return b


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def provenance(b):
    git = lambda *a: subprocess.run(["git", "-C", ROOT, *a], capture_output=True, text=True).stdout.strip()
    return {"git_commit": git("rev-parse", "HEAD"),
            "git_dirty_files": len([x for x in git("status", "--porcelain").splitlines() if x.strip()]),
            "binaries": {k: {"path": os.path.relpath(p, ROOT), "sha256": sha256_file(p)} for k, p in b.items()},
            "host": {"machine": platform.machine(), "kernel": platform.release(), "cpus": os.cpu_count()}}


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def prepare_dir(d):
    """A fresh experiment directory; btrfs compression off so `allocated` approximates an ext4 VPS."""
    os.makedirs(d, exist_ok=False)
    subprocess.run(["chattr", "+m", d], capture_output=True)


class Key:
    """Seed-derived test key (never written to disk)."""

    def __init__(self, tag, k):
        self.seed = hashlib.sha256(f"yapchain-m284e/{tag}/{k}".encode()).digest()
        self.pub = ed25519_ref.public_key(self.seed)
        self.id = tx_ref.account_id(self.pub)
        self.addr = bech32m_ref.encode_address("tyap", self.id)
        self.next = 0


def new_account(tag, k):
    aid = hashlib.sha256(f"yapchain-m284e-new/{tag}/{k}".encode()).digest()
    return aid, bech32m_ref.encode_address("tyap", aid)


def chain_time_ms(node):
    return reference_chain.time_ms(node.rpc("status")["sync_info"]["latest_block_time"])


def build(net, model, s, kind, amount, *, to_id=None, to_addr=None, nonce=None, expires=None, fee=None,
          creates=False, register=True):
    """A v2 transaction signed by the independent reference; registered with the model unless told otherwise."""
    fee = fee if fee is not None else FEE + (CREATION_FEE if creates else 0)
    body = {"version": 2, "chain_id": net.info["chain_id"], "sender_pubkey": s.pub,
            "nonce": s.next if nonce is None else nonce, "fee": fee, "expires_at_ms": expires, "memo": b"",
            "payload": {"type": "transfer", "to": to_id, "amount": amount} if kind == "transfer"
            else {"type": "burn", "amount": amount}}
    raw = tx_ref.sign_tx(body, s.seed)
    tx_hex = raw.hex()
    if register:
        model.register_raw(tx_hex, kind, s.addr, amount, fee, to_addr if kind == "transfer" else None)
    return tx_hex, hashlib.sha256(raw).hexdigest().upper()


# ------------------------------------------------------------------ block scan

class Scanner:
    """Every block of one node: header facts, ABCI events, observation time (for the consensus-time lag)."""

    def __init__(self, node):
        self.node, self.blocks, self.top = node, {}, 0

    def scan(self):
        h = self.node.height()
        for k in range(self.top + 1, h + 1):
            b = self.node.block(k)["block"]
            for attempt in range(50):
                try:
                    res = self.node.rpc("block_results", height=k)
                    break
                except ln.LocalnetError as e:
                    if "could not find results" not in str(e) or attempt == 49:
                        raise
                    time.sleep(0.1)
            ev = {e["type"]: {a["key"]: a["value"] for a in e.get("attributes", [])}
                  for e in res.get("finalize_block_events") or []}
            txs = [hashlib.sha256(base64.b64decode(t)).hexdigest().upper() for t in b["data"].get("txs") or []]
            self.blocks[k] = {"time": b["header"]["time"], "app_hash": b["header"]["app_hash"],
                              "num_txs": len(txs), "txs": txs, "settlement": ev.get("settlement"),
                              "evidence": len(b["evidence"]["evidence"] or []), "observed_at": time.time()}
            self.top = k
        return h

    def classify(self, interval_s=HEARTBEAT_S):
        """user / proof / heartbeat / empty per measure.classify; plus the settlement flag."""
        c = measure.classify({h: {**b, "reward": None} for h, b in self.blocks.items()}, interval_s)
        for h, b in self.blocks.items():
            c[h]["settlement"] = b["settlement"] is not None
        return c


def block_stats(scanner, lo, hi, interval_s=HEARTBEAT_S):
    cls = scanner.classify(interval_s)
    win = [h for h in range(lo, hi + 1) if h in cls]
    counts = {}
    for h in win:
        counts[cls[h]["class"]] = counts.get(cls[h]["class"], 0) + 1
    hb = [cls[h]["interval_s"] for h in win if cls[h]["class"] == "heartbeat" and cls[h]["interval_s"]]
    lags = [cls[h]["header_lag_s"] for h in win if cls[h]["header_lag_s"] is not None]
    return {"blocks": len(win), "classes": counts, "settlement_blocks": sum(1 for h in win if cls[h]["settlement"]),
            "heartbeat_interval_s": summary(hb), "header_lag_s": summary(lags)}


def summary(xs):
    if not xs:
        return None
    s = sorted(xs)
    pick = lambda q: s[min(len(s) - 1, int(q * len(s)))]
    return {"n": len(s), "min": round(s[0], 3), "p50": round(pick(0.5), 3), "p95": round(pick(0.95), 3),
            "max": round(s[-1], 3), "mean": round(sum(s) / len(s), 3)}


# ------------------------------------------------------------------ resource samples

def node_sample(n, lmdb=False):
    s = {"usage": measure.node_usage(n.meta),
         "proc": {k: measure.proc_stats(p.pid) if p.poll() is None else None for k, p in n.procs.items()}}
    for k, p in n.procs.items():
        if p.poll() is None:
            s["proc"][k] = {**(s["proc"][k] or {}), **mem_detail(p.pid)}
    if lmdb:
        s["lmdb"] = measure.mdb_stat(n.meta["yapd_home"])
    return s


def mem_detail(pid):
    """VSZ, RSS split into anonymous / file-backed / shmem (kB in /proc → bytes)."""
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("VmSize", "RssAnon", "RssFile", "RssShmem", "VmSwap"):
                    out[k] = int(v.split()[0]) * 1024
    except FileNotFoundError:
        pass
    return out


# ------------------------------------------------------------------ final verification

def settle_heights(net, quiet_s=3.0, timeout=600):
    """Waits until every running node is at the same height and stays there for quiet_s; returns that height."""
    def stable():
        hs = {n.height() for n in net.up()}
        if len(hs) != 1:
            return None
        h = hs.pop()
        time.sleep(quiet_s)
        return h if {n.height() for n in net.up()} == {h} else None
    return wait_until(stable, timeout, "all nodes at one quiet height")


def final_verify(net, model, extra_names=(), d16=True):
    """Every node: same chain 1..top, state against the model; graceful stop; verify-state at the durable tip, the
    durable root at the tip equal to the independent reference root, and (d16) verify-history of the application
    history against the node's own block store."""
    import test_live_recovery as tlr  # noqa: E402 — D16 / signing helpers
    import test_live_storage as tls  # noqa: E402
    out = {}
    wait_until(net.mempools_empty, 300, "empty mempools")
    top = settle_heights(net)
    model.extend(top, net.nodes[0])
    tlr.no_evidence(net.nodes[0], top)
    livenet.check_same_chain(net, net.nodes, top)
    names = list(extra_names) + [livenet.POOL, livenet.TREASURY]
    for n in net.nodes:
        livenet.check_node_state(net, model, n, names)
    out["common_height"] = top
    out["model"] = {"included": len(model.included), "settlements": len(model.settlements)}
    codes = net.stop_all()
    check(all(c.get("cometbft", 0) == 0 and c.get("yapd", 0) == 0 for c in codes.values()), f"exit codes {codes}")
    out["nodes"] = {}
    for n in net.nodes:
        vs = tls.verify_state(net, n.meta["yapd_home"])
        tip_h, tip_root = n.durable().tip
        check(int(vs["height"]) == tip_h and vs["state_root"] == tip_root, f"{n}: verify-state {vs} vs tip {tip_h}")
        check(tip_h in model.ref.roots, f"{n}: durable tip {tip_h} beyond the modelled height {top}")
        check(model.ref.roots[tip_h] == tip_root.lower(),
              f"{n}: durable root at {tip_h} {tip_root} != reference root {model.ref.roots[tip_h]}")
        rec = {"verify_state": vs, "durable_tip": tip_h, "reference_root_at_tip": "equal"}
        if d16:
            rec["verify_history"] = tlr.verify_history_offline(net, n)
        out["nodes"][str(n)] = rec
    livenet.check_no_secrets(net)
    return out
