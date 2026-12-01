#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.2 E2 — storage cost per event, per component (accelerated, cadence-independent).

    e2_events.py [--base build/m282/e2] [--only ...] [--blocks 2000] [--per-block 10] [--parallel]

Every run is a fresh single-validator network (release build, production economics, timeout_commit 300 ms to
accelerate; bytes per block and per transaction do not depend on wall time). Setup: alice (CLI wallet) funds
S senders, the senders create R recipient accounts. Measurement window: `--blocks` blocks with `--per-block`
transactions of one kind per block. Snapshots every `--snap` blocks: per-component disk usage (logical,
allocated), LMDB page accounting (live/free pages per table) and, at the end, an SMT census on the stopped node.

Kinds: empty, transfer_existing (random existing recipient), transfer_new (a new account per transaction),
burn, update_same (fixed sender->recipient pairs: the same keys rewritten). Variants with the CometBFT
tx indexer off (`_noindex`) and discarded ABCI responses (`_discard`).

Transactions are signed by the independent Python reference (tools/refgen/tx_ref.py) with seed-derived test
keys (never written to disk).

Protocol v2 (M2.8.4c): transactions carry expires_at_ms (30 minutes ahead, inside the 1-hour admission window);
a transaction that creates its recipient pays min_fee + account_creation_fee (rule T8). Block production is
hybrid: the heartbeat (create_empty_blocks_interval) defaults to the commit timeout so the block cadence matches
the M2.8.2 runs; `--heartbeat` overrides it.
"""
import argparse
import hashlib
import json
import os
import random
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, os.path.join(ROOT, "tools", "refgen"))
sys.path.insert(0, HERE)
import benchnet  # noqa: E402
import measure  # noqa: E402
import smt_census  # noqa: E402
from manifest import Manifest  # noqa: E402
import bech32m_ref  # noqa: E402
import ed25519_ref  # noqa: E402
import tx_ref  # noqa: E402

FEE = 1_000
CREATION_FEE = 1_000_000  # account_creation_fee of the testnet parameters (1 YAP)
TTL_MS = 30 * 60 * 1000
NOINDEX = {"tx_index.indexer": '"null"'}
DISCARD = {"storage.discard_abci_responses": "true"}
KINDS = {
    "empty": ("empty", {}),
    "transfer_existing": ("transfer_existing", {}),
    "transfer_new": ("transfer_new", {}),
    "burn": ("burn", {}),
    "update_same": ("update_same", {}),
    "empty_noindex": ("empty", NOINDEX),
    "transfer_existing_noindex": ("transfer_existing", NOINDEX),
    "empty_discard": ("empty", DISCARD),
    "transfer_existing_discard": ("transfer_existing", DISCARD),
}


class Key:
    def __init__(self, tag, k):
        self.seed = hashlib.sha256(f"yapchain-m282-e2/{tag}/{k}".encode()).digest()
        self.pub = ed25519_ref.public_key(self.seed)
        self.id = tx_ref.account_id(self.pub)
        self.addr = bech32m_ref.encode_address("tyap", self.id)
        self.nonce = 0


class Run:
    def __init__(self, rid, base, a):
        self.rid, self.a = rid, a
        self.kind, self.config = KINDS[rid]
        self.dir = os.path.join(base, rid)
        self.rng = random.Random(f"e2/{rid}")
        self.snaps = []
        self.sent = self.rejected = 0
        self.new_counter = 0

    def log(self, msg):
        print(f"[{self.rid}] {time.strftime('%H:%M:%S')} {msg}", flush=True)

    def tx(self, s, payload, h, creates=False):
        body = {"version": 2, "chain_id": self.net.spec["chain_id"], "sender_pubkey": s.pub, "nonce": s.nonce,
                "fee": FEE + (CREATION_FEE if creates else 0), "expires_at_ms": int(time.time() * 1000) + TTL_MS,
                "memo": b"", "payload": payload}
        raw = tx_ref.sign_tx(body, s.seed)
        r = self.net.broadcast(raw.hex())
        if int(r.get("code", 0)) == 0:
            s.nonce += 1
            self.sent += 1
            return True
        self.rejected += 1
        return False

    def wait_nonce(self, keys, timeout=120):
        import base64
        deadline = time.time() + timeout
        while time.time() < deadline:
            ok = True
            for s in keys:
                r = self.net.rpc("abci_query", 0, path=f'"/account/{s.addr}"')["response"]
                if int(json.loads(base64.b64decode(r["value"]))["nonce"]) < s.nonce:
                    ok = False
                    break
            if ok:
                return
            time.sleep(0.3)
        raise RuntimeError("transactions not executed in time")

    def snapshot(self, label):
        m = self.net.meta(0)
        h = self.net.height()
        s = {"label": label, "t": time.time(), "height": h, "usage": measure.node_usage(m),
             "lmdb": measure.mdb_stat(m["yapd_home"]), "sent": self.sent,
             "proc": {k: measure.proc_stats(p) for k, p in self.net.pids(0).items()}}
        self.snaps.append(s)
        with open(os.path.join(self.dir, "snapshots.jsonl"), "a") as f:
            f.write(json.dumps(s) + "\n")
        return s

    def run(self):
        os.makedirs(self.dir, exist_ok=True)
        self.guard = measure.SuspendGuard()
        a = self.a
        self.net = benchnet.BenchNet.create(os.path.join(self.dir, "net"), validators=1, timeout_commit=a.timeout_commit,
                                            heartbeat=a.heartbeat or a.timeout_commit, chain_id=f"yapbench-e2-{self.rid.replace('_', '-')[:20]}", config=self.config)
        self.net.start()
        try:
            while (self.net.height() or 0) < 2:
                time.sleep(0.3)
            senders = [Key(self.rid, f"s{k}") for k in range(a.senders)]
            recips = [Key(self.rid, f"r{k}") for k in range(a.recipients)]
            # Setup: alice funds the senders through the CLI wallet, the senders create the recipients.
            import base64
            r = self.net.rpc("abci_query", 0, path=f'"/account/{self.net.meta(0)["addresses"]["alice"]}"')["response"]
            alice_nonce = int(json.loads(base64.b64decode(r["value"]))["nonce"])
            for k, s in enumerate(senders):
                h = self.net.height()
                tx_hex, _ = self.net_cli_transfer(s.addr, 10_000 * 1_000_000, alice_nonce + k)
                self.net.broadcast(tx_hex)
            self._wait_balance(senders)
            for k, rcp in enumerate(recips):
                s = senders[k % len(senders)]
                self.tx(s, {"type": "transfer", "to": rcp.id, "amount": 1_000_000}, self.net.height(), creates=True)
            self.wait_nonce(senders)
            # Let the network settle, then the measurement window starts at a block boundary.
            h0 = self.net.height()
            while self.net.height() < h0 + 3:
                time.sleep(0.1)
            start = self.snapshot("start")
            target = start["height"] + a.blocks
            last_h = start["height"]
            next_snap = start["height"] + a.snap
            self.log(f"window: {a.blocks} blocks from {start['height']}, kind {self.kind}, config {self.config}")
            while True:
                h = self.net.height()
                if h is None:
                    time.sleep(0.1)
                    continue
                if h >= target:
                    break
                if h > last_h:
                    last_h = h
                    if self.kind != "empty":
                        for k in range(a.per_block):
                            s = senders[k % len(senders)]
                            self.tx(s, self.payload(k, senders, recips), h, creates=self.kind == "transfer_new")
                    if h >= next_snap:
                        self.snapshot(f"h{h}")
                        next_snap += a.snap
                time.sleep(0.05)
            end = self.snapshot("end")
        finally:
            self.net.stop()
        census = smt_census.census(os.path.join(self.net.meta(0)["yapd_home"], "data"))
        stopped = self.snapshot_offline()
        res = self.summarize(start, end, census, stopped)
        benchnet.write_json_atomic(os.path.join(self.dir, "result.json"), res)
        return res

    def net_cli_transfer(self, to_addr, amount, nonce):
        """alice -> a new account through the real CLI (no local chain: fee, nonce and expiry explicit)."""
        m = self.net.meta(0)
        out = os.path.join(self.dir, f"fund-{nonce}.hex")
        import subprocess
        args = [self.net.bin["yap"], "--home", m["wallet_home"], "--password-file", m["password_file"], "tx",
                "transfer", "--from", "alice", "--to", to_addr, "--amount", str(amount),
                "--fee", str(FEE + CREATION_FEE), "--nonce", str(nonce),
                "--expires", str(int(time.time() * 1000) + TTL_MS), "--chain-id", self.net.spec["chain_id"],
                "--out", out, "--yes"]
        r = subprocess.run(args, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"funding transfer failed: {r.stdout}{r.stderr}")
        return open(out).read().strip(), None

    def _wait_balance(self, keys, timeout=120):
        import base64
        deadline = time.time() + timeout
        while time.time() < deadline:
            if all(int(json.loads(base64.b64decode(self.net.rpc("abci_query", 0, path=f'"/account/{s.addr}"')
                                                     ["response"]["value"]))["balance"]) > 0 for s in keys):
                return
            time.sleep(0.3)
        raise RuntimeError("senders not funded in time")

    def payload(self, k, senders, recips):
        if self.kind == "transfer_existing":
            return {"type": "transfer", "to": self.rng.choice(recips).id, "amount": 1}
        if self.kind == "transfer_new":
            self.new_counter += 1
            return {"type": "transfer", "to": hashlib.sha256(f"{self.rid}/new/{self.new_counter}".encode()).digest(),
                    "amount": 1}
        if self.kind == "burn":
            return {"type": "burn", "amount": 1}
        if self.kind == "update_same":
            return {"type": "transfer", "to": recips[k % len(senders)].id, "amount": 1}
        raise ValueError(self.kind)

    def snapshot_offline(self):
        m = self.net.meta(0)
        return {"usage": measure.node_usage(m), "lmdb": measure.mdb_stat(m["yapd_home"])}

    def summarize(self, start, end, census, stopped):
        blocks = end["height"] - start["height"]
        txs = end["sent"] - start["sent"]
        grow = lambda key: end["usage"][key]["allocated"] - start["usage"][key]["allocated"]
        comps = [k for k in start["usage"] if isinstance(start["usage"][k], dict)]
        ps = start["lmdb"]["page_size"]
        tables = {}
        for t in end["lmdb"]["dbs"]:
            a = start["lmdb"]["dbs"].get(t, {}).get("pages", 0)
            b = end["lmdb"]["dbs"][t]["pages"]
            ea = start["lmdb"]["dbs"].get(t, {}).get("entries", 0)
            eb = end["lmdb"]["dbs"][t].get("entries", 0)
            tables[t] = {"pages_delta": b - a, "bytes_delta": (b - a) * ps, "entries_delta": eb - ea,
                         "entries_end": eb}
        per = lambda v, n: round(v / n, 2) if n else None
        return {
            "id": self.rid, "kind": self.kind, "config": self.config, "timeout_commit": self.a.timeout_commit,
            "heartbeat": self.a.heartbeat or self.a.timeout_commit, "protocol": 2,
            "provenance": benchnet.provenance(), "blocks": blocks, "transactions": txs, "rejected": self.rejected,
            "seconds": round(end["t"] - start["t"], 1), "host_suspended_s": self.guard.suspended(),
            "allocated_growth": {k: grow(k) for k in comps},
            "allocated_per_block": {k: per(grow(k), blocks) for k in comps},
            "allocated_per_tx": {k: per(grow(k), txs) for k in comps} if txs else None,
            "lmdb_tables": tables,
            "lmdb_live_pages": [start["lmdb"]["live_pages"], end["lmdb"]["live_pages"]],
            "lmdb_pages_used": [start["lmdb"]["pages_used"], end["lmdb"]["pages_used"]],
            "lmdb_free_pages_end": end["lmdb"]["free_pages"], "page_size": ps,
            "map_size": end["lmdb"]["map_size"], "smt_census": census, "stopped": stopped,
            "snapshots": [{"height": s["height"], "t": s["t"], "sent": s["sent"],
                           "yapd_data_allocated": s["usage"]["yapd.data.mdb"]["allocated"],
                           "lmdb_live_pages": s["lmdb"].get("live_pages"), "lmdb_pages_used": s["lmdb"].get("pages_used"),
                           "cometbft_allocated": s["usage"]["cometbft.data.total"]["allocated"],
                           "cometbft_parts": {p: s["usage"][f"cometbft.{p}"]["allocated"] for p in measure.COMETBFT_PARTS}}
                          for s in self.snaps],
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(ROOT, "build", "m284", "e2"))
    ap.add_argument("--only", default=",".join(KINDS))
    ap.add_argument("--blocks", type=int, default=2000)
    ap.add_argument("--per-block", type=int, default=10)
    ap.add_argument("--snap", type=int, default=250)
    ap.add_argument("--senders", type=int, default=10)
    ap.add_argument("--recipients", type=int, default=100)
    ap.add_argument("--timeout-commit", default="300ms")
    ap.add_argument("--heartbeat", default=None, help="create_empty_blocks_interval (default: the commit timeout)")
    ap.add_argument("--parallel", action="store_true")
    a = ap.parse_args()
    ids = [x for x in a.only.split(",") if x]
    for x in ids:
        if x not in KINDS:
            sys.exit(f"unknown run {x}")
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
    todo = [r for r in ids if man.status(r) != "done"]
    print(f"E2: to run {todo}", flush=True)

    def go(r):
        man.set(r, "running")
        try:
            Run(r, base, a).run()
            man.set(r, "done", result=os.path.join(base, r, "result.json"))
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            man.set(r, "failed", error=str(e)[:500])

    if a.parallel:
        ts = [threading.Thread(target=go, args=(r,)) for r in todo]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    else:
        for r in todo:
            go(r)
    bad = [r for r in ids if man.status(r) != "done"]
    print(f"E2 done: {len(ids) - len(bad)} of {len(ids)} complete; not complete: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
