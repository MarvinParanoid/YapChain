#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.4e E2 — mixed workload at the production cadence (heartbeat 5 min, settlement period 1 h), protocol v2.

    e2_mixed.py --profile p1f|p4f|... --base DIR [--duration 11700] [--seed 1]

A fixed-seed schedule repeats a 15-minute cycle across several settlement boundaries:
  idle 5 min → isolated transactions (one every 30 s, 3 min) → a burst (--burst transactions over every node at
  once) → a mixed stream (≈ 2 tx/s, 4 min) → idle 2 min.
Transaction kinds: transfers to existing accounts, transfers creating accounts (with the creation fee), burns.
Probes in every stream minute, each with its own expected fate:
  conflict   two different transactions with one sender and nonce sent to two nodes: exactly one executes;
  resend     an executed transaction broadcast again to another node: never executes twice;
  expired    expires before the last block time: refused by CheckTx, never executes;
  window     expires exactly at the last block time: accepted by CheckTx, expired at any next block's consensus
             time: never executes and leaves every mempool (ADR-0033 progress property);
and a burst around every settlement boundary.
Every block is executed by the independent model (livenet.Model: tools/refgen reference, roots, issuance, nonces,
fees); every transaction's fate is checked against its expectation; final verification as in E1 (acc.final_verify).

The achieved rate is limited by this single-threaded generator and by the schedule; it is NOT a throughput
maximum of the node.
"""
import argparse
import json
import os
import random
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import acc  # noqa: E402
from acc import livenet, ln, check, Fail, Net, Model, wait_until, measure  # noqa: E402

SENDERS = 48          # ordinary senders
PROBES = 400          # single-use senders of conflict / expiry probes
BALANCE = 10_000 * livenet.YIP


class Workload:
    def __init__(self, net, model, scanner, rng, out):
        self.net, self.model, self.scanner, self.rng = net, model, scanner, rng
        self.senders = [acc.Key("e2", k) for k in range(SENDERS)]
        self.probes = [acc.Key("e2-probe", k) for k in range(PROBES)]
        self.created = []                     # (id, addr) of accounts created so far (or pending)
        self.recs = {}                        # hash -> record
        self.groups = []                      # conflict groups: [hash, hash]
        self.counter = 0
        self.busy = {}                        # sender addr -> hash of its in-flight tx (one at a time per sender)
        self.out = out
        self.log = open(os.path.join(out, "txs.jsonl"), "a")

    def nodes_up(self):
        return [n for n in self.net.nodes if n.alive("yapd") and n.alive("cometbft")]

    def expires(self, node):
        return acc.chain_time_ms(node) + acc.TTL_MS

    def record(self, th, tx_hex, kind, expect, node, code, phase, **kw):
        r = {"hash": th, "kind": kind, "expect": expect, "node": node.i, "code": code, "sent": time.time(),
             "phase": phase, **kw}
        self.log.write(json.dumps(r) + "\n")
        r["hex"] = tx_hex                      # kept in memory for resends, not logged
        self.recs[th] = r
        return r

    def free_sender(self):
        """A sender with no transaction in flight (its last one already in a block)."""
        inc = self.model_included()
        for th in [h for h in self.busy.values() if h in inc]:
            del self.busy[self.recs[th]["sender"]]
        free = [s for s in self.senders if s.addr not in self.busy]
        return self.rng.choice(free) if free else None

    def model_included(self):
        return {h for b in self.scanner.blocks.values() for h in b["txs"]}

    def send(self, phase, node=None, kind=None, sender=None, allow_queue=False):
        """One ordinary transaction (expected to execute). With allow_queue the sender may have earlier
        transactions in flight (consecutive nonces, as in a burst)."""
        s = sender or (self.rng.choice(self.senders) if allow_queue else self.free_sender())
        if s is None:
            return None
        up = self.nodes_up()
        # Queued transactions of one sender (consecutive nonces) go to one node, so its CheckTx sees them in order.
        node = node or (up[self.senders.index(s) % len(up)] if allow_queue else self.rng.choice(up))
        kind = kind or self.rng.choices(["existing", "new", "burn"], [70, 15, 15])[0]
        exp = self.expires(node)
        if kind == "burn":
            tx_hex, th = acc.build(self.net, self.model, s, "burn", self.rng.randint(1, 1000), expires=exp)
            extra = {}
        elif kind == "new":
            self.counter += 1
            to_id, to_addr = acc.new_account("e2", self.counter)
            tx_hex, th = acc.build(self.net, self.model, s, "transfer", self.rng.randint(1, 10_000), to_id=to_id,
                                   to_addr=to_addr, expires=exp, creates=True)
            self.created.append((to_id, to_addr))
            extra = {"to": to_addr}
        else:
            r = self.rng.choice([x for x in self.senders if x is not s])
            tx_hex, th = acc.build(self.net, self.model, s, "transfer", self.rng.randint(1, 10_000), to_id=r.id,
                                   to_addr=r.addr, expires=exp)
            extra = {"to": r.addr}
        code = livenet.broadcast_result(node, tx_hex)
        check(code == 0, f"{node}: ordinary {kind} transaction refused by CheckTx: {code}")
        s.next += 1
        self.busy[s.addr] = th
        return self.record(th, tx_hex, kind, "exec", node, code, phase, sender=s.addr, nonce=s.next - 1, **extra)

    # ---- probes
    def probe_conflict(self, phase):
        s = self.probes.pop()
        up = self.nodes_up()
        a, b = self.rng.sample(up, 2) if len(up) > 1 else (up[0], up[0])
        exp = self.expires(a)
        r = self.senders[0]
        ha = acc.build(self.net, self.model, s, "transfer", 1, to_id=r.id, to_addr=r.addr, nonce=0, expires=exp)
        hb = acc.build(self.net, self.model, s, "transfer", 2, to_id=r.id, to_addr=r.addr, nonce=0, expires=exp)
        ca, cb = livenet.broadcast_result(a, ha[0]), livenet.broadcast_result(b, hb[0])
        check(ca == 0, f"conflict probe: first transaction refused {ca}")
        self.record(ha[1], ha[0], "conflict", "one-of", a, ca, phase, sender=s.addr, group=len(self.groups))
        self.record(hb[1], hb[0], "conflict", "one-of", b, cb, phase, sender=s.addr, group=len(self.groups))
        self.groups.append([ha[1], hb[1]])

    def probe_resend(self, phase):
        inc = self.model_included()
        done = [r for r in self.recs.values() if r["expect"] == "exec" and r["hash"] in inc and not r.get("resent")]
        if not done:
            return
        r = self.rng.choice(done)
        node = self.rng.choice(self.nodes_up())
        code = livenet.broadcast_result(node, self.recs_hex(r))
        r["resent"] = {"node": node.i, "code": code, "t": time.time()}
        self.log.write(json.dumps({"resend": r["hash"], "node": node.i, "code": code}) + "\n")

    def recs_hex(self, r):
        return r["hex"]

    def probe_expired(self, phase):
        s = self.probes.pop()
        node = self.rng.choice(self.nodes_up())
        r = self.senders[1]
        tx_hex, th = acc.build(self.net, self.model, s, "transfer", 1, to_id=r.id, to_addr=r.addr, nonce=0,
                               expires=acc.chain_time_ms(node) - 1)
        code = livenet.broadcast_result(node, tx_hex)
        check(code != 0, f"an already expired transaction accepted by CheckTx on {node}")
        self.record(th, tx_hex, "expired", "never", node, code, phase, sender=s.addr)

    def probe_window(self, phase):
        """expires_at_ms = the node's last block time: valid for CheckTx (T1 at the last block time), expired in any
        next block (consensus time is strictly increasing). Note: the first block after an idle period carries
        the previous commit's time (BFT time), not the wall-clock time, so a window of a few seconds past the last
        block time would still execute there."""
        s = self.probes.pop()
        node = self.rng.choice(self.nodes_up())
        t_last = acc.chain_time_ms(node)
        age = time.time() * 1000 - t_last
        r = self.senders[2]
        tx_hex, th = acc.build(self.net, self.model, s, "transfer", 1, to_id=r.id, to_addr=r.addr, nonce=0,
                               expires=t_last)
        code = livenet.broadcast_result(node, tx_hex)
        check(code == 0, f"window probe refused by CheckTx at the last block time on {node}: {code}")
        self.record(th, tx_hex, "window", "never", node, code, phase, sender=s.addr, last_block_age_ms=round(age))
        return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True, choices=sorted(acc.PROFILES))
    ap.add_argument("--base", required=True)
    ap.add_argument("--duration", type=int, default=11_700)
    ap.add_argument("--burst", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    b = acc.binaries()
    validators, full = acc.PROFILES[a.profile]
    out = os.path.join(os.path.abspath(a.base), a.profile)
    acc.prepare_dir(out)
    d = os.path.join(out, "net")
    samples = os.path.join(out, "samples.jsonl")
    result = {"experiment": "E2", "profile": a.profile, "validators": validators, "full_nodes": full,
              "heartbeat": acc.HEARTBEAT, "settlement_period_ms": acc.PERIOD_MS, "duration_s": a.duration,
              "burst": a.burst, "seed": a.seed, "provenance": acc.provenance(b), "started": time.time(),
              "status": "running", "note": "rates are generator- and schedule-limited, not node maxima"}
    acc.write_json(os.path.join(out, "result.json"), result)
    livenet.N = validators
    net = None
    guard = measure.SuspendGuard()
    rng = random.Random(a.seed)
    try:
        keys = [acc.Key("e2", k) for k in range(SENDERS)] + [acc.Key("e2-probe", k) for k in range(PROBES)]
        net = Net(d, b["yap"], b["yapd"], b["cometbft"], timeout_commit="1s", heartbeat=acc.HEARTBEAT,
                  extra_accounts={k.addr: BALANCE for k in keys})
        for _ in range(full):
            net.add_full_node()
        for n in net.nodes:
            n.start()
        net.wait_height(1, timeout=120)
        model = Model(net)
        scanner = acc.Scanner(net.nodes[0])
        w = Workload(net, model, scanner, rng, out)
        g0 = int(net.yap_genesis()["genesis_time_ms"])

        def snap(phase, lmdb=False):
            scanner.scan()
            s = {"t": time.time(), "phase": phase, "height": scanner.top, "suspended_s": guard.suspended(),
                 "nodes": {str(n): acc.node_sample(n, lmdb) for n in net.nodes}, "txs_sent": len(w.recs)}
            with open(samples, "a") as f:
                f.write(json.dumps(s) + "\n")
            return s

        first = snap("start", True)
        t0 = time.time()
        boundaries_done = set()
        next_snap = t0 + 300
        phase_counts = {}

        def tick(phase):
            nonlocal next_snap
            scanner.scan()
            now = time.time()
            k = int((now * 1000 - g0) // acc.PERIOD_MS)
            near = (now * 1000 - g0) % acc.PERIOD_MS
            # a burst straddling every settlement boundary: from 3 s before to 3 s after
            if (near > acc.PERIOD_MS - 3000 or near < 3000) and (k if near < 3000 else k + 1) not in boundaries_done:
                bnd = k if near < 3000 else k + 1
                boundaries_done.add(bnd)
                for _ in range(40):
                    w.send("boundary", allow_queue=True)
            if now >= next_snap:
                snap(phase)
                next_snap = now + 300
            phase_counts[phase] = phase_counts.get(phase, 0) + 1

        def run_phase(phase, seconds, action=None, every=None):
            end = time.time() + seconds
            nxt = time.time()
            while time.time() < end:
                if action and time.time() >= nxt:
                    action()
                    nxt = time.time() + every
                tick(phase)
                time.sleep(0.2)

        cycle = 0
        while time.time() - t0 < a.duration:
            cycle += 1
            run_phase("idle", 300)
            if w.probe_window("after-idle"):
                run_phase("window", 15)
            run_phase("isolated", 180, lambda: w.send("isolated"), 30)
            for _ in range(a.burst):
                w.send("burst", allow_queue=True)
            run_phase("burst-drain", 20)

            def stream_step():
                w.send("stream", allow_queue=False)
                if rng.random() < 0.02:
                    w.probe_conflict("stream")
                if rng.random() < 0.02:
                    w.probe_expired("stream")
                if rng.random() < 0.02:
                    w.probe_resend("stream")
                if rng.random() < 0.01:
                    w.probe_window("stream")
            run_phase("stream", 240, stream_step, 0.5)
            run_phase("idle", 120)
        last = snap("end", True)
        check(guard.ok(), f"host suspended {guard.suspended()} s: INVALID")
        wait_until(net.mempools_empty, 300, "empty mempools")
        top = acc.settle_heights(net)
        scanner.scan()
        model.extend(top, net.nodes[0])

        # Fates.
        inc = {}
        for h, blk in scanner.blocks.items():
            for th in blk["txs"]:
                check(th not in inc, f"transaction {th} included twice")
                inc[th] = h
        bad = []
        for th, r in w.recs.items():
            if r["expect"] == "exec" and th not in inc:
                bad.append(("not executed", r))
            if r["expect"] == "never" and th in inc:
                bad.append(("executed", r))
        for grp in w.groups:
            n_inc = sum(1 for th in grp if th in inc)
            if n_inc != 1:
                bad.append((f"conflict group executed {n_inc}x", grp))
        check(not bad, f"{len(bad)} transactions with the wrong fate, e.g. {bad[:3]}")

        # Latency (broadcast → block observed on node 0) and block classes.
        lat = {}
        for th, r in w.recs.items():
            if th in inc:
                lat.setdefault(r["phase"], []).append(scanner.blocks[inc[th]]["observed_at"] - r["sent"])
        result["latency_s"] = {p: acc.summary(v) for p, v in lat.items()}
        result["blocks"] = acc.block_stats(scanner, 1, scanner.top)
        result["settlements"] = {"heights": [h for h, x in scanner.blocks.items() if x["settlement"]]}
        result["settlement_blocks_with_txs"] = sum(1 for h in result["settlements"]["heights"]
                                                   if scanner.blocks[h]["num_txs"])
        kinds = {}
        for r in w.recs.values():
            kinds.setdefault(r["kind"], {"sent": 0, "executed": 0})
            kinds[r["kind"]]["sent"] += 1
            kinds[r["kind"]]["executed"] += 1 if r["hash"] in inc else 0
        resends = [r["resent"] for r in w.recs.values() if r.get("resent")]
        result["transactions"] = {"by_kind": kinds, "executed": len(inc), "conflict_groups": len(w.groups),
                                  "resends": len(resends),
                                  "resend_codes": sorted({str(x["code"]) for x in resends}),
                                  "expired_codes": sorted({str(r["code"]) for r in w.recs.values()
                                                           if r["kind"] == "expired"}),
                                  "window_probes": sum(1 for r in w.recs.values() if r["kind"] == "window"),
                                  "accounts_created": sum(1 for r in w.recs.values()
                                                          if r["kind"] == "new" and r["hash"] in inc)}
        dur = last["t"] - first["t"]
        result["achieved_rate_tx_per_s_generator_limited"] = round(len(inc) / dur, 3)
        grow = {}
        for n in first["nodes"]:
            grow[n] = {c: last["nodes"][n]["usage"][c]["allocated"] - first["nodes"][n]["usage"][c]["allocated"]
                       for c in first["nodes"][n]["usage"] if isinstance(first["nodes"][n]["usage"][c], dict)}
        result["growth"] = grow
        result["growth_per_executed_tx_bytes_node0"] = {c: round(v / max(1, len(inc)))
                                                        for c, v in grow[str(net.nodes[0])].items()}
        result["proc_end"] = {n: last["nodes"][n]["proc"] for n in last["nodes"]}
        result["model_check"] = {"heights": top, "included": len(model.included),
                                 "settlements": len(model.settlements)}
        some = [r.addr for r in w.senders[:8]] + [a_ for _, a_ in w.created[:8]]
        result["verification"] = acc.final_verify(net, model, some)
        result["status"] = "PASS"
        print(f"E2 {a.profile}: PASS", flush=True)
        return 0
    except Exception as e:  # noqa: BLE001 — every failure is recorded in result.json
        result["status"] = "FAIL"
        result["error"] = f"{type(e).__name__}: {e}"[:3000]
        print(f"E2 {a.profile}: FAIL {e}", file=sys.stderr, flush=True)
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
