#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.2 E5 — correctness of a transaction-triggered (idle-capable) network.

    e5_idle_correctness.py [--base build/m282/e5] [--validators 4] [--idle 1800] [--yapd PATH] [--yap PATH]

The only idle-capable variant found by E1 is the research build R-idle (branch research/m2.8.2-ridle,
never merged): empty blocks leave the state untouched, so CometBFT with create_empty_blocks = false stops
producing blocks. This script drives a real network of that build (N validators + one full node behind the
netfault proxy, chain id yapres-e5-*) through the scenarios below and records facts; a failed expectation is
recorded as a finding, not hidden. Results: <base>/result.json.

S1  prolonged inactivity, then the first transaction (to a non-proposer validator): latency, blocks produced
S2  20 simultaneous transactions from 5 senders after inactivity
S3  height-based expiry across inactivity: a transaction signed at height H with expires = H+1 is still valid
    after the pause (the height did not advance); expires = H is rejected
S4  validator restart while idle; it catches up and signs again
S5  quorum loss (2 of 4 stopped) with a pending transaction: not final, rounds advance (unavailable, not idle);
    quorum restored: final
S6  partition 2|2+full (no quorum) then heal; partition 3+full|1: majority finalizes, minority catches up
S7  mempool propagation: a transaction submitted to the full node is finalized
S8  conflicting transactions (same sender and nonce) to two validators: exactly one executes
S9  a full node started from empty storage after the run syncs the history with idle gaps
S10 shutdown: identical app hash on every node, verify-state (research `yap`) on every database, every
    transaction executed at most once
Idle vs unavailable signals (/status, /consensus_state, /health, /net_info) are sampled in S1 and S5.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import benchnet  # noqa: E402
import txgen  # noqa: E402

RIDLE_BIN = os.path.join(ROOT, "build", "m282", "bin", "ridle-38078c3")

FINDINGS = []
FACTS = {}


def note(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def expect(cond, scenario, msg):
    print(("ok    " if cond else "FINDING ") + f"[{scenario}] {msg}", flush=True)
    if not cond:
        FINDINGS.append({"scenario": scenario, "msg": msg})
    return cond


class E5:
    def __init__(self, a):
        self.a = a
        self.base = os.path.abspath(a.base)
        os.makedirs(self.base, exist_ok=True)
        self.net = benchnet.BenchNet.create(
            os.path.join(self.base, "net"), validators=a.validators, full_nodes=1, timeout_commit="1s",
            chain_id=f"yapres-e5-v{a.validators}", yapd=a.yapd, fault_proxy=a.validators > 1,
            config={"consensus.create_empty_blocks": "false", "consensus.create_empty_blocks_interval": '"0s"'})
        self.V = list(range(a.validators))
        self.full = a.validators
        self.other = 1 if a.validators > 1 else 0     # a non-proposer validator where there is one
        self.included = {}       # tx hash -> list of heights where it appears

    # -------------------------------------------------------------- helpers
    def heights(self, nodes=None):
        return {i: self.net.height(i) for i in (nodes if nodes is not None else self.V + [self.full])}

    def signals(self, i):
        out = {}
        try:
            st = self.net.rpc("status", i)
            out["latest_block_height"] = int(st["sync_info"]["latest_block_height"])
            out["latest_block_time"] = st["sync_info"]["latest_block_time"]
            out["catching_up"] = st["sync_info"]["catching_up"]
        except Exception as e:  # noqa: BLE001
            out["status_error"] = str(e)[:120]
        try:
            cs = self.net.rpc("consensus_state", i)["round_state"]
            out["height_round_step"] = cs.get("height/round/step")
        except Exception as e:  # noqa: BLE001
            out["consensus_error"] = str(e)[:120]
        try:
            self.net.rpc("health", i)
            out["health"] = "ok"
        except Exception as e:  # noqa: BLE001
            out["health"] = str(e)[:120]
        try:
            out["n_peers"] = int(self.net.rpc("net_info", i)["n_peers"])
        except Exception as e:  # noqa: BLE001
            out["net_info_error"] = str(e)[:120]
        return out

    def wait_final(self, hashes, nodes, timeout):
        """Seconds until every hash is in a committed block on every node in `nodes` (None if not)."""
        t0 = time.time()
        want = set(hashes)
        while time.time() - t0 < timeout:
            ok = True
            for th in want:
                for i in nodes:
                    try:
                        r = self.net.rpc("tx", i, hash="0x" + th)
                        self.included.setdefault(th, set()).add(int(r["height"]))
                    except Exception:  # noqa: BLE001
                        ok = False
                        break
                if not ok:
                    break
            if ok:
                return round(time.time() - t0, 3)
            time.sleep(0.2)
        return None

    def stable_idle(self, seconds, nodes=None):
        """Height unchanged on all nodes for `seconds`."""
        h0 = self.heights(nodes)
        time.sleep(seconds)
        h1 = self.heights(nodes)
        return h0 == h1, h0, h1

    def settle(self, timeout=30):
        """Wait until no block was produced for 5 s (one proof block follows every state-changing block)."""
        t0 = time.time()
        while time.time() - t0 < timeout:
            ok, _, h1 = self.stable_idle(5, self.V)
            if ok:
                return h1
        return None

    def send(self, s, i, to, amount, expires=None, nonce=None):
        h = self.net.height(i)
        tx_hex, th = txgen.sign(self.net, s, txgen.transfer(to.id, amount), expires if expires is not None else h + 100,
                                nonce=nonce)
        r = self.net.broadcast(tx_hex, i)
        if nonce is None and int(r.get("code", 0)) == 0:
            s.nonce += 1
        return th, int(r.get("code", 0)), r.get("log", "")

    def blocks_between(self, a, b, i=0):
        out = []
        for h in range(a + 1, b + 1):
            blk = self.net.rpc("block", i, height=str(h))["block"]
            out.append({"height": h, "txs": len(blk["data"].get("txs") or []), "app_hash": blk["header"]["app_hash"],
                        "time": blk["header"]["time"]})
        return out

    # -------------------------------------------------------------- scenarios
    def run(self):
        a, net = self.a, self.net
        # The full node stays down until S9 (sync from empty storage at the end).
        import localnet as ln
        if len(self.V) > 1 and ln._pid(net.d, "netfault") is None:
            ln.start_fault_proxy(net.d)
        for i in self.V:
            net.start(i)
        t0 = time.time()
        while (net.height(0) or 0) < 1 and time.time() - t0 < 120:
            time.sleep(0.3)
        self.senders = [txgen.Key("e5", f"s{k}") for k in range(5)]
        self.rcpt = [txgen.Key("e5", f"r{k}") for k in range(5)]
        txgen.fund(net, self.senders, 1_000 * 1_000_000, self.base)
        for k, s in enumerate(self.senders):     # recipients exist (transfers below are to existing accounts)
            self.send(s, 0, self.rcpt[k], 1_000_000)
        h_set = self.settle(60)
        expect(h_set is not None, "S0", f"network reaches stable idle after setup (heights {h_set})")

        # S3 part 1: sign at height H (before the pause) with expires = H+1 and = H.
        H = net.height(0)
        exp_ok_hex, exp_ok = txgen.sign(net, self.senders[4], txgen.transfer(self.rcpt[4].id, 7), H + 1)
        exp_bad_hex, exp_bad = txgen.sign(net, self.senders[3], txgen.transfer(self.rcpt[3].id, 8), H,
                                          nonce=self.senders[3].nonce)

        # S1: prolonged inactivity.
        note(f"S1: idle {a.idle} s at height {H}")
        sig_idle = []
        t_end = time.time() + a.idle
        h_start = self.heights()
        while time.time() < t_end:
            sig_idle.append({"t": time.time(), **{str(i): self.signals(i) for i in self.V}})
            time.sleep(min(60, max(1, t_end - time.time())))
        h_end = self.heights(self.V)
        expect(all(h_end[i] == h_start[i] for i in self.V), "S1", f"no block during {a.idle} s of inactivity "
               f"(heights {h_start} -> {h_end})")
        FACTS["idle_signals_sample"] = sig_idle[-1]
        # S3 part 2: after the pause.
        r_ok = net.broadcast(exp_ok_hex, self.other)
        r_bad = net.broadcast(exp_bad_hex, self.other)
        lat_exp = self.wait_final([exp_ok], self.V, 60)
        if r_ok.get("code", 0) == 0:
            self.senders[4].nonce += 1
        FACTS["S3"] = {"signed_at_height": H, "pause_s": a.idle, "expires_H_plus_1": {"check_code": r_ok.get("code", 0),
                       "final_after_s": lat_exp, "heights": sorted(self.included.get(exp_ok, []))},
                       "expires_H": {"check_code": r_bad.get("code", 0), "log": r_bad.get("log", "")[:200]}}
        expect(lat_exp is not None, "S3", f"a transaction signed at height {H} with expires = {H + 1} is still accepted "
               f"and executed after {a.idle} s of inactivity (expiry measured in blocks, not time)")
        expect(r_bad.get("code", 0) != 0, "S3", f"expires = {H} is rejected at CheckTx (code {r_bad.get('code')})")
        self.settle()
        # The first transaction after inactivity (the S3 one came first; measure a fresh one after another pause).
        ok, _, _ = self.stable_idle(30, self.V)
        hb = net.height(0)
        t_sub = time.time()
        th, code, _ = self.send(self.senders[0], self.other, self.rcpt[0], 11)
        lat = self.wait_final([th], self.V, 60)
        ha = self.settle()
        blks = self.blocks_between(hb, max(ha.values()) if ha else net.height(0))
        FACTS["S1"] = {"idle_s": a.idle, "first_tx_latency_s": lat, "blocks_after": blks}
        expect(lat is not None and lat < 5, "S1", f"first transaction after inactivity final on all validators in {lat} s")
        expect(len(blks) == 2 and blks[0]["txs"] == 1 and blks[1]["txs"] == 0, "S1",
               f"exactly one transaction block and one proof block, then idle again: {[(b['height'], b['txs']) for b in blks]}")

        # S2: 20 simultaneous transactions.
        hb = net.height(0)
        hexes = []
        for s_i, s in enumerate(self.senders[:5]):
            for k in range(4):
                tx_hex, th = txgen.sign(net, s, txgen.transfer(self.rcpt[(s_i + k) % 5].id, 100 + k), hb + 100)
                s.nonce += 1
                hexes.append((tx_hex, th, s_i % len(self.V)))
        t_sub = time.time()
        codes = [int(net.broadcast(x, i).get("code", 0)) for x, _, i in hexes]
        lat2 = self.wait_final([th for _, th, _ in hexes], self.V, 120)
        ha = self.settle()
        blks = self.blocks_between(hb, max(ha.values()) if ha else net.height(0))
        FACTS["S2"] = {"submitted": len(hexes), "check_codes": codes, "all_final_s": lat2,
                       "blocks": [(b["height"], b["txs"]) for b in blks]}
        expect(lat2 is not None and all(c == 0 for c in codes), "S2", f"20 simultaneous transactions final in {lat2} s "
               f"in blocks {[(b['height'], b['txs']) for b in blks]}")

        if len(self.V) < 4:
            self.single_restart()
        else:
            self.multi_faults()
        self.conflict_and_full_node()

    def single_restart(self):
        """S4 (one validator): restart while idle; the chain is unavailable while it is down."""
        net = self.net
        h0 = net.height(0)
        net.stop(0)
        time.sleep(30)
        net.start(0)
        t0 = time.time()
        while (net.height(0) or 0) < h0 and time.time() - t0 < 60:
            time.sleep(0.3)
        th, code, _ = self.send(self.senders[1], 0, self.rcpt[1], 12)
        lat4 = self.wait_final([th], self.V, 60)
        self.settle()
        FACTS["S4"] = {"restart_to_rpc_s": round(time.time() - t0, 1), "tx_final_s": lat4, "height_before": h0}
        expect(lat4 is not None, "S4", f"single validator restarted while idle; next transaction final in {lat4} s")

    def multi_faults(self):
        net = self.net
        # S4: validator restart while idle.
        net.stop(1)
        ok, h0, h1 = self.stable_idle(30, [0, 2, 3][:len(self.V) - 1])
        net.start(1)
        t0 = time.time()
        while net.height(1) != net.height(0) and time.time() - t0 < 60:
            time.sleep(0.5)
        caught = net.height(1) == net.height(0)
        th, code, _ = self.send(self.senders[1], 0, self.rcpt[1], 12)
        lat4 = self.wait_final([th], self.V, 60)
        self.settle()
        hh = max(self.included.get(th, {0}))
        nxt = net.rpc("block", 0, height=str(hh + 1))["block"]
        signed = sum(1 for sg in nxt["last_commit"]["signatures"] if sg.get("block_id_flag") == 2)
        FACTS["S4"] = {"caught_up": caught, "catch_up_s": round(time.time() - t0, 1), "tx_final_s": lat4,
                       "signatures_on_tx_block": signed}
        expect(caught and lat4 is not None, "S4", f"restarted validator catches up while idle and the next transaction "
               f"is final in {lat4} s; {signed} of {len(self.V)} signatures")

        # S5: quorum loss with a pending transaction.
        down = [2, 3]
        for i in down:
            net.stop(i)
        hq = net.height(0)
        th, code, _ = self.send(self.senders[2], 0, self.rcpt[2], 13)
        time.sleep(20)
        sig_unavail = {str(i): self.signals(i) for i in (0, 1)}
        lat5a = self.wait_final([th], [0, 1], 40)
        FACTS["S5_unavailable_signals"] = sig_unavail
        expect(lat5a is None and net.height(0) == hq, "S5", "without quorum the pending transaction is not final and "
               f"the height stays {hq}")
        for i in down:
            net.start(i)
        lat5 = self.wait_final([th], self.V, 120)
        self.settle(60)
        FACTS["S5"] = {"pending_final_after_restore_s": lat5, "check_code": code}
        expect(lat5 is not None, "S5", f"quorum restored: the pending transaction is final ({lat5} s)")

        # S6: partitions (the full node is not running yet; its index is in no group).
        net.fault("partition", groups=[[0, 1], [2, 3]])
        th, code, _ = self.send(self.senders[3], 0, self.rcpt[3], 14)
        lat6a = self.wait_final([th], [0, 1], 30)
        net.fault("heal")
        lat6b = self.wait_final([th], self.V, 120)
        self.settle(60)
        net.fault("partition", groups=[[0, 1, 2], [3]])
        th2, code2, _ = self.send(self.senders[3], 0, self.rcpt[3], 15)
        lat6c = self.wait_final([th2], [0, 1, 2], 60)
        net.fault("heal")
        t0 = time.time()
        while net.height(3) != net.height(0) and time.time() - t0 < 120:
            time.sleep(0.5)
        self.settle(60)
        FACTS["S6"] = {"2_2_final_during": lat6a, "2_2_final_after_heal_s": lat6b, "3_1_majority_final_s": lat6c,
                       "minority_caught_up": net.height(3) == net.height(0)}
        expect(lat6a is None and lat6b is not None, "S6", f"2|2 partition: not final during, final {lat6b} s after heal")
        expect(lat6c is not None and net.height(3) == net.height(0), "S6",
               f"3|1 partition: majority final in {lat6c} s; minority caught up after heal")

    def conflict_and_full_node(self):
        net, a = self.net, self.a
        # S8: conflicting transactions (same sender, same nonce) to two validators at once.
        s = self.senders[0]
        h = net.height(0)
        a_hex, a_h = txgen.sign(net, s, txgen.transfer(self.rcpt[0].id, 21), h + 100)
        b_hex, b_h = txgen.sign(net, s, txgen.transfer(self.rcpt[1].id, 22), h + 100)
        ra = net.broadcast(a_hex, 0)
        rb = net.broadcast(b_hex, 2 if len(self.V) >= 3 else 0)
        time.sleep(5)
        self.settle(60)
        fa = self.wait_final([a_h], [0], 5)
        fb = self.wait_final([b_h], [0], 5)
        s.nonce += 1
        mp = [int(net.rpc("num_unconfirmed_txs", i)["n_txs"]) for i in self.V]
        FACTS["S8"] = {"check_codes": [ra.get("code", 0), rb.get("code", 0)], "a_final": fa is not None,
                       "b_final": fb is not None, "mempool_sizes_after": mp}
        expect((fa is not None) != (fb is not None) and not any(mp), "S8",
               f"exactly one of two conflicting transactions executed; mempools empty after recheck {mp}")

        # S9 + S7: the full node from empty storage syncs the idle-gapped history, then relays a transaction.
        if len(self.V) > 1:
            net.fault("heal")
        t0 = time.time()
        net.start(self.full)
        target = net.height(0)
        while (net.height(self.full) or 0) < target and time.time() - t0 < 300:
            time.sleep(0.5)
        sync_s = round(time.time() - t0, 1)
        FACTS["S9"] = {"history_height": target, "sync_s": sync_s, "synced": (net.height(self.full) or 0) >= target}
        expect(FACTS["S9"]["synced"], "S9", f"full node synced {target} blocks with idle gaps from empty storage in {sync_s} s")
        th, code, _ = self.send(self.senders[1], self.full, self.rcpt[1], 16)
        lat7 = self.wait_final([th], self.V + [self.full], 60)
        self.settle()
        FACTS["S7"] = {"submitted_to": "full node", "check_code": code, "final_s": lat7}
        expect(lat7 is not None, "S7", f"a transaction submitted to the full node is final on every node ({lat7} s)")

        # S10: shutdown, identical app hash, verify-state, at-most-once.
        hs = self.heights()
        top = min(hs.values())
        hashes = {i: net.rpc("block", i, height=str(top))["block"]["header"]["app_hash"] for i in self.V + [self.full]}
        net.stop()
        vs = {}
        for i in self.V + [self.full]:
            m = net.meta(i)
            r = subprocess.run([a.yap, "--home", m["yapd_home"], "verify-state"], capture_output=True, text=True)
            vs[i] = {"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-300:]}
        dup = {th: sorted(hs_) for th, hs_ in self.included.items() if len(hs_) > 1}
        FACTS["S10"] = {"heights": hs, "app_hash_at_common_height": hashes, "verify_state": vs, "duplicates": dup}
        expect(len(set(hashes.values())) == 1, "S10", f"identical app hash at height {top} on every node")
        expect(all(v["rc"] == 0 for v in vs.values()), "S10", "verify-state (research yap) passes on every database")
        expect(not dup, "S10", "no transaction appears in two blocks")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(ROOT, "build", "m282", "e5"))
    ap.add_argument("--validators", type=int, default=4)
    ap.add_argument("--idle", type=float, default=1800)
    ap.add_argument("--yapd", default=os.path.join(RIDLE_BIN, "yapd"))
    ap.add_argument("--yap", default=os.path.join(RIDLE_BIN, "yap"))
    a = ap.parse_args()
    rp = os.path.join(a.base, "result.json")
    if os.path.exists(rp) and json.load(open(rp)).get("error") is None:
        print("E5 already complete:", rp)
        return 0
    if os.path.exists(a.base):
        n = 1
        while os.path.exists(f"{a.base}.interrupted-{n}"):
            n += 1
        os.rename(a.base, f"{a.base}.interrupted-{n}")
    e = E5(a)
    t0 = time.time()
    sys.path.insert(0, os.path.join(HERE, "..", "lib"))
    import measure
    guard = measure.SuspendGuard()
    err = None
    try:
        e.run()
    except Exception as ex:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        err = str(ex)[:500]
    finally:
        try:
            e.net.stop()
        except Exception:  # noqa: BLE001
            pass
    res = {"research_build": True, "yapd": a.yapd, "yapd_sha256": benchnet.sha256_file(a.yapd),
           "provenance": benchnet.provenance(), "validators": a.validators, "idle_s": a.idle,
           "seconds": round(time.time() - t0, 1), "facts": FACTS, "findings": FINDINGS, "error": err,
           "host_suspended_s": guard.suspended()}
    if guard.suspended() >= 2 and err is None:
        res["error"] = err = f"host suspended {guard.suspended()} s during the run (time-based scenarios invalid; data kept)"
    benchnet.write_json_atomic(os.path.join(os.path.abspath(a.base), "result.json"), res)
    print(f"E5: {len(FINDINGS)} finding(s), error: {err}")
    return 1 if err else 0


if __name__ == "__main__":
    sys.exit(main())
