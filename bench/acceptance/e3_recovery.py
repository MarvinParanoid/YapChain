#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.4e E3 — the live recovery scenarios at the production heartbeat (5 min) instead of the 1 s test heartbeat.

    e3_recovery.py storage|signing|restore|single|fullnode --base DIR [--trickle 120] [--floor 900]

Runs the unchanged scenarios of tests/integration/test_live_recovery.py (storage, signing, restore, single) and
the full-node catch-up of tests/integration/test_live_faults.py (fullnode) with three differences, all of which
only lengthen time and never relax an assertion:
  - the network is created with heartbeat 5m (create_empty_blocks_interval) and the default 1 h settlement period;
  - every wait (livenet.wait_until, hence wait_height and wait_signs) gets a floor of --floor seconds (default 900 s =
    three heartbeats), because an idle 5-min network needs minutes per height;
  - a light background load (one reference-signed transfer every --trickle seconds from its own key, registered
    with the model) keeps the network like a lightly used one; its transactions are checked by the model like any
    other (exactly once, nonces, fees) but are not part of the scenarios' exactly-once accounting.
No scenario step, check or refusal is removed or changed.
"""
import argparse
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import acc  # noqa: E402
from acc import livenet, ln  # noqa: E402
import test_live_recovery as tlr  # noqa: E402
import test_live_storage as tls  # noqa: E402
import test_live_faults as tlf  # noqa: E402


class Trickle(threading.Thread):
    def __init__(self, net, model, every):
        super().__init__(daemon=True)
        self.net, self.model, self.every = net, model, every
        self.key = acc.Key("e3-trickle", 0)
        self.stop_ev = threading.Event()
        self.pending = None          # (nonce, hex, sent at)
        self.sent = self.resent = self.errors = 0

    def run(self):
        k = 0
        while not self.stop_ev.wait(self.every):
            try:
                up = [n for n in self.net.nodes if n.alive("yapd") and n.alive("cometbft")]
                if not up:
                    continue
                node = up[k % len(up)]
                k += 1
                nonce = int(node.query("/account/" + self.key.addr)[1]["nonce"])
                if self.pending and self.pending[0] == nonce:
                    if time.time() - self.pending[2] > 3 * self.every:   # lost with a stopped mempool: same bytes
                        livenet.broadcast_result(node, self.pending[1])
                        self.resent += 1
                    continue
                to = self.net.addresses["bob"]
                tx_hex, _ = acc.build(self.net, self.model, self.key, "transfer", 1,
                                      to_id=bytes.fromhex(livenet.account_hex(to)), to_addr=to, nonce=nonce,
                                      expires=acc.chain_time_ms(node) + acc.TTL_MS)
                if livenet.broadcast_result(node, tx_hex) == 0:
                    self.pending = (nonce, tx_hex, time.time())
                    self.sent += 1
            except Exception:  # noqa: BLE001 — nodes are stopped and killed by the scenarios
                self.errors += 1

    def stop(self):
        self.stop_ev.set()
        self.join(timeout=60)
        print(f"trickle: {self.sent} sent, {self.resent} resent, {self.errors} transient errors", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["storage", "signing", "restore", "single", "fullnode"])
    ap.add_argument("--base", required=True)
    ap.add_argument("--trickle", type=int, default=120)
    ap.add_argument("--floor", type=int, default=900)
    a = ap.parse_args()
    b = acc.binaries()
    trickle_key = acc.Key("e3-trickle", 0)

    # 1. production heartbeat; the trickle key funded in the genesis
    real_net = livenet.Net

    def net_5m(*args, **kw):
        kw["heartbeat"] = acc.HEARTBEAT
        kw["extra_accounts"] = {**(kw.get("extra_accounts") or {}), trickle_key.addr: 1_000 * livenet.YIP}
        return real_net(*args, **kw)
    for m in (tlr, tlf):
        m.Net = net_5m

    # 2. realistic waits: a floor on every timeout (never shorter than the scenario asked for)
    real_wait = livenet.wait_until

    def wait_floor(cond, timeout, what, interval=0.25):
        return real_wait(cond, max(timeout, a.floor), what, interval)
    for m in (livenet, tlr, tls, tlf):
        m.wait_until = wait_floor

    # 3. the background load, stopped before the common end checks
    state = {}

    def with_trickle(fn):
        def run(net, model, *rest):
            t = Trickle(net, model, a.trickle)
            t.key = trickle_key
            state["t"] = t
            t.start()
            try:
                return fn(net, model, *rest)
            finally:
                if t.is_alive():
                    t.stop()
        return run
    real_finish = tls.finish

    def finish(*args, **kw):
        if "t" in state and state["t"].is_alive():
            state["t"].stop()
        return real_finish(*args, **kw)
    tls.finish = finish

    base = os.path.join(os.path.abspath(a.base), a.scenario)
    acc.prepare_dir(base)
    os.environ["YAP_LIVE_DIR"] = base
    os.environ["YAP_LIVE_KEEP"] = "1"
    t0 = time.time()
    print(f"E3 {a.scenario}: heartbeat {acc.HEARTBEAT}, wait floor {a.floor}s, trickle every {a.trickle}s; "
          f"provenance {acc.provenance(b)['git_commit'][:12]}", flush=True)
    if a.scenario == "fullnode":
        tlf.SCENARIOS["fullnode"] = with_trickle(tlf.SCENARIOS["fullnode"])
        rc = tlf.main("fullnode", b["yap"], b["yapd"], b["cometbft"])
    else:
        tlr.SCENARIOS[a.scenario] = with_trickle(tlr.SCENARIOS[a.scenario])
        rc = tlr.main(a.scenario, b["yap"], b["yapd"], b["cometbft"])
    print(f"E3 {a.scenario}: {'PASS' if rc == 0 else 'FAIL'} in {time.time() - t0:.0f} s", flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
