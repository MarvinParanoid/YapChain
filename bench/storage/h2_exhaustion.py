#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.2 — H2 storage exhaustion under controlled local conditions.

    h2_exhaustion.py [--base build/m282/h2] [--map-mib 16] [--recover-mib 64] [--per-block 50]

One validator (production economics, chain yapbench-h2, timeout_commit 300 ms) whose yapd runs with a small
LMDB map (`--map-size-mib`). Transfers that each create a new account are submitted as fast as the node accepts
them until yapd fail-stops (expected: StorageFull / MDB_MAP_FULL, nothing half-committed). Recorded: accounts
created, transactions and fees paid, height, LMDB page accounting, the failure messages of yapd and CometBFT.
Then the documented manual recovery: CometBFT stopped, yapd restarted with a larger map, CometBFT started, the
chain resumes; verify-state on the database. Finally the cost to fill the default 1 GiB map is extrapolated from
the measured bytes per account (labelled EXTRAPOLATED). No automatic map expansion is implemented or used.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
import benchnet  # noqa: E402
import localnet as ln  # noqa: E402
import measure  # noqa: E402
import smt_census  # noqa: E402
import txgen  # noqa: E402


def tail(path, n=12):
    try:
        return open(path, errors="replace").read().splitlines()[-n:]
    except OSError:
        return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(ROOT, "build", "m282", "h2"))
    ap.add_argument("--map-mib", type=int, default=16)  # yapd minimum
    ap.add_argument("--recover-mib", type=int, default=64)
    ap.add_argument("--per-block", type=int, default=50)
    a = ap.parse_args()
    base = os.path.abspath(a.base)
    if os.path.exists(os.path.join(base, "result.json")):
        print("already complete")
        return 0
    if os.path.exists(base):
        n = 1
        while os.path.exists(f"{base}.interrupted-{n}"):
            n += 1
        os.rename(base, f"{base}.interrupted-{n}")
    os.makedirs(base)
    guard = measure.SuspendGuard()
    net = benchnet.BenchNet.create(os.path.join(base, "net"), validators=1, timeout_commit="300ms", chain_id="yapbench-h2")
    m = net.meta(0)
    nd = net.spec["node_dirs"][0]
    res = {"map_mib": a.map_mib, "recover_mib": a.recover_mib, "provenance": benchnet.provenance()}
    net.start(yapd_args=["--map-size-mib", str(a.map_mib)])
    try:
        while (net.height() or 0) < 2:
            time.sleep(0.2)
        senders = [txgen.Key("h2", f"s{k}") for k in range(20)]
        txgen.fund(net, senders, 10_000 * 1_000_000, base)
        start = {"height": net.height(), "lmdb": measure.mdb_stat(m["yapd_home"]), "t": time.time()}
        sent = rejected = errors = 0
        counter = 0
        t0 = time.time()
        last_h = start["height"]
        stalled_since = None
        while True:
            alive = ln._pid(nd, "yapd") is not None
            h = net.height()
            if h is not None and h > last_h:
                last_h, stalled_since = h, None
                for k in range(a.per_block):
                    s = senders[(counter + k) % len(senders)]
                    counter += 1
                    to = hashlib.sha256(f"h2/new/{counter}".encode()).digest()
                    try:
                        tx_hex, _ = txgen.sign(net, s, txgen.transfer(to, 1), h + 500)
                        r = net.broadcast(tx_hex)
                        if int(r.get("code", 0)) == 0:
                            s.nonce += 1
                            sent += 1
                        else:
                            rejected += 1
                    except Exception:  # noqa: BLE001 — the node is going down
                        errors += 1
                        break
            elif stalled_since is None:
                stalled_since = time.time()
            if not alive or (stalled_since and time.time() - stalled_since > 30):
                break
            if time.time() - t0 > 3600:
                break
            time.sleep(0.05)
        time.sleep(3)
        res["fill"] = {"seconds": round(time.time() - t0, 1), "submitted_accepted": sent, "rejected": rejected,
                       "submit_errors": errors, "last_height_seen": last_h, "yapd_alive": ln._pid(nd, "yapd") is not None,
                       "cometbft_alive": ln._pid(nd, "cometbft") is not None,
                       "yapd_log_tail": tail(os.path.join(nd, "yapd.log")),
                       "cometbft_log_tail": [l[:300] for l in tail(os.path.join(nd, "cometbft.log"), 6)]}
        # Offline facts on the full database.
        net.stop()
        census = smt_census.census(os.path.join(m["yapd_home"], "data"))
        lm = measure.mdb_stat(m["yapd_home"])
        res["at_failure"] = {"lmdb": {k: lm.get(k) for k in ("map_size", "pages_used", "free_pages", "live_pages",
                                                               "page_size")},
                             "accounts": census["state_entries"], "smt_nodes": census["smt_nodes_total"],
                             "results_entries": census["results_entries"],
                             "data_mdb": measure.tree_usage(os.path.join(m["yapd_home"], "data", "data.mdb"))}
        vs = subprocess.run([net.bin["yap"], "--home", m["yapd_home"], "verify-state"], capture_output=True, text=True)
        res["verify_state_after_failure"] = {"rc": vs.returncode, "tail": (vs.stdout + vs.stderr).strip().splitlines()[-3:]}
        # Documented manual recovery: larger map, restart.
        net.start(yapd_args=["--map-size-mib", str(a.recover_mib)])
        h_rec = None
        t1 = time.time()
        while time.time() - t1 < 120:
            h = net.height()
            if h is not None and h > last_h + 3:
                h_rec = h
                break
            time.sleep(0.5)
        # The rejected/pending transactions in the mempool may now execute; the chain must progress.
        res["recovery"] = {"resumed": h_rec is not None, "height": h_rec, "seconds": round(time.time() - t1, 1)}
        net.stop()
        vs = subprocess.run([net.bin["yap"], "--home", m["yapd_home"], "verify-state"], capture_output=True, text=True)
        res["verify_state_after_recovery"] = {"rc": vs.returncode, "tail": (vs.stdout + vs.stderr).strip().splitlines()[-3:]}
        # EXTRAPOLATION to the default 1 GiB map.
        acc = res["at_failure"]["accounts"]
        used = res["at_failure"]["data_mdb"]["logical"]
        per_acc = used / acc if acc else None
        fee = txgen.FEE
        need = (1 << 30) / per_acc if per_acc else None
        rate = sent / res["fill"]["seconds"] if res["fill"]["seconds"] else None
        res["extrapolation_1gib"] = {"kind": "EXTRAPOLATED", "bytes_per_account_incl_overhead": round(per_acc, 1) if per_acc else None,
                                     "accounts_to_fill": round(need) if need else None,
                                     "fees_yap_at_min_fee": round(need * fee / 1e6, 1) if need else None,
                                     "hours_at_measured_rate": round(need / rate / 3600, 2) if need and rate else None,
                                     "measured_rate_tx_per_s": round(rate, 1) if rate else None,
                                     "note": "fees at the testnet min_fee of 1000 yip; transfers of 1 yip each; ignores "
                                             "the per-block results growth that adds to it"}
    finally:
        net.stop()
    res["host_suspended_s"] = guard.suspended()
    benchnet.write_json_atomic(os.path.join(base, "result.json"), res)
    print(json.dumps({k: res.get(k) for k in ("fill", "at_failure", "recovery", "verify_state_after_failure",
                                              "verify_state_after_recovery", "extrapolation_1gib")}, indent=1)[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
