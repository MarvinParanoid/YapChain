#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.2 — behaviour of CometBFT `consensus.double_sign_check_height` (and a peer-based duplicate-signer check)
in validator restores, on an isolated local network (4 validators, production binaries, chain yapbench-h3).

    h3_double_sign_check.py [--base build/m282/h3] [--window 20]

Safety rules kept throughout: two instances of one consensus key never run at the same time (the original is
stopped and its directory set aside — "decommissioned" — before any restore starts and is never started
again); every restore uses the runbook floor (signing state raised to (F, max round, precommit) with F above
the network tip read from the running validators); no floor is lowered, no signing state is reset.

W  restore within the window: the original signed within the last `window` blocks -> the restored node must
   refuse to start consensus ("found signature from the same key").
A  restore after the window: the chain advanced more than `window` blocks past the original's last signature
   -> the check passes and the restored validator signs heights > F.
H  halted network (H3): two validators down (one of them the decommissioned original), the chain stuck at h;
   restore with the check -> refused (the original's signatures stay inside the window forever), so the check
   protects safety but cannot restore liveness.
P  peer-based duplicate-signer check (prototype, read-only RPC): scan the last K commits of a running peer for
   the validator address before a restore; reports the heights found.
"""
import argparse
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import benchnet  # noqa: E402
import localnet as ln  # noqa: E402

MAX_ROUND = 2147483647
FACTS, FINDINGS = {}, []


def note(m):
    print(f"{time.strftime('%H:%M:%S')} {m}", flush=True)


def expect(cond, case, msg):
    print(("ok    " if cond else "FINDING ") + f"[{case}] {msg}", flush=True)
    if not cond:
        FINDINGS.append({"case": case, "msg": msg})


def signed_heights(net, addr, lo, hi, via=0):
    """Heights h in [lo, hi] whose commit (from block h+1's last_commit, or /commit) carries `addr` with flag Commit."""
    out = []
    for h in range(max(1, lo), hi + 1):
        c = net.rpc("commit", via, height=str(h))["signed_header"]["commit"]
        if any(s.get("block_id_flag") == 2 and s.get("validator_address") == addr for s in c["signatures"]):
            out.append(h)
    return out


def peer_check(net, addr, k, via):
    """Prototype of a peer-based duplicate-signer check: heights among the last k where `addr` signed."""
    tip = net.height(via)
    return signed_heights(net, addr, tip - k + 1, tip, via)


def raise_floor(nd, height):
    m = ln.load_meta(nd)
    p = os.path.join(m["cometbft_home"], "data", "priv_validator_state.json")
    cur = json.load(open(p))
    if int(cur.get("height", "0")) > height:
        raise SystemExit("refusing to lower a signing floor")
    with open(p, "w") as f:
        json.dump({"height": str(height), "round": MAX_ROUND, "step": 3}, f)


def set_check(nd, window):
    m = ln.load_meta(nd)
    path = os.path.join(m["cometbft_home"], "config", "config.toml")
    text = open(path).read()
    open(path, "w").write(ln.set_toml(text, "consensus", "double_sign_check_height", str(window)))


def _alive(pid):
    """True if the process runs (a zombie — exited, not yet reaped by its parent — counts as exited)."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (FileNotFoundError, IndexError):
        return False


def cometbft_exited(nd, timeout):
    pidfile = os.path.join(nd, "cometbft.pid")
    pid = int(open(pidfile).read()) if os.path.exists(pidfile) else None
    t0 = time.time()
    while time.time() - t0 < timeout:
        if pid is None or not _alive(pid):
            try:
                os.waitpid(pid, os.WNOHANG)      # reap our own child
            except (ChildProcessError, TypeError):
                pass
            return True
        time.sleep(0.5)
    return False


def log_has(nd, text):
    p = os.path.join(nd, "cometbft.log")
    return text in open(p, errors="replace").read() if os.path.exists(p) else False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.path.join(ROOT, "build", "m282", "h3"))
    ap.add_argument("--window", type=int, default=20)
    a = ap.parse_args()
    base = os.path.abspath(a.base)
    if os.path.exists(base):
        n = 1
        while os.path.exists(f"{base}.old-{n}"):
            n += 1
        os.rename(base, f"{base}.old-{n}")
    os.makedirs(base)
    net = benchnet.BenchNet.create(os.path.join(base, "net"), validators=4, timeout_commit="1s", chain_id="yapbench-h3")
    nd = net.spec["node_dirs"]
    addr1 = net.meta(1)["validator_address"]
    W = a.window
    net.start()
    try:
        while (net.height(0) or 0) < 8:
            time.sleep(0.5)
        # Backup of validator 1 taken while it is stopped (never a live copy).
        net.stop(1)
        backup = os.path.join(base, "v1-backup")
        shutil.copytree(nd[1], backup, symlinks=True)
        backup_height = int(json.load(open(os.path.join(backup, "cometbft", "data", "priv_validator_state.json")))["height"])
        net.start(1)
        t0 = time.time()
        while len(signed_heights(net, addr1, backup_height + 1, (net.height(0) or 2) - 1)) < 10 and time.time() - t0 < 120:
            time.sleep(1)
        # Decommission the original: stop it, set its directory aside, never start it again.
        net.stop(1)
        os.rename(nd[1], nd[1] + ".decommissioned")
        tip = net.height(0)
        while (net.height(0) or 0) < tip + 1:      # the tip's commit is final once the next block exists
            time.sleep(0.3)
        last_orig = max(signed_heights(net, addr1, backup_height + 1, tip) or [0])
        FACTS["original"] = {"backup_signing_height": backup_height, "last_signed_height": last_orig, "tip_at_decommission": tip}
        note(f"original signed up to {last_orig}; backup signing state at {backup_height}; tip {tip}")

        # P: the peer-based check sees the original's recent signatures.
        found = peer_check(net, addr1, W, 0)
        FACTS["P_within_window"] = {"window": W, "heights": found}
        expect(bool(found), "P", f"peer scan of the last {W} commits finds the original's signatures at {found[-3:]}")

        # W: restore within the window (runbook floor above the tip) with the check on.
        shutil.copytree(backup, nd[1], symlinks=True)
        set_check(nd[1], W)
        F = net.height(0) + 5
        raise_floor(nd[1], F)
        h_before = net.height(0)
        net.start(1)
        exited = cometbft_exited(nd[1], 90)
        msg = log_has(nd[1], "panic: Failed to start consensus state: found signature from the same key")
        after = signed_heights(net, addr1, last_orig + 1, (net.height(0) or 2) - 1)
        FACTS["W"] = {"floor": F, "cometbft_exited": exited, "log_message": msg, "signatures_after_original": after}
        expect(exited and msg and not after, "W", f"restore within {W} blocks of the original's last signature refused "
               f"(CometBFT exited: {exited}, message: {msg}); no signature after the original's last ({after})")
        net.stop(1, which=("yapd",))
        if not exited:
            net.stop(1)

        # A: after the window.
        while net.height(0) < last_orig + W + 2:
            time.sleep(1)
        peer_after = peer_check(net, addr1, W, 0)
        F2 = net.height(0) + 5
        raise_floor(nd[1], F2)
        net.start(1)
        t0 = time.time()
        sig = []
        while time.time() - t0 < 120 and not sig:
            time.sleep(2)
            sig = signed_heights(net, addr1, F2 + 1, (net.height(0) or 2) - 1)
        alive = ln._pid(nd[1], "cometbft") is not None
        below = signed_heights(net, addr1, last_orig + 1, F2)
        FACTS["A"] = {"floor": F2, "peer_check_last_window": peer_after, "first_signatures": sig[:3], "running": alive,
                      "signatures_at_or_below_floor": below}
        expect(alive and sig and not below and not peer_after, "A", f"after {W} blocks without the original's signature "
               f"(peer scan empty: {not peer_after}) the restored validator starts and signs from {sig[:1]} > F={F2}; "
               f"nothing at or below F ({below})")

        # H: halted network. Decommission validator 1 again (stop, set aside), stop validator 2: 2 of 4 power left.
        net.stop(1)
        os.rename(nd[1], nd[1] + ".decommissioned-2")
        net.stop(2)
        time.sleep(10)
        h_stuck = net.height(0)
        time.sleep(15)
        stuck = net.height(0) == h_stuck
        last_orig2 = max(signed_heights(net, addr1, 1, h_stuck - 1) or [0])
        shutil.copytree(backup, nd[1], symlinks=True)
        set_check(nd[1], W)
        F3 = h_stuck + 10
        raise_floor(nd[1], F3)
        net.start(1)
        exited3 = cometbft_exited(nd[1], 90)
        msg3 = log_has(nd[1], "panic: Failed to start consensus state: found signature from the same key")
        time.sleep(5)
        still = net.height(0) == h_stuck
        FACTS["H"] = {"stuck_height": h_stuck, "stuck_confirmed": stuck, "last_signed_by_restored_identity": last_orig2,
                      "floor": F3, "cometbft_exited": exited3, "log_message": msg3, "still_halted": still}
        expect(stuck and exited3 and msg3 and still, "H", f"halted at {h_stuck}: the restored validator is refused by the "
               f"check (exited {exited3}, message {msg3}); the chain stays halted ({still}) — safety kept, no liveness")
    finally:
        net.stop()
    res = {"provenance": benchnet.provenance(), "window": W, "facts": FACTS, "findings": FINDINGS}
    benchnet.write_json_atomic(os.path.join(base, "result.json"), res)
    print(f"H3 check: {len(FINDINGS)} finding(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
