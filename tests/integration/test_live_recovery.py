#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validator recovery on live networks: real CometBFT v0.40.0 + yapd (M2.8.4d,
docs/plans/m2.8.4d-validator-recovery.md §4 and §10).

    test_live_recovery.py storage|signing|restore|single <yap> <yapd> <cometbft>

Every recovery decision is taken by scripts/ops/recovery.py, the same code `yapnode.py` uses for containers, against
the real peers' RPC. Storage loss is simulated by moving directories aside (never by touching the host clock or
filling the host disk); nothing is ever deleted, and no signing state is lowered or reset.

storage (S1-S6) — validator-3: SIGKILL restart; application database lost (replay from the block store); an older
  offline copy of the application database (replay from its height); CometBFT block store lost and an older CometBFT
  copy under the current signing state (CometBFT refuses to start; `resync` keeps the signing state and blocksyncs).
signing (S7-S9) — validator-3: signing state missing (CometBFT exits; the tool refuses); corrupt or hand-written
  states (refused by the tool; `{}` is never handed to CometBFT, which would accept it as "nothing signed"); a stale
  copy (refused from the peers' commits; with double_sign_check_height CometBFT refuses to start too).
restore (S11, S12, S15-S17) — validator-3's host lost, restored from an old offline copy with a floor above the
  peers' tip while the network keeps going; the returning original refused as stale; validator-1 and validator-2
  stop (quorum lost): a floor restore is refused (H3), validator-2's handover snapshot restores quorum.
single (P1) — one validator and two full nodes: restart; a floor restore is refused (no quorum without the only
  validator); a CometBFT data loss is repaired by resync from the full nodes; a handover move continues the chain.

Checks on every scenario: the subject's signing state never goes backwards (recorded at every stop); no evidence
and no second signature of a key at a height; every refusal leaves no new signature; identical blocks, results and
roots on every node and every root equal to the independent model's (livenet.Model, reference roots); accepted
transactions executed exactly once; verify-state (supply invariants, D17 indexes) of every database at its durable
tip; verify-history (D16) of the recovered validator's database against its block store.

Environment: YAP_LIVE_DIR, YAP_LIVE_PARENT, YAP_LIVE_KEEP=1 (as the other live tests).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ops"))
import livenet  # noqa: E402
from livenet import *  # noqa: E402,F401,F403 - the shared live-test library
from livenet import ln  # noqa: E402
import recovery  # noqa: E402  (the decisions under test)
import test_live_storage as tls  # noqa: E402  (reference-signed load and the common end checks)

WINDOW = 10
PER_BATCH = 30


# ------------------------------------------------------------------ helpers

class Ledger:
    """Every signing state of one validator key, in time order, across all its directories: never backwards."""

    def __init__(self, who):
        self.who, self.states = who, []

    def record(self, label, path):
        s = recovery.read_signing_state(path)
        if self.states:
            prev_label, prev = self.states[-1]
            check(s.above_or_equal(prev), f"{self.who}: signing state went backwards {prev_label} {prev.as_dict()} -> "
                                          f"{label} {s.as_dict()}")
        self.states.append((label, s))
        return s


def pvs_path(n):
    return os.path.join(n.meta["cometbft_home"], "data", recovery.PVS)


def cdata(n):
    return os.path.join(n.meta["cometbft_home"], "data")


def app_data(n):
    return os.path.join(n.meta["yapd_home"], "data")


def peers_of(nodes):
    return [n.meta["rpc"] for n in nodes]


def signed_heights(ref, address, lo, hi):
    """Heights lo..hi whose commit (in ref's blocks) carries address's commit signature."""
    out = []
    for h in range(max(1, lo), hi + 1):
        sigs = ref.block(h + 1)["block"]["last_commit"]["signatures"]
        if any(s["validator_address"].upper() == address and int(s["block_id_flag"]) == COMMIT for s in sigs):
            out.append(h)
    return out


def wait_signs(net, ref, subject, after, timeout=180):
    """The first height above `after` that subject signed (a commit seen by ref)."""
    def first():
        top = ref.height() - 1
        hs = signed_heights(ref, subject.address, after + 1, top) if top > after else []
        return hs[0] if hs else None
    return wait_until(first, timeout, f"{subject} signing above {after}")


def no_evidence(ref, hi):
    ev = [h for h in range(1, hi + 1) if ref.block(h)["block"]["evidence"]["evidence"]]
    check(not ev, f"evidence (double signing) at heights {ev}")


def no_double_signature(nodes, hi):
    """At every height, every node's copy of the commit is the same block; with the evidence check this rules out a
    conflicting history signed by any key."""
    for h in range(1, hi + 1):
        ids = {n.i: n.block(h)["block_id"]["hash"] for n in nodes}
        check(len(set(ids.values())) == 1, f"height {h}: conflicting blocks {ids}")


def stop(n, load=None):
    if load is not None:
        load.mempool_lost(n)
    return tls.stop_node(n)


def rotate_yapd_log(n, label):
    """A replaced application database starts a new durable history: its log is kept aside."""
    p = os.path.join(n.dir, "yapd.log")
    if os.path.exists(p):
        os.rename(p, f"{p}.{label}")


def expect_cometbft_refuses(n, pattern, timeout=60):
    """Starts yapd and CometBFT; CometBFT must exit by itself with `pattern` in its log; yapd is stopped again.
    Returns the log excerpt."""
    mark = n.log_size("cometbft") if os.path.exists(os.path.join(n.dir, "cometbft.log")) else 0
    n.start_yapd()
    n.start_cometbft()
    wait_until(lambda: not n.alive("cometbft"), timeout, f"{n}: CometBFT refusing to start ({pattern})")
    rc = n.reap("cometbft")
    text = n.log("cometbft", since=mark)
    check(rc != 0 and re.search(pattern, text), f"{n}: CometBFT exit {rc} without {pattern!r}:\n{text[-800:]}")
    n.kill("yapd", sig=15)
    return re.search(pattern, text).group(0)


def snapshot(n, dst):
    """An offline copy of a stopped node's directory (keys, signing state, databases, logs)."""
    shutil.copytree(n.dir, dst, symlinks=True)
    return dst


def set_double_sign_check(n, value):
    p = os.path.join(n.meta["cometbft_home"], "config", "config.toml")
    text = open(p).read()
    open(p, "w").write(ln.set_toml(text, "consensus", "double_sign_check_height", str(value)))


def verify_history_offline(net, n):
    """D16: the stopped node's application history against its own block store through `cometbft inspect`."""
    port = ln.free_ports(1)[0]
    insp = subprocess.Popen([net.cometbft, "inspect", "--home", n.meta["cometbft_home"],
                             "--rpc.laddr", f"tcp://127.0.0.1:{port}"],
                            stdout=open(os.path.join(n.dir, "inspect.log"), "w"), stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            r = subprocess.run([net.yap, "network", "--rpc", f"http://127.0.0.1:{port}", "--chain-id",
                                net.info["chain_id"], "verify-history", "--data-dir", app_data(n)],
                               capture_output=True, text=True)
            if r.returncode == 0:
                vh = ln.kv(r.stdout)
                check(vh["status"] == "consistent", f"{n}: verify-history {vh}")
                return vh
            if r.returncode != 6:
                raise Fail(f"{n}: verify-history -> {r.returncode}\n{r.stdout}{r.stderr}")
            time.sleep(0.5)
        raise Fail(f"{n}: cometbft inspect did not answer")
    finally:
        insp.terminate()
        insp.wait(timeout=30)


def frozen(nodes, seconds=8):
    h0 = max(n.height() for n in nodes)
    time.sleep(seconds)
    h1 = max(n.height() for n in nodes)
    check(h1 <= h0 + 1, f"network advanced {h0} -> {h1} without quorum")
    return h1


def end(net, model, load, senders, subject_nodes):
    """Signing safety over the whole chain, then the common exactly-once / same-chain / verify-state end, then D16."""
    hi = net.min_height() - 1
    no_evidence(net.nodes[0], hi)
    no_double_signature(net.nodes, hi)
    tls.finish(net, model, load, senders)
    for n in subject_nodes:
        vh = verify_history_offline(net, n)
        note(f"{n}: verify-history consistent 1..{vh['to']} ({vh['transactions']} transactions) against its block store")


def restart_policy(n, until, timeout=420):
    """Like `restart: unless-stopped`: restarts CometBFT whenever it exits (a refusal at start-up) until `until()`."""
    restarts = 0
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if until():
            return restarts
        if not n.alive("cometbft"):
            n.reap("cometbft")
            restarts += 1
            time.sleep(2)
            n.start_cometbft()
        time.sleep(1)
    raise Fail(f"{n}: condition not reached within {timeout}s ({restarts} restarts)")


# ------------------------------------------------------------------ scenarios

def scenario_storage(net, model, load, senders):
    v0, v1, v2, S = net.validators
    led = Ledger(S)
    work = os.path.join(net.d, "work")
    os.makedirs(work)
    load.batch(PER_BATCH)

    step("S1", "process crash at an arbitrary point: SIGKILL yapd and CometBFT, restart (AUTO)")
    net.wait_height(v0.height() + 3)
    load.mempool_lost(S)
    S.kill("cometbft")
    S.kill("yapd")
    led.record("after SIGKILL", pvs_path(S))
    recovery.check_start("validator", pvs_path(S), cdata(S), peer_facts=recovery.observe_peers(peers_of([v0, v1]), S.address))
    h = v0.height()
    S.start()
    note(f"restarted after SIGKILL; signs again at {wait_signs(net, v0, S, h)}")

    step("S3a", "an offline copy of the application database (with its log) for later")
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 3)
    stop(S, load)
    led.record("stop for app copy", pvs_path(S))
    old_app = os.path.join(work, "app-copy")
    shutil.copytree(app_data(S), os.path.join(old_app, "data"))
    shutil.copyfile(os.path.join(S.dir, "yapd.log"), os.path.join(old_app, "yapd.log"))
    copy_h = S.durable().tip[0]
    S.start()
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 6)

    step("S2", "application database lost: CometBFT replays every block from its block store (AUTO)")
    stop(S, load)
    led.record("stop before app loss", pvs_path(S))
    q, moved = recovery.quarantine(S.dir, [app_data(S)], "app-lost")
    rotate_yapd_log(S, "before-app-loss")
    h = v0.height()
    S.start()
    wait_until(lambda: "InitChain" in S.log(), 60, "InitChain on the empty database")
    first = wait_signs(net, v0, S, h)
    check(min(S.roots()) <= 1, f"{S}: replay did not start from genesis: {min(S.roots())}")
    note(f"replayed from genesis, signs again at {first}; old database in {os.path.relpath(q, net.d)}")

    step("S3", f"application database replaced by the older copy (height {copy_h}): replay from there")
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 3)
    stop(S, load)
    led.record("stop before older app", pvs_path(S))
    recovery.quarantine(S.dir, [app_data(S), os.path.join(S.dir, "yapd.log")], "replaced-by-copy")
    shutil.copytree(os.path.join(old_app, "data"), app_data(S))
    shutil.copyfile(os.path.join(old_app, "yapd.log"), os.path.join(S.dir, "yapd.log"))
    h = v0.height()
    S.start()
    first = wait_signs(net, v0, S, h)
    check(S.durable().contiguous() and copy_h + 1 in S.roots(), f"{S}: no replay from {copy_h}")
    note(f"replayed from {copy_h}, signs again at {first}")

    step("S4", "CometBFT block store lost: CometBFT refuses; resync keeps the signing state and blocksyncs (OP)")
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 3)
    stop(S, load)
    before = led.record("stop before block store loss", pvs_path(S))
    recovery.quarantine(S.dir, [os.path.join(cdata(S), "blockstore.db")], "blockstore-lost")
    why = expect_cometbft_refuses(S, r"height mismatch|stores were left in an inconsistent state")
    note(f"CometBFT refuses: {why}")
    facts = recovery.observe_peers(peers_of([v0, v1]), S.address, WINDOW)
    recovery.check_resync("validator", pvs_path(S), cdata(S), None, facts)
    q, moved = recovery.quarantine(S.dir, recovery.resync_targets(cdata(S), [app_data(S)]), "resync")
    check(sorted(os.listdir(cdata(S))) == [recovery.PVS], f"resync left {os.listdir(cdata(S))}")
    rotate_yapd_log(S, "before-resync-1")
    check(recovery.read_signing_state(pvs_path(S)).as_dict() == before.as_dict(), "resync changed the signing state")
    h = v0.height()
    check(not signed_heights(v0, S.address, before.height + 1, h - 1),
          f"a signature above the signing state {before.height} while CometBFT refused")
    S.start()
    first = wait_signs(net, v0, S, h, timeout=240)
    check(first > before.height, f"{S} signed {first} <= its signing state {before.height}")
    note(f"resync: moved {moved}; blocksync from genesis; signs again at {first} (state was {before.height})")

    step("S6", "an older CometBFT copy under the current signing state and application database: refused; resync")
    stop(S, load)
    led.record("stop for CometBFT copy", pvs_path(S))
    old_cmt = os.path.join(work, "cmt-copy")
    shutil.copytree(cdata(S), old_cmt, ignore=shutil.ignore_patterns(recovery.PVS))
    S.start()
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 6)
    stop(S, load)
    before = led.record("stop before CometBFT copy", pvs_path(S))
    recovery.quarantine(S.dir, [os.path.join(cdata(S), x) for x in os.listdir(cdata(S)) if x != recovery.PVS],
                        "replaced-by-old-cometbft")
    for x in os.listdir(old_cmt):
        shutil.move(os.path.join(old_cmt, x), os.path.join(cdata(S), x))
    why = expect_cometbft_refuses(S, r"app block height \(\d+\) is higher than core \(\d+\)")
    note(f"CometBFT refuses: {why}")
    recovery.check_resync("validator", pvs_path(S), cdata(S), None, recovery.observe_peers(peers_of([v0, v1]), S.address))
    recovery.quarantine(S.dir, recovery.resync_targets(cdata(S), [app_data(S)]), "resync-2")
    rotate_yapd_log(S, "before-resync-2")
    h = v0.height()
    S.start()
    first = wait_signs(net, v0, S, h, timeout=240)
    check(first > before.height, f"{S} signed {first} <= {before.height}")
    note(f"resync after the CometBFT copy: signs again at {first}")
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 4)
    led.record("end", pvs_path(S))
    end(net, model, load, senders, [S])


def scenario_signing(net, model, load, senders):
    v0, v1, v2, S = net.validators
    led = Ledger(S)
    work = os.path.join(net.d, "work")
    os.makedirs(work)
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 4)

    step("S7", "signing state missing: the tool refuses, CometBFT exits; the same file back (never recreated)")
    stop(S, load)
    t1 = led.record("stop", pvs_path(S))
    original = open(pvs_path(S), "rb").read()
    q, _ = recovery.quarantine(S.dir, [pvs_path(S)], "pvs-missing")
    try:
        recovery.check_start("validator", pvs_path(S), cdata(S))
        raise Fail("a missing signing state was accepted")
    except recovery.Refusal as e:
        check("never recreated" in str(e), f"unexpected refusal {e}")
    why = expect_cometbft_refuses(S, r"priv_validator_state\.json: no such file or directory")
    note(f"tool refuses; CometBFT exits: {why}")
    shutil.move(os.path.join(q, "cometbft", "data", recovery.PVS), pvs_path(S))
    check(open(pvs_path(S), "rb").read() == original, "the signing state changed")

    step("S8", "corrupt or hand-written signing states are refused by the tool")
    cases = {"{}": "field 'height' missing", '{"height": "0", "round": 0, "step": 0}': "signing state is zero",
             '{"height": "1", "round": 0, "step": 3, "signbytes": "0a"}': "sign bytes without a signature",
             "not json": "not valid JSON"}
    for text, want in cases.items():
        with open(pvs_path(S), "w") as f:
            f.write(text)
        try:
            recovery.check_start("validator", pvs_path(S), cdata(S), app_height=v0.height())
            raise Fail(f"{text!r} accepted")
        except recovery.Refusal as e:
            check(want in str(e), f"{text!r}: unexpected refusal {e}")
    why = expect_cometbft_refuses(S, r"Error reading PrivValidator state")  # the unparseable one: CometBFT agrees
    note(f"4 states refused by the tool ('{{}}' and the zero state are accepted by CometBFT itself: never started); "
         f"unparseable: CometBFT exits ({why})")
    with open(pvs_path(S), "wb") as f:
        f.write(original)
    h = v0.height()
    S.start()
    note(f"original state back; signs again at {wait_signs(net, v0, S, h)}")

    step("S9", "a stale signing state (an older copy): refused from the peers' commits; CometBFT's start-up check")
    load.batch(PER_BATCH)
    stop(S, load)
    led.record("stop for stale copy", pvs_path(S))
    stale = open(pvs_path(S), "rb").read()
    S.start()
    net.wait_height(v0.height() + WINDOW // 2)
    load.batch(PER_BATCH)
    stop(S, load)
    current = open(pvs_path(S), "rb").read()
    cur = led.record("stop before stale", pvs_path(S))
    stale_h = recovery.parse_signing_state(stale).height
    with open(pvs_path(S), "wb") as f:
        f.write(stale)
    facts = recovery.observe_peers(peers_of([v0, v1]), S.address, WINDOW)
    try:
        recovery.check_start("validator", pvs_path(S), cdata(S), peer_facts=facts)
        raise Fail("a stale signing state was accepted")
    except recovery.Refusal as e:
        check("stale" in str(e), f"unexpected refusal {e}")
        note(f"stale state (height {stale_h}) refused: peers show the key at {[x for x in facts['signed_in_window'] if x > stale_h]}")
    # Second line: CometBFT's own check finds the key in its last commits and refuses to start.
    set_double_sign_check(S, WINDOW)
    why = expect_cometbft_refuses(S, r"found signature from the same key", timeout=120)
    check(not signed_heights(v0, S.address, cur.height + 1, v0.height() - 1), "the stale state signed")
    note(f"double_sign_check_height={WINDOW}: CometBFT refuses ({why})")
    set_double_sign_check(S, 0)
    with open(pvs_path(S), "wb") as f:
        f.write(current)
    led.record("current back", pvs_path(S))
    h = v0.height()
    S.start()
    note(f"current state back; signs again at {wait_signs(net, v0, S, h)}")
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 4)
    led.record("end", pvs_path(S))
    end(net, model, load, senders, [S])


def scenario_restore(net, model, load, senders):
    v0, v1, v2, S = net.validators
    led = Ledger(S)
    work = os.path.join(net.d, "work")
    os.makedirs(work)
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 3)

    step("R0", "an offline copy of validator-3 with keys (its regular backup)")
    stop(S, load)
    led.record("backup", pvs_path(S))
    backup = snapshot(S, os.path.join(work, "v3-backup"))
    backup_db = S.durable().tip[0]
    S.start()
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 8)

    step("S11/S15", "validator-3's host lost; restored from the old copy with a floor while the network goes on")
    stop(S, load)
    lost = led.record("host lost", pvs_path(S))
    os.rename(S.dir, S.dir + ".lost")               # decommissioned: never started again
    shutil.copytree(backup, S.dir, symlinks=True)
    old = recovery.read_signing_state(pvs_path(S))
    peers = peers_of([v0, v1])
    facts = recovery.observe_peers(peers, S.address, WINDOW, observe_s=60)
    try:
        recovery.check_floor_restore(facts["tip"] + 3, [backup_db, old.height], facts)
        raise Fail("a floor below tip + margin was accepted")
    except recovery.Refusal as e:
        check("margin" in str(e), f"unexpected refusal {e}")
    if facts["signed_in_window"]:   # the original's last signatures are still inside the window: wait them out
        net.wait_height(max(facts["signed_in_window"]) + WINDOW + 1, nodes=[v0, v1, v2], timeout=240)
        facts = recovery.observe_peers(peers, S.address, WINDOW, observe_s=60)
    F = facts["tip"] + recovery.DEFAULT_MARGIN + 2
    recovery.check_floor_restore(F, [backup_db, old.height], facts)
    check(F > lost.height, f"floor {F} not above the original's last signing state {lost.height}")
    with open(pvs_path(S), "w") as f:
        json.dump(recovery.floor_state(F), f)
    set_double_sign_check(S, 5)
    led.record("floor", pvs_path(S))
    S.start()
    def synced_above_floor():
        try:
            return S.alive("cometbft") and S.height() > F
        except (OSError, ln.LocalnetError):
            return False
    restarts = restart_policy(S, synced_above_floor)
    first = wait_signs(net, v0, S, lost.height, timeout=240)
    check(first > F, f"restored validator signed {first} at or below the floor {F}")
    check(not [x for x in signed_heights(v0, S.address, lost.height + 1, F)], "a signature at or below the floor")
    note(f"original's last state {lost.height}; floor {F} (tip {facts['tip']} + margin); first signature {first}; "
         f"{restarts} CometBFT restarts")

    step("S17", "the original comes back: refused as stale (the peers show the key above its signing state)")
    orig_pvs = os.path.join(S.dir + ".lost", "cometbft", "data", recovery.PVS)
    try:
        recovery.check_start("validator", orig_pvs, os.path.dirname(orig_pvs),
                             peer_facts=recovery.observe_peers(peers, S.address, WINDOW))
        raise Fail("the returning original was accepted")
    except recovery.Refusal as e:
        check("stale" in str(e), f"unexpected refusal {e}")
        note("returning original refused (stale signing state)")

    step("R1", "double_sign_check_height cleared after the first signature above the floor: a normal restart")
    stop(S, load)
    led.record("before clearing", pvs_path(S))
    set_double_sign_check(S, 0)
    h = v0.height()
    S.start()
    note(f"normal restart; signs at {wait_signs(net, v0, S, h)}")

    step("S12", "validator-1 and validator-2 stop: 20 of 40 power, halted; a floor restore of validator-1 is refused")
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 3)
    stop(v1, load)
    stop(v2, load)
    h_halt = frozen([v0, S])
    led2 = Ledger(v2)
    led2.record("stop", pvs_path(v2))
    facts = recovery.observe_peers(peers_of([v0, S]), v1.address, WINDOW, observe_s=20)
    try:
        recovery.check_floor_restore(h_halt + 20, [0], facts)
        raise Fail("a floor restore on a halted network was accepted")
    except recovery.Refusal as e:
        check("halted or idle" in str(e), f"unexpected refusal {e}")
        note(f"halted at {h_halt}: floor restore of validator-1 refused (H3)")

    step("S16", "validator-2 handed over: snapshot, source retired, new instance keeps the signing state")
    handover = snapshot(v2, os.path.join(work, "v2-handover"))
    recovery.write_retired(cdata(v2), "handover", {"snapshot": handover})
    try:
        recovery.check_start("validator", pvs_path(v2), cdata(v2))
        raise Fail("a retired node was accepted")
    except recovery.Refusal as e:
        check("retired" in str(e), f"unexpected refusal {e}")
    os.rename(v2.dir, v2.dir + ".retired")
    shutil.copytree(handover, v2.dir, symlinks=True)
    hs = recovery.read_signing_state(pvs_path(v2))
    recovery.check_handover_restore(hs, recovery.observe_peers(peers_of([v0, S]), v2.address, WINDOW))
    led2.record("handover", pvs_path(v2))
    v2.start()
    h_resume = net.wait_height(h_halt + 5, nodes=[v0, v2, S], timeout=240)
    first = wait_signs(net, v0, v2, h_halt - 1)
    check(first >= hs.height, f"validator-2 signed {first} below its handover state {hs.as_dict()}")
    note(f"30 of 40 power: resumed {h_halt} -> {h_resume}; validator-2 signs again at {first}")
    v1.start()
    load.batch(PER_BATCH)
    net.wait_height(v0.height() + 5, nodes=net.validators, timeout=240)
    led.record("end", pvs_path(S))
    led2.record("end", pvs_path(v2))
    end(net, model, load, senders, [S, v2])


def scenario_single(net, model, load, senders):
    V = net.validators[0]
    f1, f2 = net.nodes[1], net.nodes[2]
    led = Ledger(V)
    work = os.path.join(net.d, "work")
    os.makedirs(work)
    load.batch(PER_BATCH)
    net.wait_height(V.height() + 3)

    step("P1-S1", "single validator: SIGKILL restart (AUTO)")
    load.mempool_lost(V)
    V.kill("cometbft")
    V.kill("yapd")
    led.record("SIGKILL", pvs_path(V))
    h = f1.height()
    frozen([f1, f2], seconds=4)
    V.start()
    net.wait_height(h + 3)

    step("P1-S13", "the only validator lost: a floor restore can never be checked safe (no quorum without it)")
    stop(V, load)
    led.record("stop", pvs_path(V))
    try:
        recovery.check_floor_restore(f1.height() + 20, [0],
                                     recovery.observe_peers(peers_of([f1, f2]), V.address, WINDOW, observe_s=15))
        raise Fail("a floor restore of the only validator was accepted")
    except recovery.Refusal as e:
        check("halted or idle" in str(e) and "may still be signing" in str(e), f"unexpected refusal {e}")
        note("refused: no commit without the only validator can ever be observed; its key is in every recent commit")

    step("P1-S4", "CometBFT data lost on the validator: resync from the full nodes keeps the signing state (OP)")
    before = recovery.read_signing_state(pvs_path(V))
    facts = recovery.observe_peers(peers_of([f1, f2]), V.address, WINDOW)
    recovery.check_resync("validator", pvs_path(V), cdata(V), None, facts)
    recovery.quarantine(V.dir, recovery.resync_targets(cdata(V), [app_data(V)]), "resync")
    rotate_yapd_log(V, "before-resync")
    V.start()
    h = net.wait_height(before.height + 3, nodes=[V, f1, f2], timeout=240)
    check(signed_heights(f1, V.address, before.height + 1, h - 1), "no signature after the resync")
    led.record("after resync", pvs_path(V))
    note(f"blocksynced {before.height} blocks from the full nodes; the chain continues to {h}")

    step("P1-S16", "planned move: handover snapshot, source retired, the chain continues from the new instance")
    load.batch(PER_BATCH)
    net.wait_height(V.height() + 3)
    stop(V, load)
    led.record("handover", pvs_path(V))
    handover = snapshot(V, os.path.join(work, "v0-handover"))
    recovery.write_retired(cdata(V), "handover", {"snapshot": handover})
    os.rename(V.dir, V.dir + ".retired")
    shutil.copytree(handover, V.dir, symlinks=True)
    hs = recovery.read_signing_state(pvs_path(V))
    recovery.check_handover_restore(hs, recovery.observe_peers(peers_of([f1, f2]), V.address, WINDOW))
    V.start()
    net.wait_height(hs.height + 5, timeout=120)
    led.record("end", pvs_path(V))
    load.batch(PER_BATCH)
    net.wait_height(V.height() + 4)
    end(net, model, load, senders, [V])


SCENARIOS = {"storage": scenario_storage, "signing": scenario_signing, "restore": scenario_restore,
             "single": scenario_single}


def main(scenario, yap, yapd, cometbft):
    base = os.environ.get("YAP_LIVE_DIR") or tempfile.mkdtemp(prefix="yr-", dir=os.environ.get("YAP_LIVE_PARENT"))
    d = os.path.join(base, "net")
    net = None
    ok = False
    print(f"recovery scenario {scenario}; data in {base}", flush=True)
    try:
        senders = [tls.Sender(k) for k in range(tls.SENDERS)]
        if scenario == "single":
            livenet.N = 1     # one validator (all the power); the Model checks one signature per commit
        net = Net(d, yap, yapd, cometbft, timeout_commit="1s", extra_accounts={s.addr: tls.SENDER_BALANCE for s in senders})
        if scenario == "single":
            net.add_full_node()
            net.add_full_node()
        for n in net.nodes:
            n.start()
        net.wait_height(3)
        model = Model(net)
        load = tls.Load(net, model, senders)
        SCENARIOS[scenario](net, model, load, senders)
        ok = True
        print(f"RECOVERY SCENARIO {scenario} PASSED")
        return 0
    except (Fail, ln.LocalnetError, recovery.Refusal) as e:
        print(f"FAILED: {type(e).__name__}: {e}", file=sys.stderr)
        if net is not None:
            for n in net.nodes:
                for name in ("yapd", "cometbft"):
                    p = os.path.join(n.dir, f"{name}.log")
                    if os.path.exists(p):
                        print(f"--- tail {os.path.basename(n.dir)}/{name}.log", file=sys.stderr)
                        print("\n".join(open(p, errors="replace").read().splitlines()[-12:]), file=sys.stderr)
        return 1
    finally:
        if net is not None:
            try:
                net.stop_all()
            except Exception as e:  # noqa: BLE001 - cleanup must not hide the result
                print(f"cleanup: {e}", file=sys.stderr)
        ln.kill_all(d)
        if ok and not os.environ.get("YAP_LIVE_KEEP"):
            shutil.rmtree(base, ignore_errors=True)
        else:
            print(f"artifacts kept in {base}", file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in SCENARIOS:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
