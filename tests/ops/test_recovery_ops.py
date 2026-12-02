#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validator recovery decisions and tooling (M2.8.4d, docs/plans/m2.8.4d-validator-recovery.md), without Docker:
scripts/ops/recovery.py directly, and yapnode.py's backup --handover, restore (handover and floor), resync, retire,
double-sign-check and recovery-check with the container calls stubbed and peers replaced by an in-memory chain.

    test_recovery_ops.py

Every refusal reason is exercised, and every refused operation is checked to leave the signing state, the node
directory and the archive as they were (fail closed, nothing written).
"""
import fcntl
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_backup_archive as tb  # noqa: E402  (shared stubs and node fixture)
yapnode = tb.yapnode
recovery = yapnode.recovery

FAILS = []
KEY = "A" * 40                         # the fixture's validator address
OTHERS = ["B" * 40, "C" * 40, "D" * 40]


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def refused(fn, *want):
    try:
        fn()
    except (recovery.Refusal, yapnode.OpsError) as e:
        text = str(e)
        return all(w in text for w in want), text
    return False, "accepted"


# ------------------------------------------------------------------ an in-memory chain behind fake peers

class Chain:
    """Heights 1..tip; signers[h] = addresses with a commit signature for block h. Peers are URLs mapped to
    (node id, height they report, network)."""

    def __init__(self, tip, signers=None, network="yapchain-test-1"):
        self.tip, self.network = tip, network
        self.signers = {h: set(OTHERS) | {KEY} for h in range(1, tip + 1)}
        self.signers.update(signers or {})
        self.evidence = {}
        self.peers = {}
        self.forks = {}           # url -> {height: other block hash}
        self.on_status = None     # called on every /status (to grow the chain while a check observes it)

    def add_peer(self, url, node_id, lag=0, network=None):
        self.peers[url] = {"id": node_id, "lag": lag, "network": network or self.network}

    def grow(self, n=1, signers=None):
        for _ in range(n):
            self.tip += 1
            self.signers[self.tip] = set(signers if signers is not None else OTHERS)

    def get(self, base, path):
        p = self.peers.get(base)
        if p is None:
            raise OSError(f"connection refused {base}")
        if self.on_status and path == "/status":
            self.on_status()
        height = self.tip - p["lag"]
        if path == "/status":
            return {"node_info": {"id": p["id"], "network": p["network"]},
                    "sync_info": {"latest_block_height": str(height), "catching_up": False}}
        h = int(path.split("=")[1])
        if h > height:
            raise RuntimeError(f"height {h} must be less than or equal to the current blockchain height {height}")
        if path.startswith("/commit"):
            bh = self.forks.get(base, {}).get(h, f"HASH{h}")
            return {"signed_header": {"header": {"chain_id": p["network"], "height": str(h)},
                                      "commit": {"block_id": {"hash": bh}, "signatures": [
                                          {"validator_address": a, "block_id_flag": 2} for a in sorted(self.signers[h])] +
                                          [{"validator_address": "", "block_id_flag": 1}]}}}
        if path.startswith("/block"):
            return {"block": {"evidence": {"evidence": self.evidence.get(h, [])}}}
        raise RuntimeError(path)


def grow_later(chain, after_calls, signers=None):
    """The chain grows by one block at the after_calls-th /status request from now (i.e. while a check is
    already observing it), once."""
    n = {"calls": 0}

    def tick():
        n["calls"] += 1
        if n["calls"] == after_calls:
            chain.grow(1, signers)
    chain.on_status = tick


def use(chain):
    recovery.http_get = lambda base, path, timeout=5: chain.get(base, path)


def fake_clock():
    t = [0.0]
    return (lambda: t[0]), (lambda s: t.__setitem__(0, t[0] + s))


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


# ------------------------------------------------------------------ recovery.py

def test_signing_state(tmp):
    good = {"height": "120", "round": 1, "step": 2, "signbytes": "0a0b", "signature": "AAAA"}
    s = recovery.parse_signing_state(json.dumps(good))
    check((s.height, s.round, s.step, s.floor, s.zero) == (120, 1, 2, False, False), f"CometBFT state read: {s.as_dict()}")
    f = recovery.parse_signing_state(json.dumps(recovery.floor_state(77)))
    check(f.floor and f.height == 77, "a yapnode floor is recognised as a floor")
    z = recovery.parse_signing_state('{"height": "0", "round": 0, "step": 0}')
    check(z.zero, "the initial CometBFT state is zero")
    bad = {
        "{}": "field 'height' missing",
        '{"height": "5", "round": 0}': "field 'step' missing",
        "[1]": "not a JSON object",
        "{": "not valid JSON",
        '{"height": "-1", "round": 0, "step": 0}': "not a non-negative integer",
        '{"height": "007", "round": 0, "step": 3}': "not a non-negative integer",
        '{"height": true, "round": 0, "step": 3}': "not a non-negative integer",
        '{"height": "5", "round": -1, "step": 3}': "round -1",
        '{"height": "5", "round": 0, "step": 4}': "step 4",
        '{"height": "0", "round": 0, "step": 2}': "height 0 with round 0 step 2",
        '{"height": "5", "round": 0, "step": 3, "signbytes": "0a"}': "sign bytes without a signature",
        '{"height": "5", "round": 0, "step": 3, "signbytes": "zz", "signature": "AAAA"}': "signbytes is not hex",
        '{"height": "5", "round": 0, "step": 3, "signbytes": "0a", "signature": "@@"}': "signature is not base64",
        '{"height": "9223372036854775808", "round": 0, "step": 3}': "exceeds int64",
    }
    for text, want in bad.items():
        ok, msg = refused(lambda: recovery.parse_signing_state(text), want)
        check(ok, f"refused {text[:40]!r}: {msg[:110]}")
    ok, msg = refused(lambda: recovery.read_signing_state(os.path.join(tmp, "nope.json")), "missing", "never recreated")
    check(ok, f"a missing signing state is refused, never read as zero: {msg[:90]}")


def test_check_start(tmp):
    d = os.path.join(tmp, "cs")
    data = os.path.join(d, "data")
    pvs = os.path.join(data, recovery.PVS)
    write(pvs, json.dumps({"height": "50", "round": 0, "step": 3}))
    check(recovery.check_start("validator", pvs, data, app_height=50).height == 50, "intact state starts")
    facts = {"signed_in_window": [48, 49, 50], "evidence": [], "window": [41, 50]}
    check(recovery.check_start("validator", pvs, data, 50, facts).height == 50,
          "peer signatures at or below the state's height: not stale")
    facts["signed_in_window"] = [50, 51, 52]
    ok, msg = refused(lambda: recovery.check_start("validator", pvs, data, 50, facts), "[51, 52]", "stale")
    check(ok, f"peer signatures above the state: stale, refused: {msg[:100]}")
    facts = {"signed_in_window": [], "evidence": [{"height": 47, "type": "tendermint/DuplicateVoteEvidence"}],
             "window": [41, 50]}
    ok, msg = refused(lambda: recovery.check_start("validator", pvs, data, 50, facts), "evidence")
    check(ok, f"evidence in recent blocks refuses a start: {msg[:80]}")
    write(pvs, '{"height": "0", "round": 0, "step": 0}')
    ok, msg = refused(lambda: recovery.check_start("validator", pvs, data, app_height=30), "signing state is zero")
    check(ok, f"zero state on a node with history refused (reset suspected): {msg[:80]}")
    check(recovery.check_start("validator", pvs, data, app_height=0).zero, "zero state on an empty node starts")
    check(recovery.check_start("full", pvs, data, app_height=30).zero, "a full node's fresh key may be zero")
    recovery.write_retired(data, "handover", {"archive": "x.tar"})
    ok, msg = refused(lambda: recovery.check_start("validator", pvs, data, 0), "retired", "handover")
    check(ok, f"a retired node never starts: {msg[:80]}")
    first = recovery.retired(data)
    recovery.write_retired(data, "again")
    check(recovery.retired(data) == first, "the retire marker is never rewritten")


def test_quarantine(tmp):
    d = os.path.join(tmp, "q")
    data = os.path.join(d, "cometbft", "data")
    for x in ("blockstore.db/1.ldb", "state.db/1.ldb", "cs.wal/wal", "evidence.db/1", recovery.PVS, "addrbook.json"):
        write(os.path.join(data, x), x)
    write(os.path.join(d, "yapd", "data", "data.mdb"), "db")
    targets = recovery.resync_targets(data, [os.path.join(d, "yapd", "data")])
    q, moved = recovery.quarantine(d, targets)
    check(sorted(os.listdir(data)) == [recovery.PVS], f"only the signing state stays: {os.listdir(data)}")
    check(open(os.path.join(data, recovery.PVS)).read() == recovery.PVS, "signing state untouched")
    check(os.path.exists(os.path.join(q, "cometbft", "data", "blockstore.db", "1.ldb")) and
          os.path.exists(os.path.join(q, "yapd", "data", "data.mdb")), "moved, not deleted")
    check(len(moved) == 6 and os.path.exists(os.path.join(q, "QUARANTINE.json")), f"quarantine record: {moved}")
    ok, msg = refused(lambda: recovery.quarantine(d, [tmp]), "not inside")
    check(ok, f"nothing outside the node directory is moved: {msg[:60]}")


def test_peers():
    c = Chain(30)
    c.add_peer("http://p1", "1" * 40)
    c.add_peer("http://p2", "2" * 40, lag=1)
    use(c)
    f = recovery.observe_peers(["http://p1", "http://p2"], KEY.lower(), window=5)
    check(f["tip"] == 30 and f["window"] == [26, 30] and f["signed_in_window"] == [26, 27, 28, 29, 30],
          f"tip and the key's signatures in the window: {f['tip']} {f['signed_in_window']}")
    c.add_peer("http://p1b", "1" * 40)
    ok, msg = refused(lambda: recovery.observe_peers(["http://p1", "http://p1b"], KEY), "distinct", "independent")
    check(ok, f"one node behind two URLs is not two peers: {msg[:80]}")
    ok, msg = refused(lambda: recovery.observe_peers(["http://p1"], KEY), "at least 2")
    check(ok, f"one peer is not enough: {msg[:60]}")
    c.add_peer("http://px", "9" * 40, network="other-net")
    ok, msg = refused(lambda: recovery.observe_peers(["http://p1", "http://px"], KEY), "different networks")
    check(ok, f"peers of another network refused: {msg[:60]}")
    c.forks["http://p2"] = {29: "FORK29"}
    ok, msg = refused(lambda: recovery.observe_peers(["http://p1", "http://p2"], KEY), "disagree on the block at height 29")
    check(ok, f"peers disagreeing on a block refused: {msg[:80]}")
    c.forks = {}
    ok, msg = refused(lambda: recovery.observe_peers(["http://p1", "http://down"], KEY), "http://down")
    check(ok, f"an unreachable peer refuses (never skipped): {msg[:80]}")
    c.evidence[28] = [{"type": "tendermint/DuplicateVoteEvidence", "value": {}}]
    f = recovery.observe_peers(["http://p1", "http://p2"], KEY, window=5)
    check(f["evidence"] and f["evidence"][0]["height"] == 28, "evidence in the window is reported")


def test_identity_reuse_and_handover():
    """M2.8.4d Phase 0: an existing validator identity signs again only from trusted signing-state evidence (a
    handover snapshot). Peer observations never stand in for it, however favourable they look."""
    peers = ["http://p1", "http://p2"]
    check(recovery.check_identity_reuse("handover"), "a handover snapshot is trusted evidence")
    for kind in ("backup", "none"):
        ok, msg = refused(lambda: recovery.check_identity_reuse(kind), "no trusted signing-state evidence",
                          "does not prove what the lost instance signed", "handover snapshot")
        check(ok, f"identity reuse from {kind!r} refused: {msg[:90]}")
    ok, msg = refused(lambda: recovery.check_identity_reuse("peers"), "unknown")
    check(ok, f"an unknown kind of evidence refused: {msg[:50]}")
    check(not hasattr(recovery, "check_floor_restore") and not hasattr(recovery, "floor_from_peers"),
          "no decision derives a signing state from peer observations")

    # Handover: archived state at 30; the key's signatures up to 30 are fine, above refuse.
    st = recovery.parse_signing_state('{"height": "30", "round": 0, "step": 3}')
    c3 = Chain(30)
    c3.add_peer(peers[0], "1" * 40)
    c3.add_peer(peers[1], "2" * 40)
    use(c3)
    f = recovery.observe_peers(peers, KEY, window=5)
    check(recovery.check_handover_restore(st, f), "handover: signatures up to the snapshot's height are expected")
    check(recovery.check_handover_restore(st, None), "handover without peers (single validator): allowed")
    c3.grow(2, signers=OTHERS + [KEY])
    f = recovery.observe_peers(peers, KEY, window=5)
    ok, msg = refused(lambda: recovery.check_handover_restore(st, f), "[31, 32]", "started again")
    check(ok, f"handover source signed after the snapshot: refused: {msg[:100]}")


# ------------------------------------------------------------------ yapnode commands

def pvs_of(d):
    return open(os.path.join(d, "cometbft", "data", recovery.PVS)).read()


def test_yapnode(tmp):
    tb.Stubs().install()            # verify-state: height 42 (the manifest height)
    running = []
    yapnode.running_node_dirs = lambda: list(running)
    key = os.path.join(tmp, "pv.json")
    peers = ["http://p1", "http://p2"]

    # --- handover
    src = os.path.join(tmp, "v0")
    tb.make_node(src)                # signing state height 40, database 42
    key_text = open(os.path.join(src, "cometbft", "config", "priv_validator_key.json")).read()
    write(key, key_text)
    full = os.path.join(tmp, "f0")
    tb.make_node(full)
    rec = json.load(open(os.path.join(full, "node.json")))
    rec["role"] = "full"
    json.dump(rec, open(os.path.join(full, "node.json"), "w"))
    ok, msg = refused(lambda: yapnode.backup(full, os.path.join(tmp, "f.tar"), handover=True), "for validators")
    check(ok and not os.path.exists(os.path.join(tmp, "f.tar")), f"handover of a full node refused: {msg[:60]}")

    bad = os.path.join(tmp, "vbad")
    tb.make_node(bad)
    write(os.path.join(bad, "cometbft", "data", recovery.PVS), '{"height": "40"}')
    ok, msg = refused(lambda: yapnode.backup(bad, os.path.join(tmp, "bad.tar"), handover=True), "handover refused",
                      "field 'round' missing")
    check(ok and not os.path.exists(os.path.join(tmp, "bad.tar")) and recovery.retired(
        os.path.join(bad, "cometbft", "data")) is None, f"handover with a broken state: no archive, not retired: {msg[:90]}")

    zero = os.path.join(tmp, "vzero")
    tb.make_node(zero)
    write(os.path.join(zero, "cometbft", "data", recovery.PVS), '{"height": "0", "round": 0, "step": 0}')
    ok, msg = refused(lambda: yapnode.backup(zero, os.path.join(tmp, "zero.tar"), handover=True), "signing state is zero")
    check(ok and not os.path.exists(os.path.join(tmp, "zero.tar")) and recovery.retired(
        os.path.join(zero, "cometbft", "data")) is None, f"handover of a zero state with history refused: {msg[:80]}")

    # a handover archive never exists while its source is not retired (M2.8.5 OPS-2)
    ro = os.path.join(tmp, "vro")
    tb.make_node(ro)
    ro_data = os.path.join(ro, "cometbft", "data")
    os.chmod(ro_data, 0o555)
    try:
        ok, msg = refused(lambda: yapnode.backup(ro, os.path.join(tmp, "ro.tar"), handover=True), "not writable")
    finally:
        os.chmod(ro_data, 0o700)
    check(ok and not os.path.exists(os.path.join(tmp, "ro.tar")) and recovery.retired(ro_data) is None,
          f"handover of a read-only source refused before any archive: {msg[:70]}")
    real_retire = recovery.write_retired

    def failing_retire(*a, **k):
        raise OSError(28, "No space left on device")
    recovery.write_retired = failing_retire
    try:
        ok, msg = refused(lambda: yapnode.backup(ro, os.path.join(tmp, "ro2.tar"), handover=True), "archive was removed")
    finally:
        recovery.write_retired = real_retire
    check(ok and not os.path.exists(os.path.join(tmp, "ro2.tar")) and recovery.retired(ro_data) is None,
          f"retiring failed: the archive is removed, the source keeps its state: {msg[:80]}")

    arch = os.path.join(tmp, "v0-handover.tar")
    m = yapnode.backup(src, arch, handover=True)
    marker = recovery.retired(os.path.join(src, "cometbft", "data"))
    check(m["includes_private_keys"] and m["handover"]["signing_state"]["height"] == 40,
          f"handover archive: keys and the signing state recorded: {m['handover']}")
    check(marker and marker["reason"] == "handover" and marker["archive_sha256"] == yapnode.sha256_file(arch),
          f"source retired with the archive's hash: {marker}")
    ok, msg = refused(lambda: yapnode.backup(src, os.path.join(tmp, "again.tar"), handover=True), "retired")
    check(ok and not os.path.exists(os.path.join(tmp, "again.tar")), f"a retired node cannot hand over again: {msg[:60]}")
    after = os.path.join(tmp, "after-retire.tar")
    yapnode.backup(src, after, include_keys=True)    # data backup of a retired node: allowed, never as validator

    # restore --handover
    c = Chain(40)
    c.add_peer(peers[0], "1" * 40)
    c.add_peer(peers[1], "2" * 40)
    use(c)
    dst = os.path.join(tmp, "v0-new")
    ok, msg = refused(lambda: yapnode.restore(arch, dst, "validator", handover=True), "--no-peers")
    check(ok and not os.path.exists(dst) and not os.path.exists(yapnode.consumed_record_path(arch)),
          f"handover restore without peers needs --no-peers (M2.8.5 OPS-1): {msg[:80]}")
    arch_copy = os.path.join(tmp, "copied-elsewhere.tar")      # the same archive on another host
    shutil.copyfile(arch, arch_copy)
    yapnode.restore(arch, dst, "validator", handover=True, peers=peers)
    used = json.load(open(yapnode.consumed_record_path(arch)))
    check(used["restored_into"] == os.path.abspath(dst) and used["archive_sha256"] == yapnode.sha256_file(arch),
          f"a handover restore records the archive's use: {used}")
    ok, msg = refused(lambda: yapnode.restore(arch, os.path.join(tmp, "again"), "validator", handover=True, peers=peers),
                      "single-use")
    check(ok and not os.path.exists(os.path.join(tmp, "again")),
          f"a handover archive restores once (M2.8.5 OPS-1): {msg[:80]}")
    check(json.loads(pvs_of(dst)) == {"height": "40", "round": 0, "step": 3},
          f"handover restore keeps the archived signing state exactly: {pvs_of(dst)}")
    check(recovery.retired(os.path.join(dst, "cometbft", "data")) is None, "the restored node is not retired")
    check(yapnode.configured_double_sign_check(os.path.join(dst, "cometbft", "config", "config.toml")) == 0,
          "handover restore does not set double_sign_check_height (its own signatures would block it)")
    ok, msg = refused(lambda: yapnode.restore(after, os.path.join(tmp, "r1"), "validator", handover=True),
                      "RETIRED node")
    check(ok and not os.path.exists(os.path.join(tmp, "r1")), f"archive of a retired node refused as validator: {msg[:70]}")
    yapnode.restore(after, os.path.join(tmp, "r1full"), "full")
    check(recovery.retired(os.path.join(tmp, "r1full", "cometbft", "data")) is None,
          "the same archive restores as a full node without the marker")
    plain = os.path.join(tmp, "plain.tar")
    src2 = os.path.join(tmp, "v2")
    tb.make_node(src2)
    yapnode.backup(src2, plain, include_keys=True)
    ok, msg = refused(lambda: yapnode.restore(plain, os.path.join(tmp, "r2"), "validator", handover=True),
                      "backup --handover")
    check(ok and not os.path.exists(os.path.join(tmp, "r2")), f"--handover needs a handover archive: {msg[:70]}")
    ok, msg = refused(lambda: yapnode.restore(arch, os.path.join(tmp, "r3"), "validator", handover=True,
                                              signing_floor=99), "no trusted signing-state evidence")
    check(ok and not os.path.exists(os.path.join(tmp, "r3")), f"--handover with a floor refused: {msg[:60]}")
    c.grow(2, signers=OTHERS + [KEY])   # the restored instance (or the retired source) signed 41, 42
    c.grow(30, signers=OTHERS)          # ... and the key is absent from the last 30 commits
    ok, msg = refused(lambda: yapnode.restore(arch_copy, os.path.join(tmp, "r4"), "validator", handover=True,
                                              peers=peers), "started again")
    check(ok and not os.path.exists(os.path.join(tmp, "r4")) and "[41, 42]" in msg,
          f"a copied archive: every commit since the snapshot is checked, not only the last {recovery.DEFAULT_WINDOW} "
          f"(M2.8.5 OPS-1): {msg[:100]}")
    nop = os.path.join(tmp, "nopeers.tar")
    src3 = os.path.join(tmp, "v3h")
    tb.make_node(src3)
    yapnode.backup(src3, nop, handover=True)
    yapnode.restore(nop, os.path.join(tmp, "single"), "validator", handover=True, no_peers=True)
    check(os.path.exists(yapnode.consumed_record_path(nop)), "--no-peers (single validator): restored and recorded")

    # --- the removed floor restore: refused in every form, nothing written (M2.8.4d Phase 0)
    live = Chain(50)
    live.add_peer(peers[0], "1" * 40)
    live.add_peer(peers[1], "2" * 40)
    for h in range(41, 51):
        live.signers[h] = set(OTHERS)       # the key absent from every recent commit; the network advances
    grow_later(live, 4)
    use(live)
    before = pvs_of(src2)
    forms = {"r5": dict(),
             "r6": dict(validator_key=key, signing_floor=100, original_decommissioned=True),
             "r7": dict(validator_key=key, signing_floor=100, original_decommissioned=True, peers=peers),
             "r8": dict(validator_key=key, signing_floor=10_000, original_decommissioned=True, peers=peers, window=50)}
    for name, kw in forms.items():
        ok, msg = refused(lambda: yapnode.restore(plain, os.path.join(tmp, name), "validator", **kw),
                          "no trusted signing-state evidence")
        check(ok and not os.path.exists(os.path.join(tmp, name)) and pvs_of(src2) == before,
              f"validator restore of an ordinary backup {sorted(kw)}: refused, nothing written: {msg[:70]}")

    # --- a zero signing state with CometBFT history and the application database lost (M2.8.5 OPS-4): the missing
    # database is "unknown", not height 0, so neither recovery-check nor resync accepts it without peers
    use(Chain(40))
    zl = os.path.join(tmp, "vzero-lost")
    tb.make_node(zl)
    write(os.path.join(zl, "cometbft", "data", recovery.PVS), '{"height": "0", "round": 0, "step": 0}')
    os.remove(os.path.join(zl, "yapd", "data", "data.mdb"))
    out = yapnode.recovery_check(zl)
    check(out["verdict"] == "refuse" and out["facts"]["app_height"] is None and
          any("give --peer" in r for r in out["reasons"]), f"recovery-check: zero state, database lost: {out['reasons']}")
    ok, msg = refused(lambda: yapnode.resync(zl), "give --peer")
    check(ok and os.path.exists(os.path.join(zl, "cometbft", "data", "blockstore.db")),
          f"resync: zero state, database lost, no peers: refused, nothing moved: {msg[:80]}")
    fresh = os.path.join(tmp, "vfresh")    # never started: only the signing state in cometbft/data
    tb.make_node(fresh)
    write(os.path.join(fresh, "cometbft", "data", recovery.PVS), '{"height": "0", "round": 0, "step": 0}')
    shutil.rmtree(os.path.join(fresh, "cometbft", "data", "blockstore.db"))
    os.remove(os.path.join(fresh, "yapd", "data", "data.mdb"))
    out = yapnode.recovery_check(fresh)
    check(not any("give --peer" in r for r in out["reasons"]), f"a never-started validator is not refused: {out}")

    # --- a held yapd lock is a running node, not a broken database (M2.8.5 OPS-6): resync never quarantines it
    lk = os.path.join(tmp, "vlocked")
    tb.make_node(lk)
    lock_fd = os.open(os.path.join(lk, "yapd", "data", "yap.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        ok, msg = refused(lambda: yapnode.resync(lk), "is held")
        check(ok and os.path.exists(os.path.join(lk, "yapd", "data", "data.mdb")) and
              not os.path.exists(os.path.join(lk, "quarantine")), f"resync of a live database refused: {msg[:80]}")
        out = yapnode.recovery_check(lk)
        check(out["verdict"] == "refuse" and any("stop that yapd" in r for r in out["reasons"]),
              f"recovery-check of a live database: refuse, not 'needs a resync': {out['reasons']}")
    finally:
        os.close(lock_fd)
    check(yapnode.same_dir(lk, os.path.join(tmp, ".", "vlocked")), "node directories compare by real path")
    lock_fd = os.open(os.path.join(lk, "yapd", "data", "yap.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        ok, msg = refused(lambda: yapnode.retire(lk, "test"), "is held")
        check(ok and recovery.retired(os.path.join(lk, "cometbft", "data")) is None,
              f"retire while a yapd holds the database: refused (M2.8.5 OPS-L): {msg[:60]}")
    finally:
        os.close(lock_fd)

    # --- signing-floor: raised only on top of an existing, non-zero state (never synthesized)
    fl = os.path.join(tmp, "vfloor")
    tb.make_node(fl)
    fc = Chain(40)
    fc.add_peer(peers[0], "1" * 40)
    fc.add_peer(peers[1], "2" * 40)
    use(fc)
    ok, msg = refused(lambda: yapnode.signing_floor(fl, 90), "give --peer")
    check(ok and json.loads(pvs_of(fl))["height"] == "40", f"floor without peers refused (M2.8.5 OPS-5): {msg[:60]}")
    yapnode.signing_floor(fl, 90, peers)
    check(json.loads(pvs_of(fl)) == recovery.floor_state(90), f"floor raised on an existing state: {pvs_of(fl)}")
    check(json.load(open(os.path.join(fl, "node.json")))["signing_floors"][-1]["height"] == 90, "the floor is recorded")
    yapnode.signing_floor(fl, 50, peers)
    check(json.loads(pvs_of(fl)) == recovery.floor_state(90), "never lowered")
    write(os.path.join(fl, "cometbft", "data", recovery.PVS), '{"height": "0", "round": 0, "step": 0}')
    # refused either as zero or because the peers show the key above it: never raised
    ok, msg = refused(lambda: yapnode.signing_floor(fl, 90, peers), "signing floor refused")
    check(ok and json.loads(pvs_of(fl))["height"] == "0", f"floor on a zero state refused: {msg[:70]}")
    os.remove(os.path.join(fl, "cometbft", "data", recovery.PVS))
    ok, msg = refused(lambda: yapnode.signing_floor(fl, 90, peers), "missing")
    check(ok and not os.path.exists(os.path.join(fl, "cometbft", "data", recovery.PVS)),
          f"floor on a missing state refused, nothing created: {msg[:70]}")
    # a stale state (a VM snapshot: the key signed above it) is never raised: that would hide the staleness
    st = os.path.join(tmp, "vstale")
    tb.make_node(st)                      # signing state 40
    fc.grow(3, signers=OTHERS + [KEY])    # the lost instance signed 41..43
    ok, msg = refused(lambda: yapnode.signing_floor(st, 100, peers), "signing floor refused")
    check(ok and json.loads(pvs_of(st))["height"] == "40", f"floor on a stale state refused (M2.8.5 OPS-5): {msg[:90]}")
    yapnode.retire(st, "decommissioned for the test")
    ok, msg = refused(lambda: yapnode.signing_floor(st, 100, peers), "RETIRED")
    check(ok, f"floor on a retired node refused: {msg[:60]}")
    yapnode.double_sign_check(src2, 7)
    check(yapnode.configured_double_sign_check(os.path.join(src2, "cometbft", "config", "config.toml")) == 7,
          "double-sign-check sets the start-up check")
    yapnode.double_sign_check(src2, 0)

    # --- resync, retire, recovery-check
    n = os.path.join(tmp, "v3")
    tb.make_node(n)
    before = pvs_of(n)
    r = yapnode.resync(n)
    check(pvs_of(n) == before and sorted(os.listdir(os.path.join(n, "cometbft", "data"))) == [recovery.PVS] and
          os.listdir(os.path.join(n, "yapd", "data")) == [] and os.path.isdir(r["quarantine"]),
          f"resync keeps only the signing state, quarantines the rest: {r['moved']}")
    z = os.path.join(tmp, "v4")
    tb.make_node(z)
    write(os.path.join(z, "cometbft", "data", recovery.PVS), '{"height": "0", "round": 0, "step": 0}')
    ok, msg = refused(lambda: yapnode.resync(z), "signing state is zero")
    check(ok and os.path.exists(os.path.join(z, "yapd", "data", "data.mdb")), f"zero state + history: resync refused: {msg[:80]}")
    os.remove(os.path.join(z, "cometbft", "data", recovery.PVS))
    ok, msg = refused(lambda: yapnode.resync(z), "missing")
    check(ok and not os.path.exists(os.path.join(z, "quarantine")), f"missing signing state: resync refused: {msg[:60]}")

    k = os.path.join(tmp, "v5")
    tb.make_node(k)
    out = yapnode.recovery_check(k)
    check(out["verdict"] == "resync" and "not performed" in out["peer_scan"],
          f"no CometBFT state db in the fixture: verdict resync, peer scan not performed: {out['verdict']}")
    write(os.path.join(k, "cometbft", "data", "state.db", "1.ldb"), "s")
    check(yapnode.recovery_check(k)["verdict"] == "start", "complete node: verdict start")
    stale = Chain(50)
    stale.add_peer(peers[0], "1" * 40)
    stale.add_peer(peers[1], "2" * 40)
    use(stale)
    out = yapnode.recovery_check(k, peers)
    check(out["verdict"] == "refuse" and any("stale" in x for x in out["reasons"]),
          f"signing state 40 but peers show the key at 41..50: refuse: {out['reasons'][:1]}")
    yapnode.retire(k, "decommissioned for the test")
    out = yapnode.recovery_check(k)
    check(out["verdict"] == "refuse" and any("retired" in x for x in out["reasons"]), "retired: refuse")
    os.remove(os.path.join(k, "cometbft", "config", "priv_validator_key.json"))
    out = yapnode.recovery_check(k)
    check(any("generate a NEW key" in x for x in out["reasons"]), "missing key: refuse with the H-b explanation")
    running[:] = [src]
    ok, msg = refused(lambda: yapnode.restore(arch_copy, os.path.join(tmp, "r9"), "validator", handover=True,
                                              no_peers=True), "never run two validators")
    check(ok, f"handover restore while the same key runs on this host: refused: {msg[:70]}")
    running[:] = []


def test_cli():
    """The command line as operators run it: under `python3 -I` the script's directory is not on sys.path."""
    import subprocess
    tool = os.path.normpath(os.path.join(HERE, "..", "..", "scripts", "ops", "yapnode.py"))
    for cmd in ("recovery-check", "resync", "retire", "double-sign-check", "restore", "backup"):
        r = subprocess.run([sys.executable, "-I", tool, cmd, "--help"], capture_output=True, text=True)
        check(r.returncode == 0, f"yapnode.py {cmd} --help under python3 -I: rc {r.returncode} {r.stderr[-200:]}")


def main():
    test_cli()
    with tempfile.TemporaryDirectory(prefix="yap-recovery-") as tmp:
        test_signing_state(tmp)
        test_check_start(tmp)
        test_quarantine(tmp)
        test_peers()
        test_identity_reuse_and_handover()
        test_yapnode(tmp)
    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("recovery ops: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
