#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed guards of `yapnode.py restore --as validator` (audit M2.8.1 M9; part of H3), without Docker:
the container calls are stubbed, everything happens in a temporary directory.

    test_restore_validator.py

A signing floor at or below a height the backup itself shows as reached (database height, archived signing
state) is refused — it would protect nothing — instead of being silently ignored; a restore while another
running node on this host uses the same validator address is refused; the existing explicit requirements
(validator key, floor, decommission statement, matching key) stay. A floor above both heights with no
local duplicate still restores and raises the signing state to (F, max round, precommit). Refused restores
leave no node directory behind.
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_backup_archive as tb  # noqa: E402  (shared stubs and node fixture)
import test_recovery_ops as tro  # noqa: E402  (in-memory chain behind fake peers)
yapnode = tb.yapnode
PEERS = ["http://p1", "http://p2"]

FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def refused(fn, want):
    try:
        fn()
    except yapnode.OpsError as e:
        return want in str(e), str(e)
    return False, "accepted"


def main():
    tb.Stubs().install()          # verify-state reports height 42 (the manifest height)
    # The network (M2.8.4d): two independent peers at height 30; the original (A…) signed up to 20 and was
    # decommissioned; every check observes one new commit without it (quorum without this validator).
    chain = tro.Chain(30, {h: set(tro.OTHERS) for h in range(21, 31)})
    chain.add_peer(PEERS[0], "1" * 40)
    chain.add_peer(PEERS[1], "2" * 40)
    tro.use(chain)
    clock, sleep = tro.fake_clock()
    yapnode.recovery.time.monotonic, yapnode.recovery.time.sleep = clock, sleep
    running = []
    yapnode.running_node_dirs = lambda: list(running)
    with tempfile.TemporaryDirectory(prefix="yap-restore-") as tmp:
        src = os.path.join(tmp, "v3")
        tb.make_node(src)          # archived signing state: height 40; database: 42
        arch = os.path.join(tmp, "v3-keys.tar")
        yapnode.backup(src, arch, include_keys=True)
        key = os.path.join(tmp, "pv.json")
        with open(key, "w") as f:
            f.write(open(os.path.join(src, "cometbft", "config", "priv_validator_key.json")).read())

        def restore(target, floor, decom=True, keyfile=key):
            def go():
                tro.grow_later(chain, 4)
                return yapnode.restore(arch, os.path.join(tmp, target), "validator", validator_key=keyfile,
                                       signing_floor=floor, original_decommissioned=decom, peers=PEERS)
            return go

        ok, msg = refused(restore("t1", 10), "not above the heights this backup shows")
        check(ok and not os.path.exists(os.path.join(tmp, "t1")), f"floor below the database height refused: {msg}")
        ok, msg = refused(restore("t2", 42), "database 42, signing state 40")
        check(ok and not os.path.exists(os.path.join(tmp, "t2")), f"floor equal to the backup height refused: {msg}")
        ok, msg = refused(restore("t3", None), "--signing-floor-height")
        check(ok, f"missing floor refused: {msg}")
        ok, msg = refused(restore("t4", 50, decom=False), "--original-decommissioned")
        check(ok, f"missing decommission statement refused: {msg}")

        # Another running node on this host with the same validator address.
        twin = os.path.join(tmp, "twin")
        os.makedirs(twin)
        with open(os.path.join(twin, "node.json"), "w") as f:
            json.dump(tb.node_record(), f)          # same validator address as the backup
        running[:] = [twin]
        ok, msg = refused(restore("t5", 50), "never run two validators with one key")
        check(ok and not os.path.exists(os.path.join(tmp, "t5")), f"a local twin signer refused: {msg}")
        other = os.path.join(tmp, "other")
        os.makedirs(other)
        with open(os.path.join(other, "node.json"), "w") as f:
            json.dump(tb.node_record(validator_address="B" * 40), f)
        running[:] = [other]

        # A floor above both heights, no duplicate: restored with the floor applied.
        restore("t6", 50)()
        pvs = json.load(open(os.path.join(tmp, "t6", "cometbft", "data", "priv_validator_state.json")))
        check(pvs == {"height": "50", "round": yapnode.MAX_ROUND, "step": 3},
              f"floor applied: nothing at or below 50 can be signed: {pvs}")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("validator restore guards: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
