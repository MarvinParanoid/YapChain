#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed guards of `yapnode.py restore --as validator` (audit M2.8.1 M9; part of H3), without Docker:
the container calls are stubbed, everything happens in a temporary directory.

    test_restore_validator.py

Since M2.8.4d (Phase 0) a validator identity is restored only from a handover archive: its signing state is the
identity's own last one, from the stopped source that was then retired. Every form of the former floor restore
(key file, floor, decommission statement, peers) is refused, whatever the floor, and a restore while another
running node on this host uses the same validator address is refused. Refused restores leave no node directory
behind and change no signing state. A handover restore keeps the archived signing state exactly.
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
    # The network: two independent peers at height 30; the original (A…) signed up to 20 and stopped. Everything
    # the peers show is favourable, and it still is not evidence of what the original signed.
    chain = tro.Chain(30, {h: set(tro.OTHERS) for h in range(21, 31)})
    chain.add_peer(PEERS[0], "1" * 40)
    chain.add_peer(PEERS[1], "2" * 40)
    tro.use(chain)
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
        state_before = open(os.path.join(src, "cometbft", "data", "priv_validator_state.json")).read()

        def restore(target, **kw):
            return lambda: yapnode.restore(arch, os.path.join(tmp, target), "validator", **kw)

        cases = {
            "t1": dict(validator_key=key, signing_floor=10, original_decommissioned=True, peers=PEERS),
            "t2": dict(validator_key=key, signing_floor=42, original_decommissioned=True, peers=PEERS),
            "t3": dict(validator_key=key, signing_floor=1_000_000, original_decommissioned=True, peers=PEERS),
            "t4": dict(validator_key=key, signing_floor=50),
            "t5": dict(),
            "t6": dict(handover=True),               # an ordinary backup is not a handover archive
        }
        for name, kw in cases.items():
            ok, msg = refused(restore(name, **kw), "no trusted signing-state evidence")
            check(ok and not os.path.exists(os.path.join(tmp, name)),
                  f"ordinary backup as validator {sorted(kw)}: refused, nothing written: {msg[:90]}")
        check(open(os.path.join(src, "cometbft", "data", "priv_validator_state.json")).read() == state_before,
              "the source's signing state is untouched")

        # Handover: the only identity-reuse path.
        hsrc = os.path.join(tmp, "v0")
        tb.make_node(hsrc)
        harch = os.path.join(tmp, "v0-handover.tar")
        yapnode.backup(hsrc, harch, handover=True)
        twin = os.path.join(tmp, "twin")
        os.makedirs(twin)
        with open(os.path.join(twin, "node.json"), "w") as f:
            json.dump(tb.node_record(), f)          # same validator address as the archive
        running[:] = [twin]
        ok, msg = refused(lambda: yapnode.restore(harch, os.path.join(tmp, "h1"), "validator", handover=True,
                                                  peers=PEERS), "never run two validators with one key")
        check(ok and not os.path.exists(os.path.join(tmp, "h1")), f"a local twin signer refused: {msg[:80]}")
        running[:] = []
        yapnode.restore(harch, os.path.join(tmp, "h2"), "validator", handover=True, peers=PEERS)
        pvs = json.load(open(os.path.join(tmp, "h2", "cometbft", "data", "priv_validator_state.json")))
        check(pvs == {"height": "40", "round": 0, "step": 3}, f"handover restore keeps the archived state: {pvs}")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("validator restore guards: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
