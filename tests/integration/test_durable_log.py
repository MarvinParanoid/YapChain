#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic-log tests of the durable-history oracle (tests/integration/durable_log.py; audit M2.8.1 L3).

    test_durable_log.py

The X8 race (SIGKILL after the durable write, before the Commit line) must pass with that height recorded
as unlogged; re-application, skipped heights, rollbacks, two unlogged heights, a lost database, InitChain
twice, a Commit before any start-up line and a root mismatch must fail.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import durable_log as dl  # noqa: E402

FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def R(h):
    return f"{h:064x}"


def start(h):
    return f"2026-11-27T00:00:00.000Z yapd: chain yapchain-x-1 at height {h}, state root {R(h)}\n"


def commit(h, root=None):
    return f"2026-11-27T00:00:00.000Z yapd: Commit: height {h}, app_hash {root or R(h)}\n"


EMPTY = "2026-11-27T00:00:00.000Z yapd: empty database: waiting for InitChain\n"
INIT = f"2026-11-27T00:00:00.000Z yapd: InitChain: genesis {'ee' * 32}, app_hash {R(0)}\n"


def run(text):
    try:
        return dl.durable_history(text, "n"), None
    except dl.DurableLogError as e:
        return None, str(e)


def main():
    fresh = EMPTY + INIT + "".join(commit(h) for h in range(1, 30))
    h, e = run(fresh)
    check(e is None and h.tip == (29, R(29)) and h.contiguous() and not h.unlogged, f"normal run: {e}")

    # X8: SIGKILL after the durable write of 30, before its Commit line; restart reports 30 from the database.
    h, e = run(fresh + start(30) + "".join(commit(x) for x in range(31, 35)))
    check(e is None and h.tip == (34, R(34)) and h.unlogged == {30} and h.contiguous(),
          f"durable commit without a Commit line is recognised (unlogged 30): {e}")
    # crash before the durable write (C1): restart at the last durable height
    h, e = run(fresh + start(29) + commit(30))
    check(e is None and h.tip == (30, R(30)) and not h.unlogged, f"crash before the durable write: {e}")
    # clean restarts
    h, e = run(fresh + start(29) + start(29) + commit(30))
    check(e is None and h.tip[0] == 30, f"repeated clean restarts: {e}")
    # an existing (restored) database: history starts at its height
    h, e = run(start(158) + commit(159) + commit(160))
    check(e is None and h.baseline == 158 and h.tip[0] == 160, f"existing database baseline: {e}")

    for name, text, want in [
        ("re-application of a committed height", fresh + start(30) + commit(30), "committed twice"),
        ("re-application after an unlogged commit", fresh + start(30) + commit(30), "committed twice"),
        ("height applied twice without restart", fresh + commit(29), "committed twice"),
        ("skipped height", fresh + commit(31), "skipped"),
        ("rollback", fresh + start(27), "went back"),
        ("two unlogged heights", fresh + start(31), "missing"),
        ("root mismatch at a clean restart", fresh + start(29).replace(R(29), R(99)), "with root"),
        ("database lost after a history", fresh + EMPTY, "empty database after"),
        ("InitChain twice", fresh + INIT, "InitChain without"),
        ("Commit before any start-up line", commit(1), "before any start-up"),
        ("start-up after empty without InitChain", EMPTY + start(5), "after an empty database"),
    ]:
        _, e = run(text)
        check(e is not None and want in e, f"{name} fails: {e}")
    h, e = run("")
    check(e is None and h.last is None and h.starts == 0, "an empty log yields no durable height (callers require one)")
    try:
        h.tip
        check(False, "tip of an empty history must raise")
    except dl.DurableLogError:
        check(True, "tip of an empty history raises")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("durable log oracle: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
