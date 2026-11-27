# SPDX-License-Identifier: Apache-2.0
"""Durable history of a yapd node from its log, for the "every height applied exactly once" oracles of the
live and container tests (audit M2.8.1 L3, L5; X8 in test_live_faults).

A `Commit: height H` line is written AFTER H is durable, so a SIGKILL between the durable write and that line
leaves a durable height without a Commit line. The log line is therefore not the proof of durability. The proof
is the start-up line, which yapd prints from the database itself before it serves anything:

    chain <id> at height H, state root R      (an initialised database: H and R are durable)
    empty database: waiting for InitChain     (nothing durable yet)

The events are replayed in log order as a state machine; the result is the durable history height -> root:
- Commit(H) must follow the previous durable height directly (H = last + 1): a height applied twice
  (re-execution) or a skipped height fails;
- Start(H) must equal the last durable height (clean stop, or a crash before the next durable write) or be
  exactly one above it — the single height that became durable without its Commit line (recorded as
  `unlogged`, its root taken from the start-up line, which the callers still compare with Header(H+1).AppHash);
  anything else (rollback, a gap, a database replaced underneath) fails;
- an empty database after a durable history, InitChain twice, or a Commit before any start-up line fails.
Nothing is ever skipped or retried: an inconsistent log is a test failure, never a reason to ignore a node.
"""
import re

EVENTS = re.compile(
    r"(?P<start>chain \S+ at height (?P<sh>\d+), state root (?P<sr>[0-9a-f]{64}))"
    r"|(?P<empty>empty database: waiting for InitChain)"
    r"|(?P<init>InitChain: genesis [0-9a-f]{64}, app_hash (?P<ir>[0-9a-f]{64}))"
    r"|(?P<commit>Commit: height (?P<ch>\d+), app_hash (?P<cr>[0-9a-f]{64}))")


class DurableLogError(AssertionError):
    pass


class DurableHistory:
    def __init__(self):
        self.roots = {}         # durable height -> state root
        self.unlogged = set()   # heights durable without a Commit line (crash in that window)
        self.last = None        # last durable height (None: no start-up line seen yet)
        self.baseline = None    # first height known from a start-up line of an existing database
        self.starts = 0
        self.commits = 0

    @property
    def tip(self):
        """(last durable height, its root)."""
        if self.last is None or self.last < 0:
            raise DurableLogError("no durable height known")
        return self.last, self.roots[self.last]

    def contiguous(self):
        """Every height from the first known one to the last durable one is present exactly once."""
        hs = sorted(self.roots)
        return bool(hs) and hs == list(range(hs[0], hs[-1] + 1))


def durable_history(text, who="node"):
    hist = DurableHistory()

    def fail(msg):
        raise DurableLogError(f"{who}: {msg}")

    for m in EVENTS.finditer(text):
        if m.group("start"):
            h, r = int(m.group("sh")), m.group("sr")
            hist.starts += 1
            if hist.last is None:
                hist.baseline = h          # an existing database whose earlier history is not in this log
                hist.roots[h] = r
            elif hist.last < 0:
                fail(f"start-up at height {h} after an empty database without InitChain")
            elif h == hist.last:
                if hist.roots.get(h) != r:
                    fail(f"start-up at height {h} with root {r}, but {h} was committed with {hist.roots.get(h)}")
            elif h == hist.last + 1:
                hist.roots[h] = r          # durable, but its Commit line was never written
                hist.unlogged.add(h)
            elif h < hist.last:
                fail(f"durable height went back from {hist.last} to {h} (database rolled back or replaced)")
            else:
                fail(f"start-up at height {h} after durable height {hist.last}: heights {hist.last + 1}..{h - 1} "
                     f"are missing")
            hist.last = h
        elif m.group("empty"):
            hist.starts += 1
            if hist.last is not None and hist.last >= 0:
                fail(f"empty database after durable height {hist.last} (database lost or re-initialised)")
            hist.last = -1
        elif m.group("init"):
            if hist.last != -1:
                fail(f"InitChain without a preceding empty-database start-up (durable height {hist.last})")
            hist.roots[0] = m.group("ir")
            hist.last = 0
        else:
            h, r = int(m.group("ch")), m.group("cr")
            hist.commits += 1
            if hist.last is None or hist.last < 0:
                fail(f"Commit of height {h} before any start-up line or InitChain")
            if h <= hist.last:
                fail(f"height {h} committed twice (durable height already {hist.last})")
            if h != hist.last + 1:
                fail(f"height {h} committed after durable height {hist.last}: heights skipped")
            hist.roots[h] = r
            hist.last = h
    return hist
