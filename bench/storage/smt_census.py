#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Census of a yapd LMDB database: current vs historical SMT nodes, current state entries, per-block results.

    smt_census.py <yapd data dir> [--json out.json]

Reads the database through `mdb_dump` (an ordinary LMDB reader; run it on a stopped node or a copy).
SMT nodes are stored content-addressed (key = node hash, value = 65 bytes: tag 0x00 leaf / 0x01 internal,
then a, b). Nodes reachable from the current root (metadata last_state_root) form the current tree; every
other node belongs only to past roots (no garbage collection: retained history).
"""
import argparse
import json
import subprocess
import sys

LEAF, INTERNAL = 0, 1
ZERO = bytes(32)


def dump(path, table):
    """{key bytes: value bytes} of one named database (mdb_dump bytevalue format)."""
    r = subprocess.run(["mdb_dump", "-s", table, path], capture_output=True, text=True)
    if r.returncode != 0:
        if "MDB_NOTFOUND" in r.stderr:
            return {}
        raise SystemExit(f"mdb_dump {table}: {r.stderr.strip()}")
    lines = r.stdout.splitlines()
    i = lines.index("HEADER=END") + 1
    out = {}
    while i + 1 < len(lines) and lines[i] != "DATA=END":
        out[bytes.fromhex(lines[i].strip())] = bytes.fromhex(lines[i + 1].strip())
        i += 2
    return out


def census(path):
    smt = dump(path, "smt")
    meta = dump(path, "meta")
    state = dump(path, "state")
    results = dump(path, "results")
    root = None
    for v in meta.values():
        # The metadata record ends with the 32-byte last state root (store_layout.cpp); find it by reachability:
        # the candidate is any 32-byte window that is an SMT node key. Try the tail first.
        for off in range(len(v) - 32, -1, -1):
            cand = v[off:off + 32]
            if cand in smt:
                root = cand
                break
        if root:
            break
    reach = set()
    stack = [root] if root else []
    leaves = 0
    while stack:
        h = stack.pop()
        if h == ZERO or h in reach:
            continue
        node = smt.get(h)
        if node is None:
            raise SystemExit(f"missing SMT node {h.hex()} (corrupt or root detection failed)")
        reach.add(h)
        if node[0] == LEAF:
            leaves += 1
        else:
            stack.append(node[1:33])
            stack.append(node[33:65])
    kv_bytes = lambda d: sum(len(k) + len(v) for k, v in d.items())
    return {"smt_nodes_total": len(smt), "smt_nodes_current": len(reach), "smt_leaves_current": leaves,
            "smt_nodes_historical": len(smt) - len(reach), "smt_payload_bytes_total": kv_bytes(smt),
            "state_entries": len(state), "state_payload_bytes": kv_bytes(state),
            "results_entries": len(results), "results_payload_bytes": kv_bytes(results),
            "root": root.hex() if root else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--json")
    a = ap.parse_args()
    c = census(a.path)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(c, f, indent=2)
    print(json.dumps(c, indent=2))


if __name__ == "__main__":
    sys.exit(main())
