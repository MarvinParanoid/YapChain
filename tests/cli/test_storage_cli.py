#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""`yap storage status` and `yap storage expand` (ADR-0032), real binary on a local dev chain.

    test_storage_cli.py <yap>

status: read-only, plain and JSON output agree, thresholds validated.
expand: invalid sizes are usage errors; a smaller size is refused (never shrinks); the same size changes
nothing; a larger size is recorded, verified before and after, with identical height, state root and content
digest; the chain keeps working afterwards; a held writer lock (running yapd or other maintenance) is refused;
the database file does not grow with the map (address space, not disk).
"""
import fcntl
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from clilib import Cli, check, password_file, tmpdir  # noqa: E402

VALIDATOR_PK = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"  # RFC 8032 test key
GIB = 1 << 30


def main(yap):
    d = tmpdir()
    try:
        pw = password_file(d, "correct horse battery staple")
        a = Cli(yap, os.path.join(d, "home"), pw)
        alice = a.kv("keys", "create", "alice")["address"]
        bob = a.kv("keys", "create", "bob")["address"]
        g = os.path.join(d, "genesis.json")
        a.run("genesis", "new", "--account", f"{alice}=50YAP", "--validator", f"{VALIDATOR_PK}:10:{bob}:val-1",
              "--out", g)
        a.run("storage", "status", expect=2)  # no database yet
        a.run("dev", "init", "--genesis", g)
        for _ in range(3):
            a.run("dev", "produce")

        # status
        s = a.kv("storage", "status")
        check(s["capacity_mib"] == "16384", f"default capacity of a new database: {s}")
        check(s["level"] in ("ok", "warning", "critical") and s["map_level"] == "ok", f"levels: {s}")
        check(int(s["file_logical_bytes"]) < (1 << 20), f"the data file is small: {s}")
        check(int(s["table_meta_entries"]) >= 1 and int(s["table_state_entries"]) > 0, f"tables: {s}")
        j = json.loads(a.run("storage", "status", "--json").stdout)
        check(j["format"] == "yap-storage-status/1" and j["capacity_bytes"] == 16 * GIB, f"json: {j}")
        check(j["used_pages"] == int(s["used_pages"]), "plain and JSON output agree")
        a.run("storage", "status", "--warn-percent", "90", "--critical-percent", "80", expect=1)
        a.run("storage", "status", "--warn-percent", "0", expect=1)

        before = a.kv("verify-state")
        # expand: argument errors, shrink, same size
        a.run("storage", "expand", expect=1)
        for bad in ("15", "1048577", "abc", "16GiB"):
            a.run("storage", "expand", "--map-size-mib", bad, expect=1)
        r = a.run("storage", "expand", "--map-size-mib", "8192", expect=2)
        check("never shrunk" in r.stderr, f"shrink refused with a reason: {r.stderr}")
        same = a.kv("storage", "expand", "--map-size-mib", "16384")
        check(same["status"] == "unchanged" and same["verify_before"] == "ok", f"same size: {same}")

        # a held writer lock (as yapd holds it) is refused, and nothing changes
        lock = open(os.path.join(a.home, "data", "yap.lock"), "a+")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = a.run("storage", "expand", "--map-size-mib", "32768", expect=3)
        check("in use" in r.stderr, f"locked database refused: {r.stderr}")
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
        check(a.kv("storage", "status")["capacity_mib"] == "16384", "nothing changed while locked")

        # expand
        e = a.kv("storage", "expand", "--map-size-mib", "32768")
        check(e["status"] == "expanded" and e["verify_before"] == "ok" and e["verify_after"] == "ok", f"expand: {e}")
        check(e["map_size_before_mib"] == "16384" and e["map_size_mib"] == "32768", f"sizes: {e}")
        check(e["height"] == before["height"] and e["state_root"] == before["state_root"], f"same state: {e}")
        after = a.kv("verify-state")
        check(after == before, f"verify-state unchanged: {before} vs {after}")
        s2 = a.kv("storage", "status")
        check(s2["capacity_mib"] == "32768", f"recorded capacity: {s2}")
        check(int(s2["file_logical_bytes"]) <= int(s["file_logical_bytes"]) + 4 * 4096, f"file did not grow: {s2}")
        # a later writer with the smaller default keeps the recorded size, and the chain works
        a.run("dev", "produce")
        check(a.kv("storage", "status")["capacity_mib"] == "32768", "kept after a writer with the 16 GiB default")
        check(int(a.kv("verify-state")["height"]) == int(before["height"]) + 1, "chain continues")
        a.run("storage", "expand", "--map-size-mib", "16384", expect=2)  # smaller than recorded now
        print("storage CLI: OK")
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])
