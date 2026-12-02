#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Storage operations of scripts/ops/yapnode.py (M2.8.3, ADR-0032), without Docker: container calls are stubs.

    test_storage_ops.py

- map size and threshold bounds;
- the storage section of `status`: per-component disk use, the file system level, yapd's map assessment from
  storage-status.json (fresh, stale, written while yapd is stopped, missing, unreadable), and that storage health
  is reported separately from process and consensus fields;
- `storage-expand` refuses invalid sizes and running nodes, passes the request to `yap storage expand` with the
  yapd directory mounted read-write, and raises (never lowers) YAPD_MAP_SIZE_MIB in compose.env;
- backup and restore refuse to start when the destination lacks space, and write nothing.
"""
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "ops"))
sys.path.insert(0, HERE)
import yapnode  # noqa: E402
import test_backup_archive as tba  # noqa: E402  (node fixtures and Docker stubs)

FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def raises(fn, *a, contains=""):
    try:
        fn(*a)
    except yapnode.OpsError as e:
        return contains in str(e)
    return False


def status_file(d, **over):
    st = {"format": "yap-storage-status/1", "unix_ms": int(time.time() * 1000), "height": 7, "pid": 1,
          "level": "warning", "map_level": "warning", "fs_level": "ok", "disk_limited": False, "warn_percent": 80,
          "critical_percent": 90, "capacity_bytes": 16 << 30, "map_utilization": 0.80, "projected_utilization": 0.85,
          "headroom_bytes": 1 << 30,
          "free_pages": 10, "reusable_free_pages": 4}
    st.update(over)
    with open(os.path.join(d, "yapd", "storage-status.json"), "w") as f:
        json.dump(st, f)


def main():
    base = tempfile.mkdtemp(prefix="yap-storage-ops-")
    try:
        # bounds
        check(yapnode.check_map_mib("16384") == 16384, "map size 16384 MiB accepted")
        for bad in (15, 1048577, "x", None):
            check(raises(yapnode.check_map_mib, bad), f"map size {bad!r} refused")
        check(yapnode.check_thresholds(80, 90) == (80, 90), "thresholds 80/90 accepted")
        for w, c in ((90, 90), (0, 50), (50, 101), (95, 90)):
            check(raises(yapnode.check_thresholds, w, c), f"thresholds {w}/{c} refused")

        # storage section
        d = os.path.join(base, "node")
        tba.make_node(d)
        os.makedirs(os.path.join(d, "cometbft", "data", "cs.wal"))
        with open(os.path.join(d, "cometbft", "data", "cs.wal", "wal"), "wb") as f:
            f.write(os.urandom(5000))
        avail, total = yapnode.free_space(d)
        fs_pct = (1 - avail / total) * 100
        warn = min(98, max(2, int(fs_pct) + 1))  # put the file system just below the warning level
        yapnode.update_compose_env(d, {"YAPD_STORAGE_WARN_PERCENT": warn, "YAPD_STORAGE_CRITICAL_PERCENT": warn + 1,
                                       "YAPD_MAP_SIZE_MIB": 16384})
        st = yapnode.storage_section(d, yapd_running=None)
        check(st["map"]["level"] == "unknown" and "no storage-status.json" in st["map"]["error"], "no status file: unknown")
        check(st["level"] == "unknown", f"overall unknown without a map assessment: {st['level']}")
        c = st["components"]
        check(c["yapd.data.mdb"]["logical"] == 8192 and c["cometbft.cs.wal"]["logical"] == 5000,
              "per-component sizes (data.mdb, cs.wal)")
        check(c["cometbft.data.total"]["logical"] >= 3000 + 5000 and c["node.total"]["logical"] > c["cometbft.data.total"]["logical"],
              "totals include the components")
        check(st["fs"]["level"] == "ok" and st["fs"]["available_bytes"] > 0, f"file system level {st['fs']}")
        check(st["configured_map_size_mib"] == 16384, "configured map size from compose.env")
        status_file(d)
        st = yapnode.storage_section(d, yapd_running=True)
        check(st["map"]["level"] == "warning" and st["level"] == "warning" and not st["map"]["stale"],
              f"fresh status: the map level counts ({st['level']})")
        check(st["map"]["reusable_free_pages"] == 4, "reusable free pages reported")
        st = yapnode.storage_section(d, yapd_running=False)
        check(st["map"]["stale"] and st["map"]["level"] == "unknown", "status of a stopped yapd is stale")
        # at the production heartbeat an idle node rewrites the file only every 5 min (M2.8.5 ST-2)
        with open(os.path.join(d, "cometbft", "config", "config.toml"), "a") as f:
            f.write('[consensus]\ncreate_empty_blocks_interval = "5m"\n')
        status_file(d, unix_ms=int((time.time() - 290) * 1000), map_level="ok")
        st = yapnode.storage_section(d, yapd_running=True)
        check(not st["map"]["stale"] and st["map"]["stale_after_s"] == 480 and st["map"]["level"] == "ok",
              f"a 290 s old status at the 5 min heartbeat is not stale: {st['map'].get('stale_after_s')}")
        status_file(d, unix_ms=int((time.time() - 500) * 1000), map_level="ok")
        st = yapnode.storage_section(d, yapd_running=True)
        check(st["map"]["stale"], "older than heartbeat + 180 s: stale")
        status_file(d, unix_ms=int((time.time() - 3600) * 1000), map_level="ok")
        st = yapnode.storage_section(d, yapd_running=True)
        check(st["map"]["stale"] and st["level"] == "unknown", "an hour-old status is stale, not 'ok'")
        status_file(d, map_level="critical")
        yapnode.update_compose_env(d, {"YAPD_STORAGE_WARN_PERCENT": 1, "YAPD_STORAGE_CRITICAL_PERCENT": 2})
        st = yapnode.storage_section(d, yapd_running=True)
        if fs_pct >= 2:
            check(st["fs"]["level"] == "critical" and st["level"] == "critical", "file system above critical")
        with open(os.path.join(d, "yapd", "storage-status.json"), "w") as f:
            f.write("{not json")
        st = yapnode.storage_section(d, yapd_running=True)
        check(st["map"]["level"] == "unknown" and "unreadable" in st["map"]["error"], "unreadable status file")
        row = {"node": "v0", "role": "validator", "containers": {}, "rpc_ready": False, "error": "x", "storage": st}
        line = yapnode._storage_line(row)
        check(line.strip().startswith("storage=") and "cometbft" in line, f"status line: {line.strip()[:80]}")

        # storage-expand
        calls = []

        def fake_yap(args, mounts=(), uid=None, gid=None, network="none", input_text=None, check=True):
            calls.append((args, mounts))

            class R:
                returncode = 0
                stdout = "verify_before: ok\nverify_after: ok\nstatus: expanded\nmap_size_mib: 32768\nheight: 7\n"
                stderr = ""
            return R()
        yapnode.yap = fake_yap
        running = {"v": True}
        yapnode.require_stopped = lambda dd: (_ for _ in ()).throw(yapnode.OpsError("running")) if running["v"] else None
        check(raises(yapnode.storage_expand, d, 32768, contains="running"), "expand refuses a running node")
        running["v"] = False
        check(raises(yapnode.storage_expand, d, 15), "expand refuses an invalid size")
        yapnode.update_compose_env(d, {"YAPD_MAP_SIZE_MIB": 16384})
        res = yapnode.storage_expand(d, 32768)
        args, mounts = calls[-1]
        check(args[-3:] == ["expand", "--map-size-mib", "32768"] and mounts[0][2] == "rw" and mounts[0][1] == yapnode.YAPD,
              f"yap storage expand called with the yapd directory read-write: {args} {mounts}")
        check(res["status"] == "expanded" and yapnode.read_compose_env(d)["YAPD_MAP_SIZE_MIB"] == "32768",
              "compose.env raised to the new size")
        yapnode.update_compose_env(d, {"YAPD_MAP_SIZE_MIB": 65536})
        yapnode.storage_expand(d, 32768)
        check(yapnode.read_compose_env(d)["YAPD_MAP_SIZE_MIB"] == "65536", "compose.env never lowered")

        # backup / restore capacity
        tba.Stubs().install()
        out = os.path.join(base, "b.tar")
        real_free = yapnode.free_space
        yapnode.free_space = lambda p: (1024, 1 << 30)
        check(raises(yapnode.backup, d, out, contains="only 1024 bytes are available"), "backup refuses without space")
        check(not os.path.exists(out) and not os.path.exists(out + ".partial"), "nothing written by a refused backup")
        yapnode.free_space = real_free
        yapnode.backup(d, out)
        check(os.path.exists(out), "backup with space succeeds")
        yapnode.free_space = lambda p: (1024, 1 << 30)
        target = os.path.join(base, "restored")
        check(raises(yapnode.restore, out, target, "full", contains="the restore needs"), "restore refuses without space")
        check(not os.path.exists(target) and not [x for x in os.listdir(base) if ".restore-" in x],
              "nothing written by a refused restore")
        yapnode.free_space = real_free
    finally:
        shutil.rmtree(base, ignore_errors=True)
    if FAILS:
        print(f"{len(FAILS)} FAILED")
        return 1
    print("storage operations: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
