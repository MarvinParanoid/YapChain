# SPDX-License-Identifier: Apache-2.0
"""Measurements for M2.8.2: per-component disk usage, LMDB page accounting, process CPU/RSS/IO, block scans.

Disk usage is reported in three views per file: `logical` (st_size), `allocated` (st_blocks * 512) and, for
LMDB, `live`/`free` pages from mdb_stat. Experiment directories are created with btrfs compression disabled
(`chattr +m`), so `allocated` approximates physical consumption on an uncompressed filesystem (ext4 VPS).
"""
import base64
import os
import re
import subprocess
import time

CLK_TCK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")


def tree_usage(path):
    """{logical, allocated, files} of a file or directory tree (no symlink following)."""
    logical = allocated = files = 0
    if not os.path.exists(path):
        return {"logical": 0, "allocated": 0, "files": 0}
    if os.path.isfile(path):
        st = os.lstat(path)
        return {"logical": st.st_size, "allocated": st.st_blocks * 512, "files": 1}
    for root, _, names in os.walk(path):
        for n in names:
            try:
                st = os.lstat(os.path.join(root, n))
            except FileNotFoundError:
                continue
            logical += st.st_size
            allocated += st.st_blocks * 512
            files += 1
    return {"logical": logical, "allocated": allocated, "files": files}


COMETBFT_PARTS = ("blockstore.db", "state.db", "tx_index.db", "evidence.db", "cs.wal")


def node_usage(meta):
    """Per-component usage of one node (yapd LMDB, each CometBFT database, WAL, the rest)."""
    yhome, chome = meta["yapd_home"], meta["cometbft_home"]
    out = {"yapd.data.mdb": tree_usage(os.path.join(yhome, "data", "data.mdb")),
           "yapd.lock.mdb": tree_usage(os.path.join(yhome, "data", "lock.mdb")),
           "yapd.total": tree_usage(yhome)}
    data = os.path.join(chome, "data")
    known = 0
    for part in COMETBFT_PARTS:
        u = tree_usage(os.path.join(data, part))
        out[f"cometbft.{part}"] = u
        known += u["allocated"]
    total = tree_usage(data)
    out["cometbft.data.total"] = total
    out["cometbft.data.other_allocated"] = total["allocated"] - known
    return out


_KV = re.compile(r"^\s*([A-Za-z][A-Za-z ]+):\s*(\S+)")


def mdb_stat(yapd_home):
    """LMDB accounting from `mdb_stat -e -f -a` (a normal reader: never lockless, never a writer).
    Returns {page_size, map_size, pages_used (high-water mark in the file), free_pages, dbs: {name: {...}}}."""
    path = os.path.join(yapd_home, "data")
    r = subprocess.run(["mdb_stat", "-e", "-f", "-a", path], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return {"error": (r.stderr or r.stdout).strip()[:300]}
    out, dbs, cur = {}, {}, None
    for line in r.stdout.splitlines():
        if line.startswith("Status of "):
            cur = line[len("Status of "):].strip()
            dbs[cur] = {}
            continue
        if line.startswith("Freelist Status"):
            cur = "_freelist"
            dbs[cur] = {}
            continue
        if line.startswith("Environment Info"):
            cur = None
            continue
        m = _KV.match(line)
        if not m:
            continue
        k, v = m.group(1).strip().lower().replace(" ", "_"), m.group(2)
        try:
            v = int(v)
        except ValueError:
            pass
        if cur is None:
            out[k] = v
        else:
            dbs[cur][k] = v
    fl = dbs.pop("_freelist", {})
    ps = out.get("page_size", 4096)
    live = 0
    for name, d in dbs.items():
        d["pages"] = d.get("branch_pages", 0) + d.get("leaf_pages", 0) + d.get("overflow_pages", 0)
        d["bytes"] = d["pages"] * ps
        live += d["pages"]
    return {"page_size": ps, "map_size": out.get("map_size"), "pages_used": out.get("number_of_pages_used"),
            "free_pages": fl.get("free_pages"), "freelist_pages": fl.get("leaf_pages", 0) + fl.get("branch_pages", 0),
            "live_pages": live, "dbs": dbs, "last_txn": out.get("last_transaction_id")}


def proc_stats(pid):
    """CPU seconds, RSS, peak RSS and IO bytes of one process (None if gone)."""
    if not pid:
        return None
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        utime, stime = int(fields[11]), int(fields[12])
        status = {}
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                status[k] = v.strip()
        io = {}
        try:
            with open(f"/proc/{pid}/io") as f:
                for line in f:
                    k, _, v = line.partition(":")
                    io[k] = int(v)
        except PermissionError:
            pass
        kb = lambda s: int(s.split()[0]) * 1024 if s else None
        return {"cpu_s": (utime + stime) / CLK_TCK, "rss": kb(status.get("VmRSS")), "rss_peak": kb(status.get("VmHWM")),
                "read_bytes": io.get("read_bytes"), "write_bytes": io.get("write_bytes")}
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return None


def block_info(net, h, i=0):
    """Header facts and yapd's reward event of block h."""
    b = net.rpc("block", i, height=str(h))["block"]
    hdr = b["header"]
    sigs = b.get("last_commit", {}).get("signatures", []) or []
    # CometBFT saves the block before its ABCI results: right after /status shows h, block_results(h) may not
    # exist yet. Wait for it (bounded) instead of reading a partial picture.
    for attempt in range(50):
        try:
            res = net.rpc("block_results", i, height=str(h))
            break
        except Exception as e:  # noqa: BLE001
            if "could not find results" not in str(e) or attempt == 49:
                raise
            time.sleep(0.1)
    reward = None
    for ev in res.get("finalize_block_events", []) or []:
        if ev.get("type") == "block_reward":
            reward = {a["key"]: int(a["value"]) for a in ev.get("attributes", [])}
    return {"height": h, "time": hdr["time"], "app_hash": hdr["app_hash"], "num_txs": len(b["data"].get("txs") or []),
            "commit_sigs": sum(1 for s in sigs if s.get("block_id_flag") == 2), "proposer": hdr["proposer_address"],
            "reward": reward, "tx_codes": [r.get("code", 0) for r in (res.get("txs_results") or [])]}


def ts(s):
    """RFC 3339 header time -> unix seconds (nanosecond fractions kept to microseconds)."""
    from datetime import datetime, timezone
    s = s.rstrip("Z")
    base, _, frac = s.partition(".")
    return datetime.fromisoformat(base).replace(tzinfo=timezone.utc).timestamp() + (float("0." + frac[:9]) if frac else 0.0)


def classify(blocks, empty_interval_s=None):
    """Class of every block (by height) from the scanned header sequence.

    Header times are BFT time (median of the previous block's commit vote times), so the header of block h
    carries roughly the commit time of h-1. The engine's wait before proposing h is therefore
    wait(h) = time(h+1) - time(h); for the newest block (no successor yet) the observation times are used.
    header_lag_s = when the block was first seen - its header time (large for the first block after a pause).

    user      — contains transactions;
    proof     — empty, and Header(h).AppHash != Header(h-1).AppHash: exactly CometBFT's needProofBlock(h) (the
                state after h-1 differs from the state after h-2), so the engine could not wait for transactions;
    heartbeat — empty, no proof needed, proposed after waiting about create_empty_blocks_interval;
    empty     — empty, no proof needed, not a heartbeat (create_empty_blocks = true without an interval).
    Flag reward_producing: the block minted (yapd block_reward event with minted > 0)."""
    out = {}
    for h in sorted(blocks):
        b = blocks[h]
        prev, nxt = blocks.get(h - 1), blocks.get(h + 1)
        hdr_dt = ts(b["time"]) - ts(prev["time"]) if prev else None
        if nxt:
            wait = ts(nxt["time"]) - ts(b["time"])
        elif prev and "observed_at" in b and "observed_at" in prev:
            wait = b["observed_at"] - prev["observed_at"]
        else:
            wait = None
        if b["num_txs"] > 0:
            c = "user"
        elif h == 1:
            c = "proof"        # initial height: needProofBlock is true by definition
        elif prev is None:
            c = "unknown"
        elif b["app_hash"] != prev["app_hash"]:
            c = "proof"
        elif empty_interval_s and wait is not None and wait >= 0.8 * empty_interval_s:
            c = "heartbeat"
        else:
            c = "empty"
        lag = (b["observed_at"] - ts(b["time"])) if "observed_at" in b else None
        out[h] = {"class": c, "interval_s": wait, "header_interval_s": hdr_dt, "header_lag_s": lag,
                  "reward_producing": bool(b["reward"] and b["reward"].get("minted", 0) > 0)}
    return out


def now():
    return time.time()


def suspended_total():
    """Seconds the host has spent suspended since boot: CLOCK_BOOTTIME counts suspend, CLOCK_MONOTONIC does not.
    A run whose window contains an increase of this value is invalid for time-based measurements."""
    return time.clock_gettime(time.CLOCK_BOOTTIME) - time.clock_gettime(time.CLOCK_MONOTONIC)


class SuspendGuard:
    """Records host suspends during a measurement window (threshold 2 s)."""
    def __init__(self):
        self.start = suspended_total()

    def suspended(self):
        return round(suspended_total() - self.start, 1)

    def ok(self):
        return self.suspended() < 2.0
