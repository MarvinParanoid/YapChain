#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hybrid-production profile in scripts/ops/yapnode.py (M2.8.4c, ADR-0033, D13), without Docker.

    test_profile_ops.py

- `configure` without an explicit heartbeat keeps the one already in config.toml: re-running configure (for
  example after a validator restore) never changes the network's heartbeat silently. A node with a longer
  heartbeat than the others waits that long in round 0 of an idle height; with the round-0 proposer down and
  the network exactly at quorum it holds back every block for up to its own heartbeat (seen in the container
  suite: a restored validator reconfigured with the 5m default on a 1s network stalled the final step);
- an explicit heartbeat replaces it; a node configured for the first time gets the 5m default;
- `status` of a network reports a heartbeat that differs between nodes as a configuration problem on every
  node.
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "ops"))
sys.path.insert(0, HERE)
import yapnode  # noqa: E402
import test_backup_archive as tba  # noqa: E402  (node record fixture)

FAILS = []

CONFIG = """proxy_app = "tcp://127.0.0.1:26658"
abci = "socket"
moniker = "v0"
[rpc]
laddr = "tcp://127.0.0.1:26657"
cors_allowed_origins = []
unsafe = false
[p2p]
laddr = "tcp://0.0.0.0:26656"
external_address = ""
persistent_peers = ""
pex = true
addr_book_file = "config/addrbook.json"
addr_book_strict = true
allow_duplicate_ip = false
[mempool]
type = "flood"
recheck = true
max_tx_bytes = 1048576
max_txs_bytes = 1073741824
[statesync]
enable = false
[consensus]
timeout_commit = "1s"
create_empty_blocks = true
create_empty_blocks_interval = "{hb}"
[tx_index]
indexer = "kv"
[instrumentation]
prometheus = false
prometheus_listen_addr = ":26660"
"""


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def interval(d):
    return yapnode.configured_heartbeat(os.path.join(d, "cometbft", "config", "config.toml"))


def make_node(d, hb):
    os.makedirs(os.path.join(d, "cometbft", "config"))
    with open(os.path.join(d, "node.json"), "w") as f:
        json.dump(tba.node_record(), f)
    if hb is not None:
        with open(os.path.join(d, "cometbft", "config", "config.toml"), "w") as f:
            f.write(CONFIG.replace("{hb}", hb))


def main():
    genesis = {"chain_id": "yapchain-test-1", "validators": [{"pub_key": {"value": "ERERERERERERERERERERERERERERERERERERERERERE="}}],
               "app_state": {"params": {"max_tx_bytes": 4096}}}
    yapnode.validate_genesis = lambda path, uid=None, gid=None: (b"{}", genesis, "g" * 64)
    yapnode.log = lambda msg: None
    with tempfile.TemporaryDirectory() as tmp:
        gpath = os.path.join(tmp, "genesis.json")
        with open(gpath, "w") as f:
            f.write("{}")

        # re-running configure keeps the configured heartbeat
        d = os.path.join(tmp, "restored")
        make_node(d, "1s")
        yapnode.configure(d, gpath)
        check(interval(d) == "1s", f"configure without --heartbeat keeps 1s (got {interval(d)})")
        yapnode.configure(d, gpath, timeout_commit="1s")
        check(interval(d) == "1s", "a second re-run keeps it too")

        # bind addresses go into compose.env: only IP addresses (M2.8.5 OPS-L)
        for bad in ("127.0.0.1\nEXTRA=1", "localhost", ""):
            try:
                yapnode.configure(d, gpath, rpc_bind=bad)
                check(False, f"rpc bind {bad!r} accepted")
            except yapnode.OpsError as e:
                check("not an IP address" in str(e), f"rpc bind {bad!r} refused")

        # an explicit heartbeat replaces it
        yapnode.configure(d, gpath, heartbeat="5m")
        check(interval(d) == "5m", f"an explicit heartbeat replaces it (got {interval(d)})")

        # a node whose config has no usable heartbeat gets the default; an invalid one is never kept
        d0 = os.path.join(tmp, "zero")
        make_node(d0, "0s")
        yapnode.configure(d0, gpath)
        check(interval(d0) == yapnode.localnet.DEFAULT_HEARTBEAT,
              f"a 0s heartbeat is not kept: default {yapnode.localnet.DEFAULT_HEARTBEAT} (got {interval(d0)})")
        check(yapnode.configured_heartbeat(os.path.join(tmp, "missing.toml")) is None, "no config: no heartbeat")

        # status: drift between nodes is a configuration problem on every node
        net = os.path.join(tmp, "net")
        os.makedirs(net)
        with open(os.path.join(net, "network.json"), "w") as f:
            json.dump({"nodes": {"v0": {"dir": "a", "rpc": "r0"}, "v1": {"dir": "b", "rpc": "r1"}}}, f)
        beats = {"a": 1.0, "b": 300.0}
        yapnode.node_status = lambda dd, rpc=None, stall_s=None: {"node": os.path.basename(dd), "heartbeat_s": beats[os.path.basename(dd)],
                                                                    "profile_problems": []}
        rows = yapnode.status(net)
        check(all(any("heartbeat differs" in p for p in r["profile_problems"]) for r in rows),
              f"heartbeat drift reported on every node: {rows}")
        beats["b"] = 1.0
        rows = yapnode.status(net)
        check(not any(r["profile_problems"] for r in rows), "equal heartbeats: no problem reported")
    if FAILS:
        print(f"{len(FAILS)} failure(s)")
        return 1
    print("profile ops: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
