# SPDX-License-Identifier: Apache-2.0
"""Local benchmark networks for M2.8.2 (measurement only).

Real `yapd` and CometBFT processes from the existing localnet tooling (scripts/localnet/localnet.py), with
per-experiment overrides of the CometBFT config and, for explicitly labelled research variants, of the
YapChain genesis parameters. Nothing here changes production defaults: overrides are written into the
experiment's own node directories, which live under build/m282/ and use their own chain ids.

Research genesis variants are marked in the chain id (`yapres-...`) and in bench.json ("research": true).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "localnet"))
import localnet as ln  # noqa: E402

DEFAULT_BUILD = os.path.join(ROOT, "build", "release")


def binaries():
    """Binaries under test; YAP_BENCH_YAPD / _YAP / _COMETBFT override (e.g. a research build)."""
    b = {
        "yapd": os.environ.get("YAP_BENCH_YAPD", os.path.join(DEFAULT_BUILD, "src", "node", "yapd")),
        "yap": os.environ.get("YAP_BENCH_YAP", os.path.join(DEFAULT_BUILD, "src", "cli", "yap")),
        "cometbft": os.environ.get("YAP_BENCH_COMETBFT", os.path.join(ROOT, "build", "cometbft", "cometbft")),
    }
    for k, p in b.items():
        if not os.access(p, os.X_OK):
            raise SystemExit(f"benchnet: {k} binary not found or not executable: {p}")
    return b


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def provenance():
    """Exact inputs of a run: git commit and dirtiness, binary digests, host."""
    b = binaries()
    git = lambda *a: subprocess.run(["git", "-C", ROOT, *a], capture_output=True, text=True).stdout.strip()
    return {
        "git_commit": git("rev-parse", "HEAD"),
        "git_dirty_files": len([l for l in git("status", "--porcelain").splitlines() if l.strip()]),
        "binaries": {k: {"path": p, "sha256": sha256_file(p)} for k, p in b.items()},
        "research_build": any(k in os.environ for k in ("YAP_BENCH_YAPD", "YAP_BENCH_YAP")),
        "host": {"uname": " ".join(os.uname()), "cpus": os.cpu_count()},
    }


def write_json_atomic(path, obj):
    tmp = f"{path}.tmp-{os.getpid()}-{threading.get_ident()}"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class BenchNet:
    """One local network: 1 validator (localnet.init) or N validators (localnet.init_network), plus optional
    full nodes. Config overrides: {"section.key": toml_value_literal}."""

    def __init__(self, d):
        self.d = os.path.abspath(d)
        with open(os.path.join(self.d, "bench.json")) as f:
            self.spec = json.load(f)
        self.bin = binaries()
        if self.spec.get("yapd"):
            self.bin["yapd"] = self.spec["yapd"]

    # ------------------------------------------------------------------ creation
    @classmethod
    def create(cls, d, *, validators=1, full_nodes=0, timeout_commit="1s", chain_id, config=None,
               genesis_params=None, extra_accounts=None, yapd=None, fault_proxy=False, heartbeat=None):
        """heartbeat: create_empty_blocks_interval (protocol v2 hybrid production); None = the localnet
        default (5m)."""
        d = os.path.abspath(d)
        hb = {"heartbeat": heartbeat} if heartbeat else {}
        if os.path.exists(os.path.join(d, "bench.json")):
            raise SystemExit(f"benchnet: {d} already holds a network")
        research = bool(genesis_params)
        if (research or yapd) and not chain_id.startswith("yapres-"):
            raise SystemExit("benchnet: research genesis variants must use a chain id starting with 'yapres-'")
        b = binaries()
        if validators == 1:
            ln.init(d, b["yap"], b["cometbft"], chain_id=chain_id, timeout_commit=timeout_commit, **hb)
            node_dirs = [d]
        else:
            ln.init_network(d, b["yap"], b["cometbft"], validators, chain_id=chain_id, timeout_commit=timeout_commit,
                            extra_accounts=extra_accounts, fault_proxy=fault_proxy, **hb)
            node_dirs = ln.node_dirs(d)
        for k in range(full_nodes):
            if validators == 1:
                node_dirs.append(_add_full_node_single(d, b["cometbft"], timeout_commit, k))
            else:
                x = ln.add_full_node(d, b["cometbft"])
                node_dirs.append(x["dir"])
        spec = {"validators": validators, "full_nodes": full_nodes, "timeout_commit": timeout_commit,
                "heartbeat": heartbeat,
                "chain_id": chain_id, "config": dict(config or {}), "genesis_params": dict(genesis_params or {}),
                "research": research or bool(yapd), "node_dirs": node_dirs,
                "yapd": yapd, "yapd_sha256": sha256_file(yapd or b["yapd"]), "fault_proxy": fault_proxy}
        if genesis_params:
            spec["genesis_hash"] = _apply_genesis_params(d, node_dirs, b["yap"], genesis_params)
        for nd in node_dirs:
            _patch_config(nd, config or {})
        write_json_atomic(os.path.join(d, "bench.json"), spec)
        return cls(d)

    # ------------------------------------------------------------------ processes
    def meta(self, i=0):
        return ln.load_meta(self.spec["node_dirs"][i])

    @property
    def nodes(self):
        return list(range(len(self.spec["node_dirs"])))

    def start(self, i=None, yapd_args=None):
        """yapd_args: extra yapd arguments (e.g. ["--map-size-mib", "16"]); default from bench.json."""
        if i is None and self.spec.get("fault_proxy") and ln._pid(self.d, "netfault") is None:
            ln.start_fault_proxy(self.d)
        extra = yapd_args if yapd_args is not None else self.spec.get("yapd_args") or []
        for k in (self.nodes if i is None else [i]):
            nd = self.spec["node_dirs"][k]
            if ln._pid(nd, "yapd") is None:
                if extra:
                    m = ln.load_meta(nd)
                    p = ln._spawn(nd, "yapd", [self.bin["yapd"], "--home", m["yapd_home"], "--socket", m["socket"], *extra])
                    ln.wait_for(lambda: os.path.exists(m["socket"]) or p.poll() is not None, 30, "yapd socket")
                    if p.poll() is not None:
                        raise ln.LocalnetError(f"yapd exited with {p.returncode}, see {nd}/yapd.log")
                else:
                    ln.start_yapd(nd, self.bin["yapd"], trace=False)
            if ln._pid(nd, "cometbft") is None:
                ln.start_cometbft(nd, self.bin["cometbft"])

    def stop(self, i=None, which=("cometbft", "yapd")):
        ks = self.nodes if i is None else [i]
        for name in which:              # CometBFT of every node first, then the applications
            for k in ks:
                ln.stop_process(self.spec["node_dirs"][k], name)
        if i is None and self.spec.get("fault_proxy"):
            ln.stop_process(self.d, "netfault")

    def fault(self, cmd, **kw):
        return ln.fault(self.d, {"cmd": cmd, **kw})

    def pids(self, i):
        nd = self.spec["node_dirs"][i]
        return {name: ln._pid(nd, name) for name in ("yapd", "cometbft")}

    # ------------------------------------------------------------------ RPC
    def rpc(self, method, i=0, timeout=5, **params):
        return ln.rpc(self.meta(i), method, timeout=timeout, **params)

    def height(self, i=0):
        try:
            return int(self.rpc("status", i)["sync_info"]["latest_block_height"])
        except (ln.LocalnetError, OSError, urllib.error.URLError, KeyError, ValueError):
            return None

    def chain(self, i=0):
        r = self.rpc("abci_query", i, path='"/chain"')["response"]
        import base64
        return json.loads(base64.b64decode(r["value"]))

    def broadcast(self, tx_hex, i=0):
        return self.rpc("broadcast_tx_sync", i, tx="0x" + tx_hex)

    def make_transfer(self, sender, to_name, amount, nonce, fee, expires, out):
        """A transfer signed by the real CLI from the network wallet (names from the genesis accounts)."""
        m = self.meta(0)
        args = [self.bin["yap"], "--home", m["wallet_home"], "--password-file", m["password_file"], "tx",
                "transfer", "--from", sender, "--to", m["addresses"][to_name], "--amount", str(amount),
                "--fee", str(fee), "--nonce", str(nonce), "--expires", str(expires), "--chain-id",
                self.spec["chain_id"], "--out", out, "--yes"]
        r = subprocess.run(args, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"tx transfer failed: {r.stdout}{r.stderr}")
        tx_hex = open(out).read().strip()
        return tx_hex, hashlib.sha256(bytes.fromhex(tx_hex)).hexdigest().upper()


def _add_full_node_single(d, cometbft, timeout_commit, k):
    """A non-validator full node next to a single-validator localnet (ln.add_full_node needs the network
    layout): own keys and empty databases, the validator's genesis byte for byte, the validator as its only
    persistent peer. Bench-only; mirrors ln.add_full_node."""
    vm = ln.load_meta(d)
    nd = os.path.join(d, f"full{k}")
    os.makedirs(nd, mode=0o700)
    yapd_home = os.path.join(nd, "yapd")
    os.makedirs(yapd_home, mode=0o700)
    cmt_home = os.path.join(nd, "cometbft")
    pv, node_id = ln.cometbft_init(cometbft, cmt_home)
    if pv["address"] == vm["validator_address"]:
        raise SystemExit("benchnet: full node key collides with the validator")
    shutil.copyfile(os.path.join(vm["cometbft_home"], "config", "genesis.json"),
                    os.path.join(cmt_home, "config", "genesis.json"))
    v_node_id = ln.run([cometbft, "show-node-id", "--home", vm["cometbft_home"]]).strip()
    rpc_port, p2p_port = ln.free_ports(2)
    x = {"index": 1 + k, "dir": nd, "moniker": f"fullnode-{k}", "cometbft_home": cmt_home, "yapd_home": yapd_home,
         "socket": os.path.join(yapd_home, "yapd.sock"), "rpc_port": rpc_port, "p2p_port": p2p_port}
    ln.write_node_config(x, [{"index": 0, "node_id": v_node_id, "p2p_port": vm["p2p_port"]}], [], timeout_commit)
    meta = {k2: vm[k2] for k2 in ("chain_id", "genesis_time_ms", "genesis_hash", "wallet_home", "password_file",
                                  "yap_genesis", "addresses")}
    meta.update({"rpc": f"http://127.0.0.1:{rpc_port}", "p2p_port": p2p_port, "socket": x["socket"],
                 "cometbft_home": cmt_home, "yapd_home": yapd_home, "node_id": node_id, "index": 1 + k,
                 "moniker": x["moniker"], "validator": False, "validator_address": pv["address"]})
    with open(os.path.join(nd, "localnet.json"), "w") as f:
        json.dump(meta, f, indent=2)
    return nd


def _patch_config(nd, config):
    if not config:
        return
    meta = ln.load_meta(nd)
    path = os.path.join(meta["cometbft_home"], "config", "config.toml")
    with open(path) as f:
        text = f.read()
    for k, v in config.items():
        section, _, key = k.rpartition(".")
        text = ln.set_toml(text, section or None, key, v)
    with open(path, "w") as f:
        f.write(text)


def _apply_genesis_params(d, node_dirs, yap, params):
    """Research variant: rewrite YapChain genesis parameters, re-embed the genesis into every node's CometBFT
    genesis (byte-identical), refresh the recorded genesis hash. Validated by `yap genesis validate`."""
    meta0 = ln.load_meta(node_dirs[0])
    ypath = meta0["yap_genesis"]
    with open(ypath) as f:
        yg = json.load(f)
    for k, v in params.items():
        if k not in yg["params"]:
            raise SystemExit(f"benchnet: unknown genesis parameter {k}")
        yg["params"][k] = v
    with open(ypath, "w") as f:
        json.dump(yg, f, indent=1)
        f.write("\n")
    ln.run([yap, "genesis", "validate", ypath])
    ghash = ln.kv(ln.run([yap, "genesis", "hash", ypath])).get("genesis_hash", "")
    gbytes = None
    for nd in node_dirs:
        m = ln.load_meta(nd)
        gp = os.path.join(m["cometbft_home"], "config", "genesis.json")
        if gbytes is None:
            with open(gp) as f:
                g = json.load(f)
            g["app_state"] = yg
            gbytes = (json.dumps(g, indent=2) + "\n").encode()
        with open(gp, "wb") as f:
            f.write(gbytes)
        m["genesis_hash"] = ghash
        with open(os.path.join(nd, "localnet.json"), "w") as f:
            json.dump(m, f, indent=2)
    netp = os.path.join(d, "network.json")
    if os.path.exists(netp):
        with open(netp) as f:
            net = json.load(f)
        net["genesis_hash"] = ghash
        net["genesis_sha256"] = hashlib.sha256(gbytes).hexdigest()
        with open(netp, "w") as f:
            json.dump(net, f, indent=2)
    return ghash
