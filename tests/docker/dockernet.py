# SPDX-License-Identifier: Apache-2.0
"""Library of the container tests (M2.7): a YapChain network made of the real images, created with
scripts/ops/yapnode.py and run with the deploy/compose files, adapted to the independent state model
and the strict per-height checks of tests/integration/livenet.py.

Nodes are compared strictly by height (block hash, header app hash, execution results, each yapd's own
committed state root from its log). yapd logs are collected from `docker logs` and archived before a
container is removed, so "every height committed exactly once per node" is checked across restarts,
crashes and `compose down/up`.
"""
import base64
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "integration"))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "ops"))
import livenet  # noqa: E402
from livenet import Fail, check, note, wait_until  # noqa: E402,F401
import abci_socket  # noqa: E402
import final_state  # noqa: E402
import yapnode  # noqa: E402
import localnet as ln  # noqa: E402

DOCKER = os.environ.get("YAP_DOCKER", "docker")
COMPOSE_DIR = os.path.join(ROOT, "deploy", "compose")


def sh(cmd, check_rc=True, timeout=600, input_text=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)
    if check_rc and r.returncode != 0:
        raise Fail(f"{' '.join(cmd)} -> {r.returncode}\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
    return r


def step(n, text):
    livenet.step(n, text)


class CNode:
    """One containerised node: compose services <name>-yapd and <name> (CometBFT)."""

    def __init__(self, net, name, info, index):
        self.net, self.name, self.i = net, name, index
        self.dir = info["dir"]
        self.validator = info["role"] == "validator"
        self.address = info["validator_address"].upper()
        self.reward = net.addresses.get(f"reward-{name}")
        self.meta = {"rpc": info["rpc"]}
        self.archived = ""          # yapd log text of containers that no longer exist

    def __repr__(self):
        return self.name

    # containers
    def svc(self, which):
        return f"{self.name}-yapd" if which == "yapd" else self.name

    def container(self, which):
        return f"{self.net.project}-{self.svc(which)}-1"

    def inspect(self, which):
        r = sh([DOCKER, "inspect", self.container(which)], check_rc=False)
        return json.loads(r.stdout)[0] if r.returncode == 0 else None

    def state(self, which):
        c = self.inspect(which)
        if c is None:
            return {"exists": False, "running": False, "health": None, "restarts": 0, "pid": 0}
        st = c["State"]
        return {"exists": True, "running": st["Running"], "health": (st.get("Health") or {}).get("Status"),
                "restarts": c.get("RestartCount", 0), "pid": st.get("Pid", 0), "exit": st.get("ExitCode"),
                "status": st["Status"], "id": c["Id"]}

    def alive(self, which="cometbft"):
        return self.state(which)["running"]

    def crash(self, which):
        """An unexpected termination: SIGKILL to the container's main process from the host (the
        container runs as our uid). Docker sees a crash, not a user stop, so the restart policy applies."""
        pid = self.state(which)["pid"]
        check(pid > 0, f"{self}/{which}: not running")
        os.kill(pid, signal.SIGKILL)
        self.net.event(f"SIGKILL {self}/{which} (host pid {pid})")
        return pid

    def compose(self, *args, **kw):
        return self.net.compose(*args, **kw)

    def stop(self, which=None):
        svcs = [self.svc("cometbft"), self.svc("yapd")] if which is None else [self.svc(which)]
        self.compose("stop", *svcs)
        self.net.event(f"compose stop {' '.join(svcs)}")

    def start(self, which=None):
        svcs = [self.svc("yapd"), self.svc("cometbft")] if which is None else [self.svc(which)]
        self.compose("start", *svcs)
        self.net.event(f"compose start {' '.join(svcs)}")

    # RPC (same helpers as the process-based tests)
    def rpc(self, method, **params):
        return ln.rpc(self.meta, method, **params)

    def height(self):
        return ln.height(self.meta)

    def block(self, h):
        return self.rpc("block", height=h)

    def header(self, h):
        return self.block(h)["block"]["header"]

    def peers(self):
        return int(self.rpc("net_info")["n_peers"])

    def query(self, path):
        r = self.rpc("abci_query", path=f'"{path}"')["response"]
        check(int(r.get("code", 0)) == 0, f"{self}: query {path}: {r}")
        return int(r["height"]), json.loads(base64.b64decode(r["value"]))

    def broadcast(self, tx_hex):
        return self.rpc("broadcast_tx_sync", tx="0x" + tx_hex)

    def catching_up(self):
        return bool(self.rpc("status")["sync_info"]["catching_up"])

    # logs
    def current_log(self, which="yapd"):
        """The current container's log; "" only when the container does not exist (removed after its log
        was archived, or never created). Any other `docker logs` failure is an error, never an empty log
        (audit M2.8.1 L5: an unreadable log must not make the exactly-once checks pass vacuously)."""
        r = sh([DOCKER, "logs", self.container(which)], check_rc=False)
        if r.returncode == 0:
            return r.stdout + r.stderr
        if "No such container" in r.stderr:
            return ""
        raise Fail(f"{self}/{which}: docker logs failed ({r.returncode}): {r.stderr.strip()[:300]}")

    def log(self, name="yapd", since=0):
        text = (self.archived if name == "yapd" else "") + self.current_log(name)
        return text[since:]

    def archive_logs(self):
        self.archived += self.current_log("yapd")

    def commits(self):
        return [(int(h), r) for h, r in re.findall(r"Commit: height (\d+), app_hash ([0-9a-f]{64})", self.log())]

    def durable(self):
        """Durable history from the archived and current yapd logs (tests/integration/durable_log.py):
        every height exactly once, a durable commit without its log line recognised, never an empty log."""
        return livenet.durable_of(self, self.log())

    def roots(self):
        return self.durable().roots


class DockerNet:
    """N validators (+ full nodes) from yapnode.localnet_init, run with deploy/compose."""

    def __init__(self, base, validators=4, full_nodes=0, project="yaptest", timeout_commit="1s",
                 extra_accounts=None, rpc_port_base=36657, subnet_prefix="172.31.250", heartbeat="1s"):
        self.base = os.path.abspath(base)
        r = sh([DOCKER, "compose", "ls", "-a", "-q"], check_rc=False)
        check(project not in r.stdout.split(), f"compose project {project} already exists: remove it first "
                                               f"(docker compose -p {project} down)")
        self.d = os.path.join(self.base, "net")
        self.project = project
        self.events = []
        self.files = ["devnet.yml"] if validators == 1 else ["localnet.yml"] + (["fullnode.yml"] if full_nodes else [])
        self.info = yapnode.localnet_init(self.d, validators, full_nodes, f"yapchain-{project}-1", timeout_commit,
                                          rpc_port_base=rpc_port_base, extra_accounts=extra_accounts, project=project,
                                          subnet_prefix=subnet_prefix, heartbeat=heartbeat)
        self.addresses = self.info["addresses"]
        self.extra_accounts = dict(extra_accounts or {})
        self.nodes = [CNode(self, name, x, i) for i, (name, x) in enumerate(self.info["nodes"].items())]
        self.validators = [n for n in self.nodes if n.validator]
        self.by_name = {n.name: n for n in self.nodes}
        self.info["wallet_home"] = self.info["wallet"]

    def event(self, text):
        rec = f"{time.strftime('%H:%M:%S')}.{int(time.time() * 1000) % 1000:03d} {text}"
        self.events.append(rec)
        with open(os.path.join(self.base, "events.log"), "a") as f:
            f.write(rec + "\n")
        print(f"    [{rec}]", flush=True)
        return rec

    def compose(self, *args, files=None, check_rc=True, timeout=600):
        cmd = [DOCKER, "compose", "--project-directory", COMPOSE_DIR, "--env-file", os.path.join(self.d, "compose.env"),
               "-p", self.project]
        for f in files or self.files:
            cmd += ["-f", os.path.join(COMPOSE_DIR, f)]
        return sh(cmd + list(args), check_rc=check_rc, timeout=timeout)

    def up(self, services=(), wait=True, timeout=240):
        args = ["up", "-d"] + (["--wait", "--wait-timeout", str(timeout)] if wait else []) + list(services)
        t0 = time.monotonic()
        self.compose(*args, timeout=timeout + 60)
        self.event(f"compose up {' '.join(services) or '(all)'} ({time.monotonic() - t0:.1f}s)")
        return time.monotonic() - t0

    def down(self):
        for n in self.nodes:
            n.archive_logs()
        self.compose("down", "--timeout", "60")
        self.event("compose down")

    def running(self):
        return [n for n in self.nodes if n.alive("cometbft") and n.alive("yapd")]

    def min_height(self, nodes=None):
        return min(n.height() for n in (nodes or self.running()))

    def yap_genesis(self):
        """The YapChain genesis document: the app_state of the installed CometBFT genesis."""
        with open(os.path.join(self.nodes[0].dir, "cometbft", "config", "genesis.json")) as f:
            return json.load(f)["app_state"]

    def wait_height(self, h, nodes=None, timeout=180):
        nodes = nodes or self.running()
        wait_until(lambda: all(n.height() >= h for n in nodes), timeout, f"height {h} on {nodes}")
        return self.min_height(nodes)

    # transactions: built and signed by the real CLI inside the yapchain image (remote signing), sent
    # once through the node's RPC by the CLI itself
    def yap(self, *args, network="none", check_rc=True, extra_mounts=()):
        mounts = [(self.info["wallet"], "/wallet", "rw"), (self.info["password_file"], "/wallet.password", "ro")]
        mounts += list(extra_mounts)
        r = yapnode.yap(["--home", "/wallet", "--password-file", "/wallet.password", *args], mounts,
                        self.info["uid"], self.info["gid"], network=network, check=False)
        if check_rc and r.returncode != 0:
            raise Fail(f"yap {' '.join(args)} -> {r.returncode}\n{r.stdout}{r.stderr}")
        return r

    def make_tx(self, kind, sender, nonce, amount, to=None, expires=None, fee=livenet.FEE, node=None):
        self.tx_counter = getattr(self, "tx_counter", 0) + 1
        out_dir = os.path.join(self.base, "txs")
        os.makedirs(out_dir, exist_ok=True)
        os.chmod(out_dir, 0o777)
        name = f"tx-{self.tx_counter}.hex"
        if expires is None:  # protocol v2: the admission window from the node's last block time (ADR-0034)
            st = (node or self.running()[0]).rpc("status")["sync_info"]
            expires = livenet.reference_chain.time_ms(st["latest_block_time"]) + 1_800_000
        args = ["tx", kind, "--from", sender, "--amount", str(amount), "--fee", str(fee), "--nonce", str(nonce),
                "--expires", str(expires), "--chain-id", self.info["chain_id"], "--out", f"/txs/{name}", "--yes"]
        if kind == "transfer":
            args += ["--to", self.addresses[to]]
        self.yap(*args, extra_mounts=[(out_dir, "/txs", "rw")])
        tx_hex = open(os.path.join(out_dir, name)).read().strip()
        import hashlib
        return tx_hex, hashlib.sha256(bytes.fromhex(tx_hex)).hexdigest().upper()

    def find_tx(self, h, nodes=None):
        out = {}
        for n in nodes or self.running():
            try:
                r = n.rpc("tx", hash="0x" + h)
                out[n.i] = (int(r["height"]), int(r["tx_result"].get("code", 0)))
            except (ln.LocalnetError, OSError):
                pass
        return out

    def wait_included(self, h, timeout=90, nodes=None):
        nodes = nodes or self.running()
        found = wait_until(lambda: (lambda f: f if len(f) == len(nodes) else None)(self.find_tx(h, nodes)),
                           timeout, f"transaction {h[:16]}… on every node")
        check(len(set(found.values())) == 1, f"transaction {h[:16]}…: nodes disagree {found}")
        height, code = next(iter(found.values()))
        check(code == 0, f"transaction {h[:16]}… included with code {code}")
        return height

    def verify_state(self, node):
        """`yap verify-state` on the node's database (node must be stopped: read-only open, no lock)."""
        r = yapnode.yap(["--home", "/var/lib/yapd", "verify-state"], [(os.path.join(node.dir, "yapd"), "/var/lib/yapd", "ro")],
                        self.info["uid"], self.info["gid"], check=False)
        check(r.returncode == 0, f"{node}: verify-state failed: {r.stdout}{r.stderr}")
        return ln.kv(r.stdout)

    def destroy(self):
        """Removes containers, the compose network and the node directories (keys included)."""
        self.compose("down", "--timeout", "30", "--volumes", "--remove-orphans", check_rc=False)
        shutil.rmtree(self.d, ignore_errors=True)


def check_same_chain(net, nodes, hi, lo=1):
    return livenet.check_same_chain(net, nodes, hi, lo)


def check_node_state(net, model, node, names):
    return livenet.check_node_state(net, model, node, names)


def all_accounts(net):
    return list(net.addresses.values()) + [livenet.POOL, livenet.TREASURY]


# ------------------------------------------------------------------ final verification (M2.7.2, M2.8.1a)
#
# Deterministic regardless of shutdown speed (tests/docker/final_state.py): the network is brought to a
# quiescent height F (two of four validators stopped: no quorum), the model — with its independent
# reference executor (tests/integration/reference_chain.py) — is extended through F from block data, and
# every durable database must then be at a height <= F that both cover, with the reference root of its own
# height, and equal to the durable history in its own log (each height exactly once). Used by the container
# suite and the container soak (audit M2.8.1 M3).

QUIET_WINDOW_S = 10.0     # no commit for this long on any remaining node
QUIET_DEADLINE_S = 120.0


def app_height(n):
    return int(n.rpc("abci_info")["response"].get("last_block_height") or 0)


def heights_of(nodes):
    return {n.name: (n.height(), app_height(n)) for n in nodes}


def wait_terminated(v, which, pid, timeout=30):
    wait_until(lambda: abci_socket.pid_gone(pid) and not v.alive(which), timeout,
               f"{v}/{which} (host pid {pid}) to terminate")


def final_verification(net, model, shutdown_delay=0.0, compare_from=None, accounts=None):
    """Returns (F, {node: (durable height, root)}, summary). compare_from: first height of the strict
    all-node comparison while every node runs (default: the last 60 heights; the soak passes the height
    up to which it already compared, so the coverage is contiguous)."""
    nodes = list(net.nodes)
    accounts = accounts if accounts is not None else all_accounts(net)
    # 1. While every node runs: same chain (hashes, app hashes, results), every account = model on every node.
    hi = net.min_height() - 1
    lo = max(1, hi - 60) if compare_from is None else max(1, min(compare_from, hi))
    livenet.check_same_chain(net, nodes, hi, lo=lo)
    for n in nodes:
        livenet.check_node_state(net, model, n, accounts)
    # 2. Quiescence. No transaction submission may still be in flight.
    wait_until(lambda: all(int(n.rpc("num_unconfirmed_txs")["n_txs"]) == 0 for n in nodes), 120,
               "empty mempools (no transaction submission in flight)")
    stop = net.validators[2:4]
    rest = [n for n in nodes if n not in stop]
    for i, n in enumerate(stop):
        if i:   # the first stopped validator falls behind: databases end at different valid heights
            net.wait_height(net.min_height(rest + stop[i:]) + 2, nodes=rest + stop[i:], timeout=120)
        pids = {w: n.state(w)["pid"] for w in ("yapd", "cometbft")}
        for w in ("yapd", "cometbft"):
            sh([DOCKER, "update", "--restart", "no", n.container(w)])   # cannot restart automatically
        n.stop()
        for w, pid in pids.items():
            wait_terminated(n, w, pid)
    vs = model.valset(rest[0])
    online = sum(livenet.POWER for v in net.validators if v not in stop)
    check(3 * online <= 2 * livenet.POWER * len(vs), f"quorum still present: online power {online} of {livenet.POWER * len(vs)}")
    F, nobs, span = final_state.wait_quiescent(lambda: heights_of(rest), QUIET_WINDOW_S, QUIET_DEADLINE_S)
    note(f"quorum lost ({[str(n) for n in stop]} stopped, restart policy off); quiescent at F={F} on "
         f"{[str(n) for n in rest]}: {nobs} identical observations over {span}s")
    # 3. The model and its reference executor through F: every Header(h).AppHash = reference root of h-1,
    #    every transaction valid under both, balances/nonces/issuance/burns of both agree.
    model.extend(F, rest[0])
    ref_roots = dict(model.ref.roots)
    check(max(ref_roots) == F, f"reference roots cover up to {max(ref_roots)}, F = {F}")
    livenet.check_same_chain(net, rest, F, lo=max(1, hi - 1))
    for n in rest:
        check(livenet.check_node_state(net, model, n, accounts) == F, f"{n}: state not answered at {F}")
    final_state.confirm_still(lambda: heights_of(rest), F, QUIET_WINDOW_S)
    note(f"model and reference executor extended through {F}; Header(h+1).AppHash = reference root of h for 0..{F - 1}; "
         f"balances, nonces, issuance and burns of model and reference agree; still {F} after another "
         f"{QUIET_WINDOW_S:.0f}s")
    # 4. Shutdown (optionally slow: node by node with a delay, observing the others in between).
    if shutdown_delay:
        for i, n in enumerate(rest):
            time.sleep(shutdown_delay)   # deliberate delay injection (not synchronisation)
            n.stop()
            others = rest[i + 1:]
            if others:
                final_state.confirm_still(lambda: heights_of(others), F, 1.0, min_obs=2)
        note(f"delayed shutdown: {len(rest)} nodes stopped one by one, {shutdown_delay}s apart; still {F}")
    net.down()
    # 5. Offline: every durable database against the references at its own height, and against the durable
    #    history of its own log (every height exactly once, contiguous from genesis).
    durable = {}
    for n in nodes:
        vs_out = net.verify_state(n)
        durable[n.name] = (int(vs_out["height"]), vs_out["state_root"])
        hist = n.durable()
        check(hist.tip == durable[n.name], f"{n}: verify-state {durable[n.name]} != durable history of its log {hist.tip}")
        check(hist.contiguous() and min(hist.roots) == 0, f"{n}: durable history not contiguous from genesis")
        for h, root in hist.roots.items():
            check(ref_roots.get(h) == root, f"{n}: durable root of height {h} {root} != reference {ref_roots.get(h)}")
    common = final_state.verify_final(durable, F, set(model.states), ref_roots)
    st = model.at(common)
    summary = {"quiescent_height": F, "durable": durable, "minted": st["minted"], "burned": st["burned"],
               "transactions": len(model.included), "compared_all_nodes": [lo, hi],
               "compared_remaining_nodes": [max(1, hi - 1), F], "reference_roots": [0, F]}
    note(f"verify-state ok on {len(durable)} databases at heights {sorted({h for h, _ in durable.values()})} "
         f"(all <= F={F}), each root = reference root of its height and = its own durable history; every height "
         f"of every node's history = reference root; {len(model.included)} transactions executed exactly once")
    return F, durable, summary
