# SPDX-License-Identifier: Apache-2.0
"""Shared library of the live multi-node tests (M2.4, M2.5): nodes, the network, an independent model
of the state built from consensus data, and checks that compare nodes strictly by height.

Values are compared strictly at the same height: block hashes and headers by height, every node's
state root of height H from its own Commit log, execution results by height. Account queries answer at
the node's latest committed height (historical queries are not supported); every answer is checked
against the model of the state AT THAT HEIGHT, built from consensus data (blocks and their last
commits) and the protocol rules (protocol.md §9.3, §9.5; economics.md §8).
"""
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "localnet"))
sys.path.insert(0, os.path.join(ROOT, "tools", "refgen"))
sys.path.insert(0, HERE)
import localnet as ln  # noqa: E402
import bech32m_ref  # noqa: E402
import durable_log  # noqa: E402
import reference_chain  # noqa: E402
import tx_ref  # noqa: E402

N = 4
POWER = 10
YIP = 1_000_000
GENESIS = {"alice": 1_000_000 * YIP, "bob": 1_000 * YIP, "carol": 1_000 * YIP, "dave": 10 * YIP}
CREATION_FEE = 1_000_000  # account_creation_fee, economics.md §8 (protocol v2)
# Hybrid block production (ADR-0033) with a short heartbeat: the suites that wait for heights keep a steady block
# flow; the supported deployment profile (5 min) and idle behaviour are exercised by test_live_hybrid.py.
TEST_HEARTBEAT = "1s"
FEE = 1_000
FEE_BURN_BPS = 5_000
ABSENT, COMMIT, NIL = 1, 2, 3


class Fail(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Fail(msg)


def step(n, text):
    print(f"[{n}] {text}", flush=True)


def note(text):
    print(f"    {text}", flush=True)


def system_address(name):
    t = b"YAP/sys-account/v1"
    return bech32m_ref.encode_address("tyap", hashlib.sha256(bytes([len(t)]) + t + name).digest())


TREASURY = system_address(b"treasury")
POOL = system_address(b"rewards-pool")


def wait_until(cond, timeout, what, interval=0.25):
    """Polls an observable condition with a finite timeout (no fixed sleeps)."""
    deadline = time.monotonic() + timeout  # immune to wall-clock jumps (host suspend)
    last = None
    while time.monotonic() < deadline:
        try:
            v = cond()
            if v:
                return v
        except (OSError, ln.LocalnetError, ValueError, KeyError) as e:
            last = e
        time.sleep(interval)
    raise Fail(f"timeout ({timeout}s) waiting for {what}" + (f": {last}" if last else ""))


# ------------------------------------------------------------------ nodes

class Node:
    def __init__(self, net, info):
        self.net = net
        self.i = info["index"]
        self.dir = info["dir"]
        self.meta = ln.load_meta(self.dir)
        self.validator = info.get("validator", True)
        self.address = info["validator_address"].upper()
        self.reward = info.get("reward_address")
        self.procs = {}

    def __repr__(self):
        return f"validator-{self.i}" if self.validator else f"fullnode-{self.i}"

    # processes
    def start(self, yapd=None, yapd_env=None):
        self.start_yapd(yapd, yapd_env)
        self.start_cometbft()

    def start_yapd(self, yapd=None, env=None):
        self.procs["yapd"] = ln.start_yapd(self.dir, yapd or self.net.yapd, env, die_with_parent=True)

    def start_cometbft(self):
        self.procs["cometbft"] = ln.start_cometbft(self.dir, self.net.cometbft, die_with_parent=True)

    def running(self):
        return any(p.poll() is None for p in self.procs.values())

    def alive(self, name):
        p = self.procs.get(name)
        return p is not None and p.poll() is None

    def kill(self, name, sig=signal.SIGKILL):
        """Crash one component (SIGKILL by default); returns its exit status."""
        p = self.procs.pop(name)
        if p.poll() is None:
            p.send_signal(sig)
        try:
            rc = p.wait(timeout=60)
        except subprocess.TimeoutExpired:
            p.kill()
            raise Fail(f"{self}: {name} did not exit after signal {sig}")
        pid_file = os.path.join(self.dir, f"{name}.pid")
        if os.path.exists(pid_file):
            os.remove(pid_file)
        self.net.event(f"{self}: {name} signal {int(sig)} -> exit {rc}")
        return rc

    def reap(self, name, timeout=60):
        """Waits for a component that exits by itself; returns its exit status."""
        p = self.procs.pop(name)
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.procs[name] = p
            raise Fail(f"{self}: {name} did not exit within {timeout}s")
        pid_file = os.path.join(self.dir, f"{name}.pid")
        if os.path.exists(pid_file):
            os.remove(pid_file)
        return rc

    def stop(self):
        """CometBFT first, then yapd (SIGTERM). Returns {name: exit status}."""
        codes = {}
        for name in ("cometbft", "yapd"):
            p = self.procs.pop(name, None)
            if p is None:
                continue
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
            try:
                codes[name] = p.wait(timeout=60)
            except subprocess.TimeoutExpired:
                p.kill()
                raise Fail(f"{self}: {name} did not stop within 60s")
            pid_file = os.path.join(self.dir, f"{name}.pid")
            if os.path.exists(pid_file):
                os.remove(pid_file)
        return codes

    # RPC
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

    # logs
    def log(self, name="yapd", since=0):
        # `since` is a byte offset (log_size): slice the bytes, then decode. Slicing decoded text by a byte offset
        # skipped characters after any multi-byte character (a cut-off "Error reading ..." in recovery_signing).
        with open(os.path.join(self.dir, f"{name}.log"), "rb") as f:
            return f.read()[since:].decode("utf-8", errors="replace")

    def log_size(self, name="yapd"):
        return os.path.getsize(os.path.join(self.dir, f"{name}.log"))

    def commits(self):
        """Every `Commit: height H, app_hash X` this node's yapd logged, in order (across restarts)."""
        return [(int(h), r) for h, r in re.findall(r"Commit: height (\d+), app_hash ([0-9a-f]{64})", self.log())]

    def durable(self):
        """Durable history height -> root from the start-up and Commit lines (durable_log.py, audit L3):
        the start-up line comes from the database, so a SIGKILL between a durable write and its Commit
        line is recognised instead of being mistaken for a skipped height; re-application, gaps and
        rollbacks fail."""
        return durable_of(self, self.log())

    def roots(self):
        return self.durable().roots


def durable_of(node, text):
    try:
        hist = durable_log.durable_history(text, str(node))
    except durable_log.DurableLogError as e:
        raise Fail(str(e)) from None
    check(hist.starts > 0 and hist.last is not None and hist.last >= 0,
          f"{node}: no durable height in its yapd log (no start-up line: log missing, unreadable or rotated away)")
    return hist


class Net:
    def __init__(self, d, yap, yapd, cometbft, fault_proxy=False, extra_accounts=None, timeout_commit="1s",
                 proxy_seed=None, heartbeat=TEST_HEARTBEAT, genesis_params=None):
        self.d, self.yap, self.yapd, self.cometbft = d, yap, yapd, cometbft
        self.heartbeat = heartbeat
        self.info = ln.init_network(d, yap, cometbft, N, timeout_commit=timeout_commit, fault_proxy=fault_proxy,
                                    extra_accounts=extra_accounts, heartbeat=heartbeat, genesis_params=genesis_params)
        self.extra_accounts = dict(extra_accounts or {})
        self.nodes = [Node(self, x) for x in self.info["nodes"]]
        self.validators = list(self.nodes)
        self.by_address = {n.address: n for n in self.nodes}
        self.addresses = self.info["addresses"]
        self.events = []
        self.proxy = ln.start_fault_proxy(d, die_with_parent=True, seed=proxy_seed) if fault_proxy else None

    def event(self, text):
        """Timestamped record of a fault or control action (printed and kept for the report)."""
        rec = f"{time.strftime('%H:%M:%S')}.{int(time.time() * 1000) % 1000:03d} {text}"
        self.events.append(rec)
        with open(os.path.join(self.d, "events.log"), "a") as f:
            f.write(rec + "\n")
        return rec

    def fault(self, cmd, **kw):
        r = ln.fault(self.d, {"cmd": cmd, **kw})
        self.event(f"fault {cmd} {json.dumps(kw) if kw else ''}".strip())
        return r

    def links(self):
        return ln.fault(self.d, {"cmd": "status"})["links"]

    def add_full_node(self):
        x = ln.add_full_node(self.d, self.cometbft)
        n = Node(self, x)
        self.nodes.append(n)
        self.event(f"added {n} (non-validator, empty databases)")
        return n

    def up(self):
        return [n for n in self.nodes if n.running()]

    def min_height(self, nodes=None):
        return min(n.height() for n in (nodes or self.up()))

    def yap_genesis(self):
        """The YapChain genesis document (the app_state of the CometBFT genesis)."""
        with open(self.info["yap_genesis"]) as f:
            return json.load(f)

    def wait_height(self, h, nodes=None, timeout=120):
        nodes = nodes or self.up()
        wait_until(lambda: all(n.height() >= h for n in nodes), timeout, f"height {h} on {nodes}")
        return self.min_height(nodes)

    def cli(self, *args, home=None):
        cmd = [self.yap, "--home", home or self.info["wallet_home"], "--password-file", self.info["password_file"],
               *args]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise Fail(f"{' '.join(cmd)} -> {r.returncode}\n{r.stdout}{r.stderr}")
        return r

    # ---- transactions (built and signed by the real CLI)
    def make_tx(self, kind, sender, nonce, amount, to=None, expires=None, fee=FEE, node=None):
        self.tx_counter = getattr(self, "tx_counter", 0) + 1
        out = os.path.join(self.d, f"tx-{self.tx_counter}.hex")
        if expires is None:  # protocol v2: the admission window from the node's last block time, never the host clock
            st = (node or self.up()[0]).rpc("status")["sync_info"]
            expires = reference_chain.time_ms(st["latest_block_time"]) + 1_800_000
        args = ["tx", kind, "--from", sender, "--amount", str(amount), "--fee", str(fee), "--nonce", str(nonce),
                "--expires", str(expires), "--chain-id", self.info["chain_id"], "--out", out, "--yes"]
        if kind == "transfer":
            args += ["--to", self.addresses[to]]
        self.cli(*args)
        tx_hex = open(out).read().strip()
        return tx_hex, hashlib.sha256(bytes.fromhex(tx_hex)).hexdigest().upper()

    def find_tx(self, h, nodes=None):
        """{node index: (height, code)} for every node that has the transaction in a block."""
        out = {}
        for n in nodes or self.up():
            try:
                r = n.rpc("tx", hash="0x" + h)
                out[n.i] = (int(r["height"]), int(r["tx_result"].get("code", 0)))
            except ln.LocalnetError:
                pass
        return out

    def wait_included(self, h, timeout=60):
        """Waits until every running node has the transaction in a block; same height and code everywhere."""
        nodes = self.up()
        found = wait_until(lambda: (lambda f: f if len(f) == len(nodes) else None)(self.find_tx(h, nodes)),
                           timeout, f"transaction {h[:16]}… on every node")
        check(len(set(found.values())) == 1, f"transaction {h[:16]}…: nodes disagree {found}")
        height, code = next(iter(found.values()))
        check(code == 0, f"transaction {h[:16]}… included with code {code}")
        return height

    def mempools_empty(self):
        return all(int(n.rpc("num_unconfirmed_txs")["n_txs"]) == 0 for n in self.up())

    def stop_all(self):
        codes = {}
        self.event("graceful stop of all running nodes")
        for n in self.nodes:  # every CometBFT first, so no CometBFT sees its application vanish
            p = n.procs.get("cometbft")
            if p is not None and p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for n in self.nodes:
            if n.procs:
                codes[n.i] = n.stop()
        return codes


# ------------------------------------------------------------------ the model of the state

class Model:
    """Expected state after each height, from consensus data only (blocks, their last commits) and our
    own record of what every transaction we built does. Rules: protocol.md §6.5 and §9.3 (fees, account
    creation), §9.5 and economics.md §4, §8 (settlement by consensus time, by total power). Every block transaction must be one we built and must have succeeded
    (ProcessProposal rejects blocks with failing transactions).

    Independence (audit M2.8.1 M2, L4): every included transaction is decoded from the block bytes and
    checked here — chain id, signature and stateless rules (tools/refgen tx_ref), the registered sender,
    payload and fee, the sender's next nonce (T3: no replay, no gap, no reordering), the admission window at
    the block's consensus time (T1, T2) and the account-creation fee (T8). The same blocks also go through the reference executor
    (reference_chain.ReferenceRoots, tools/refgen exec_ref), which must accept every transaction, whose
    root after H-1 must equal Header(H).AppHash, and whose balances, nonces, issuance and burns must equal
    this model's. Nothing is taken from a node's application state."""

    def __init__(self, net, genesis=None):
        self.net = net
        self.genesis = genesis if genesis is not None else net.yap_genesis()
        self.ref = reference_chain.ReferenceRoots(self.genesis)
        self.chain_id = self.ref.genesis["chain_id"]
        self.params = dict(self.ref.genesis["params"])
        a = net.addresses
        self.reward_of = {n.address: n.reward for n in net.validators}
        self.txs = {}  # CometBFT hash (upper hex) -> dict(kind, sender, to, amount, fee)
        bal = {a[k]: v for k, v in GENESIS.items()}
        bal.update(net.extra_accounts)
        exists = sorted(bal)  # accounts present in the state (genesis); others appear on their first credit
        bal.update({n.reward: 0 for n in net.validators})
        bal.update({POOL: bal.get(POOL, 0), TREASURY: bal.get(TREASURY, 0)})
        self.genesis_time_ms = int(self.genesis["genesis_time_ms"])
        self.states = {0: {"bal": bal, "nonce": {}, "minted": sum(bal.values()), "burned": 0, "exists": exists,
                           "closed": 0, "skipped": 0}}
        self.genesis_supply = self.states[0]["minted"]
        self.rewards = {}  # height -> {reward address: amount}
        self.settlements = {}  # height -> {"minted", "validators", "rewards_pool", "treasury", "paid", "skipped"}
        self.signers = {}  # height -> [validator addresses with COMMIT in decided_last_commit]
        self.flags = {}    # height -> {validator address: flag}
        self.included = {}  # tx hash -> height
        self.block_times = {}  # height -> header time (RFC 3339), recorded while extending
        self._valset = None

    def valset(self, node):
        """The validator set in CometBFT order (static: no validator updates exist)."""
        if self._valset is None:
            vs = node.rpc("validators", height=1, per_page=100)["validators"]
            check(len(vs) == N and all(int(v["voting_power"]) == POWER for v in vs), f"validator set {vs}")
            self._valset = [v["address"].upper() for v in vs]
        return self._valset

    def register(self, tx_hex, kind, sender, amount, fee=FEE, to=None):
        return self.register_raw(tx_hex, kind, self.net.addresses[sender], amount, fee,
                                 to and self.net.addresses[to])

    def register_raw(self, tx_hex, kind, sender_addr, amount, fee=FEE, to_addr=None):
        h = hashlib.sha256(bytes.fromhex(tx_hex)).hexdigest().upper()
        self.txs[h] = {"kind": kind, "sender": sender_addr, "to": to_addr, "amount": amount, "fee": fee}
        return h

    def extend(self, upto, node):
        """Applies heights (last+1)..upto using node's blocks; the caller compares nodes separately."""
        last = max(self.states)
        for h in range(last + 1, upto + 1):
            blk = node.block(h)["block"]
            st = json.loads(json.dumps(self.states[h - 1]))
            bal, nonce = st["bal"], st["nonce"]
            self.block_times[h] = blk["header"]["time"]
            t_ms = reference_chain.time_ms(blk["header"]["time"])
            exists = set(st["exists"])

            def credit(addr, amount):
                if amount:
                    bal[addr] = bal.get(addr, 0) + amount
                    exists.add(addr)
            # Header(H).AppHash is the state root after H-1: compare with the independent reference.
            check(blk["header"]["app_hash"].lower() == self.ref.roots[h - 1],
                  f"height {h}: header app_hash {blk['header']['app_hash']} != reference root of {h - 1} "
                  f"{self.ref.roots[h - 1]}")
            # Transactions, in block order.
            for raw in blk["data"]["txs"] or []:
                tx = base64.b64decode(raw)
                th = hashlib.sha256(tx).hexdigest().upper()
                check(th in self.txs, f"height {h}: unknown transaction {th}")
                check(th not in self.included, f"transaction {th} included twice ({self.included.get(th)} and {h})")
                self.included[th] = h
                t = self.txs[th]
                self.check_tx(tx, th, t, h, nonce, t_ms)
                created = t["kind"] == "transfer" and t["to"] not in exists
                creation = self.params["account_creation_fee"] if created else 0
                check(t["fee"] >= self.params["min_fee"] + creation,
                      f"height {h}: transaction {th[:16]}… creates an account without the creation fee (T8)")
                ordinary = t["fee"] - creation
                ordinary_burn = ordinary * FEE_BURN_BPS // 10_000
                bal[t["sender"]] -= t["amount"] + t["fee"]
                check(bal[t["sender"]] >= 0, f"height {h}: negative balance of {t['sender']}")
                credit(TREASURY, ordinary - ordinary_burn)
                st["burned"] += creation + ordinary_burn
                if t["kind"] == "transfer":
                    credit(t["to"], t["amount"])
                else:  # burn
                    st["burned"] += t["amount"]
                nonce[t["sender"]] = nonce.get(t["sender"], 0) + 1
            # Emission from decided_last_commit = this block's LastCommit (height H-1 signatures).
            # CometBFT orders the signatures like the validator set of H-1 and leaves the address of an
            # ABSENT signature empty (buildLastCommitInfo maps them by index, so do we).
            sigs = blk["last_commit"]["signatures"] if h > 1 else []
            check(h == 1 or len(sigs) == N, f"height {h}: {len(sigs)} signatures")
            vals = self.valset(node)
            flags = {}
            for i, s in enumerate(sigs):
                check(not s["validator_address"] or s["validator_address"].upper() == vals[i],
                      f"height {h}: signature {i} address {s['validator_address']} != validator {vals[i]}")
                flags[vals[i]] = int(s["block_id_flag"])
            self.flags[h] = flags
            signers = sorted(a for a, f in flags.items() if f == COMMIT)
            self.signers[h] = signers
            # Settlement by consensus time (protocol v2 §9.5): independent of signatures, by total power.
            rewards = {}
            p = self.params
            done = (t_ms - self.genesis_time_ms) // p["settlement_period_ms"]
            if done > st["closed"] and st["minted"] < p["max_issuance"]:
                n_periods = done - st["closed"]
                k = min(n_periods, p["max_catchup_periods"])
                amount = min(k * p["issuance_per_period"], p["max_issuance"] - st["minted"])
                v = amount * p["reward_validators_bps"] // 10_000
                pool = amount * p["reward_pool_bps"] // 10_000
                t = amount - v - pool
                w = POWER * len(vals)
                for addr in sorted(vals):
                    share = v * POWER // w
                    if share:
                        rewards[self.reward_of[addr]] = share
                        credit(self.reward_of[addr], share)
                t += v - sum(rewards.values())
                credit(POOL, pool)
                credit(TREASURY, t)
                self.settlements[h] = {"minted": amount, "validators": v, "rewards_pool": pool, "treasury": t,
                                       "paid": k, "skipped": n_periods - k}
                st["minted"] += amount
                st["closed"], st["skipped"] = done, st["skipped"] + (n_periods - k)
            self.rewards[h] = rewards
            st["exists"] = sorted(exists)
            check(sum(bal.values()) == st["minted"] - st["burned"], f"model invariant broken at height {h}")
            eligible = st["closed"] - st["skipped"]
            check(st["minted"] == self.genesis_supply + min(eligible * p["issuance_per_period"],
                                                            p["max_issuance"] - self.genesis_supply),
                  f"model issuance off the schedule at height {h}")
            self.states[h] = st
            try:
                self.ref.apply_block(blk, self.valset(node))
            except reference_chain.ReferenceError_ as e:
                raise Fail(str(e)) from None
        if upto > last:
            try:
                reference_chain.cross_check(self.states[upto], self.ref.chain)
            except reference_chain.ReferenceError_ as e:
                raise Fail(f"height {upto}: {e}") from None
        return self.states[upto]

    def check_tx(self, tx, th, t, h, nonce, t_ms):
        """The transaction in the block is the one we registered and is valid at height h, consensus time t_ms
        (decoded and judged here, independently of every node)."""
        code, dec = tx_ref.stateless(tx, self.chain_id, self.params)
        check(code == "OK", f"height {h}: transaction {th[:16]}… fails the stateless rules: {code}")
        body = dec[0]
        sender = bech32m_ref.encode_address("tyap", tx_ref.account_id(body["sender_pubkey"]))
        check(sender == t["sender"], f"height {h}: transaction {th[:16]}… is signed by {sender}, registered for {t['sender']}")
        p = body["payload"]
        check(p["type"] == t["kind"] and p["amount"] == t["amount"] and body["fee"] == t["fee"],
              f"height {h}: transaction {th[:16]}… does not match its registration: {p['type']} {p['amount']} "
              f"fee {body['fee']} vs {t}")
        if t["kind"] == "transfer":
            to = bech32m_ref.encode_address("tyap", p["to"])
            check(to == t["to"], f"height {h}: transaction {th[:16]}… pays {to}, registered for {t['to']}")
        exp = body["expires_at_ms"]
        check(t_ms <= exp, f"height {h}: transaction {th[:16]}… executed at {t_ms} after its expiry {exp} (T1)")
        check(exp - t_ms <= self.params["max_tx_ttl_ms"],
              f"height {h}: transaction {th[:16]}… outside its admission window at {t_ms} (T2)")
        want = nonce.get(sender, 0)
        check(body["nonce"] == want, f"height {h}: transaction {th[:16]}… has nonce {body['nonce']}, the sender's "
                                     f"next nonce is {want} (T3: replay, gap or reordering)")

    def at(self, h):
        return self.states[h]


# ------------------------------------------------------------------ checks

def check_same_chain(net, nodes, hi, lo=1):
    """Block hash, header app_hash and execution results identical on every node at every height lo..hi,
    and Header(H+1).AppHash = each node's own state root of H (from its Commit log)."""
    roots = {n.i: n.roots() for n in nodes}
    for h in range(lo, hi + 1):
        ids = {n.i: n.block(h)["block_id"]["hash"] for n in nodes}
        check(len(set(ids.values())) == 1, f"height {h}: block hashes differ {ids}")
        apps = {n.i: n.header(h)["app_hash"] for n in nodes}
        check(len(set(apps.values())) == 1, f"height {h}: header app_hash differs {apps}")
        res = {n.i: json.dumps(n.rpc("block_results", height=h), sort_keys=True) for n in nodes}
        check(len(set(res.values())) == 1, f"height {h}: execution results differ between nodes")
        if h >= 2:
            for n in nodes:
                check(h - 1 in roots[n.i], f"{n}: no Commit of height {h - 1} in its log")
                check(apps[n.i].lower() == roots[n.i][h - 1],
                      f"{n}: header {h} app_hash {apps[n.i]} != its state root of {h - 1} {roots[n.i][h - 1]}")
    return roots


def check_node_state(net, model, node, names):
    """Every value a node answers is compared with the model at the height of that answer."""
    h, chain = node.query("/chain")
    model.extend(h, node)
    st = model.at(h)
    check(int(chain["total_minted"]) == st["minted"], f"{node} /chain minted at {h}: {chain['total_minted']} != {st['minted']}")
    check(int(chain["total_burned"]) == st["burned"], f"{node} /chain burned at {h}")
    check(int(chain["total_supply"]) == st["minted"] - st["burned"], f"{node} /chain supply at {h}")
    check(int(chain["total_supply"]) == int(chain["total_minted"]) - int(chain["total_burned"]),
          f"{node}: supply != minted - burned at {h}")
    check(int(chain["height"]) == h, f"{node}: /chain height field {chain['height']} != {h}")
    for addr in names:
        ha, acc = node.query("/account/" + addr)
        model.extend(ha, node)
        sa = model.at(ha)
        check(int(acc["balance"]) == sa["bal"].get(addr, 0),
              f"{node}: balance of {addr} at height {ha}: {acc['balance']} != {sa['bal'].get(addr, 0)}")
        check(int(acc["nonce"]) == sa["nonce"].get(addr, 0),
              f"{node}: nonce of {addr} at height {ha}: {acc['nonce']} != {sa['nonce'].get(addr, 0)}")
    return h


def all_accounts(net):
    return list(net.addresses.values()) + [POOL, TREASURY]


def check_no_secrets(net):
    """No log of any node contains the wallet password or a private key (validator key, node key), in
    base64 or in hex."""
    needles = [open(net.info["password_file"]).read().strip().lower()]
    for n in net.nodes:
        for f in ("priv_validator_key.json", "node_key.json"):
            with open(os.path.join(n.meta["cometbft_home"], "config", f)) as fh:
                b64 = json.load(fh)["priv_key"]["value"]
            needles += [b64.lower(), base64.b64decode(b64).hex()]
    check(all(len(x) >= 32 for x in needles), "unexpected secret format")
    checked = 0
    for n in net.nodes:
        for name in ("yapd", "cometbft"):
            text = n.log(name).lower()
            checked += len(text)
            for x in needles:
                check(x not in text, f"{n}/{name}.log contains a secret")
    return checked


def checktx_log(node, since=0):
    """[(type, tx hash, result code, last committed height)] of every CheckTx this node's yapd handled.
    Trace lines come in pairs under the application lock; a RECHECK follows the Commit it belongs to."""
    out = []
    committed = 0
    for m in re.finditer(r"Commit: height (\d+),|ABCI CheckTx type=(NEW|RECHECK) bytes=\d+ hash=([0-9a-f]{64})\n"
                         r"[^\n]*ABCI CheckTx result code=(\d+)", node.log(since=since)):
        if m.group(1):
            committed = int(m.group(1))
        else:
            out.append((m.group(2), m.group(3).upper(), int(m.group(4)), committed))
    return out


def broadcast_result(node, tx_hex):
    """CheckTx code from broadcast_tx_sync, or 'cache' when CometBFT's mempool cache refused the bytes."""
    try:
        return int(node.broadcast(tx_hex)["code"])
    except ln.LocalnetError as e:
        check("tx already exists in cache" in str(e), f"{node}: broadcast failed: {e}")
        return "cache"


def nonce_of(node, name, net):
    return int(node.query("/account/" + net.addresses[name])[1]["nonce"])


def process_proposals(node, since=0):
    """(height, proposer, result) of every ProcessProposal this node's yapd handled."""
    text = node.log(since=since)
    out = []
    for m in re.finditer(r"ABCI ProcessProposal height=(\d+) proposer=([0-9a-f]{40}) [^\n]*\n[^\n]*"
                         r"ABCI ProcessProposal result (ACCEPT|REJECT)", text):
        out.append((int(m.group(1)), m.group(2).upper(), m.group(3)))
    return out



ERR_EXPIRED, ERR_TTL_TOO_LONG, ERR_NONCE, ERR_INSUFFICIENT_FUNDS = 8, 9, 10, 11


def parallel(*fns):
    import threading
    out = [None] * len(fns)
    errs = []

    def run(i, f):
        try:
            out[i] = f()
        except BaseException as e:  # noqa: BLE001 - re-raised below
            errs.append(e)
    ts = [threading.Thread(target=run, args=(i, f)) for i, f in enumerate(fns)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    if errs:
        raise errs[0]
    return out


def account_hex(addr):
    return bytes(bech32m_ref.decode_address(addr.encode(), "tyap")).hex()


def app_votes(node, since=0):
    """height -> {validator address: (power, flag)} as the application received decided_last_commit."""
    out = {}
    for m in re.finditer(r"ABCI FinalizeBlock height=(\d+) [^\n]*commit=\[([^\]]*)\]", node.log(since=since)):
        votes = {}
        for item in filter(None, m.group(2).split(",")):
            a, pw, fl = item.split(":")
            votes[a.upper()] = (int(pw), int(fl))
        out[int(m.group(1))] = votes
    return out


def check_rewards(net, model, node, lo, hi):
    """For every height lo..hi: the application received exactly CometBFT's last commit (addresses, powers,
    flags), and the settlement events (protocol v2 §9.5: by consensus time, by total power, independent of the
    flags) equal the model's — to the last yip; heights without a due settlement emit none. Returns flag counts."""
    model.extend(hi, node)
    votes = app_votes(node)
    counts = {ABSENT: 0, COMMIT: 0, NIL: 0}
    for h in range(lo, hi + 1):
        flags = model.flags[h]
        if h > 1:
            check(h in votes, f"{node}: no FinalizeBlock trace for height {h}")
            got = {a: f for a, (pw, f) in votes[h].items()}
            check(got == flags, f"{node} height {h}: app decided_last_commit {got} != block LastCommit {flags}")
            check(all(pw == POWER for pw, _ in votes[h].values()), f"{node} height {h}: powers {votes[h]}")
        for f in flags.values():
            counts[f] += 1
        events = node.rpc("block_results", height=h)["finalize_block_events"] or []
        paid = {}
        settlement = None
        for e in events:
            attrs = {a["key"]: a["value"] for a in e["attributes"]}
            if e["type"] == "validator_reward":
                paid[attrs["account"]] = int(attrs["amount"])
            elif e["type"] == "settlement":
                settlement = attrs
            check(e["type"] != "block_reward", f"height {h}: a protocol v1 block_reward event")
        want = {account_hex(addr): amount for addr, amount in model.rewards[h].items()}
        check(paid == want, f"height {h}: rewards paid {paid} != expected {want}")
        exp = model.settlements.get(h)
        if exp is None:
            check(settlement is None, f"height {h}: settlement {settlement} where none is due")
        else:
            check(settlement is not None and int(settlement["minted"]) == exp["minted"]
                  and int(settlement["validators"]) == exp["validators"]
                  and int(settlement["rewards_pool"]) == exp["rewards_pool"]
                  and int(settlement["treasury"]) == exp["treasury"]
                  and int(settlement["periods_paid"]) == exp["paid"]
                  and int(settlement["periods_skipped"]) == exp["skipped"],
                  f"height {h}: settlement {settlement} != model {exp}")
    return counts


