#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Storage exhaustion and recovery on a live four-validator network (M2.8.3, ADR-0032, audit M2.8.1 H2).

    test_live_storage.py mapfull|diskfull <yap> <yapd> <cometbft>

mapfull — every yapd runs with the minimum map (YAPD_MAP_SIZE_MIB=16). Transfers that each create an account are
  sent until the chain halts. Then, for every node:
  - yapd fail-stopped with MDB_MAP_FULL (exit 2), and the log names the remedy;
  - the failed height has no Commit line (no false Commit), and verify-state equals the last durable height and
    root (atomic rollback, no partial state);
  - `yap storage status` reports the map at warning or critical (pinned free pages are not counted as headroom).
  Recovery: `yap storage expand --map-size-mib 64` offline (verified), restart with the SMALLER configured 16 MiB
  (the recorded 64 MiB is kept), and the chain continues. An offline copy of a database keeps its recorded
  capacity and verifies.
diskfull — one validator's yapd runs with a file-size limit (RLIMIT_FSIZE, SIGXFSZ ignored): its data file
  cannot grow, the short write fails (LMDB reports EIO) and yapd fail-stops (exit 2) with the disk remedy. The other three keep
  the chain going. Restarted without the limit ("space restored"), it catches up from its last durable height.

Both: every block is checked by the independent model (livenet.Model: every transaction ours, included at most
once, exact nonces; reference roots from tools/refgen), identical blocks/results/roots on all nodes, accepted
transactions executed exactly once, verify-state of every database at the end.

CometBFT keeps its mempool in memory only: a transaction accepted by a node that is stopped before the
transaction reached a block or another mempool is gone. The load acts as a correct client: after the whole network
restarted it resends the unchanged bytes of every accepted, unexecuted transaction in nonce order (exactly once
holds by the nonce). An accepted transaction may stay unexecuted only if (a) a node it was sent to lost its mempool
after accepting it and (b) another included transaction executed the same sender and nonce (the client resynced
its nonce: superseded, not lost). Any other accepted, unexpired, unexecuted transaction fails the test.

Environment: YAP_LIVE_DIR, YAP_LIVE_PARENT, YAP_LIVE_KEEP=1 (as the other live tests).
"""
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from livenet import *  # noqa: E402,F401,F403 - the shared live-test library
from livenet import ln, bech32m_ref  # noqa: E402
import tx_ref  # noqa: E402
import ed25519_ref  # noqa: E402

SENDERS = 8
SENDER_BALANCE = 100_000 * YIP  # every transfer creates an account: 0.001 YAP fee + 1 YAP creation fee (§6.5)
CREATE_TX_FEE = FEE + CREATION_FEE
PER_BLOCK = 250

# yapd under a per-process file-size limit. The limit applies to every file the process writes, so its log goes
# through a pipe to this (unlimited) parent, which forwards signals and returns the child's exit status.
FSIZE_WRAPPER = r'''import ctypes, os, resource, signal, sys
limit = int(os.environ["YAP_TEST_FSIZE"]); yapd = os.environ["YAP_TEST_YAPD"]
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r); os.dup2(w, 1); os.dup2(w, 2); os.close(w)
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG: never outlive the wrapper
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # a write past the limit fails with EFBIG instead
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    os.execv(yapd, [yapd] + sys.argv[1:])
os.close(w)
for s in (signal.SIGTERM, signal.SIGINT):
    signal.signal(s, lambda n, f: os.kill(pid, n))
with os.fdopen(r, "rb") as f:
    for line in f:
        sys.stderr.buffer.write(line); sys.stderr.flush()
while True:
    try:
        _, st = os.waitpid(pid, 0); break
    except InterruptedError:
        pass
sys.exit(os.waitstatus_to_exitcode(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st))
'''


class Sender:
    def __init__(self, k):
        self.seed = hashlib.sha256(b"yapchain-storage-sender/" + bytes([k])).digest()
        self.pub = ed25519_ref.public_key(self.seed)
        self.addr = bech32m_ref.encode_address("tyap", tx_ref.account_id(self.pub))
        self.next = 0


class Load:
    """Transfers of 1 yip from the senders to fresh accounts, signed by the independent reference."""

    def __init__(self, net, model, senders):
        self.net, self.model, self.senders = net, model, senders
        self.counter = 0
        self.accepted = {}  # hash -> expires_at_ms
        self.meta = {}  # hash -> (sender address, nonce, tx hex, node index, accepted at monotonic time)
        self.losses = []  # (node index, monotonic time): that node's mempool was lost (CometBFT stopped)
        self.rejected = 0
        self.unreachable = 0
        self.resent = {}  # CheckTx answer -> count, for resends after a restart

    def build(self, s, nonce, expires):
        self.counter += 1
        to = hashlib.sha256(b"storage-new/" + str(self.counter).encode()).digest()
        body = {"version": 2, "chain_id": self.net.info["chain_id"], "sender_pubkey": s.pub, "nonce": nonce,
                "fee": CREATE_TX_FEE, "expires_at_ms": expires, "memo": b"",
                "payload": {"type": "transfer", "to": to, "amount": 1}}
        raw = tx_ref.sign_tx(body, s.seed)
        tx_hex = raw.hex()
        h = self.model.register_raw(tx_hex, "transfer", s.addr, 1, CREATE_TX_FEE, bech32m_ref.encode_address("tyap", to))
        return tx_hex, h

    def resync(self, s, node):
        s.next = int(node.query("/account/" + s.addr)[1]["nonce"])

    def batch(self, n_txs):
        up = [n for n in self.net.nodes if n.alive("yapd") and n.alive("cometbft")]
        if not up:
            return False
        try:
            # The admission window from the node's last block time (protocol v2, ADR-0034).
            t_chain = reference_chain.time_ms(up[0].rpc("status")["sync_info"]["latest_block_time"])
        except (OSError, ln.LocalnetError):
            return False
        for k in range(n_txs):
            s = self.senders[k % len(self.senders)]
            node = up[k % len(up)]
            tx_hex, th = self.build(s, s.next, t_chain + 1_800_000)
            try:
                code = int(node.broadcast(tx_hex)["code"])
            except (OSError, ln.LocalnetError):
                self.unreachable += 1
                return True
            if code == 0:
                self.accepted[th] = t_chain + 1_800_000
                self.meta[th] = (s.addr, s.next, tx_hex, node.i, time.monotonic())
                s.next += 1
            else:
                self.rejected += 1
                try:
                    self.resync(s, node)
                except (OSError, ln.LocalnetError, Fail):
                    pass
        return True

    def mempool_lost(self, node):
        """Called when node's CometBFT stops: what only its mempool held is gone."""
        self.losses.append((node.i, time.monotonic()))

    def lost_eligible(self, th):
        _, _, _, via, t = self.meta[th]
        return any(i == via and lt >= t for i, lt in self.losses)

    def resend_unexecuted(self, node):
        """After a whole-network restart: resend each accepted, unexecuted transaction unchanged, in nonce order."""
        h = node.height()
        self.model.extend(h, node)
        todo = sorted((m[0], m[1], th) for th, m in self.meta.items() if th not in self.model.included)
        for _, _, th in todo:
            code = broadcast_result(node, self.meta[th][2])
            self.resent[code] = self.resent.get(code, 0) + 1
        return len(todo)

    def run_until(self, done, timeout, per_block=PER_BLOCK):
        deadline = time.monotonic() + timeout
        last_h = None
        while time.monotonic() < deadline:
            if done():
                return
            up = [n for n in self.net.nodes if n.alive("yapd") and n.alive("cometbft")]
            try:
                h = max(n.height() for n in up) if up else None
            except (OSError, ln.LocalnetError):
                h = None
            if h is not None and h != last_h:
                last_h = h
                self.batch(per_block)
            time.sleep(0.1)
        raise Fail(f"load: condition not reached within {timeout}s")


def progress_stalled(net, seconds=30):
    """True when no running node's height advanced for `seconds` (the chain halted) or no yapd runs."""
    state = {"h": None, "since": time.monotonic()}

    def check_now():
        up = [n for n in net.nodes if n.alive("yapd") and n.alive("cometbft")]
        if not any(n.alive("yapd") for n in net.nodes):
            return True
        try:
            h = max(n.height() for n in up) if up else None
        except (OSError, ln.LocalnetError):
            h = None
        if h != state["h"]:
            state["h"], state["since"] = h, time.monotonic()
            return False
        return time.monotonic() - state["since"] > seconds
    return check_now


def storage_status(net, node, home=None):
    return ln.kv(net.cli("storage", "status", home=home or node.meta["yapd_home"]).stdout)


def verify_state(net, home):
    return ln.kv(net.cli("verify-state", home=home).stdout)


def stop_node(node):
    """Stops whatever still runs (CometBFT first); returns {name: exit status} for processes that ran."""
    codes = {}
    for name in ("cometbft", "yapd"):
        if name in node.procs:
            if node.alive(name):
                codes[name] = node.kill(name, sig=15)
            else:
                codes[name] = node.reap(name)
    return codes


def finish(net, model, load, senders):
    """Common end: no transaction left behind, exactly once, same chain everywhere, model-checked state."""
    step("F1", "load stopped; every accepted transaction executes exactly once")
    wait_until(net.mempools_empty, 120, "empty mempools")
    hi = net.wait_height(net.min_height() + 2)
    model.extend(hi, net.nodes[0])
    executed_nonces = {(load.meta[th][0], load.meta[th][1]) for th in model.included if th in load.meta}
    unexecuted = [h for h, exp in load.accepted.items() if h not in model.included and exp >= hi]
    superseded = [h for h in unexecuted if load.lost_eligible(h) and load.meta[h][:2] in executed_nonces]
    missing = [h for h in unexecuted if h not in superseded]
    check(not missing, f"{len(missing)} accepted, unexpired transactions never executed, e.g. {missing[:3]}")
    expired = [h for h, exp in load.accepted.items() if h not in model.included and exp < hi]
    note(f"{len(load.accepted)} accepted; {len(model.included)} included once each (model: no duplicates, exact "
         f"nonces); {len(superseded)} lost with a stopped mempool and superseded by another transaction with the "
         f"same sender and nonce; {len(expired)} expired unexecuted; {load.rejected} rejected by CheckTx; "
         f"resent after restart: {load.resent or 'none'}")
    step("F2", f"blocks, results and roots identical on every node at 1..{hi}; state against the model")
    check_same_chain(net, net.nodes, hi)
    for n in net.nodes:
        check_node_state(net, model, n, [s.addr for s in senders[:3]] + [POOL, TREASURY])
    step("F3", "graceful stop; verify-state of every database equals its durable tip")
    codes = net.stop_all()
    check(all(c.get("cometbft", 0) == 0 and c.get("yapd", 0) == 0 for c in codes.values()), f"exit codes {codes}")
    for n in net.nodes:
        vs = verify_state(net, n.meta["yapd_home"])
        tip_h, tip_root = n.durable().tip
        check(int(vs["height"]) == tip_h and vs["state_root"] == tip_root, f"{n}: verify-state {vs} vs tip {tip_h}")
    check_no_secrets(net)


def scenario_mapfull(net, model, senders):
    load = Load(net, model, senders)
    step(1, "four validators with the minimum map (YAPD_MAP_SIZE_MIB=16); fill with account-creating transfers")
    t0 = time.monotonic()
    load.run_until(progress_stalled(net), timeout=1200)
    note(f"halted after {time.monotonic() - t0:.0f}s: {len(load.accepted)} transfers accepted")

    step(2, "every node: MAP_FULL fail-stop, no Commit for the failed height, verify-state = durable tip")
    failed = []
    tips = {}
    for n in net.nodes:
        codes = stop_node(n)
        load.mempool_lost(n)
        log = n.log()
        tip_h, tip_root = n.durable().tip
        tips[n.i] = tip_h
        if "MDB_MAP_FULL" in log:
            check(codes.get("yapd") == 2, f"{n}: yapd exit {codes}, expected 2 (fail-stop)")
            check("Remedy: stop the node, raise the map" in log, f"{n}: the MAP_FULL message names no remedy")
            check(f"Commit: height {tip_h + 1}," not in log, f"{n}: Commit logged for the failed height {tip_h + 1}")
            failed.append(n)
        vs = verify_state(net, n.meta["yapd_home"])
        check(int(vs["height"]) == tip_h and vs["state_root"] == tip_root, f"{n}: verify-state {vs} != tip {tip_h}")
        st = storage_status(net, n)
        note(f"{n}: exit {codes}, durable tip {tip_h}, map {st['map_used_percent']} % used ({st['map_level']}), "
             f"free pages {st['free_pages']} of which reusable {st['reusable_free_pages']}")
        if n in failed:
            check(st["map_level"] in ("warning", "critical"),
                  f"{n}: map at MAP_FULL reported as {st['map_level']} ({st['map_used_percent']} %)")
    check(len(failed) >= 2, f"only {len(failed)} node(s) hit MAP_FULL; the chain should halt from the map")

    step(3, "offline expansion to 64 MiB (verified); restart with the smaller configured 16 MiB")
    for n in net.nodes:
        e = ln.kv(net.cli("storage", "expand", "--map-size-mib", "64", home=n.meta["yapd_home"]).stdout)
        check(e["status"] == "expanded" and e["verify_before"] == "ok" and e["verify_after"] == "ok"
              and int(e["height"]) == tips[n.i], f"{n}: expand {e}")
    for n in net.nodes:
        since = n.log_size()
        n.start(yapd_env={"YAPD_MAP_SIZE_MIB": "16"})
        check("keeping 64 MiB" in n.log(since=since), f"{n}: the recorded 64 MiB was not kept")
    top = max(tips.values())
    net.wait_height(top + 5, timeout=180)
    note(f"chain resumed past the failed height {top + 1} on every node")
    k = load.resend_unexecuted(net.nodes[0])
    wait_until(net.mempools_empty, 120, "the resent transactions to leave every mempool")
    note(f"every mempool was lost with the stop: {k} accepted, unexecuted transactions resent unchanged "
         f"({load.resent or 'none'})")
    load.run_until(lambda: net.min_height() >= top + 12, timeout=300, per_block=20)

    step(4, "an offline copy of a database keeps its recorded capacity and verifies")
    n0 = net.nodes[0]
    codes = n0.stop()
    load.mempool_lost(n0)
    check(codes.get("yapd") == 0, f"{n0}: stop {codes}")
    copy = os.path.join(net.d, "copy-of-0", "data")
    os.makedirs(copy)
    shutil.copy2(os.path.join(n0.meta["yapd_home"], "data", "data.mdb"), copy)
    vs = verify_state(net, os.path.dirname(copy))
    tip_h, tip_root = n0.durable().tip
    check(int(vs["height"]) == tip_h and vs["state_root"] == tip_root, f"copy: verify-state {vs}")
    check(storage_status(net, n0, home=os.path.dirname(copy))["capacity_mib"] == "64", "copy lost the recorded capacity")
    others = [n for n in net.nodes if n is not n0]
    target = net.min_height(others) + 3
    n0.start(yapd_env={"YAPD_MAP_SIZE_MIB": "16"})
    net.wait_height(target, timeout=180)  # tolerates n0's RPC coming up
    finish(net, model, load, senders)


def scenario_diskfull(net, model, senders):
    load = Load(net, model, senders)
    victim = net.nodes[3]
    step(1, f"{victim}: restart yapd under a file-size limit just above its data file")
    codes = victim.stop()
    check(codes.get("yapd") == 0, f"{victim}: stop {codes}")
    wrapper = os.path.join(net.d, "yapd-fsize")
    with open(wrapper, "w") as f:
        f.write(f"#!{sys.executable} -I\n" + FSIZE_WRAPPER)
    os.chmod(wrapper, stat.S_IRWXU)
    data = os.path.join(victim.meta["yapd_home"], "data", "data.mdb")
    limit = os.path.getsize(data) + 512 * 1024
    env = {"YAP_TEST_FSIZE": str(limit), "YAP_TEST_YAPD": net.yapd}
    victim.procs["yapd"] = ln.start_yapd(victim.dir, wrapper, env, trace=False, die_with_parent=True)
    victim.start_cometbft()
    note(f"data file {os.path.getsize(data)} bytes, limit {limit}")

    step(2, "account-creating load until the limited yapd fail-stops; the other three keep the chain going")
    load.run_until(lambda: not victim.alive("yapd"), timeout=600)
    rc = victim.reap("yapd")
    log = victim.log()
    check(rc == 2, f"{victim}: yapd exit {rc}, expected 2 (fail-stop)")
    # A write past the limit is short, which LMDB reports as EIO; the message names the space and the limit.
    check(("Input/output error" in log or "File too large" in log) and "process file size limit" in log
          and "Remedy: free or add space" in log, f"{victim}: no disk-full fail-stop with the remedy")
    stop_node(victim)
    load.mempool_lost(victim)
    tip_h, tip_root = victim.durable().tip
    check(f"Commit: height {tip_h + 1}," not in log, f"{victim}: Commit logged for the failed height {tip_h + 1}")
    vs = verify_state(net, victim.meta["yapd_home"])
    check(int(vs["height"]) == tip_h and vs["state_root"] == tip_root, f"{victim}: verify-state {vs} != tip {tip_h}")
    check(os.path.getsize(data) <= limit, f"{victim}: data file {os.path.getsize(data)} beyond the limit {limit}")
    others = [n for n in net.nodes if n is not victim]
    h = net.wait_height(tip_h + 5, nodes=others)
    note(f"{victim}: fail-stop after durable height {tip_h}; the others reached {h}")

    step(3, f"{victim}: space restored (no limit): restart, catch up from its durable height")
    target = net.min_height(others) + 2
    victim.start()
    net.wait_height(target, timeout=180)  # tolerates the victim's RPC coming up
    load.run_until(lambda: net.min_height() >= h + 10, timeout=300, per_block=20)
    finish(net, model, load, senders)


SCENARIOS = {"mapfull": scenario_mapfull, "diskfull": scenario_diskfull}


def main(scenario, yap, yapd, cometbft):
    base = os.environ.get("YAP_LIVE_DIR") or tempfile.mkdtemp(prefix="ys-", dir=os.environ.get("YAP_LIVE_PARENT"))
    d = os.path.join(base, "net")
    net = None
    ok = False
    print(f"scenario {scenario}; data in {base}", flush=True)
    try:
        senders = [Sender(k) for k in range(SENDERS)]
        net = Net(d, yap, yapd, cometbft, timeout_commit="1s",
                  extra_accounts={s.addr: SENDER_BALANCE for s in senders})
        env = {"YAPD_MAP_SIZE_MIB": "16"} if scenario == "mapfull" else None
        for n in net.nodes:
            n.start(yapd_env=env)
        net.wait_height(3)
        model = Model(net)
        SCENARIOS[scenario](net, model, senders)
        ok = True
        print(f"STORAGE SCENARIO {scenario} PASSED")
        return 0
    except (Fail, ln.LocalnetError) as e:
        print(f"FAILED: {e}", file=sys.stderr)
        if net is not None:
            for n in net.nodes:
                for name in ("yapd", "cometbft"):
                    p = os.path.join(n.dir, f"{name}.log")
                    if os.path.exists(p):
                        print(f"--- tail {os.path.basename(n.dir)}/{name}.log", file=sys.stderr)
                        print("\n".join(open(p, errors="replace").read().splitlines()[-12:]), file=sys.stderr)
        return 1
    finally:
        if net is not None:
            try:
                net.stop_all()
            except Exception as e:  # noqa: BLE001 - cleanup must not hide the result
                print(f"cleanup: {e}", file=sys.stderr)
        ln.kill_all(d)
        if ok and not os.environ.get("YAP_LIVE_KEEP"):
            shutil.rmtree(base, ignore_errors=True)
        else:
            print(f"artifacts kept in {base}", file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in SCENARIOS:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
