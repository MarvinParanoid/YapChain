#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hybrid block production on a real four-validator CometBFT v0.40.0 network (M2.8.4c C5; ADR-0033, ADR-0035).

    test_live_hybrid.py <yap> <yapd> <cometbft>

Controlled test parameters (never host-clock manipulation): heartbeat 3 s, settlement period 60 s (the genesis
minimum). Every block is also executed by the independent reference (livenet.Model) and every node is compared
with it. Scenarios:
  H1  idle: blocks only at the heartbeat; an empty block changes the AppHash only when it settles (P1)
  H2  the first transaction after inactivity is included without waiting for the heartbeat; one proof block
  H3  settlements: one block per period boundary, never two in a row; paid by total power to every validator
  H4  H-LOOP: a transaction whose admission window closes between CheckTx and the proposal is evicted after one
      empty block; no burst of blocks follows (P8, ADR-0033 progress property)
  H5  quorum loss (2 of 4 stopped, > 1 period): the first block after recovery carries a pre-outage time, the
      next one the current time; the missed periods settle at once (bounded catch-up)
  H6  a node whose configuration breaks rule C1 (mempool.recheck = false) is refused at start-up
  H7  full shutdown and restart after inactivity: no missed heartbeats, consistent chain, catch-up settlement
"""
import os
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from livenet import *  # noqa: E402,F401,F403 - the shared live-test library
from livenet import ln  # noqa: E402

HEARTBEAT_S = 3
PERIOD_MS = 60_000


def t_of(node, h):
    return reference_chain.time_ms(node.header(h)["time"])  # noqa: F405


def changed(model, node, h):
    """Whether block h changed the state: its root (header h+1) differs from the root of h-1 (header h)."""
    return node.header(h + 1)["app_hash"] != node.header(h)["app_hash"]


def phase_idle(net, model):
    n0 = net.nodes[0]
    step("H1", f"idle network: heartbeat {HEARTBEAT_S} s, no state change without transactions or settlement")
    start = net.wait_height(net.min_height() + 2)
    time.sleep(6 * HEARTBEAT_S)
    end = net.wait_height(net.min_height() + 1)
    model.extend(end, n0)
    gaps, unexplained = [], []
    for h in range(start + 1, end):
        blk = n0.block(h)["block"]
        txs = blk["data"]["txs"] or []
        proof = h > 1 and changed(model, n0, h - 1)
        if not txs and not proof:
            gaps.append(t_of(n0, h + 1) - t_of(n0, h))
        if changed(model, n0, h) and not txs and h not in model.settlements:
            unexplained.append(h)
    check(not unexplained, f"empty blocks changed the state without a settlement: {unexplained}")
    check(gaps and sorted(gaps)[len(gaps) // 2] >= (HEARTBEAT_S - 1) * 1000,
          f"idle block spacing {gaps} is below the heartbeat")
    note(f"heights {start}..{end}: idle spacing median {sorted(gaps)[len(gaps) // 2]} ms; AppHash changed only at "
         f"settlements {sorted(h for h in model.settlements if start <= h < end)}")


def phase_first_tx(net, model):
    n0 = net.nodes[0]
    step("H2", "first transaction after inactivity: included at once, followed by exactly one proof block")
    time.sleep(2 * HEARTBEAT_S)
    hx, th = net.make_tx("transfer", "alice", nonce_of(n0, "alice", net), 1, to="bob", node=n0)  # noqa: F405
    model.register(hx, "transfer", "alice", 1, to="bob")
    t0 = time.monotonic()
    check(broadcast_result(n0, hx) == 0, "CheckTx accepted")  # noqa: F405
    found = wait_until(lambda: net.find_tx(th) or None, 30, "inclusion")  # noqa: F405
    latency = time.monotonic() - t0
    h = next(iter(found.values()))[0]
    check(latency < HEARTBEAT_S, f"latency {latency:.2f} s: the proposer waited for the heartbeat")
    net.wait_height(h + 3)
    model.extend(h + 2, n0)
    check(changed(model, n0, h), f"transaction block {h} did not change the state")
    check(t_of(n0, h + 2) - t_of(n0, h + 1) < HEARTBEAT_S * 1000, f"proof block {h + 1} was not immediate")
    check(not changed(model, n0, h + 1) or (h + 1) in model.settlements, f"proof block {h + 1} changed the state")
    note(f"included at height {h} after {latency:.2f} s; proof block {h + 1}; idle again from {h + 2}")


def phase_settlements(net, model):
    n0 = net.nodes[0]
    step("H3", "settlements: one block per period boundary, paid by total power to every validator")
    wait_until(lambda: (model.extend(net.min_height(), n0), len(model.settlements) >= 2)[1], 200,
               "two settlements")
    tip = net.wait_height(net.min_height() + 1)
    for n in net.nodes:
        check_rewards(net, model, n, 1, tip - 1)  # noqa: F405
    hs = sorted(model.settlements)
    check(all(b - a > 1 for a, b in zip(hs, hs[1:])), f"settlements in consecutive blocks: {hs}")
    for h in hs:
        check(len(model.rewards[h]) == N and len(set(model.rewards[h].values())) == 1,  # noqa: F405
              f"height {h}: rewards {model.rewards[h]}")
    note(f"settlements at heights {hs}; four equal shares each; no two in a row")


def phase_hloop(net, model):
    n0 = net.nodes[0]
    step("H4", "H-LOOP: a transaction that expires between CheckTx and the proposal is evicted after one block")
    time.sleep(2 * HEARTBEAT_S)
    tip = n0.height()
    t_last = t_of(n0, tip)
    hx, th = net.make_tx("transfer", "alice", nonce_of(n0, "alice", net), 1, to="bob", node=n0,  # noqa: F405
                         expires=t_last + 1000)
    code = broadcast_result(n0, hx)  # noqa: F405
    check(code == 0, f"CheckTx at T(A) must accept it (code {code})")
    h0 = n0.height()
    wait_until(net.mempools_empty, 4 * HEARTBEAT_S + 10, "eviction from every mempool")
    time.sleep(3 * HEARTBEAT_S)
    h1 = n0.height()
    check(not net.find_tx(th), "the expired transaction was included")
    check(h1 - h0 <= 6, f"{h1 - h0} blocks in {3 * HEARTBEAT_S} s after eviction: a burst of empty blocks")
    note(f"accepted at T(A)={t_last}, expired at the proposal, evicted; heights {h0}->{h1} afterwards (no burst)")


def phase_quorum_loss(net, model):
    n0, n2, n3 = net.nodes[0], net.nodes[2], net.nodes[3]
    step("H5", "quorum loss (2 of 4 stopped for > 1 period): stale first block, current second, catch-up")
    before = net.wait_height(net.min_height() + 1)
    for n in (n2, n3):
        codes = n.stop()
        check(codes == {"cometbft": 0, "yapd": 0}, f"{n} exit codes {codes}")
    time.sleep(2)
    stuck = n0.height()
    t_stop = time.monotonic()
    time.sleep(PERIOD_MS / 1000 + 15)
    check(n0.height() <= stuck + 1, f"blocks without quorum: {stuck} -> {n0.height()}")

    step("H6", "rule C1: a node configured with mempool.recheck = false is refused at start-up")
    cfg = os.path.join(n3.meta["cometbft_home"], "config", "config.toml")
    good = open(cfg).read()
    bad = re.sub(r"(?m)^recheck = true$", "recheck = false", good)
    check(bad != good, "recheck line not found")
    open(cfg, "w").write(bad)
    try:
        n3.start_yapd()
        try:
            n3.start_cometbft()
            check(False, "CometBFT started with mempool.recheck = false")
        except ln.LocalnetError as e:
            check("recheck" in str(e), f"refusal does not name the rule: {e}")
            note(f"refused: {str(e)[:120]}…")
    finally:
        open(cfg, "w").write(good)
    n3.start_cometbft()
    n2.start()
    outage = time.monotonic() - t_stop
    first = stuck + 1
    net.wait_height(first + 2)
    model.extend(first + 1, n0)
    lag_first = t_of(n0, first) - t_of(n0, first - 1)
    jump = t_of(n0, first + 1) - t_of(n0, first)
    check(lag_first < outage * 1000 / 2, f"first block after recovery: time step {lag_first} ms, not stale")
    check(jump >= PERIOD_MS - 5_000, f"second block time step {jump} ms: the outage of {outage:.0f} s is missing")
    settled = [h for h in (first, first + 1) if h in model.settlements]
    check(settled, f"no settlement right after the outage (heights {first}, {first + 1})")
    s = model.settlements[settled[0]]
    check(s["paid"] <= tx_ref.TESTNET_PARAMS["max_catchup_periods"], f"catch-up {s}")  # noqa: F405
    note(f"outage {outage:.0f} s: block {first} stepped {lag_first} ms (stale, pre-outage votes), block "
         f"{first + 1} stepped {jump} ms; settlement at {settled[0]}: {s['paid']} period(s) paid, {s['skipped']} skipped")
    return before


def phase_restart(net, model):
    n0 = net.nodes[0]
    step("H7", "full shutdown for > 1 period, restart: no missed heartbeats, catch-up settlement in the first post-restart block")
    tip = net.wait_height(net.min_height() + 1)
    codes = net.stop_all()
    check(all(c == {"cometbft": 0, "yapd": 0} for c in codes.values()), f"exit codes {codes}")
    last = max(int(re.findall(r"stopped at height (\d+)", n.log())[-1]) for n in net.nodes)
    time.sleep(PERIOD_MS / 1000 + 10)
    for n in net.nodes:
        n.start()
    net.wait_height(last + 3, timeout=180)
    model.extend(last + 2, n0)
    check(t_of(n0, last + 2) - t_of(n0, last + 1) >= PERIOD_MS - 5_000, "the restart did not move consensus time")
    # A settlement happens exactly in the blocks whose time crosses a period boundary (protocol v2
    # section settlement). Block last+1 carries the pre-shutdown votes' time, so it settles only when a
    # boundary falls between t(last) and t(last+1); block last+2 is the first with the restart time and
    # must carry the catch-up of the periods completed during the shutdown.
    g = model.genesis_time_ms

    def crosses(h):
        return (t_of(n0, h) - g) // PERIOD_MS > (t_of(n0, h - 1) - g) // PERIOD_MS

    hs = [h for h in range(last + 1, last + 3) if h in model.settlements]
    expected = [h for h in range(last + 1, last + 3) if crosses(h)]
    check(hs == expected, f"settlements after the restart {hs}, period boundaries crossed at {expected}")
    check(last + 2 in hs, f"no catch-up settlement in the first block with the restart time ({last + 2}): {hs}")
    if last + 2 in hs:
        note(f"stopped at {last}; restarted; settlements at {hs} (boundaries crossed at {expected}); catch-up at "
             f"{last + 2}: {model.settlements[last + 2]['paid']} period(s); tip {tip} -> {net.min_height()}")


def main(yap, yapd, cometbft):
    base = os.environ.get("YAP_LIVE_DIR") or tempfile.mkdtemp(prefix="yh-")
    d = os.path.join(base, "net")
    net = None
    ok = False
    try:
        net = Net(d, yap, yapd, cometbft, heartbeat=f"{HEARTBEAT_S}s",  # noqa: F405
                  genesis_params={"settlement_period_ms": str(PERIOD_MS)})
        model = Model(net)  # noqa: F405
        for n in net.nodes:
            n.start()
        net.wait_height(2)
        phase_idle(net, model)
        phase_first_tx(net, model)
        phase_settlements(net, model)
        phase_hloop(net, model)
        phase_quorum_loss(net, model)
        phase_restart(net, model)

        step("Z", "every node equals the reference; graceful stop; verify-state of all four databases")
        tip = net.wait_height(net.min_height() + 1)
        for n in net.nodes:
            check_rewards(net, model, n, 1, tip - 1)  # noqa: F405
            check_node_state(net, model, n, all_accounts(net))  # noqa: F405
        codes = net.stop_all()
        check(all(c == {"cometbft": 0, "yapd": 0} for c in codes.values()), f"exit codes {codes}")
        for n in net.nodes:
            vs = ln.kv(net.cli("verify-state", home=n.meta["yapd_home"]).stdout)
            last_h, last_root = n.durable().tip
            check(int(vs["height"]) == last_h and vs["state_root"] == last_root, f"{n}: verify-state {vs}")
        ok = True
        print("HYBRID LIVE E2E PASSED")
        return 0
    except (Fail, ln.LocalnetError) as e:  # noqa: F405
        print(f"FAILED: {e}", file=sys.stderr)
        for i in range(N):  # noqa: F405
            for name in ("yapd", "cometbft"):
                p = os.path.join(d, f"node{i}", f"{name}.log")
                if os.path.exists(p):
                    print(f"--- tail node{i}/{name}.log", file=sys.stderr)
                    print("\n".join(open(p, errors="replace").read().splitlines()[-12:]), file=sys.stderr)
        return 1
    finally:
        if net:
            try:
                net.stop_all()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass
        if not ok:
            print(f"artifacts kept in {base}", file=sys.stderr)
        elif not os.environ.get("YAP_LIVE_DIR"):
            import shutil
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*[os.path.abspath(p) for p in sys.argv[1:]]))
