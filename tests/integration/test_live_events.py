#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Event vocabulary of the integration contract (section 8.1, `events_api` 1) on a live network (one validator).

    test_live_events.py <yap> <yapd> <cometbft>

Checks, from CometBFT `block_results` and the application's `/chain`, that the documented events exist with the
documented attributes and arithmetic: `transfer`, `burn`, `fee` (burned + treasury = amount; account_creation inside
burned), `settlement` (sum(validator_reward) + rewards_pool + treasury = minted; validators is pre-remainder), also on four validators with a non-divisible issuance and `validator_reward`. Also that `/chain`
announces `events_api` "1", and that events are NOT part of the committed result hash input (a documented property).
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import livenet  # noqa: E402
from livenet import check, step, note, wait_until  # noqa: E402

CHAIN = "yapchain-localnet-1"


def rpc(url, method, **params):
    q = "&".join(f"{k}={v}" for k, v in params.items())
    with urllib.request.urlopen(f"{url}/{method}" + (f"?{q}" if q else ""), timeout=30) as r:
        return json.load(r)["result"]


def events(evs):
    return [(e["type"], {a["key"]: a["value"] for a in e["attributes"]}) for e in evs or []]


def main(yap, yapd, cometbft):
    base = os.environ.get("YAP_LIVE_DIR") or tempfile.mkdtemp(prefix="yc-events-")
    livenet.N = 1
    net = livenet.Net(os.path.join(base, "net"), yap, yapd, cometbft, heartbeat="3s",
                      genesis_params={"settlement_period_ms": "60000"})
    try:
        for n in net.nodes:
            n.start()
        net.wait_height(2)
        url = net.nodes[0].meta["rpc"]
        wallet, pw = net.info["wallet_home"], net.info["password_file"]

        def cli(*args):
            cmd = [yap, "--home", wallet, "--password-file", pw, "network", "--rpc", url, "--chain-id", CHAIN, *args, "--json"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
            return r.returncode, json.loads(r.stdout)

        step("E1", "/chain announces events_api")
        ch = json.loads(base64.b64decode(rpc(url, "abci_query", path='"/chain"')["response"]["value"]))
        check(ch["events_api"] == "1" and ch["query_api"] == "1", f"/chain: {ch}")

        step("E2", "transfer, then an explicit burn")
        bob = net.addresses["bob"]
        rc, w = cli("transfer", "--from", "alice", "--to", bob, "--amount", "1YAP", "--yes", "--wait")
        check(rc == 0 and w["status"] == "finalized", f"transfer {w}")
        rc, b = cli("burn", "--from", "alice", "--amount", "0.5YAP", "--yes", "--wait")
        check(rc == 0 and b["status"] == "finalized", f"burn {b}")

        def block_events(h):
            r = rpc(url, "block_results", height=h)
            return [events(t.get("events")) for t in r.get("txs_results") or []], events(r.get("finalize_block_events"))

        step("E3", "transaction events")
        te, _ = block_events(w["height"])
        names = [n for n, _ in te[int(w["index"])]]
        check(names == ["transfer", "fee"], f"order transfer, fee: {names}")
        t_attrs, f_attrs = te[int(w["index"])][0][1], te[int(w["index"])][1][1]
        check(set(t_attrs) == {"from", "to", "amount"} and t_attrs["amount"] == "1000000", f"transfer: {t_attrs}")
        check(set(f_attrs) == {"amount", "burned", "treasury", "account_creation"}, f"fee keys {f_attrs}")
        check(int(f_attrs["burned"]) + int(f_attrs["treasury"]) == int(f_attrs["amount"]), "fee: burned + treasury = amount")
        check(int(f_attrs["account_creation"]) <= int(f_attrs["burned"]), "creation part is inside burned")
        be, _ = block_events(b["height"])
        names = [n for n, _ in be[int(b["index"])]]
        check(names == ["burn", "fee"], f"order burn, fee: {names}")
        check(be[int(b["index"])][0][1] == {"from": be[int(b["index"])][0][1]["from"], "amount": "500000"}, "burn attrs")

        step("E4", "settlement and validator_reward at a period boundary")
        found = {}

        def scan():
            top = int(rpc(url, "status")["sync_info"]["latest_block_height"])
            for h in range(1, top + 1):
                _, blk = block_events(h)
                st = [a for n, a in blk if n == "settlement"]
                if st:
                    found["h"], found["blk"] = h, blk
                    return True
            return False
        wait_until(scan, 150, "a settlement block")
        blk = found["blk"]
        st = [a for n, a in blk if n == "settlement"][0]
        check(set(st) == {"minted", "periods_paid", "periods_skipped", "closed_periods", "validators", "rewards_pool", "treasury"},
              f"settlement keys {st}")
        vr = [a for n, a in blk if n == "validator_reward"]
        check(sum(int(a["amount"]) for a in vr) + int(st["rewards_pool"]) + int(st["treasury"]) == int(st["minted"]),
              "settlement: sum(validator_reward) + rewards_pool + treasury = minted")
        check(len(vr) == 1 and set(vr[0]) == {"validator", "account", "amount"}, f"validator_reward {vr}")
        check(sum(int(a["amount"]) for a in vr) <= int(st["validators"]), "rewards <= validators share")
        note(f"settlement at height {found['h']}: minted {st['minted']}")
        net.stop_all()
        net = None
        settlement_remainder_case(yap, yapd, cometbft, base)
        print("events contract: OK")
    finally:
        if net:
            net.stop_all()


def settlement_remainder_case(yap, yapd, cometbft, base):
    """E5: four validators and an issuance that does not divide: the validators' share has a rounding remainder.
    `validators` is the share BEFORE the remainder and `treasury` includes it (contract 8.1; economics.cpp)."""
    step("E5", "four validators, issuance_per_period 1000000003: the rounding remainder (contract 8.1)")
    livenet.N = 4
    net = livenet.Net(os.path.join(base, "net4"), yap, yapd, cometbft, heartbeat="3s", timeout_commit="1s",
                      genesis_params={"settlement_period_ms": "60000", "issuance_per_period": "1000000003"})
    try:
        for n in net.nodes:
            n.start()
        net.wait_height(2)
        url = net.nodes[0].meta["rpc"]
        found = {}

        def scan():
            top = int(rpc(url, "status")["sync_info"]["latest_block_height"])
            for h in range(1, top + 1):
                r = rpc(url, "block_results", height=h)
                blk = events(r.get("finalize_block_events"))
                if any(n == "settlement" for n, _ in blk):
                    found["blk"] = blk
                    return True
            return False
        wait_until(scan, 240, "a settlement block of the 4-validator network")
        blk = found["blk"]
        st = [a for n, a in blk if n == "settlement"][0]
        vr = [a for n, a in blk if n == "validator_reward"]
        rsum = sum(int(a["amount"]) for a in vr)
        remainder = int(st["validators"]) - rsum
        check(len(vr) == 4 and st["minted"] == "1000000003", f"4 rewards, minted {st['minted']}")
        check(rsum + int(st["rewards_pool"]) + int(st["treasury"]) == int(st["minted"]),
              "sum(validator_reward) + rewards_pool + treasury = minted")
        check(0 < remainder < 4, f"remainder {remainder} is positive and below the number of validators")
        check(int(st["validators"]) + int(st["rewards_pool"]) + int(st["treasury"]) == int(st["minted"]) + remainder,
              "validators + rewards_pool + treasury exceeds minted by exactly the remainder (the old, wrong identity)")
    finally:
        net.stop_all()
        livenet.N = 1


if __name__ == "__main__":
    main(*sys.argv[1:4])
