#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yap::sdk (native C++ client SDK, M2.11a) on a live network: real CometBFT v0.40.0 + yapd, one validator, 3 s heartbeat.

The SDK is driven through examples/sdk/live_check.cpp; every on-chain effect is checked independently through the
node's query API (livenet), never through the SDK under test.

    test_live_sdk.py <yap> <yapd> <cometbft> <yap_sdk_live_check>

L1 identity: the pinned chain id + genesis hash pass; another genesis hash or chain id fails closed
L2 transfer to a new account: fee = min_fee + account_creation_fee within the local limits, journal before broadcast,
   accepted, resolved to executed; recipient balance and sender debit checked independently
L3 identical bytes re-sent from the journal: not executed twice (balance unchanged), still resolves to executed
L4 a second transaction with the same nonce: ERR_NONCE is reported as nonce_mismatch (not a rejection) and resolves
   to superseded naming the executed tx_id
L5 a transaction that can never execute (nonce ahead): pending while consensus time <= expires_at_ms, then
   not_executed by the §6.3 procedure (T > expires strictly, account at height >= H)
L6 the journal is a 0600 file and lists exactly the unresolved transactions
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tools", "refgen"))
import livenet  # noqa: E402
from livenet import Fail, check, step, note, wait_until, ln  # noqa: E402
import bech32m_ref  # noqa: E402
import ed25519_ref  # noqa: E402
import tx_ref  # noqa: E402

CHAIN = "yapchain-localnet-1"
HEARTBEAT_S = 3
WINDOW_S = HEARTBEAT_S + 60  # the contract §5 minimum
YIP = 1_000_000


def main(yap, yapd, cometbft, sdk):
    base = os.environ.get("YAP_LIVE_DIR") or tempfile.mkdtemp(prefix="yc-sdk-")
    livenet.N = 1
    net = None
    ok = False
    try:
        net = livenet.Net(os.path.join(base, "net"), yap, yapd, cometbft, heartbeat=f"{HEARTBEAT_S}s")
        for n in net.nodes:
            n.start()
        net.wait_height(2)
        node = net.nodes[0]
        rpc = node.meta["rpc"]
        def q(path):
            return node.query(path)[1]

        genesis = q("/chain")["genesis_hash"]
        keystore = os.path.join(net.info["wallet_home"], "keys", "alice.json")
        pw = net.info["password_file"]
        journal = os.path.join(base, "journal.jsonl")
        alice = net.addresses["alice"]

        def sdk_run(*args, chain=CHAIN, gen=None):
            r = subprocess.run([sdk, rpc, chain, gen or genesis, *args], capture_output=True, text=True, timeout=120,
                               stdin=subprocess.DEVNULL)
            try:
                return r.returncode, json.loads(r.stdout)
            except ValueError:
                raise Fail(f"{args}: not one JSON line (rc {r.returncode}): {r.stdout!r} {r.stderr[-300:]!r}")

        def account(addr):
            return q("/account/" + addr)

        def resolve_until(tx_id, want, timeout):
            last = {}

            def done():
                nonlocal last
                rc, last = sdk_run("resolve", journal, tx_id)
                check(rc == 0, f"resolve: {last}")
                return last["outcome"] == want
            wait_until(done, timeout, f"{tx_id[:12]} {want} (last: {last})", interval=1)
            return last

        # ------------------------------------------------------------------ L1
        step("L1", "network identity: chain id + genesis hash, fail closed")
        rc, j = sdk_run("identity")
        check(rc == 0 and int(j["height"]) >= 2, f"pinned identity: {rc} {j}")
        rc, j = sdk_run("identity", gen="0" * 64)
        check(rc == 3 and j["error"] == "network identity mismatch", f"another genesis hash: {rc} {j}")
        rc, j = sdk_run("identity", chain="yapchain-localnet-2")
        check(rc == 3 and j["error"] == "network identity mismatch", f"another chain id: {rc} {j}")

        # ------------------------------------------------------------------ L2
        step("L2", "transfer to a new account: journal, broadcast once, resolve to executed")
        seed = b"\x07" * 32
        bob = bech32m_ref.encode_address("tyap", tx_ref.account_id(ed25519_ref.public_key(seed)))
        before = account(alice)
        check(account(bob)["exists"] is False, "bob is new")
        params = q("/params")
        rc, t = sdk_run("transfer", keystore, pw, journal, bob, "5YAP", str(WINDOW_S), str(HEARTBEAT_S))
        check(rc == 0 and t["status"] == "accepted", f"transfer: {rc} {t}")
        check(t["recipient_exists"] is False and int(t["fee"]) == int(params["min_fee"]) + int(params["account_creation_fee"]),
              f"fee includes the creation fee: {t['fee']}")
        chain_now = q("/chain")
        check(int(t["expires_at_ms"]) <= int(chain_now["last_block_time_ms"]) + WINDOW_S * 1000,
              "expiry from consensus time, not a later clock")
        r = resolve_until(t["tx_id"], "executed", 60)
        bob_acc, after = account(bob), account(alice)
        check(bob_acc["balance"] == str(5 * YIP), f"bob balance {bob_acc}")
        check(int(before["balance"]) - int(after["balance"]) == 5 * YIP + int(t["fee"]), f"alice debit {before} -> {after}")
        hist = q("/tx/" + t["tx_id"])
        check(hist["executed"] is True and len(hist["inclusions"]) == 1, f"application history {hist}")
        note(f"tx_id {t['tx_id'][:16]}… executed at height {r['executed_height']}; bob {bob_acc['balance']} yip")

        # ------------------------------------------------------------------ L3
        step("L3", "identical bytes re-sent from the journal execute once")
        rc, s = sdk_run("resend", journal, t["tx_id"])
        check(rc == 0 and s["status"] in ("already_known", "nonce_mismatch") and s["tx_id"] == t["tx_id"],
              f"resend: {rc} {s}")
        r = resolve_until(t["tx_id"], "executed", 30)
        check(account(bob)["balance"] == str(5 * YIP), "executed once")
        check(len(q("/tx/" + t["tx_id"])["inclusions"]) == 1, "one inclusion")

        # ------------------------------------------------------------------ L4
        step("L4", "same nonce, another transaction: nonce_mismatch, then superseded")
        n = int(account(alice)["nonce"])
        rc, a1 = sdk_run("sign-same-nonce", keystore, pw, journal, bob, "1YAP", str(n), str(WINDOW_S), str(HEARTBEAT_S))
        check(rc == 0 and a1["status"] == "accepted", f"first: {rc} {a1}")
        resolve_until(a1["tx_id"], "executed", 60)
        rc, a2 = sdk_run("sign-same-nonce", keystore, pw, journal, bob, "2YAP", str(n), str(WINDOW_S), str(HEARTBEAT_S))
        check(rc == 0 and a2["status"] == "nonce_mismatch" and a2["tx_id"] != a1["tx_id"], f"second: {rc} {a2}")
        rc, r = sdk_run("resolve", journal, a2["tx_id"])
        check(rc == 0 and r["outcome"] in ("pending", "superseded"), f"second, window open: {r}")
        # While the window is open the second is pending (it could still execute in principle only with this nonce,
        # which is used: §6.2 settles it once consensus time passes its expiry).
        r = resolve_until(a2["tx_id"], "superseded", WINDOW_S + 60)
        check(r["executed_tx_id"] == a1["tx_id"], f"superseded by the first: {r}")
        check(account(bob)["balance"] == str(6 * YIP), "only the first executed")

        # ------------------------------------------------------------------ L5
        step("L5", "a transaction that never executes: pending, then proven not_executed (§6.3)")
        rc, g = sdk_run("transfer", keystore, pw, journal, bob, "3YAP", str(WINDOW_S), str(HEARTBEAT_S), "1")
        check(rc == 0 and g["status"] == "nonce_mismatch", f"nonce ahead: {rc} {g}")
        rc, r = sdk_run("resolve", journal, g["tx_id"])
        check(rc == 0 and r["outcome"] == "pending", f"window open: {r}")
        r = resolve_until(g["tx_id"], "not_executed", WINDOW_S + 60)
        check(int(r["observed_time_ms"]) > int(g["expires_at_ms"]), f"T > expires strictly: {r}")
        check(account(bob)["balance"] == str(6 * YIP), "not executed")
        check(q("/tx/" + g["tx_id"])["executed"] is False, "history agrees")

        # ------------------------------------------------------------------ L6
        step("L6", "journal")
        mode = stat.S_IMODE(os.stat(journal).st_mode)
        check(mode == 0o600, f"journal mode {oct(mode)}")
        rc, r = sdk_run("resolve", journal, t["tx_id"])
        check(rc == 0 and r["unresolved"] == 0, f"nothing unresolved: {r}")
        lines = [json.loads(x) for x in open(journal) if x.strip()]
        signed = [x for x in lines if x["state"] == "signed"]
        check(len(signed) == 4, f"four signed records, each before its broadcast: {len(signed)}")
        first_state = {}
        for x in lines:
            first_state.setdefault(x["tx_id"], x["state"])
        check(all(v == "signed" for v in first_state.values()), "the first record of every tx is 'signed'")
        ok = True
        print("live sdk: OK")
    finally:
        if net is not None:
            try:
                net.stop_all()
            except Exception as e:  # noqa: BLE001
                print(f"cleanup: {e}", file=sys.stderr)
            ln.kill_all(os.path.join(base, "net"))
        if not ok:
            print(f"artifacts kept in {base}")
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print(__doc__)
        sys.exit(64)
    try:
        sys.exit(main(*sys.argv[1:]))
    except Fail as e:
        print(f"FAIL {e}")
        sys.exit(1)
