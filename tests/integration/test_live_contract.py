#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Downstream conformance of integration contract v1 (docs/integration-contract.md, M2.8.5) on a live network
(real CometBFT v0.40.0 + yapd, one validator, heartbeat 3 s).

The test is written as an independent integrator would be: it uses only the documented surface (`yap ... --json`
reports, exit codes, statuses, `network query tx-id` / `query executed`) and computes every expected value with the
independent Python reference (tools/refgen: tx_ref, ed25519_ref, bech32m_ref), never with the C++ code under test.
Deposits are signed by the reference, withdrawals by the CLI.

    test_live_contract.py <yap> <yapd> <cometbft>

C1 identity and versions: chain id, genesis pin (exit 10 on another genesis), `yap version --json`
C2 fee-bounded withdrawal: a fee above the local limit is never signed; transfer to a new account, tx_id and hash
   recomputed by the reference
C3 history by tx_id and by (sender, nonce); the CometBFT hash is not a tx_id
C4 deposit signed by the reference, detected through `query executed`
C5 identical-byte resubmission executes once
C6 a re-signed transaction with a used nonce is "superseded" (exit 8: ambiguous for the payment) and never executes
C7 consensus-time expiry after an idle heartbeat (the YapBet M1.5 regression, scaled to the 3 s heartbeat): a window
   of one heartbeat expires before the next block; its non-execution is proven by the application's history at a
   block time past expires_at_ms; a heartbeat + 60 s window executes
"""
import hashlib
import json
import os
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
YIP = 1_000_000


def main(yap, yapd, cometbft):
    base = os.environ.get("YAP_LIVE_DIR") or tempfile.mkdtemp(prefix="yc-contract-")
    livenet.N = 1
    net = None
    ok = False
    try:
        net = livenet.Net(os.path.join(base, "net"), yap, yapd, cometbft, heartbeat=f"{HEARTBEAT_S}s")
        for n in net.nodes:
            n.start()
        net.wait_height(2)
        rpc = net.nodes[0].meta["rpc"]
        wallet, pw = net.info["wallet_home"], net.info["password_file"]

        def cli(*args, network=True):
            cmd = [yap, "--home", wallet, "--password-file", pw]
            cmd += (["network", "--rpc", rpc, "--chain-id", CHAIN] if network else []) + list(args)
            return subprocess.run(cmd, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)

        def jcli(*args, network=True):
            r = cli(*args, "--json", network=network)
            try:
                return r.returncode, json.loads(r.stdout), r.stderr
            except ValueError:
                raise Fail(f"{args}: not one JSON document (rc {r.returncode}): {r.stdout!r} {r.stderr[-300:]!r}")

        def chain():
            rc, j, err = jcli("query", "chain")
            check(rc == 0, f"query chain: {err}")
            return j

        # ---------------------------------------------------------------- C1
        step("C1", "identity and versions")
        rc, v, _ = jcli("version", network=False)
        check(rc == 0 and v["integration_contract"] == "1" and v["transaction_version"] == "2", f"version {v}")
        c = chain()
        genesis = c["genesis_hash"]
        check(len(genesis) == 64, f"genesis hash {genesis}")
        r = cli("status", "--genesis-hash", genesis)
        check(r.returncode == 0, f"pinned genesis: {r.stderr}")
        r = cli("status", "--genesis-hash", "0" * 64)
        check(r.returncode == 10, f"another genesis with the same chain id: exit {r.returncode}")
        note(f"chain {CHAIN}, genesis {genesis[:16]}…, contract {v['integration_contract']}")

        # ---------------------------------------------------------------- C2
        step("C2", "fee-bounded withdrawal to a new account (CLI signs; the reference recomputes the ids)")
        seed = hashlib.sha256(b"contract-depositor").digest()
        pub = ed25519_ref.public_key(seed)
        dep_id = tx_ref.account_id(pub)
        dep_addr = bech32m_ref.encode_address("tyap", dep_id)
        alice = net.addresses["alice"]
        r = cli("transfer", "--from", "alice", "--to", dep_addr, "--amount", "5YAP", "--fee", "1.5YAP", "--yes")
        check(r.returncode == 2 and "nothing was signed" in r.stderr, f"fee above the local limit: {r.returncode} {r.stderr}")
        out = os.path.join(base, "withdrawal.hex")
        rc, w, err = jcli("transfer", "--from", "alice", "--to", dep_addr, "--amount", "5YAP", "--yes", "--wait",
                          "--out", out)
        check(rc == 0 and w["status"] == "finalized", f"withdrawal: {rc} {w} {err}")
        wbytes = bytes.fromhex(open(out).read().strip())
        check(w["hash"] == hashlib.sha256(wbytes).hexdigest().upper(), "hash = SHA-256 of the signed bytes")
        check(w["tx_id"] == tx_ref.tx_id(wbytes).hex(), "tx_id = the reference's tagged hash")
        body, _ = tx_ref.decode_tx(wbytes)
        check(body["fee"] == 1000 + YIP and body["payload"]["to"] == dep_id, f"creation fee signed: {body['fee']}")

        # ---------------------------------------------------------------- C3
        step("C3", "history by the YapChain tx_id and by (sender, nonce)")
        rc, h, err = jcli("query", "tx-id", w["tx_id"])
        check(rc == 0 and h["executed"] is True and len(h["inclusions"]) == 1 and h["inclusions"][0]["code"] == "0",
              f"query tx-id: {h} {err}")
        rc, e, err = jcli("query", "executed", alice, str(body["nonce"]))
        check(rc == 0 and e["exists"] is True and e["tx_id"] == w["tx_id"], f"query executed: {e} {err}")
        r = cli("query", "tx-id", w["hash"])
        check(r.returncode == 2, "the CometBFT hash is not a tx_id")

        # ---------------------------------------------------------------- C4
        step("C4", "deposit signed by the reference, detected by (sender, nonce)")
        alice_id = bytes(bech32m_ref.decode_address(alice.encode(), "tyap"))

        def ref_tx(nonce, amount, expires, fee=1000):
            b = {"version": 2, "chain_id": CHAIN, "sender_pubkey": pub, "nonce": nonce, "fee": fee,
                 "expires_at_ms": expires, "memo": b"", "payload": {"type": "transfer", "amount": amount, "to": alice_id}}
            raw = tx_ref.sign_tx(b, seed)
            path = os.path.join(base, f"dep-{nonce}-{amount}-{expires}.hex")
            with open(path, "w") as f:
                f.write(raw.hex() + "\n")
            return raw, path

        t_a = int(chain()["last_block_time_ms"])
        deposit, dpath = ref_tx(0, 2 * YIP, t_a + 600_000)
        rc, d, err = jcli("send", dpath, "--wait")
        check(rc == 0 and d["status"] == "finalized", f"deposit: {rc} {d} {err}")
        rc, e, _ = jcli("query", "executed", dep_addr, "0")
        check(e["exists"] and e["tx_id"] == tx_ref.tx_id(deposit).hex(), f"deposit detected: {e}")

        # ---------------------------------------------------------------- C5
        step("C5", "identical-byte resubmission executes once")
        rc, b0, _ = jcli("query", "account", dep_addr)
        rc2, again, err = jcli("send", dpath)
        check(rc2 in (0, 8) and again["status"] in ("finalized", "already_known"), f"resend: {rc2} {again} {err}")
        time.sleep(2 * HEARTBEAT_S + 2)
        rc, b1, _ = jcli("query", "account", dep_addr)
        rc, h, _ = jcli("query", "tx-id", tx_ref.tx_id(deposit).hex())
        check(b1["balance_yip"] == b0["balance_yip"] and b1["nonce"] == "1" and
              sum(1 for i in h["inclusions"] if i["code"] == "0") == 1, f"executed exactly once: {h}")

        # ---------------------------------------------------------------- C6
        step("C6", "a re-signed transaction with a used nonce is superseded and never executes")
        replacement, rpath = ref_tx(0, 3 * YIP, t_a + 600_000)
        rc, s, err = jcli("send", rpath)
        check(rc == 8 and s["status"] == "superseded" and s["executed_tx_id"] == tx_ref.tx_id(deposit).hex(),
              f"superseded: {rc} {s} {err}")
        rc, h, _ = jcli("query", "tx-id", tx_ref.tx_id(replacement).hex())
        check(h["executed"] is False, "the replacement never executes")

        # ---------------------------------------------------------------- C7
        step("C7", f"expiry after an idle heartbeat (YapBet M1.5, scaled to {HEARTBEAT_S} s)")
        # Idle: two heartbeats without transactions, then T(A) is the stale time of the newest heartbeat block.
        h0 = net.nodes[0].height()
        wait_until(lambda: net.nodes[0].height() >= h0 + 2, 60, "two idle heartbeat blocks")
        # Read T(A) right after a heartbeat block and send at once. If the next heartbeat still lands before CheckTx
        # (a slow, e.g. sanitized, build), the window is refused at admission (ERR_EXPIRED): equally never executed,
        # but not the case under test, so it is tried again with a fresh window.
        for attempt in range(3):
            h1 = net.nodes[0].height()
            wait_until(lambda: net.nodes[0].height() > h1, 60, "the next heartbeat block")
            t_a = int(chain()["last_block_time_ms"])
            narrow, npath = ref_tx(1, YIP, t_a + HEARTBEAT_S * 1000)  # one heartbeat: as the 300 s YapBet window
            rc, n1, err = jcli("send", npath)
            if rc == 0:
                break
            check(rc == 2 and n1.get("result") == "ERR_EXPIRED", f"narrow window: {rc} {n1} {err}")
            note(f"attempt {attempt + 1}: a heartbeat block came before CheckTx (refused as expired); again")
        check(rc == 0 and n1["status"] == "accepted_mempool", f"narrow window admitted at T(A): {rc} {n1} {err}")
        expires = t_a + HEARTBEAT_S * 1000
        wait_until(lambda: int(chain()["last_block_time_ms"]) > expires, 60, "a block time past expires_at_ms")
        c = chain()
        rc, h, _ = jcli("query", "tx-id", tx_ref.tx_id(narrow).hex())
        check(h["executed"] is False, f"the narrow window expired before execution: {h}")
        note(f"non-execution proven: executed=false at height {h['height']} whose block time "
             f"{c['last_block_time_ms']} > expires_at_ms {expires} (consensus time; final)")
        rc, wt, _ = jcli("wait", hashlib.sha256(narrow).hexdigest().upper(), "--expires", str(expires), "--timeout", "5")
        check(rc == 8 and wt.get("inclusion_window") == "closed", f"`network wait` reports the closed window: {rc} {wt}")
        t_a = int(chain()["last_block_time_ms"])
        safe, spath = ref_tx(1, YIP, t_a + (HEARTBEAT_S + 60) * 1000)  # heartbeat + 60 s
        rc, s1, err = jcli("send", spath, "--wait")
        check(rc == 0 and s1["status"] == "finalized", f"heartbeat + 60 s window executes: {rc} {s1} {err}")

        ok = True
        print("CONTRACT CONFORMANCE PASSED")
        return 0
    except Fail as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    finally:
        if net is not None:
            try:
                net.stop_all()
            except Exception as e:  # noqa: BLE001
                print(f"cleanup: {e}", file=sys.stderr)
            ln.kill_all(os.path.join(base, "net"))
        if ok and not os.environ.get("YAP_LIVE_KEEP") and not os.environ.get("YAP_LIVE_DIR"):
            import shutil
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
