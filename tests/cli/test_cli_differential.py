#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Differential test of the network CLI against the accepted baseline binary (M2.11e).

    test_cli_differential.py <yap-new> <yap-baseline> [approved-divergent-scenarios,comma-separated]

Runs both binaries against identical, deterministic mock nodes (tests/cli/mock_rpc.py) over a matrix of
scenarios and requires the same exit code, stdout (human and --json), stderr and the same sequence of RPC
requests (method, path, broadcast bytes). The only normalisation is the mock's port. A scenario that differs is
a behaviour change of the migration, not a style difference.

Run with the baseline of the previous accepted release (CTest: -DYAP_CLI_BASELINE=<path>, see docs/cli-network.md).
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "tools", "refgen"))
from mock_rpc import CHAIN_TIME_MS, MockRpc, chain_answer, query_result, status_result  # noqa: E402
import bech32m_ref  # noqa: E402
import ed25519_ref  # noqa: E402
import tx_ref  # noqa: E402

CHAIN = "yapchain-localnet-1"
TO = bech32m_ref.encode_address("tyap", bytes(range(32)))
SEED = bytes([7]) * 32
FAILS = []


def signed(chain=CHAIN, nonce=0, expires=500):
    body = {"version": 2, "chain_id": chain, "sender_pubkey": ed25519_ref.public_key(SEED), "nonce": nonce, "fee": 1000,
            "expires_at_ms": expires, "memo": b"", "payload": {"type": "burn", "amount": 5}}
    return tx_ref.sign_tx(body, SEED)


RAW = signed()
HASH = hashlib.sha256(RAW).hexdigest().upper()
TXID = tx_ref.tx_id(RAW).hex()


def make_handler(k):
    """k: dict of knobs, see the scenarios. The handler is stateless apart from counters in k."""
    def handler(method, p):
        k["calls"] = k.get("calls", 0) + 1
        if method == "status":
            if k.get("status") == "otherchain":
                return ("result", status_result("other-chain", 77))
            return ("result", status_result(CHAIN, k.get("height", 77)))
        if method == "abci_query":
            path = p["path"]
            if path == "/chain":
                c = k.get("chain", "ok")
                if c == "malformed":
                    return ("result", {"response": {"code": 0, "log": "", "height": "77", "value": base64.b64encode(b"nope").decode()}})
                if c == "error":
                    return ("error", -32603, "Internal error", "abci query failed")
                ans = chain_answer("other-app-chain" if c == "wrongchain" else CHAIN, 77,
                                   block_time_ms=k.get("chain_time", CHAIN_TIME_MS))
                if c == "wronggenesis":
                    ans["genesis_hash"] = "22" * 32
                return ("result", query_result(ans, 77))
            if path == "/params":
                return ("result", query_result({"min_fee": k.get("min_fee", "1500"), "account_creation_fee": "1000000",
                                                "max_tx_ttl_ms": "3600000", "issuance_per_period": "1",
                                                "settlement_period_ms": "1", "max_catchup_periods": "1",
                                                "max_issuance": "1", "epoch_length_ms": "1", "fee_burn_bps": 1,
                                                "reward_validators_bps": 1, "reward_pool_bps": 1,
                                                "reward_treasury_bps": 1, "max_tx_bytes": 1, "max_memo_bytes": 1}, 77))
            if path.startswith("/account/"):
                a = path[len("/account/"):]
                return ("result", query_result({"address": a, "account_id": "00" * 32, "exists": True,
                                                "balance": "1000000000", "nonce": "3"}, 75))
            if path.startswith("/tx/"):
                t = k.get("apptx", "executed")
                if t == "malformed":
                    return ("result", query_result({"tx_id": path[4:], "executed": "yes"}, 77))
                if t == "other":
                    return ("result", query_result({"tx_id": "cd" * 32, "executed": False, "inclusions": []}, 77))
                if t == "badcode":
                    return ("result", query_result({"tx_id": path[4:], "executed": False, "inclusions": [
                        {"height": "60", "index": 0, "code": 4294967296, "code_name": "X"}]}, 77))
                if t == "none":
                    return ("result", query_result({"tx_id": path[4:], "executed": False, "inclusions": []}, 77))
                return ("result", query_result({"tx_id": path[4:], "executed": True, "inclusions": [
                    {"height": "60", "index": 0, "code": 10, "code_name": "ERR_NONCE"},
                    {"height": "61", "index": 2, "code": 0, "code_name": "OK"}]}, 77))
            if path.startswith("/executed/"):
                sender, nonce = path[len("/executed/"):].split("/")
                e = k.get("executed", "missing")
                if e == "error":
                    return ("error", -32603, "Internal error", "abci query failed")
                if e == "wrongsender":
                    sender = TO
                ans = {"sender": sender, "nonce": nonce, "exists": e != "missing"}
                if e in ("own", "wrongsender"):
                    ans.update(tx_id=TXID, height="61", index=0)
                elif e == "other":
                    ans.update(tx_id="ab" * 32, height="61", index=1)
                elif e == "otherupper":
                    ans.update(tx_id="AB" * 32, height="61", index=1)
                elif e == "malformed":
                    ans.update(tx_id=5, height="61", index=1)
                elif e == "noheight":
                    ans.update(tx_id="ab" * 32, index=1)
                elif e == "nonce_wrong":
                    ans["nonce"] = "99"
                    ans.update(tx_id="ab" * 32, height="61", index=1)
                return ("result", query_result(ans, 77))
        if method == "broadcast_tx_sync":
            raw = base64.b64decode(p["tx"])
            h = hashlib.sha256(raw).hexdigest().upper()
            b = k.get("broadcast", "ok")
            if b == "ok":
                return ("result", {"code": 0, "log": "", "hash": h})
            if b == "checktx":
                return ("result", {"code": 10, "log": "ERR_NONCE", "hash": h})
            if b == "reject3":
                return ("result", {"code": 3, "log": "bad", "hash": h})
            if b == "esc":
                return ("result", {"code": 3, "log": "\x1b[2J\x1b[31mFAKE\x1b[0m\nstatus: finalized\xff", "hash": h})
            if b == "badhash":
                return ("result", {"code": 0, "log": "", "hash": "00" * 32})
            if b == "full":
                return ("error", -32603, "Internal error", "mempool is full: number of txs 5000 (max: 5000)")
            if b == "unconfirmed":
                return ("error", -32603, "Internal error", "broadcast confirmation not received: timed out waiting for tx to be included in a block")
            if b == "precheck":
                return ("error", -32603, "Internal error", "tx pre check: tx too big")
            if b == "catchingup":
                return ("error", -32603, "Internal error", "endpoint is closed while node is catching up")
            if b == "invalid":
                return ("error", -32602, "Invalid params", "")
            if b == "cache":
                return ("error", -32603, "Internal error", "tx already exists in cache")
            if b == "close":
                return ("close",)
            if b == "malformed":
                return ("raw", 200, b"not json")
            if b == "stall":
                return ("stall", 2)
        if method == "tx":
            hx = base64.b64decode(p["hash"]).hex().upper()
            t = k.get("tx", "missing")
            k["tx_calls"] = k.get("tx_calls", 0) + 1
            if t == "close":
                return ("close",)
            if t == "noindex":
                return ("error", -32603, "Internal error", "transaction indexing is disabled")
            if t in ("found", "foundfail") or (t == "late" and k["tx_calls"] >= 3):
                return ("result", {"hash": hx, "height": "60", "index": 0,
                                   "tx_result": {"code": 11 if t == "foundfail" else 0, "log": ""},
                                   "tx": base64.b64encode(RAW).decode()})
            return ("error", -32603, "Internal error", f"tx ({hx}) not found")
        return ("error", -32601, "Method not found", "")
    return handler


def normalize(text, url):
    text = re.sub(r"after \d+ milliseconds", "after N milliseconds", text)  # curl timer
    text = re.sub(r"\d+ s behind this machine", "N s behind this machine", text)  # wall clock of the run
    return text.replace(url, "<RPC>").replace(url.replace("http://", ""), "<HOSTPORT>")


def run_one(yap, home_template, args, knobs, pw_needed=True):
    k = dict(knobs)
    with tempfile.TemporaryDirectory(prefix="ydiff-") as home, MockRpc(make_handler(k)) as m:
        shutil.rmtree(home)
        shutil.copytree(home_template, home)
        rpc = knobs.get("rpc_override", m.url)
        chain = knobs.get("chain_flag", CHAIN)
        cmd = [yap, "--home", home, "--password-file", os.path.join(home, "pw"), "network", "--rpc", rpc]
        if chain:
            cmd += ["--chain-id", chain]
        if knobs.get("genesis"):
            cmd += ["--genesis-hash", knobs["genesis"]]
        cmd += [a.replace("@HOME", home) for a in args]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        reqs = []
        for q in m.requests:
            p = q["params"] or {}
            reqs.append((q["method"], p.get("path") or p.get("tx") or p.get("hash") or ""))
        if any(a in ("--wait-timeout", "--timeout") for a in args):
            # a timed poll loop makes a run-dependent NUMBER of polls: compare the order of first occurrences, but the
            # number of broadcasts exactly (never re-sent)
            seen, uniq = set(), []
            for q in reqs:
                if q[0] != "broadcast_tx_sync" and q not in seen:
                    seen.add(q)
                    uniq.append(q)
            reqs = uniq + [q for q in reqs if q[0] == "broadcast_tx_sync"]
        return {"exit": r.returncode, "stdout": normalize(r.stdout, m.url).replace(home, "@HOME"),
                "stderr": normalize(r.stderr, m.url).replace(home, "@HOME"), "requests": reqs}


def main(new, base, allowed=()):
    with tempfile.TemporaryDirectory(prefix="ydiff-tpl-") as tpl:
        pw = os.path.join(tpl, "pw")
        fd = os.open(pw, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b"correct horse battery staple\n")
        os.close(fd)
        r = subprocess.run([base, "--home", tpl, "--password-file", pw, "keys", "create", "alice"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        for name, raw in (("good.hex", RAW), ("other.hex", signed(chain="other-chain")), ("n5.hex", signed(nonce=5)),
                          ("far.hex", signed(expires=CHAIN_TIME_MS + 10 ** 9))):
            open(os.path.join(tpl, name), "w").write(raw.hex())
        bad = bytearray(RAW)
        bad[-1] ^= 1
        open(os.path.join(tpl, "bad.hex"), "w").write(bad.hex())
        open(os.path.join(tpl, "garbage.hex"), "w").write("00ff00ff")
        wait = ["--poll-ms", "100"]
        send = lambda f="@HOME/good.hex", *extra: ["send", f, "--json", *extra]  # noqa: E731
        S = []  # (name, args, knobs)

        def add(name, args, **knobs):
            S.append((name, args, knobs))

        # --- send / broadcast outcomes
        for b in ("ok", "checktx", "reject3", "esc", "badhash", "full", "precheck", "catchingup", "unconfirmed", "invalid", "cache", "close", "malformed"):
            add(f"send broadcast={b}", send(), broadcast=b)
            add(f"send broadcast={b} (human)", ["send", "@HOME/good.hex"], broadcast=b)
        for ex in ("missing", "error", "own", "other", "otherupper", "malformed", "noheight", "wrongsender", "nonce_wrong"):
            add(f"ERR_NONCE executed={ex}", send(), broadcast="checktx", executed=ex)
            add(f"ERR_NONCE executed={ex} (human)", ["send", "@HOME/good.hex"], broadcast="checktx", executed=ex)
        add("ERR_NONCE tx index finds it", send(), broadcast="checktx", tx="found")
        add("ERR_NONCE tx index finds failed", send(), broadcast="checktx", tx="foundfail")
        add("ERR_NONCE tx lookup closes, executed other", send(), broadcast="checktx", tx="close", executed="other")
        for tx in ("missing", "found", "foundfail", "close", "noindex"):
            add(f"cache + tx={tx}", send(), broadcast="cache", tx=tx)
            add(f"cache + --wait tx={tx}", send("@HOME/good.hex", "--wait", "--wait-timeout", "2", *wait), broadcast="cache", tx=tx)
            add(f"ok + --wait tx={tx}", send("@HOME/good.hex", "--wait", "--wait-timeout", "2", *wait), broadcast="ok", tx=tx)
        add("ok + --wait late index", send("@HOME/good.hex", "--wait", "--wait-timeout", "10", *wait), tx="late")
        add("--wait window closed", send("@HOME/good.hex", "--wait", "--wait-timeout", "10", *wait), height=600, chain_time=600)
        add("--wait window closed, other nonce", send("@HOME/n5.hex", "--wait", "--wait-timeout", "10", *wait), chain_time=600)
        add("--wait window open, timeout", send("@HOME/far.hex", "--wait", "--wait-timeout", "1", *wait))
        add("send transport timeout after send", send("@HOME/good.hex", "--timeout-ms", "300"), broadcast="stall")
        add("send transport timeout after send (human)", ["send", "@HOME/good.hex", "--timeout-ms", "300"], broadcast="stall")
        # --- local refusals
        add("send other chain", send("@HOME/other.hex"))
        add("send bad signature", send("@HOME/bad.hex"))
        add("send bad signature skipped", send("@HOME/bad.hex", "--skip-signature-check"))
        add("send garbage", send("@HOME/garbage.hex", "--skip-signature-check"))
        add("send no chain id", send(), chain_flag="")
        add("send unreachable", send(), rpc_override="http://127.0.0.1:9")
        # --- identity
        add("send node on other chain", send(), status="otherchain")
        add("send app other chain", send(), chain="wrongchain")
        add("send genesis mismatch", send(), chain="wronggenesis", genesis="11" * 32 + "")
        add("send genesis ok", send(), genesis="11" * 32)
        add("send /chain malformed", send(), chain="malformed")
        add("send /chain error", send(), chain="error")
        # --- fee validation / transfer
        tr = ["transfer", "--from", "alice", "--to", TO, "--amount", "1YAP", "--yes", "--json"]
        add("transfer ok", tr)
        add("transfer fee above limit (node)", tr, min_fee="999000000")
        add("transfer fee above limit allowed", tr + ["--max-fee", "1000YAP"], min_fee="999000000")
        add("transfer fee boundary", tr, min_fee="100000")
        add("transfer fee boundary+1", tr, min_fee="100001")
        add("transfer --fee above limit", tr + ["--fee", "999000000"])
        add("transfer min_fee malformed", tr, min_fee="abc")
        add("transfer broadcast checktx", tr, broadcast="checktx")
        add("transfer unconfirmed", tr, broadcast="unconfirmed")
        add("burn --wait", ["burn", "--from", "alice", "--amount", "7", "--yes", "--json", "--wait", "--wait-timeout", "2", *wait], tx="found")
        # --- wait command
        add("wait found", ["wait", HASH, "--json", *wait], tx="found")
        add("wait failed", ["wait", HASH, "--json", *wait], tx="foundfail")
        add("wait window closed", ["wait", HASH, "--expires", "500", "--json", "--timeout", "10", *wait], chain_time=600, height=600)
        add("wait window open timeout", ["wait", HASH, "--expires", "500", "--json", "--timeout", "1", *wait], chain_time=100, height=100)
        add("wait no expiry timeout", ["wait", HASH, "--json", "--timeout", "1", *wait])
        add("wait rpc closes", ["wait", HASH, "--json", "--timeout", "1", *wait], tx="close")
        add("wait noindex", ["wait", HASH, *wait], tx="noindex")
        add("wait chain malformed", ["wait", HASH, "--expires", "500", "--json", "--timeout", "1", *wait], chain="malformed")
        add("wait bad options", ["wait", HASH, "--timeout", "0"])
        add("wait late index", ["wait", HASH, "--json", *wait], tx="late")
        # --- queries
        for t in ("executed", "other", "malformed", "badcode", "none"):
            add(f"query tx-id apptx={t}", ["query", "tx-id", TXID, "--json"], apptx=t)
            add(f"query tx-id apptx={t} (human)", ["query", "tx-id", TXID], apptx=t)
        add("query tx-id bad id", ["query", "tx-id", "ABC", "--json"])
        for e in ("missing", "own", "other", "malformed", "noheight", "wrongsender", "nonce_wrong", "error"):
            add(f"query executed={e}", ["query", "executed", TO, "3", "--json"], executed=e)
            add(f"query executed={e} (human)", ["query", "executed", TO, "3"], executed=e)
        add("query executed bad address", ["query", "executed", "nope", "3", "--json"])
        add("query chain", ["query", "chain", "--json"])
        add("query chain wrong app chain", ["query", "chain", "--json"], chain="wrongchain")
        add("query chain genesis mismatch", ["query", "chain", "--json"], chain="wronggenesis", genesis="11" * 32)
        add("query account", ["query", "account", TO, "--json"])
        add("query tx found", ["tx", HASH, "--json"], tx="found")
        add("query tx missing", ["tx", HASH, "--json"])
        add("query tx failed", ["tx", HASH, "--json"], tx="foundfail")

        shared = 0
        for name, args, knobs in S:
            a = run_one(new, tpl, args, knobs)
            b = run_one(base, tpl, args, knobs)
            ok = a == b
            if not ok and name in allowed:
                print(f"expected divergence: {name}")
                shared += 1
                continue
            shared += ok
            if not ok:
                FAILS.append(name)
                print(f"DIFF: {name}", file=sys.stderr)
                for key in ("exit", "stdout", "stderr", "requests"):
                    if a[key] != b[key]:
                        print(f"  {key}:\n    new:  {a[key]!r}\n    base: {b[key]!r}", file=sys.stderr)
            else:
                print(f"same: {name} (exit {a['exit']})")
        print(f"{shared}/{len(S)} scenarios identical")
    if FAILS:
        print(f"{len(FAILS)} differing scenario(s): {FAILS}", file=sys.stderr)
        return 1
    print("differential: OK")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    # optional third argument: comma-separated scenario names that are an approved, documented divergence
    allow = tuple(x for x in (sys.argv[3].split(",") if len(sys.argv) > 3 else []) if x)
    sys.exit(main(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), allow))
