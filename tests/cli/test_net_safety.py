#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Transaction-safety regression tests of `yap network` against a mock RPC (audit M2.8.1 M7, M8).

    test_net_safety.py <yap>

M7 — outcomes after a broadcast: once broadcast_tx_sync may have reached the node, no failure is ever
reported as "not sent" or exit 6. A failing lookup after "tx already exists in cache" (index disabled,
broken connection, malformed answer) and an unavailable confirmation after acceptance are exit 8 with the
status already established, the locally computed hash, the exact signed bytes and recovery advice; the
transaction is never re-sent and nothing new is signed. Exit 6 "not sent" remains only when the request
provably never left, and `network wait` (nothing sent) keeps exit 6 for a node without an index.

M8 — fees: the node's min_fee is untrusted. A fee above the local limit (default 0.1 YAP, `--max-fee`,
`max_fee` in network.json) is never signed, `--yes` included, whether it came from the node or from
--fee; the limit boundary is exact; amount + fee overflow is refused; malformed min_fee answers sign
nothing; the summary shows amount, fee and the total debit.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "tools", "refgen", "v1"))  # TEMP-V1-PIN (M2.8.4c C1, flipped in C3)
from mock_rpc import MockRpc, chain_answer, query_result, status_result  # noqa: E402
import bech32m_ref  # noqa: E402
import ed25519_ref  # noqa: E402
import tx_ref  # noqa: E402

FAILS = []
CHAIN = "yapchain-localnet-1"
TO = bech32m_ref.encode_address("tyap", bytes(range(32)))
U64_MAX = 2 ** 64 - 1


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def signed_burn(nonce=0):
    seed = bytes([7]) * 32
    body = {"version": 1, "chain_id": CHAIN, "sender_pubkey": ed25519_ref.public_key(seed), "nonce": nonce,
            "fee": 1000, "expires_at_height": 500, "memo": b"", "payload": {"type": "burn", "amount": 5}}
    return bytes(tx_ref.sign_tx(body, seed))


def main(yap):
    mode = {"broadcast": "ok", "tx": "missing", "min_fee": "1000", "balance": str(10 ** 15)}
    sent = []

    def handler(method, p):
        if method == "status":
            return ("result", status_result(CHAIN, 77))
        if method == "abci_query":
            if p["path"] == "/chain":
                return ("result", query_result(chain_answer(CHAIN, 77), 77))
            if p["path"] == "/params":
                return ("result", query_result({"min_fee": mode["min_fee"], "max_tx_ttl_blocks": "1800"}, 77))
            if p["path"].startswith("/account/"):
                a = p["path"][len("/account/"):]
                return ("result", query_result({"address": a, "account_id": "00" * 32, "exists": True,
                                                "balance": mode["balance"], "nonce": "3"}, 77))
        if method == "broadcast_tx_sync":
            raw = base64.b64decode(p["tx"])
            sent.append(raw)
            h = hashlib.sha256(raw).hexdigest().upper()
            if mode["broadcast"] == "ok":
                return ("result", {"code": 0, "log": "", "hash": h})
            if mode["broadcast"] == "cache":
                return ("error", -32603, "Internal error", "tx already exists in cache")
        if method == "tx":
            m = mode["tx"]
            if m == "noindex":
                return ("error", -32603, "Internal error", "transaction indexing is disabled")
            if m == "close":
                return ("close",)
            if m == "malformed":
                return ("raw", 200, b'{"jsonrpc":"2.0","id":-1,"result":{}}')
            hx = base64.b64decode(p["hash"]).hex().upper()
            return ("error", -32603, "Internal error", f"tx ({hx}) not found")
        return ("error", -32601, "Method not found", "")

    with tempfile.TemporaryDirectory() as home, MockRpc(handler) as m:
        pw = os.path.join(home, "pw")
        fd = os.open(pw, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b"correct horse battery staple\n")
        os.close(fd)

        def run(*args):
            cmd = [yap, "--home", home, "--password-file", pw, "network", "--rpc", m.url, "--chain-id", CHAIN, *args]
            return subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)

        r = subprocess.run([yap, "--home", home, "--password-file", pw, "keys", "create", "alice"],
                           capture_output=True, text=True)
        check(r.returncode == 0, f"keys create: {r.stderr}")
        burn = signed_burn()
        burn_file = os.path.join(home, "burn.hex")
        open(burn_file, "w").write(burn.hex())
        burn_hash = hashlib.sha256(burn).hexdigest().upper()

        def unknown_after_broadcast(r, status, label, raw=burn):
            """exit 8, the established status kept, hash, signed bytes and recovery advice; never 'not sent'."""
            check(r.returncode == 8, f"{label}: exit 8 (got {r.returncode}: {r.stderr.strip()[:160]})")
            check("not sent" not in r.stdout + r.stderr.replace("not sent again", ""), f"{label}: never 'not sent'")
            try:
                j = json.loads(r.stdout)
            except ValueError:
                check(False, f"{label}: JSON report missing: {r.stdout[:200]}")
                return
            check(j.get("status") == status, f"{label}: status {j.get('status')} kept")
            check(j.get("hash") == hashlib.sha256(raw).hexdigest().upper(), f"{label}: locally computed hash reported")
            check(j.get("signed_tx") == raw.hex(), f"{label}: the exact signed bytes are reported for a safe re-send")
            check("yap network tx " + j.get("hash", "?") in j.get("recovery", ""), f"{label}: recovery advice by hash")

        # ---------------- M7: send of a prepared file, the node already knows the bytes
        for tx_mode in ("noindex", "close", "malformed"):
            mode.update(broadcast="cache", tx=tx_mode)
            n = m.count("broadcast_tx_sync")
            r = run("send", burn_file, "--json")
            unknown_after_broadcast(r, "already_known", f"cache + tx lookup {tx_mode}")
            check(m.count("broadcast_tx_sync") == n + 1, f"cache + {tx_mode}: broadcast exactly once")
        # same, human output
        mode.update(broadcast="cache", tx="close")
        r = run("send", burn_file)
        check(r.returncode == 8 and "status: already_known" in r.stdout and "execution: unknown" in r.stdout and
              "(the transaction was not sent)" not in r.stderr, f"human output: {r.returncode} {r.stderr.strip()[:160]}")
        # --wait after acceptance on a node without an index: the transaction WAS sent
        mode.update(broadcast="ok", tx="noindex")
        r = run("send", burn_file, "--wait", "--wait-timeout", "5", "--poll-ms", "100", "--json")
        unknown_after_broadcast(r, "accepted_mempool", "send --wait, index disabled")
        mode.update(broadcast="cache", tx="noindex")
        r = run("send", burn_file, "--wait", "--wait-timeout", "5", "--poll-ms", "100", "--json")
        unknown_after_broadcast(r, "already_known", "cache + --wait, index disabled")
        # a timeout while waiting keeps the recovery data too
        mode.update(broadcast="ok", tx="missing")
        r = run("send", burn_file, "--wait", "--wait-timeout", "1", "--poll-ms", "200", "--json")
        unknown_after_broadcast(r, "unknown", "send --wait timeout")
        # transfer: the newly signed transaction is reported, never re-signed or re-sent
        mode.update(broadcast="ok", tx="noindex")
        n = len(sent)
        r = run("transfer", "--from", "alice", "--to", TO, "--amount", "1YAP", "--yes", "--wait",
                "--wait-timeout", "5", "--poll-ms", "100", "--json")
        check(len(sent) == n + 1, "transfer --wait on a node without an index: exactly one broadcast")
        if len(sent) == n + 1:
            unknown_after_broadcast(r, "accepted_mempool", "transfer --wait, index disabled", raw=sent[-1])
        # `network wait` sent nothing: exit 6 stays correct there
        r = run("wait", burn_hash, "--timeout", "2", "--json")
        check(r.returncode == 6 and "does not index" in r.stderr, f"network wait without index: exit 6 ({r.returncode})")
        # definitely not sent: the endpoint refuses connections
        dead = subprocess.run([yap, "--home", home, "--password-file", pw, "network", "--rpc", "http://127.0.0.1:9",
                               "--chain-id", CHAIN, "send", burn_file], capture_output=True, text=True, timeout=60)
        check(dead.returncode == 6 and "(the transaction was not sent)" in dead.stderr,
              f"refused connection: exit 6, not sent ({dead.returncode})")

        # ---------------- M8: fee limits
        mode.update(broadcast="ok", tx="missing")

        def transfer(*extra, amount="1YAP"):
            n = len(sent)
            r = run("transfer", "--from", "alice", "--to", TO, "--amount", amount, "--yes", "--json", *extra)
            return r, len(sent) - n

        mode["min_fee"] = "999000000"
        r, k = transfer()
        check(r.returncode == 2 and "exceeds the local fee limit 0.100000 YAP" in r.stderr and k == 0,
              f"malicious min_fee 999 YAP refused under --yes, nothing sent ({r.returncode}, {k})")
        check("min_fee reported by" in r.stderr and "nothing was signed" in r.stderr, "refusal names the node as the source")
        r, k = transfer("--max-fee", "1000YAP")
        check(r.returncode == 0 and k == 1 and tx_ref.decode_tx(sent[-1])[0]["fee"] == 999_000_000,
              "an explicit --max-fee allows the fee")
        mode["min_fee"] = str(100_000)
        r, k = transfer()
        check(r.returncode == 0 and k == 1 and tx_ref.decode_tx(sent[-1])[0]["fee"] == 100_000,
              "boundary: fee == limit is signed")
        mode["min_fee"] = str(100_001)
        r, k = transfer()
        check(r.returncode == 2 and k == 0, "boundary: fee == limit + 1 is refused")
        mode["min_fee"] = str(U64_MAX)
        r, k = transfer()
        check(r.returncode == 2 and k == 0, "min_fee = u64 max refused")
        for bad in ("-1", "1e9", "", "0x10", "100000000000000000000"):
            mode["min_fee"] = bad
            r, k = transfer()
            check(r.returncode == 6 and k == 0, f"malformed min_fee {bad!r}: exit 6, nothing signed or sent")
        mode["min_fee"] = "1000"
        r, k = transfer("--fee", "0.2YAP")
        check(r.returncode == 2 and "(--fee)" in r.stderr and k == 0, "an explicit --fee above the limit is refused")
        r, k = transfer("--fee", "0.2YAP", "--max-fee", "0.2YAP")
        check(r.returncode == 0 and k == 1, "--fee with a matching --max-fee is signed")
        # configured limit
        r = run("config", "set", "--max-fee", "0.5YAP", "--json")
        j = json.loads(r.stdout) if r.returncode == 0 else {}
        check(j.get("max_fee_yip") == "500000" and j.get("max_fee_source") == "config", f"config set --max-fee: {r.stdout}")
        mode["min_fee"] = str(400_000)
        r, k = transfer()
        check(r.returncode == 0 and k == 1, "the configured limit applies")
        mode["min_fee"] = str(600_000)
        r, k = transfer()
        check(r.returncode == 2 and "(config)" in r.stderr and k == 0, "above the configured limit: refused")
        for bad in ("0", "abc", "-5", "1.0000001YAP"):
            r, k = transfer("--max-fee", bad)
            check(r.returncode == 1 and "invalid max fee" in r.stderr and k == 0, f"invalid --max-fee {bad!r}")
        # arithmetic: amount + fee must not overflow; the total debit is shown and reported
        mode["min_fee"] = "1000"
        r, k = transfer(amount=str(U64_MAX))
        check(r.returncode == 2 and "overflows" in r.stderr and k == 0, "amount + fee overflow refused before signing")
        r, k = transfer(amount="2.5YAP")
        j = json.loads(r.stdout) if r.returncode == 0 else {}
        check(j.get("total_debit_yip") == str(2_500_000 + 1000), f"total debit reported: {j.get('total_debit_yip')}")
        check("total debit: 2.501000 YAP" in r.stderr and "fee: 0.001000 YAP" in r.stderr and
              "transfer amount: 2.500000 YAP" in r.stderr, "summary shows amount, fee and total debit")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("network transaction safety: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
