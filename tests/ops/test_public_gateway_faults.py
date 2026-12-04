#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fault injection for the public gateway's status contract (M2.11d review): a stub node that fails like a real node or
network (rpc_fault_stub.py), and the documented class of every outcome.

F1 connection establishment failure                     -> 502, "not-sent", code -32001, no connection ever made
F2 TCP reset before the request is read                 -> 504, "outcome-unknown", code -32002
F3 partial read of the request, then close              -> 504, "outcome-unknown"
F4 complete request, connection closed, no answer       -> 504, "outcome-unknown"
F5 truncated response                                   -> 504, "outcome-unknown"
F6 node accepted the tx, answer later than the timeout  -> 504, "outcome-unknown", and the tx IS in the mempool
F7 node accepted the tx, connection closed, no answer   -> 504, "outcome-unknown", and the tx IS in the mempool
F8 refusals before forwarding
F9 an unexpected exception while handling the node's reply (100000-level JSON)  -> 504, "outcome-unknown", a marked response, never a dropped connection                           -> 4xx, "refused", the stub saw nothing
In every case the stub received the request at most ONCE: the gateway never retries or replaces a broadcast.

    test_public_gateway_faults.py
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rpc_fault_stub import Stub  # noqa: E402
from test_public_gateway import Gw, free_port  # noqa: E402

FAILS = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


def tx(mode, salt):
    return base64.b64encode(bytes([mode]) + salt.encode() + b"\x00" * 60).decode()


def main():
    with tempfile.TemporaryDirectory() as d:
        cert, key = os.path.join(d, "c"), os.path.join(d, "k")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        stub = Stub(slow_s=3.0)
        gw = Gw(d, "f", cert, key, stub.url, upstream_timeout_s=1, max_tx_bytes=4096, max_body_bytes=16384)
        dead = Gw(d, "fdead", cert, key, f"http://127.0.0.1:{free_port()}", upstream_timeout_s=1)
        try:
            def bcast(g, mode, salt):
                before = stub.stats()
                st, h, body = g.rpc("broadcast_tx_sync", {"tx": tx(mode, salt)})
                after = stub.stats()
                try:
                    j = json.loads(body)
                except ValueError:
                    j = {}
                return st, h.get("yap-gateway-status"), (j.get("error") or {}).get("code"), before, after

            # F1
            b0 = stub.stats()
            st, mark, code, _, _ = bcast(dead, 0, "f1")
            check((st, mark, code) == (502, "not-sent", -32001), f"F1 {st} {mark} {code}")
            check(stub.stats()["connections"] == b0["connections"], "F1 nothing reached the stub")
            # F2..F7
            cases = [(4, "F2 reset before read", False), (5, "F3 partial read", False), (1, "F4 closed after full request", False),
                     (3, "F5 truncated response", True), (2, "F6 accepted, answer after timeout", True),
                     (6, "F7 accepted, closed without answer", True),
                     (7, "F9 hostile deeply nested 200 (RecursionError after the write)", True)]
            for mode, label, accepted in cases:
                st, mark, code, before, after = bcast(gw, mode, label[:2])
                check((st, mark, code) == (504, "outcome-unknown", -32002), f"{label}: {st} {mark} {code}")
                check(after["connections"] - before["connections"] == 1 and after["broadcasts"] - before["broadcasts"] == 1,
                      f"{label}: exactly one attempt, never retried: {before} -> {after}")
                inmp = tx(mode, label[:2]) and (bytes([mode]) + label[:2].encode() + b"\x00" * 60).hex() in after["mempool"]
                check(inmp == accepted, f"{label}: tx in the node's mempool == {accepted}, got {inmp}")
                check(after["mempool"].count((bytes([mode]) + label[:2].encode() + b"\x00" * 60).hex()) <= 1, f"{label}: no duplicate")
            time.sleep(3.5)  # the slow stub thread finishes; still a single submission of the F6 transaction
            mp = stub.stats()["mempool"]
            check(len(mp) == len(set(mp)), f"F6 no transaction was submitted twice: {len(mp)} entries, {len(set(mp))} unique")
            # a good broadcast is a plain forward
            st, mark, code, before, after = bcast(gw, 0, "ok")
            check((st, mark) == (200, "forwarded") and after["mempool"] == before["mempool"] + [(b"\x00ok" + b"\x00" * 60).hex()],
                  f"good broadcast: {st} {mark}")
            # the same bytes again are sent again only because the CLIENT sent them again (one attempt per request)
            st, mark, code, before, after = bcast(gw, 0, "ok")
            check(after["broadcasts"] - before["broadcasts"] == 1, "client resend = one new attempt, nothing extra")
            # queries during faults classify the same way
            st, h, body = gw.rpc("status", {})
            check(st == 200 and h.get("yap-gateway-status") == "forwarded", "status still served")
            # F8
            n0 = stub.stats()["requests"]
            for kw in (dict(method="net_info", params={}), dict(method="broadcast_tx_async", params={"tx": tx(0, "x")})):
                st, h, body = gw.rpc(kw["method"], kw["params"])
                check(st == 403 and h.get("yap-gateway-status") == "refused", f"F8 {kw['method']}: {st} {h.get('yap-gateway-status')}")
            st, h, body = gw.raw("POST", "/", b"{", {"Content-Type": "application/json"})
            check(st == 400 and h.get("yap-gateway-status") == "refused", "F8 malformed JSON")
            check(stub.stats()["requests"] == n0, "F8 the stub saw nothing")
        finally:
            gw.stop()
            dead.stop()
            stub.close()
    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("public gateway faults: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
