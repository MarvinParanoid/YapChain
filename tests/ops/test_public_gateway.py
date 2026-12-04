#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yappub, the public RPC gateway for browser clients (M2.11d). Hermetic: a recording upstream stub, a local
self-signed certificate (openssl), loopback only.

P1 allowed requests pass and are rebuilt from validated fields (status, the five abci paths, broadcast_tx_sync)
P2 every other method, abci path, parameter, HTTP verb, URI form, batch, malformed or oversized request is refused
   and never reaches the upstream
P3 CORS: only configured origins; correct preflight; wildcard configuration refused
P4 per-address limits (query, broadcast); X-Forwarded-For counts only from a trusted proxy; connection caps
P5 timeouts: slow upstream, dead upstream, stalled client; no upstream error text leaks
P6 TLS only; no Server header; the log holds no request content
P7 the `yap` CLI works through the gateway (--ca-file)

    test_public_gateway.py [<yap>]
"""
import base64
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
GW = os.path.join(ROOT, "scripts", "gateway", "yappub.py")
FAILS = []
ADDR = "tyap1" + "q" * 38
HASH = "ab" * 32
ORIGIN = "https://wallet.example"
CHAIN = "yapchain-localnet-1"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


class Upstream:
    """Records the raw body of every request; behaviour switchable (ok | slow | error500)."""

    def __init__(self):
        outer = self
        self.seen, self.mode = [], "ok"

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                outer.seen.append((self.path, dict(self.headers), body))
                if outer.mode == "slow":
                    time.sleep(3)
                if outer.mode in ("spoof200", "spoof500", "spoof_error"):
                    # a hostile or buggy node that sets gateway-looking and other headers of its own
                    req = json.loads(body)
                    if outer.mode == "spoof_error":
                        data = json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": "x"}}).encode()
                    else:
                        data = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"code": 0}}).encode()
                    self.send_response(500 if outer.mode == "spoof500" else 200)
                    for k, v in (("Yap-Gateway-Status", "not-sent"), ("yap-gateway-status", "refused"), ("Yap-Other", "x"),
                                 ("Access-Control-Allow-Origin", "https://evil.example"), ("Set-Cookie", "a=b"),
                                 ("Strict-Transport-Security", "max-age=0"), ("Retry-After", "1")):
                        self.send_header(k, v)
                elif outer.mode in ("empty", "badid", "garbage"):
                    data = {"empty": b"", "badid": b'{"jsonrpc":"2.0","id":99,"result":{}}', "garbage": b"<html>"}[outer.mode]
                    self.send_response(200)
                elif outer.mode == "error500json":  # HTTP 500 with a well-formed JSON-RPC body: still no valid answer
                    req = json.loads(body)
                    data = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"code": 0}}).encode()
                    self.send_response(500)
                elif outer.mode == "error500":
                    data = b"panic: secret-internal-path /home/node/x.go:42"
                    self.send_response(500)
                else:
                    req = json.loads(body)
                    result = {"node_info": {"network": CHAIN}} if req["method"] == "status" else {"code": 0}
                    data = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}).encode()
                    self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError:
                    pass  # the gateway gave up (timeout test)

            do_GET = do_POST

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Gw:
    def __init__(self, d, name, cert, key, upstream, **over):
        self.port, self.cert, self.name = free_port(), cert, name
        cfg = {"listen": f"127.0.0.1:{self.port}", "tls_cert": cert, "tls_key": key, "upstream_rpc": upstream,
               "allowed_origins": [ORIGIN], "query_per_minute": 100000, "broadcast_per_minute": 100000,
               "max_body_bytes": 4096, "max_tx_bytes": 512, "client_timeout_s": 2, "upstream_timeout_s": 1}
        cfg.update(over)
        self.cfgfile = os.path.join(d, name + ".json")
        json.dump(cfg, open(self.cfgfile, "w"))
        self.logpath = os.path.join(d, name + ".log")
        self.logf = open(self.logpath, "w")
        self.p = subprocess.Popen([sys.executable, "-I", GW, "serve", "--config", self.cfgfile], stderr=self.logf,
                                  stdout=self.logf)
        self.ctx = ssl.create_default_context(cafile=cert)
        for _ in range(100):
            if self.raw("GET", "/healthz")[0] == 200:
                break
            time.sleep(0.1)

    def raw(self, method, path, body=None, headers=None):
        """-> (status, headers dict (lower-case keys), body bytes)."""
        c = http.client.HTTPSConnection("localhost", self.port, context=self.ctx, timeout=10)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        except (OSError, http.client.HTTPException) as e:  # a dropped connection is a clean test failure, not a crash
            return 0, {}, repr(e).encode()
        finally:
            c.close()

    def rpc(self, method, params=None, origin=None, rid=1, **kw):
        body = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            body["params"] = params
        return self.post(json.dumps(body).encode(), origin, **kw)

    def post(self, data, origin=None, ctype="application/json", path="/"):
        h = {"Content-Type": ctype}
        if origin:
            h["Origin"] = origin
        return self.raw("POST", path, data, h)

    def stop(self):
        self.p.terminate()
        self.p.wait(10)
        self.logf.close()


def q(path):
    return {"path": path, "data": "", "height": "0", "prove": False}


def main(yap=None):
    with tempfile.TemporaryDirectory() as d:
        cert, key = os.path.join(d, "tls.crt"), os.path.join(d, "tls.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        up = Upstream()
        gw = Gw(d, "gw", cert, key, up.url)
        tx = base64.b64encode(b"\x01" * 100).decode()
        try:
            # ---- P1
            st, h, body = gw.rpc("status", {})
            check(st == 200 and json.loads(body)["result"]["node_info"]["network"] == CHAIN, f"P1 status {st}")
            check(gw.rpc("status")[0] == 200, "P1 status without params")
            for path in ("/chain", "/params", f"/account/{ADDR}", f"/tx/{HASH}", f"/executed/{ADDR}/12345"):
                st, h, body = gw.rpc("abci_query", q(path), origin=ORIGIN)
                check(st == 200 and json.loads(body)["id"] == 1, f"P1 abci_query {path}: {st}")
            # the form the native client sends (data "", height "0", prove false) and the minimal form
            check(gw.rpc("abci_query", {"path": "/chain"})[0] == 200, "P1 abci_query minimal params")
            st, h, body = gw.rpc("broadcast_tx_sync", {"tx": tx}, rid="req-7")
            check(st == 200 and json.loads(body)["id"] == "req-7", f"P1 broadcast {st}")
            path, hdrs, fwd = up.seen[-1]
            check(path == "/" and json.loads(fwd) == {"jsonrpc": "2.0", "id": "req-7", "method": "broadcast_tx_sync",
                                                       "params": {"tx": tx}}, f"P1 upstream request rebuilt: {fwd}")
            check("Origin" not in hdrs and "Authorization" not in hdrs and "X-Forwarded-For" not in hdrs,
                  f"P1 client headers are not forwarded: {list(hdrs)}")
            st, h, _ = gw.rpc("status", {}, origin=ORIGIN)
            check(h.get("yap-gateway-status") == "forwarded" and "yap-gateway-status" in h.get("access-control-expose-headers", "").lower(),
                  f"P1 forwarded answer is marked and the marker is exposed: {h}")
            st, h, _ = gw.raw("GET", "/healthz")
            check(st == 200 and h.get("yap-gateway-status") == "local", "P1 healthz")
            n0 = len(up.seen)
            st, h, body = gw.post(json.dumps({"jsonrpc": "2.0", "id": "x", "method": "status", "params": {}}).encode())
            check(up.seen[n0][2] == json.dumps({"jsonrpc": "2.0", "id": "x", "method": "status", "params": {}}).encode(),
                  "P1 status rebuilt")
            # a canonical request is rebuilt: non-canonical but accepted forms reach the upstream as exactly this JSON
            canon = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "abci_query",
                                "params": {"path": "/chain", "data": "", "height": "0", "prove": False}}).encode()
            for label, raw in (("key order, whitespace, escapes, int height",
                                b' { "params" : { "prove":false , "height":0, "path":"\\u002fchain" }, "method":"abci_query",'
                                b'"id" : 5 ,\n "jsonrpc":"2.0" } '),
                               ("minimal params", b'{"jsonrpc":"2.0","id":5,"method":"abci_query","params":{"path":"/chain"}}'),
                               ("explicit empty data", b'{"jsonrpc":"2.0","id":5,"method":"abci_query","params":'
                                                       b'{"path":"/chain","data":"","height":"0","prove":false}}')):
                n0 = len(up.seen)
                st, h, body = gw.post(raw)
                check(st == 200 and len(up.seen) == n0 + 1 and up.seen[-1][2] == canon,
                      f"P1 rebuilt request ({label}): {st} {up.seen[-1][2] if up.seen else None}")
            check(gw.post(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "status"}).encode(),
                          ctype="application/json; charset=utf-8", path="/rpc")[0] == 200, "P1 /rpc and charset")

            # ---- P2: nothing refused reaches the upstream
            n = len(up.seen)

            def refused(label, res, want=None):
                ok = 400 <= res[0] < 500 and (want is None or res[0] == want)
                check(ok, f"P2 {label}: expected refusal{'' if want is None else ' ' + str(want)}, got {res[0]}")
                if res[1] is not None and res[0] != 0 and res[0] != 204:
                    check(res[1].get("yap-gateway-status") == "refused", f"P2 {label}: marker {res[1].get('yap-gateway-status')}")

            for m in ("unsafe_flush_mempool", "dial_peers", "dial_seeds", "tx_search", "block_search", "subscribe",
                      "unsubscribe_all", "broadcast_tx_async", "broadcast_tx_commit", "dump_consensus_state",
                      "unconfirmed_txs", "num_unconfirmed_txs", "genesis", "genesis_chunked", "net_info", "health",
                      "block", "block_results", "blockchain", "commit", "validators", "consensus_params", "tx",
                      "abci_info", "check_tx", "broadcast_evidence", "header", "consensus_state", "rpc.discover",
                      "STATUS", "status ", "", "status\u0000"):
                refused(f"method {m!r}", gw.rpc(m, {}), 403)
            bad_paths = ["/", "", "/foo", "/chain/", "/Chain", "/chain?x", "/account", "/account/", "/account/X",
                         f"/account/{ADDR}/x", f"/account/{ADDR.upper()}", "/account/../chain", f"/tx/{HASH.upper()}",
                         f"/tx/{HASH[:-1]}", f"/tx/{HASH}0", f"/tx/{HASH}/x", f"/executed/{ADDR}", f"/executed/{ADDR}/",
                         f"/executed/{ADDR}/-1", f"/executed/{ADDR}/1x", f"/executed/{ADDR}/" + "9" * 21, "/store/x",
                         "/p2p/filter/addr/1", "/p2p/filter/id/1", "/custom/x", "//chain", "/chain\n", " /chain",
                         "0x2fff", "/chainÿ", "/chain\x00", "/" + "a" * 300, f"/account/{ADDR}\n"]
            for p in bad_paths:
                refused(f"abci path {p!r}", gw.rpc("abci_query", q(p)))
            for label, params in (("data", {"path": "/chain", "data": "00"}), ("height", {"path": "/chain", "height": "5"}),
                                  ("height false", {"path": "/chain", "height": False}), ("height 0.0", {"path": "/chain", "height": 0.0}),
                                  ("data not a string", {"path": "/chain", "data": 0}),
                                  ("prove", {"path": "/chain", "prove": True}), ("extra key", {"path": "/chain", "x": 1}),
                                  ("no path", {}), ("path not a string", {"path": 5}),
                                  ("positional", ["/chain", "", "0", False]), ("null", None)):
                refused(f"abci params {label}", gw.rpc("abci_query", params) if label != "null" else
                        gw.post(b'{"jsonrpc":"2.0","id":1,"method":"abci_query","params":null}'))
            refused("status with params", gw.rpc("status", {"x": 1}))
            for label, params in (("no tx", {}), ("extra key", {"tx": tx, "x": 1}), ("not base64", {"tx": "!!notb64!!"}),
                                  ("empty", {"tx": ""}), ("hex", {"tx": "0x0102"}), ("too big", {"tx": base64.b64encode(b"x" * 513).decode()}),
                                  ("huge", {"tx": "A" * 3000}), ("not a string", {"tx": 5}), ("positional", [tx]),
                                  ("urlsafe b64", {"tx": base64.urlsafe_b64encode(b"\xfb\xff" * 20).decode()})):
                refused(f"broadcast {label}", gw.rpc("broadcast_tx_sync", params))
            for label, raw in (("batch", b'[{"jsonrpc":"2.0","id":1,"method":"status"}]'),
                               ("empty batch", b"[]"), ("not an object", b'"status"'), ("number", b"1"), ("garbage", b"\xff\xfe"),
                               ("not json", b"{"), ("duplicate method",
                                                    b'{"jsonrpc":"2.0","id":1,"method":"status","method":"unsafe_flush_mempool"}'),
                               ("duplicate path", b'{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/chain","path":"/x"}}'),
                               ("duplicate method, last is allowed", b'{"jsonrpc":"2.0","id":1,"method":"net_info","method":"status"}'),
                               ("null id (a notification for CometBFT: never submitted)", b'{"jsonrpc":"2.0","id":null,"method":"status"}'),
                               ("empty string id", b'{"jsonrpc":"2.0","id":"","method":"status"}'),
                               ("no id (notification)", b'{"jsonrpc":"2.0","method":"status"}'),
                               ("no version", b'{"id":1,"method":"status"}'), ("version 1.0", b'{"jsonrpc":"1.0","id":1,"method":"status"}'),
                               ("extra top key", b'{"jsonrpc":"2.0","id":1,"method":"status","x":1}'),
                               ("object id", b'{"jsonrpc":"2.0","id":{},"method":"status"}'),
                               ("float id", b'{"jsonrpc":"2.0","id":1.5,"method":"status"}'),
                               ("bool id", b'{"jsonrpc":"2.0","id":true,"method":"status"}'),
                               ("NaN", b'{"jsonrpc":"2.0","id":NaN,"method":"status"}'),
                               ("deep nesting", b'{"jsonrpc":"2.0","id":1,"method":"status","params":' + b"[" * 3000 + b"]" * 3000 + b"}"),
                               ("empty body", b"")):
                refused(f"body {label}", gw.post(raw), 400 if "id" in label or "batch" in label else None)
            refused("oversized body", gw.post(b" " * 5000), 413)
            refused("content type text/plain", gw.post(b'{"jsonrpc":"2.0","id":1,"method":"status"}', ctype="text/plain"), 415)
            refused("content type form", gw.post(b'{"jsonrpc":"2.0","id":1,"method":"status"}',
                                                  ctype="application/x-www-form-urlencoded"), 415)
            refused("no content type", gw.raw("POST", "/", b'{"jsonrpc":"2.0","id":1,"method":"status"}'), 415)
            for v in ("GET", "PUT", "DELETE", "PATCH", "HEAD", "TRACE", "CONNECT"):
                refused(f"verb {v}", gw.raw(v, "/", None if v != "PUT" else b"{}", {}), None)
            for u in ("/status", "/health", "/net_info", "/abci_query?path=\"/chain\"", "/abci_query?path=0x2fff",
                      f"/broadcast_tx_sync?tx=0x{'01' * 10}", "/broadcast_tx_async?tx=0x01", "/websocket", "/unsafe_flush_mempool",
                      "/dial_peers?peers=x", "/metrics", "/debug/pprof/", "/rpc/x", "/faucet/v1/x", "/../etc/passwd",
                      "/%2e%2e/", "/rpc?x=1", "/?x=1", "/healthz?x=1", "/healthz/", "/" + "a" * 3000):
                refused(f"GET {u[:40]!r}", gw.raw("GET", u))
                refused(f"POST {u[:40]!r}", gw.post(b'{"jsonrpc":"2.0","id":1,"method":"status"}', path=u))
            # chunked bodies, Expect, a repeated Content-Length, and a lying Content-Length
            c = http.client.HTTPSConnection("localhost", gw.port, context=gw.ctx, timeout=10)
            c.putrequest("POST", "/")
            c.putheader("Content-Type", "application/json")
            c.putheader("Transfer-Encoding", "chunked")
            c.endheaders()
            c.send(b'3\r\n{ }\r\n0\r\n\r\n')
            refused("chunked", (c.getresponse().status, None, None), 400)
            c.close()
            for hdrs in ({"Expect": "100-continue"}, ):
                refused("expect", gw.raw("POST", "/", b'{"jsonrpc":"2.0","id":1,"method":"status"}',
                                         {"Content-Type": "application/json", **hdrs}))
            s = ssl.create_default_context(cafile=cert).wrap_socket(socket.create_connection(("127.0.0.1", gw.port)),
                                                                    server_hostname="localhost")
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 5\r\n"
                      b"Content-Length: 5\r\n\r\n{}   ")
            check(s.recv(12).startswith(b"HTTP/1.1 400"), "P2 repeated Content-Length")
            s.close()
            check(len(up.seen) == n, f"P2 nothing refused reached the upstream: {[(x[2][:80]) for x in up.seen[n:]]}")

            # ---- P3 CORS
            st, h, _ = gw.rpc("status", {}, origin=ORIGIN)
            check(st == 200 and h.get("access-control-allow-origin") == ORIGIN and "origin" in h.get("vary", "").lower(),
                  f"P3 allowed origin gets its own ACAO: {h}")
            check("access-control-allow-credentials" not in h, "P3 no credentials mode")
            st, h, _ = gw.rpc("status", {})
            check(st == 200 and "access-control-allow-origin" not in h, "P3 no Origin: served, no CORS header")
            n = len(up.seen)
            for o in ("https://evil.example", "http://wallet.example", "https://wallet.example:8443", "null", "*",
                      "https://wallet.example.evil.example", "https://WALLET.example", ORIGIN + "/", ORIGIN + " "):
                st, h, _ = gw.rpc("status", {}, origin=o)
                check(st == 403 and "access-control-allow-origin" not in h, f"P3 origin {o!r} refused: {st}")
            st, h, _ = gw.raw("OPTIONS", "/", None, {"Origin": ORIGIN, "Access-Control-Request-Method": "POST",
                                                      "Access-Control-Request-Headers": "content-type"})
            check(st == 204 and h.get("access-control-allow-origin") == ORIGIN and h.get("access-control-allow-methods") == "POST"
                  and h.get("access-control-allow-headers") == "Content-Type" and h.get("access-control-max-age") == "600",
                  f"P3 preflight: {st} {h}")
            pre = lambda **k: gw.raw("OPTIONS", "/", None, k)  # noqa: E731
            check(pre(**{"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})[0] == 403, "P3 preflight, other origin")
            check(pre(**{"Access-Control-Request-Method": "POST"})[0] == 403, "P3 preflight without Origin")
            check(pre(**{"Origin": ORIGIN, "Access-Control-Request-Method": "GET"})[0] == 403, "P3 preflight for GET")
            check(pre(**{"Origin": ORIGIN, "Access-Control-Request-Method": "POST",
                         "Access-Control-Request-Headers": "authorization"})[0] == 403, "P3 preflight asking for Authorization")
            check(pre(**{"Origin": ORIGIN})[0] == 403, "P3 preflight without a requested method")
            check(gw.raw("OPTIONS", "/metrics", None, {"Origin": ORIGIN, "Access-Control-Request-Method": "POST"})[0] == 404,
                  "P3 preflight on another route")
            check(len(up.seen) == n, "P3 nothing reached the upstream")
            for o in ("*", "https://*.example", "wallet.example", "https://wallet.example/path"):
                json.dump({"listen": "127.0.0.1:1", "tls_cert": cert, "tls_key": key, "upstream_rpc": up.url,
                           "allowed_origins": [o]}, open(os.path.join(d, "wild.json"), "w"))
                r = subprocess.run([sys.executable, "-I", GW, "serve", "--config", os.path.join(d, "wild.json")],
                                   capture_output=True, text=True, timeout=20)
                check(r.returncode == 2 and "origin" in r.stderr, f"P3 configured origin {o!r} refused: {r.returncode} {r.stderr}")

            # ---- P6 (shared gateway): TLS, header hygiene, log
            plain = http.client.HTTPConnection("127.0.0.1", gw.port, timeout=5)
            try:
                plain.request("GET", "/healthz")
                plain.getresponse()
                check(False, "P6 plain http must fail")
            except (OSError, http.client.HTTPException):
                pass
            st, h, body = gw.rpc("status", {})
            check("server" not in h and not any("python" in v.lower() for v in h.values()), f"P6 no Server header or version leak: {h}")
            for hh in ("strict-transport-security", "x-content-type-options", "cache-control"):
                check(hh in h, f"P6 header {hh}")
            st, h, body = gw.raw("GET", "/nothing")
            check(b"Python" not in body and b"BaseHTTP" not in body and "server" not in h, f"P6 error page leaks nothing: {body}")
            # ---- P5 timeouts
            up.mode = "slow"
            t0 = time.monotonic()
            st, h, body = gw.rpc("status", {})
            check(h.get("yap-gateway-status") == "outcome-unknown" and json.loads(body)["error"]["code"] == -32002, f"P5 marker/code {h}")
            check(st == 504 and b"outcome unknown" in body and time.monotonic() - t0 < 2.5,
                  f"P5 slow upstream: written, no answer = 504 unknown outcome in ~1s: {st} {time.monotonic() - t0:.1f}s")
            up.mode = "error500"
            st, h, body = gw.rpc("status", {})
            check(st == 504 and b"secret-internal" not in body and b"panic" not in body and b"outcome unknown" in body,
                  f"P5 upstream error text not leaked, 504 unknown outcome: {st} {body}")
            # the node's own headers never reach the client, in particular not the gateway marker
            for mode, want in (("spoof200", (200, "forwarded")), ("spoof_error", (200, "forwarded")),
                               ("spoof500", (504, "outcome-unknown"))):
                up.mode = mode
                st, h, body = gw.rpc("broadcast_tx_sync", {"tx": tx}, origin=ORIGIN)
                check((st, h.get("yap-gateway-status")) == want, f"P5 node sends its own Yap-Gateway-Status ({mode}): got {st} {h.get('yap-gateway-status')}")
                leaked = [k for k in ("yap-other", "set-cookie", "retry-after") if k in h]
                check(not leaked and h.get("access-control-allow-origin") == ORIGIN and h.get("strict-transport-security", "").startswith("max-age=31536000"),
                      f"P5 no header of the node reaches the client ({mode}): {h}")
            for mode in ("empty", "badid", "garbage", "error500json"):
                up.mode = mode
                st, h, body = gw.rpc("broadcast_tx_sync", {"tx": tx})
                check(st == 504 and b"outcome unknown" in body, f"P5 upstream answer {mode}: 504 unknown outcome, got {st} {body}")
            up.mode = "ok"
            st, h, body = gw.rpc("status", {})
            check(st == 200, "P5 recovers")
            dead = Gw(d, "dead", cert, key, "http://127.0.0.1:%d" % free_port())
            try:
                st, h, body = dead.rpc("broadcast_tx_sync", {"tx": tx})
                check(st == 502 and b"not sent" in body and h.get("yap-gateway-status") == "not-sent"
                      and json.loads(body)["error"]["code"] == -32001, f"P5 dead upstream: 502, request not sent: {st} {h} {body}")
            finally:
                dead.stop()
            ns = len(up.seen)
            s = ssl.create_default_context(cafile=cert).wrap_socket(socket.create_connection(("127.0.0.1", gw.port)),
                                                                    server_hostname="localhost")
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{")
            s.settimeout(6)
            t0 = time.monotonic()
            try:
                got = s.recv(100)
            except (OSError, ssl.SSLError):
                got = b""
            check(time.monotonic() - t0 < 5 and not got.startswith(b"HTTP/1.1 200") and len(up.seen) == ns,
                  f"P5 stalled client is dropped after the client timeout: {time.monotonic() - t0:.1f}s {got[:30]}")
            s.close()
            raw = socket.create_connection(("127.0.0.1", gw.port))  # TLS handshake never started
            raw.settimeout(6)
            t0 = time.monotonic()
            try:
                raw.recv(1)
            except OSError:
                pass
            check(time.monotonic() - t0 < 5, "P5 stalled TLS handshake is dropped")
            check(gw.raw("GET", "/healthz")[0] == 200, "P5 gateway still serves during stalled handshake")
            raw.close()
        finally:
            gw.stop()

        text = open(gw.logpath).read()
        check(tx not in text and HASH not in text and ADDR not in text and "abci_query" in text, f"P6 the log holds methods only: {text[-400:]}")

        # ---- P4 limits
        lim = Gw(d, "lim", cert, key, up.url, query_per_minute=10, broadcast_per_minute=3, max_connections_per_ip=3,
                 max_connections=100)
        try:
            codes = [lim.rpc("status", {})[0] for _ in range(14)]
            check(codes[:10] == [200] * 10 and 429 in codes[10:], f"P4 per-address query limit: {codes}")
            st, h, _ = lim.rpc("status", {}, origin=ORIGIN)
            check(st == 429 and h.get("access-control-allow-origin") == ORIGIN and "retry-after" in h, f"P4 429 readable by the browser: {h}")
            codes = [lim.raw("POST", "/", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "status",
                                                      "params": {}}).encode(),
                             {"Content-Type": "application/json", "X-Forwarded-For": f"9.9.9.{i}"})[0] for i in range(5)]
            check(set(codes) == {429}, f"P4 a spoofed X-Forwarded-For does not bypass the limit: {codes}")
        finally:
            lim.stop()
        lim = Gw(d, "lim2", cert, key, up.url, query_per_minute=100000, broadcast_per_minute=3, max_connections_per_ip=3)
        try:
            codes = [lim.rpc("broadcast_tx_sync", {"tx": tx})[0] for _ in range(5)]
            check(codes == [200, 200, 200, 429, 429], f"P4 broadcast limit: {codes}")
            check(lim.rpc("status", {})[0] == 200, "P4 queries unaffected by the broadcast limit")
            ns = len(up.seen)
            conns = []
            for _ in range(5):
                try:
                    s = ssl.create_default_context(cafile=cert).wrap_socket(
                        socket.create_connection(("127.0.0.1", lim.port)), server_hostname="localhost")
                    conns.append(s)
                except (OSError, ssl.SSLError):
                    pass  # refused above the cap: closed before the handshake
            time.sleep(0.3)
            alive = 0
            for s in conns:
                s.settimeout(1.0)
                try:
                    s.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
                    if s.recv(12).startswith(b"HTTP/1.1 200"):
                        alive += 1
                except (OSError, ssl.SSLError):
                    pass
            check(alive == 3 and len(conns) == 3, f"P4 per-address connection cap (3 of 5 served): {alive} {len(conns)}")
            for s in conns:
                s.close()
        finally:
            lim.stop()
        tp = Gw(d, "proxy", cert, key, up.url, query_per_minute=5, trusted_proxies=["127.0.0.0/8"])
        try:
            def via(ip):
                return tp.raw("POST", "/", b'{"jsonrpc":"2.0","id":1,"method":"status"}',
                              {"Content-Type": "application/json", "X-Forwarded-For": f"203.0.113.77, {ip}"})[0]
            a = [via("198.51.100.1") for _ in range(7)]
            b = via("198.51.100.2")
            check(a[:5] == [200] * 5 and a[5] == 429 and b == 200, f"P4 trusted proxy: per-client buckets from XFF {a} {b}")
        finally:
            tp.stop()

        # ---- P8 resource bounds (reviewer cases: header flood, slowloris, slot leak, ordering of limits)
        sys.path.insert(0, os.path.join(ROOT, "scripts", "gateway"))
        import yappub  # noqa: E402
        check(yappub.ip_key("2001:db8:1:2::1") == yappub.ip_key("2001:db8:1:2:ffff::9") != yappub.ip_key("2001:db8:1:3::1"),
              "P8 IPv6 addresses are keyed by /64")
        check(yappub.ip_key("192.0.2.1") == "192.0.2.1", "P8 IPv4 keyed by itself")
        # dual-stack listener: IPv4 peers arrive as ::ffff:a.b.c.d and must stay distinct hosts, keyed like plain IPv4
        check(yappub.ip_key("::ffff:192.0.2.1") == "192.0.2.1" and yappub.ip_key("::ffff:192.0.2.2") == "192.0.2.2",
              "P8 IPv4-mapped IPv6 peers are keyed as the IPv4 address")
        check(yappub.ip_key("::1") == "::1" and yappub.ip_key("fe80::1") == "fe80::1" and yappub.ip_key("fe80::2%eth0") == "fe80::2"
              and yappub.ip_key("fe80::1") != yappub.ip_key("fe80::2"), "P8 loopback and link-local IPv6 are one host each, not a shared /64")
        check(yappub.ip_key("2001:db8::1") == "2001:db8::", "P8 global IPv6 keyed by /64")
        import ipaddress
        pc = {"_proxies": [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("::1/128")]}
        check(yappub.client_ip("::ffff:10.0.0.5", "::ffff:203.0.113.7", pc) == "203.0.113.7",
              "P8 trusted IPv4 proxy network matches an IPv4-mapped peer; a mapped XFF hop is normalised")
        check(yappub.client_ip("10.0.0.5", "203.0.113.7, ::ffff:10.0.0.9", pc) == "203.0.113.7",
              "P8 a mapped hop inside the trusted network is skipped like a plain one")
        check(yappub.client_ip("::ffff:198.51.100.1", "203.0.113.7", pc) == "::ffff:198.51.100.1",
              "P8 an untrusted mapped peer's X-Forwarded-For is ignored")
        check(yappub.client_ip("::1", "203.0.113.9", pc) == "203.0.113.9", "P8 a trusted ::1 proxy is honoured")
        check(yappub.client_ip("2001:db8::5", "203.0.113.9", pc) == "2001:db8::5", "P8 an untrusted IPv6 peer is not a proxy")

        def rss(pid):
            return int([x for x in open(f"/proc/{pid}/status") if x.startswith("VmRSS")][0].split()[1])

        def tls(g):
            return ssl.create_default_context(cafile=cert).wrap_socket(socket.create_connection(("127.0.0.1", g.port)),
                                                                       server_hostname="localhost")

        hf = Gw(d, "hf", cert, key, up.url, max_connections_per_ip=16, request_deadline_s=4)
        try:
            base = rss(hf.p.pid)
            socks = []
            for _ in range(16):
                c = tls(hf)
                c.sendall(b"POST / HTTP/1.1\r\nHost: x\r\n" + b"".join(b"X-%d: %s\r\n" % (i, b"a" * 1000) for i in range(100)))
                socks.append(c)
            time.sleep(1)
            grown = rss(hf.p.pid) - base
            got = socks[0].recv(64)
            check(got.startswith(b"HTTP/1.1 431") or got == b"", f"P8 header flood refused (431/closed): {got[:30]}")
            check(grown < 12 * 1024, f"P8 16 header-flood connections grow RSS by {grown} KiB (< 12 MiB)")
            for c in socks:
                c.close()
            # a single over-long header line, and the request line
            for first in (b"GET / HTTP/1.1\r\nX: " + b"a" * 9000 + b"\r\n\r\n", b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\n\r\n"):
                c = tls(hf)
                c.sendall(first)
                try:
                    got = c.recv(64)
                except OSError:
                    got = b""
                check(got.startswith((b"HTTP/1.1 431", b"HTTP/1.1 414")), f"P8 long line refused with a marked 414/431: {got[:30]}")
                c.close()
            # slowloris: 1 byte per second of the body, then of the headers; both cut at the request deadline
            for label, pre_, trickle in (("body", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                                          b"Content-Length: 3000\r\n\r\n", b"x"), ("headers", b"POST / HTTP/1.1\r\n", b"X")):
                c = tls(hf)
                c.sendall(pre_)
                t0, dropped = time.monotonic(), False
                try:
                    while time.monotonic() - t0 < 9:
                        c.sendall(trickle)
                        time.sleep(1)
                except OSError:
                    dropped = True
                el = time.monotonic() - t0
                check(dropped and 3 <= el <= 7, f"P8 trickling {label} is cut at the 4 s request deadline: dropped={dropped} after {el:.1f}s")
                c.close()
            # idle keep-alive connection is released at the deadline too
            c = tls(hf)
            c.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            c.recv(1000)
            c.settimeout(8)
            t0 = time.monotonic()
            try:
                gone = c.recv(10) == b""
            except OSError:
                gone = True
            check(gone and time.monotonic() - t0 < 6, "P8 idle keep-alive connection closed at the deadline")
            c.close()
            # a body on GET /healthz and on a preflight closes the connection (it is never parsed as a request)
            st, h, _ = hf.raw("GET", "/healthz", b"x" * 30, {"Content-Type": "text/plain"})
            check(st == 200 and h.get("connection", "").lower() == "close", f"P8 body on GET /healthz closes: {h}")
            st, h, _ = hf.raw("OPTIONS", "/", b"x" * 30, {"Origin": ORIGIN, "Access-Control-Request-Method": "POST"})
            check(st == 204 and h.get("connection", "").lower() == "close", f"P8 body on a preflight closes: {st} {h}")
            # Content-Length "\u00b2" (isdigit() is true, int() raises) and other non-ASCII digits: a clean 411
            for cl in (b"\xb2", b"\xc2\xb2", b"+5", b"1_0", b"0x10", b"12345678901", b" "):
                c = tls(hf)
                c.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: " + cl + b"\r\n\r\n")
                got = c.recv(20)
                check(got.startswith(b"HTTP/1.1 400"), f"P8 Content-Length {cl!r}: {got}")
                c.close()
        finally:
            hf.stop()
        # the slot of a connection whose thread cannot start (pids_limit) is released
        cfgf = os.path.join(d, "leak.json")
        json.dump({"listen": "127.0.0.1:0", "tls_cert": cert, "tls_key": key, "upstream_rpc": up.url, "allowed_origins": []},
                  open(cfgf, "w"))
        lcfg = yappub.load_config(cfgf)
        # IPv4-only is the supported deployment: an IPv6 listen is refused unless explicitly marked experimental
        for listen in ("[::]:8443", "[::1]:8443", "[2001:db8::1]:8443"):
            v6f = os.path.join(d, "v6.json")
            json.dump({"listen": listen, "tls_cert": cert, "tls_key": key, "upstream_rpc": up.url, "allowed_origins": []},
                      open(v6f, "w"))
            try:
                yappub.load_config(v6f)
                check(False, f"P10 IPv6 listen {listen} without ipv6_experimental must be refused")
            except yappub.ConfigError as e:
                check("not a supported deployment" in str(e), f"P10 IPv6 listen {listen} refused: {e}")
            json.dump({"listen": listen, "tls_cert": cert, "tls_key": key, "upstream_rpc": up.url, "allowed_origins": [],
                       "ipv6_experimental": True}, open(v6f, "w"))
            check(yappub.load_config(v6f)["ipv6_experimental"] is True, f"P10 explicit experimental opt-in accepted for {listen}")
        import socketserver
        srv = yappub.Server(("127.0.0.1", 0), yappub.make_handler(lcfg), lcfg)

        class FakeSock:
            def shutdown(self, *a):
                pass

            def close(self):
                pass
        orig = socketserver.ThreadingMixIn.process_request
        socketserver.ThreadingMixIn.process_request = lambda *a: (_ for _ in ()).throw(RuntimeError("can't start new thread"))
        try:
            for _ in range(5):
                try:
                    srv.process_request(FakeSock(), ("203.0.113.9", 1))
                except RuntimeError:
                    pass
        finally:
            socketserver.ThreadingMixIn.process_request = orig
            srv.server_close()
        check(srv.live == {}, f"P8 slots are not leaked when the thread cannot start: {srv.live}")
        # ---- P9 request framing: refusals with an unread body close the connection; no desync on any method
        def exchange(data, wait=1.5):
            """All bytes the gateway sends in response to `data` on one connection until it closes (or `wait` s idle)."""
            c = tls(hf2)
            c.sendall(data)
            c.settimeout(wait)
            out = b""
            try:
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    out += d
            except (OSError, ssl.SSLError):
                pass
            c.close()
            return out
        hf2 = Gw(d, "frame", cert, key, up.url)
        try:
            smuggled = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"
            n = len(smuggled)
            hdr = lambda extra: b"Host: x\r\n" + extra + b"\r\n"  # noqa: E731
            cases = {
                "415 wrong type": b"POST / HTTP/1.1\r\n" + hdr(b"Content-Type: text/plain\r\nContent-Length: %d\r\n" % n) + smuggled,
                "413 too large": b"POST / HTTP/1.1\r\n" + hdr(b"Content-Type: application/json\r\nContent-Length: 99999\r\n") + smuggled,
                "404 other path": b"POST /nope HTTP/1.1\r\n" + hdr(b"Content-Type: application/json\r\nContent-Length: %d\r\n" % n) + smuggled,
                "405 PUT": b"PUT / HTTP/1.1\r\n" + hdr(b"Content-Length: %d\r\n" % n) + smuggled,
                "411 no length": b"POST / HTTP/1.1\r\n" + hdr(b"Content-Type: application/json\r\n") + smuggled,
                "403 origin": b"POST / HTTP/1.1\r\n" + hdr(b"Origin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: %d\r\n" % n) + smuggled,
                "GET /healthz with body": b"GET /healthz HTTP/1.1\r\n" + hdr(b"Content-Length: %d\r\n" % n) + smuggled,
                "OPTIONS with body": b"OPTIONS / HTTP/1.1\r\n" + hdr(b"Origin: " + ORIGIN.encode() + b"\r\nAccess-Control-Request-Method: POST\r\nContent-Length: %d\r\n" % n) + smuggled,
                "duplicate Content-Length 0 then n (GET)": b"GET /healthz HTTP/1.1\r\n" + hdr(b"Content-Length: 0\r\nContent-Length: %d\r\n" % n) + smuggled,
                "duplicate Content-Length (OPTIONS)": b"OPTIONS / HTTP/1.1\r\n" + hdr(b"Origin: " + ORIGIN.encode() + b"\r\nAccess-Control-Request-Method: POST\r\nContent-Length: 0\r\nContent-Length: %d\r\n" % n) + smuggled,
                "Transfer-Encoding on GET": b"GET /healthz HTTP/1.1\r\n" + hdr(b"Transfer-Encoding: chunked\r\n") + b"0\r\n\r\n" + smuggled,
            }
            for label, data in cases.items():
                out = exchange(data)
                check(out.count(b"HTTP/1.1 ") == 1 and b"Connection: close" in out,
                      f"P9 {label}: one response and the connection closes ({out.count(b'HTTP/1.1 ')} responses)")
                check(b"Yap-Gateway-Status" in out, f"P9 {label}: the response carries the marker")
            # malformed header lines the stdlib parser would silently drop (with everything after them): refused, one response
            for label, line in (("space before colon", b"Content-Length : %d\r\n" % n), ("tab before colon", b"Content-Length\t: %d\r\n" % n),
                                ("Transfer-Encoding with space", b"Transfer-Encoding : chunked\r\n"),
                                ("obs-fold continuation", b"X-A: 1\r\n  folded\r\n"), ("line without a colon", b"garbage\r\n")):
                for meth, path_ in (("GET", b"/healthz"), ("OPTIONS", b"/"), ("POST", b"/")):
                    out = exchange(meth.encode() + b" " + path_ + b" HTTP/1.1\r\nHost: x\r\n" + line + b"\r\n" + smuggled)
                    check(out.count(b"HTTP/1.1 ") == 1 and out.startswith(b"HTTP/1.1 400") and b"Yap-Gateway-Status: refused" in out
                          and b"Connection: close" in out, f"P9 {label} on {meth}: one marked 400 and the connection closes ({out.count(b'HTTP/1.1 ')} responses: {out[:30]})")
            for old in (b"GET /healthz\r\n", b"GET /healthz\r\n\r\n"):
                out = exchange(old)
                check(out.startswith(b"HTTP/1.1 400") and b"Yap-Gateway-Status: refused" in out, f"P9 HTTP/0.9 request line gets a marked 400: {out[:40]}")
            out = exchange(b"POST / HTTP/1.1\r\n" + hdr(b"Expect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: 5\r\n") + b"{}   ")
            check(b" 100 " not in out.split(b"\r\n")[0] and out.startswith(b"HTTP/1.1 417") and b"Yap-Gateway-Status" in out,
                  f"P9 Expect: no interim 100 Continue, a marked 417: {out[:40]}")
            out = exchange(b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\n\r\n")
            check(out.startswith(b"HTTP/1.1 414") and b"Yap-Gateway-Status: refused" in out and b"jsonrpc" in out, f"P9 over-long request line: marked JSON 414: {out[:60]}")
            out = exchange(b"GET / HTTP/1.1\r\nX: " + b"a" * 9000 + b"\r\n\r\n")
            check(out.startswith(b"HTTP/1.1 431") and b"Yap-Gateway-Status: refused" in out and b"jsonrpc" in out, f"P9 over-long header: marked JSON 431: {out[:60]}")
            out = exchange(b"BREW / HTTP/1.1\r\n\r\n")
            check(b"Yap-Gateway-Status" in out and b"<html" not in out.lower(), f"P9 unknown method: marked JSON error, not HTML: {out[:60]}")
        finally:
            hf2.stop()
        log2 = open(hf2.logpath).read()
        check("connection error" not in log2 and "Traceback" not in log2, f"P9 no handler exception for malformed input: {log2[-200:]}")
        # keep-alive still works for well-formed sequential requests
        ka = Gw(d, "ka", cert, key, up.url)
        try:
            c = tls(ka)
            body_ = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "status", "params": {}}).encode()
            req_ = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body_) + body_
            c.sendall(req_ * 3)
            c.settimeout(3)
            got = b""
            while got.count(b"HTTP/1.1 200") < 3:
                more = c.recv(65536)
                if not more:
                    break
                got += more
            check(got.count(b"HTTP/1.1 200") == 3, "P9 three pipelined well-formed requests are all served")
            c.close()
        finally:
            ka.stop()

        # a full server serves a newcomer by evicting the oldest connection of the address holding the most
        ecfg = dict(lcfg, max_connections=4, max_connections_per_ip=3)
        srv = yappub.Server(("127.0.0.1", 0), yappub.make_handler(ecfg), ecfg)

        class Sock(FakeSock):
            def __init__(self):
                self.shut = False

            def shutdown(self, *a):
                self.shut = True
        socketserver.ThreadingMixIn.process_request = lambda *a: None
        try:
            a_socks = [Sock() for _ in range(3)]
            for x in a_socks:
                srv.process_request(x, ("198.51.100.1", 1))
            b_sock, c_sock, a4 = Sock(), Sock(), Sock()
            srv.process_request(b_sock, ("198.51.100.2", 1))      # total 4: full
            srv.process_request(c_sock, ("198.51.100.3", 1))      # newcomer with none: evicts A's oldest
            check(a_socks[0].shut and not a_socks[1].shut and not c_sock.shut and id(c_sock) in srv.live["198.51.100.3"],
                  "P8 a full server evicts the oldest connection of the biggest holder for a newcomer")
            srv.process_request(a4, ("198.51.100.1", 2))          # A is at its own cap: refused
            check(id(a4) not in srv.live["198.51.100.1"], "P8 an address at its cap is refused, not served")
            srv._release(a_socks[0], ("198.51.100.1", 1))          # the evicted thread has noticed and freed its slot
            b2 = Sock()
            srv.process_request(b2, ("198.51.100.2", 2))          # full; B holds 1, A holds 2: not unfair, so refused
            check(id(b2) not in srv.live["198.51.100.2"] and not a_socks[1].shut, "P8 no eviction between near-equal holders")
        finally:
            socketserver.ThreadingMixIn.process_request = orig
            srv.server_close()
        # the connection cap and eviction are keyed like the rate buckets: one IPv6 /64 is ONE holder
        v6cfg = dict(lcfg, max_connections=8, max_connections_per_ip=3)
        srv = yappub.Server(("127.0.0.1", 0), yappub.make_handler(v6cfg), v6cfg)
        socketserver.ThreadingMixIn.process_request = lambda *a: None
        try:
            socks = [Sock() for _ in range(5)]
            for i, x in enumerate(socks):
                srv.process_request(x, (f"2001:db8:0:1::{i + 1:x}", 1))  # five addresses of the same /64
            held = sum(len(v) for v in srv.live.values())
            check(held == 3 and list(srv.live) == ["2001:db8:0:1::"], f"P8 a /64 may hold only the per-address cap in total: {held} {list(srv.live)}")
            other = Sock()
            srv.process_request(other, ("2001:db8:0:2::1", 1))
            check(len(srv.live) == 2, "P8 another /64 is a separate holder")
            for x in socks[:3]:
                srv._release(x, ("2001:db8:0:1::9", 1))  # release by any address of the /64
            check(list(srv.live) == ["2001:db8:0:2::"], f"P8 release is keyed by /64 too: {list(srv.live)}")
        finally:
            socketserver.ThreadingMixIn.process_request = orig
            srv.server_close()
        # limits: per address first, the global bucket only for requests that passed it
        og = Gw(d, "order", cert, key, up.url, query_per_minute=3, global_per_minute=5, trusted_proxies=["127.0.0.0/8"])
        try:
            def from_(ip):
                return og.raw("POST", "/", b'{"jsonrpc":"2.0","id":1,"method":"status"}',
                              {"Content-Type": "application/json", "Origin": ORIGIN, "X-Forwarded-For": ip})
            a = [from_("198.51.100.1")[0] for _ in range(12)]
            b = [from_("198.51.100.2")[0] for _ in range(3)]
            check(a[:3] == [200] * 3 and set(a[3:]) == {429}, f"P8 flooding address is limited to its own bucket: {a}")
            check(b == [200, 200, 429], f"P8 a flood from one address did not drain the global bucket: {b}")
            st, h, _ = from_("198.51.100.3")
            check(st == 429 and "retry-after" in h.get("access-control-expose-headers", "").lower(), f"P8 Retry-After is exposed to the browser: {h}")
        finally:
            og.stop()
        # configuration: the key's mode and the worst-case buffers
        bad = os.path.join(d, "badkey")
        open(bad, "w").write(open(key).read())
        os.chmod(bad, 0o644)
        for over, what in (({"tls_key": bad}, "key readable by others"), ({"max_response_bytes": 16 << 20}, "worst-case buffers")):
            c0 = {"listen": "127.0.0.1:%d" % free_port(), "tls_cert": cert, "tls_key": key, "upstream_rpc": up.url,
                  "allowed_origins": []}
            c0.update(over)
            json.dump(c0, open(cfgf, "w"))
            r = subprocess.run([sys.executable, "-I", GW, "serve", "--config", cfgf], capture_output=True, text=True, timeout=20)
            check(r.returncode == 2, f"P8 {what} refused at start-up: {r.returncode} {r.stderr}")
        # ---- P7
        if yap:
            g = Gw(d, "cli", cert, key, up.url)
            try:
                r = subprocess.run([yap, "--home", os.path.join(d, "h"), "network", "--rpc", f"https://localhost:{g.port}",
                                    "--ca-file", cert, "--chain-id", CHAIN, "status", "--json"], capture_output=True,
                                   text=True, timeout=60)
                check(r.returncode in (0, 6, 5) and "token" not in r.stderr.lower(),
                      f"P7 yap talks to the gateway without a token: {r.returncode} {r.stderr}")
                check(any(json.loads(x[2])["method"] == "status" for x in up.seen[-3:]), "P7 the CLI's request reached the upstream")
            finally:
                g.stop()
        up.close()

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("public gateway: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(*(os.path.abspath(x) for x in sys.argv[1:2])))
