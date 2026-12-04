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
                if outer.mode == "error500":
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
            try:
                self.raw("GET", "/healthz")
                break
            except OSError:
                time.sleep(0.1)

    def raw(self, method, path, body=None, headers=None):
        """-> (status, headers dict (lower-case keys), body bytes)."""
        c = http.client.HTTPSConnection("localhost", self.port, context=self.ctx, timeout=10)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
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
            check(gw.raw("GET", "/healthz")[0] == 200, "P1 healthz")
            check(gw.post(b'{"jsonrpc":"2.0","id":null,"method":"status"}')[0] == 200, "P1 null id")
            check(gw.post(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "status"}).encode(),
                          ctype="application/json; charset=utf-8", path="/rpc")[0] == 200, "P1 /rpc and charset")

            # ---- P2: nothing refused reaches the upstream
            n = len(up.seen)

            def refused(label, res, want=None):
                ok = 400 <= res[0] < 500 and (want is None or res[0] == want)
                check(ok, f"P2 {label}: expected refusal{'' if want is None else ' ' + str(want)}, got {res[0]}")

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
                               ("no id (notification)", b'{"jsonrpc":"2.0","method":"status"}'),
                               ("no version", b'{"id":1,"method":"status"}'), ("version 1.0", b'{"jsonrpc":"1.0","id":1,"method":"status"}'),
                               ("extra top key", b'{"jsonrpc":"2.0","id":1,"method":"status","x":1}'),
                               ("object id", b'{"jsonrpc":"2.0","id":{},"method":"status"}'),
                               ("float id", b'{"jsonrpc":"2.0","id":1.5,"method":"status"}'),
                               ("bool id", b'{"jsonrpc":"2.0","id":true,"method":"status"}'),
                               ("NaN", b'{"jsonrpc":"2.0","id":NaN,"method":"status"}'),
                               ("deep nesting", b'{"jsonrpc":"2.0","id":1,"method":"status","params":' + b"[" * 3000 + b"]" * 3000 + b"}"),
                               ("empty body", b"")):
                refused(f"body {label}", gw.post(raw))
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
            check(s.recv(12).startswith(b"HTTP/1.1 411"), "P2 repeated Content-Length")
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
            check(st == 502 and time.monotonic() - t0 < 2.5, f"P5 slow upstream times out in ~1s: {st} {time.monotonic() - t0:.1f}s")
            up.mode = "error500"
            st, h, body = gw.rpc("status", {})
            check(st == 502 and b"secret-internal" not in body and b"panic" not in body, f"P5 upstream error text not leaked: {st} {body}")
            up.mode = "ok"
            st, h, body = gw.rpc("status", {})
            check(st == 200, "P5 recovers")
            dead = Gw(d, "dead", cert, key, "http://127.0.0.1:%d" % free_port())
            try:
                st, h, body = dead.rpc("broadcast_tx_sync", {"tx": tx})
                check(st == 502 and json.loads(body)["error"]["message"] == "upstream unavailable", f"P5 dead upstream: {st} {body}")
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
