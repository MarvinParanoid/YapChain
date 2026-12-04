#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yappub — the public RPC gateway for browser clients (M2.11d; standard library only).

A token-less, stateless HTTPS front for ONE full node's CometBFT RPC. It exists because a browser wallet needs
exactly three JSON-RPC calls and nothing else (docs/public-rpc.md has the decision record):

  POST /          (also POST /rpc) one JSON-RPC 2.0 request object, Content-Type: application/json
      status                      params absent or {}
      abci_query                  path ∈ /chain, /params, /account/<addr>, /tx/<64 lower hex>, /executed/<addr>/<n>
      broadcast_tx_sync           tx = base64 of at most max_tx_bytes bytes; forwarded ONCE, never retried or replaced
  OPTIONS /       CORS preflight for an explicitly configured origin
  GET  /healthz   "ok"

Everything else (other methods, paths, HTTP verbs, batches, query strings, GET/URI forms, websockets, chunked
bodies, oversized or malformed requests) is refused here and never reaches the node. The upstream request is built
anew from the validated fields, so nothing the client sent (headers, extra keys, duplicate keys) is forwarded.
No credential exists in this service or in the browser. The node's own cors_allowed_origins stays empty.

    yappub.py serve --config public-gateway.json
"""
import argparse
import base64
import binascii
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import yapgw  # noqa: E402  (accepted M2.9a module: Buckets, forward, Server, log; not modified)

ADDR = r"[a-z]{1,10}1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{6,90}"
ABCI_PATH_RE = re.compile(rf"/chain|/params|/account/{ADDR}|/tx/[0-9a-f]{{64}}|/executed/{ADDR}/[0-9]{{1,20}}")
ORIGIN_RE = re.compile(r"https?://[A-Za-z0-9.-]{1,253}(:\d{1,5})?")
METHODS = ("status", "abci_query", "broadcast_tx_sync")
log = yapgw.log


class ConfigError(Exception):
    pass


def load_config(path):
    with open(path) as f:
        c = json.load(f)
    need = {"listen": str, "tls_cert": str, "tls_key": str, "upstream_rpc": str, "allowed_origins": list}
    for k, t in need.items():
        if not isinstance(c.get(k), t):
            raise ConfigError(f"{path}: '{k}' missing")
    for o in c["allowed_origins"]:
        if not (isinstance(o, str) and ORIGIN_RE.fullmatch(o)):
            raise ConfigError(f"{path}: origin {o!r} must be exactly scheme://host[:port] (no wildcard, no path)")
    if not re.fullmatch(r"http://[A-Za-z0-9.-]+:\d{1,5}", c["upstream_rpc"]):
        raise ConfigError(f"{path}: 'upstream_rpc' must be http://host:port on the private network")
    d = {"max_body_bytes": 32768, "max_tx_bytes": 16384, "max_uri_bytes": 2048, "max_response_bytes": 4 << 20,
         "upstream_timeout_s": 10, "client_timeout_s": 10, "query_per_minute": 300, "broadcast_per_minute": 20,
         "global_per_minute": 6000, "max_concurrent": 64, "max_connections": 256, "max_connections_per_ip": 16,
         "trusted_proxies": []}
    for k, v in d.items():
        c.setdefault(k, v)
    try:
        c["_proxies"] = [ipaddress.ip_network(p) for p in c["trusted_proxies"]]
    except ValueError as e:
        raise ConfigError(f"{path}: trusted_proxies: {e}")
    return c


# ------------------------------------------------------------------------------------------------ validation
class Refuse(Exception):
    def __init__(self, http_status, code, message):
        self.http_status, self.code, self.message = http_status, code, message


def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate key")
        d[k] = v
    return d


def _no_const(_):
    raise ValueError("non-finite number")


def parse_request(body, cfg):
    """-> (id, method, params) with params rebuilt from validated fields, or raises Refuse."""
    try:
        req = json.loads(body.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_no_const)
    except (ValueError, RecursionError):
        raise Refuse(400, -32700, "parse error")
    if not isinstance(req, dict):
        raise Refuse(400, -32600, "one JSON-RPC 2.0 request object (no batches)")
    if (req.get("jsonrpc") != "2.0" or "id" not in req or not isinstance(req.get("method"), str)
            or set(req) - {"jsonrpc", "id", "method", "params"}):
        raise Refuse(400, -32600, "invalid request")
    rid = req["id"]
    if not (rid is None or isinstance(rid, str) and len(rid) <= 64 or type(rid) is int and abs(rid) < 1 << 53):
        raise Refuse(400, -32600, "invalid id")
    m, p = req["method"], req.get("params", {})
    if m not in METHODS:
        raise Refuse(403, -32601, "method not available through the gateway")
    if not isinstance(p, dict):
        raise Refuse(400, -32602, "params must be an object")
    if m == "status":
        if p:
            raise Refuse(400, -32602, "status takes no params")
        return rid, m, {}
    if m == "abci_query":
        path = p.get("path")
        if set(p) - {"path", "data", "height", "prove"} or not isinstance(path, str) or len(path) > 256:
            raise Refuse(400, -32602, "invalid abci_query params")
        if p.get("data", "") != "" or p.get("height", "0") not in ("0", 0) or p.get("prove", False) is not False:
            raise Refuse(400, -32602, "abci_query: data, height and prove are not available")
        if not ABCI_PATH_RE.fullmatch(path):
            raise Refuse(403, -32601, "abci_query path not available through the gateway")
        return rid, m, {"path": path, "data": "", "height": "0", "prove": False}
    tx = p.get("tx")  # broadcast_tx_sync
    if set(p) != {"tx"} or not isinstance(tx, str) or len(tx) > 4 * cfg["max_tx_bytes"] // 3 + 4:
        raise Refuse(400, -32602, "invalid broadcast_tx_sync params")
    try:
        raw = base64.b64decode(tx, validate=True)
    except (binascii.Error, ValueError):
        raise Refuse(400, -32602, "tx is not base64")
    if not raw or len(raw) > cfg["max_tx_bytes"]:
        raise Refuse(400, -32602, "tx size out of range")
    return rid, m, {"tx": tx}


# ------------------------------------------------------------------------------------------------ server
def client_ip(peer, xff, cfg):
    """Peer address, or — only when the peer is a configured trusted proxy — the rightmost untrusted X-Forwarded-For hop."""
    def trusted(a):
        try:
            return any(ipaddress.ip_address(a) in n for n in cfg["_proxies"])
        except ValueError:
            return False
    if not trusted(peer) or not xff:
        return peer
    for hop in reversed([h.strip() for h in xff.split(",")]):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            return peer  # malformed: do not trust anything in it
        if not trusted(hop):
            return hop
    return peer


def make_handler(cfg):
    query, bcast = yapgw.Buckets(cfg["query_per_minute"]), yapgw.Buckets(cfg["broadcast_per_minute"])
    glob, pre = yapgw.Buckets(cfg["global_per_minute"], 1), yapgw.Buckets(cfg["query_per_minute"])
    slots = threading.BoundedSemaphore(cfg["max_concurrent"])
    origins = frozenset(cfg["allowed_origins"])

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = cfg["client_timeout_s"]
        wbufsize = 1 << 16  # headers and body leave in one segment (flushed after each request): no Nagle/delayed-ACK stall

        def setup(self):
            super().setup()
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.connection.do_handshake()  # in the connection's own thread, bounded by the socket timeout

        def log_message(self, *a):  # request lines are never logged
            pass

        def send_response(self, code, message=None):  # no Server header (no version leak)
            self.send_response_only(code, message)
            self.send_header("Date", self.date_time_string())

        def _send(self, status, body, ctype="application/json", cors=None, extra=()):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            if cors:
                self.send_header("Access-Control-Allow-Origin", cors)
            self.send_header("Vary", "Origin")
            for k, v in extra:
                self.send_header(k, v)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _refuse(self, status, msg, cors=None, rid=None, code=-32000, unread=True, extra=()):
            self.close_connection = self.close_connection or unread  # an unread body would desynchronise keep-alive
            self._send(status, {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}}, cors=cors,
                       extra=extra)

        def _audit(self, ip, what, status, t0):
            log(f"{ip} {what} -> {status} {int((time.monotonic() - t0) * 1000)}ms")

        def _handle(self):
            t0 = time.monotonic()
            ip = client_ip(self.client_address[0], self.headers.get("X-Forwarded-For", ""), cfg)
            path, _, qs = self.path.partition("?")
            if len(self.path) > cfg["max_uri_bytes"]:
                return self._refuse(414, "uri too long")
            origin = self.headers.get("Origin")
            cors = None
            if origin is not None:
                if origin not in origins:  # a browser from any other site gets no CORS headers and no service
                    self._audit(ip, "origin refused", 403, t0)
                    return self._refuse(403, "origin not allowed")
                cors = origin
            if not glob.allow("*"):
                return self._refuse(429, "too many requests", cors, extra=(("Retry-After", "5"),))
            if path == "/healthz" and self.command == "GET" and not qs:
                return self._send(200, b"ok\n", "text/plain", cors)
            if path not in ("/", "/rpc") or qs:
                self._audit(ip, "route refused", 404, t0)
                return self._refuse(404, "not found", cors)
            if self.command == "OPTIONS":
                return self._preflight(ip, cors, t0)
            if self.command != "POST":
                return self._refuse(405, "POST a JSON-RPC 2.0 request", cors, extra=(("Allow", "POST, OPTIONS"),))
            if self.headers.get("Transfer-Encoding") or self.headers.get("Expect"):
                return self._refuse(400, "no chunked bodies or Expect", cors)
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return self._refuse(415, "Content-Type must be application/json", cors)
            n = self.headers.get("Content-Length")
            if n is None or not n.isdigit() or len(self.headers.get_all("Content-Length")) != 1:
                return self._refuse(411, "Content-Length required", cors)
            if int(n) > cfg["max_body_bytes"]:
                self._audit(ip, "body too large", 413, t0)
                return self._refuse(413, "request too large", cors)
            if not query.allow(ip):
                self._audit(ip, "rate limited", 429, t0)
                return self._refuse(429, "too many requests", cors, extra=(("Retry-After", "5"),))
            body = self.rfile.read(int(n))
            if len(body) != int(n):
                self.close_connection = True
                return
            try:
                rid, method, params = parse_request(body, cfg)
            except Refuse as r:
                self._audit(ip, "request refused", r.http_status, t0)
                return self._refuse(r.http_status, r.message, cors, None, r.code, unread=False)
            if method == "broadcast_tx_sync" and not bcast.allow(ip):
                self._audit(ip, "broadcast rate limited", 429, t0)
                return self._refuse(429, "too many broadcasts", cors, rid, unread=False, extra=(("Retry-After", "30"),))
            if not slots.acquire(blocking=False):
                return self._refuse(503, "busy", cors, rid, unread=False, extra=(("Retry-After", "2"),))
            try:
                fwd = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}).encode()
                status, data = yapgw.forward(cfg["upstream_rpc"], "POST", "/", fwd, {"Content-Type": "application/json"},
                                             {"upstream_timeout_s": cfg["upstream_timeout_s"],
                                              "max_response_bytes": cfg["max_response_bytes"]})
            finally:
                slots.release()
            self._audit(ip, method, status, t0)
            if status != 200:  # nothing of the node's own error text reaches the Internet
                return self._refuse(502, "upstream unavailable", cors, rid, unread=False)
            return self._send(200, data, cors=cors)

        def _preflight(self, ip, cors, t0):
            h = {k.lower() for k in (x.strip() for x in self.headers.get("Access-Control-Request-Headers", "").split(","))
                 if k}
            if (cors is None or not pre.allow(ip) or self.headers.get("Access-Control-Request-Method") != "POST"
                    or h - {"content-type"}):
                self._audit(ip, "preflight refused", 403, t0)
                return self._refuse(403, "preflight refused")
            self._send(204, b"", "text/plain", cors, extra=(("Access-Control-Allow-Methods", "POST"),
                                                            ("Access-Control-Allow-Headers", "Content-Type"),
                                                            ("Access-Control-Max-Age", "600")))

        do_GET = do_POST = do_OPTIONS = _handle

        def _other(self):
            self._refuse(405, "method not allowed", extra=(("Allow", "POST, OPTIONS"),))

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_CONNECT = do_TRACE = _other

    return H


class Server(yapgw.Server):
    """yapgw's threaded server plus connection caps (global and per address); the TLS handshake runs in the
    connection's thread, so a stalled handshake cannot block accept()."""

    def __init__(self, addr, handler, cfg):
        super().__init__(addr, handler)
        self.cfg, self.lock, self.live = cfg, threading.Lock(), {}

    def process_request(self, request, client_address):
        ip = client_address[0]
        with self.lock:
            total, mine = sum(self.live.values()), self.live.get(ip, 0)
            ok = total < self.cfg["max_connections"] and mine < self.cfg["max_connections_per_ip"]
            if ok:
                self.live[ip] = mine + 1
        if not ok:
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.lock:
                self.live[client_address[0]] -= 1
                if not self.live[client_address[0]]:
                    del self.live[client_address[0]]


def serve(cfg):
    host, port = cfg["listen"].rsplit(":", 1)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"])
    srv = Server((host, int(port)), make_handler(cfg), cfg)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    log(f"yappub listening on {cfg['listen']} (TLS); upstream {cfg['upstream_rpc']}; origins {cfg['allowed_origins']}")
    srv.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="yappub")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve").add_argument("--config", required=True)
    a = ap.parse_args(argv)
    try:
        serve(load_config(a.config))
        return 0
    except (ConfigError, OSError, ValueError) as e:
        print(f"yappub: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    socket.setdefaulttimeout(60)
    sys.exit(main())
