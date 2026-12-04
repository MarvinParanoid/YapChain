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
Every response written by this process carries "Yap-Gateway-Status: refused | not-sent | outcome-unknown | forwarded |
local" (exposed to browsers); a response WITHOUT it comes from some intermediary and carries no gateway guarantee.
JSON-RPC error codes: -32001 not-sent, -32002 outcome-unknown, -32700..-32602 parse/validation, -32010 other refusals.
Status contract (docs/public-rpc.md): 400/403/404/405/411/413/414/415/429/431/503 = refused here, never forwarded;
502 = the node could not be reached, the request was NOT sent; 504 = the request was written to the node but no complete,
valid answer came back: the OUTCOME IS UNKNOWN (a broadcast_tx_sync may be in the mempool).
No credential exists in this service or in the browser. The node's own cors_allowed_origins stays empty.

    yappub.py serve --config public-gateway.json
"""
import argparse
import base64
import binascii
import gc
import http.client
import ipaddress
import json
import os
import re
import signal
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
    # The supported deployment listens on IPv4 only (docs/public-rpc.md). An IPv6 or dual-stack listener has not been
    # validated end to end, so it is refused unless explicitly marked as an unsupported experiment.
    lhost = c["listen"].rsplit(":", 1)[0].strip("[]")
    if ":" in lhost and c.get("ipv6_experimental") is not True:
        raise ConfigError(f"{path}: 'listen' {c['listen']!r} is IPv6: not a supported deployment (the initial testnet is "
                          "IPv4-only); set \"ipv6_experimental\": true only for tests of the unsupported IPv6 mode")
    if not re.fullmatch(r"http://[A-Za-z0-9.-]+:\d{1,5}", c["upstream_rpc"]):
        raise ConfigError(f"{path}: 'upstream_rpc' must be http://host:port on the private network")
    d = {"max_body_bytes": 32768, "max_tx_bytes": 16384, "max_uri_bytes": 2048, "max_header_bytes": 8192,
         "max_response_bytes": 256 << 10, "upstream_timeout_s": 10, "client_timeout_s": 10, "request_deadline_s": 15,
         "query_per_minute": 300, "broadcast_per_minute": 20,
         "global_per_minute": 6000, "max_concurrent": 64, "max_connections": 256, "max_connections_per_ip": 16,
         "trusted_proxies": []}
    for k, v in d.items():
        c.setdefault(k, v)
    # Worst-case memory must stay far below the container's mem_limit (128m in deploy/compose/public-gateway.yml):
    # every connection may hold one header block and one body, every in-flight upstream call one response.
    worst = c["max_connections"] * (c["max_header_bytes"] + c["max_body_bytes"]) + c["max_concurrent"] * c["max_response_bytes"]
    if worst > 48 << 20:
        raise ConfigError(f"{path}: worst-case buffers {worst >> 20} MiB exceed 48 MiB (lower max_connections, "
                          "max_concurrent, max_body_bytes or max_response_bytes)")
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
    # id null is a notification for CometBFT (no answer, a broadcast would NOT be submitted): refused here.
    if not (isinstance(rid, str) and 0 < len(rid) <= 64 or type(rid) is int and abs(rid) < 1 << 53):
        raise Refuse(400, -32600, "id must be a string or an integer")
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
        if set(p) - {"path", "data", "height", "prove"} or not isinstance(path, str) or len(path) > 256 \
                or not isinstance(p.get("data", ""), str):
            raise Refuse(400, -32602, "invalid abci_query params")
        h = p.get("height", "0")
        if (p.get("data", "") != "" or not (h == "0" or type(h) is int and h == 0)
                or p.get("prove", False) is not False):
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
def norm_ip(text):
    """An ipaddress object for `text`: an IPv4-mapped IPv6 address (::ffff:a.b.c.d, what a dual-stack listener reports for an
    IPv4 peer) becomes the IPv4 address; a zone id (fe80::1%eth0) is dropped. ValueError if it is no address."""
    a = ipaddress.ip_address(text.split("%", 1)[0])
    if a.version == 6 and a.ipv4_mapped is not None:
        return a.ipv4_mapped
    return a


def client_ip(peer, xff, cfg):
    """Peer address, or — only when the peer is a configured trusted proxy — the rightmost untrusted X-Forwarded-For hop."""
    def trusted(a):
        try:
            return any(norm_ip(a) in n for n in cfg["_proxies"] if n.version == norm_ip(a).version)
        except ValueError:
            return False
    if not trusted(peer) or not xff:
        return peer
    for hop in reversed([h.strip() for h in xff.split(",")]):
        try:
            norm_ip(hop)
        except ValueError:
            return peer  # malformed: do not trust anything in it
        if not trusted(hop):
            return str(norm_ip(hop))
    return peer


def ip_key(ip):
    """Bucket key: an IPv4 address (also when IPv4-mapped) stands for itself; loopback and link-local IPv6 addresses for
    themselves (one host each, not one shared /64); any other IPv6 address for its whole /64 (one subscriber)."""
    try:
        a = norm_ip(ip)
    except ValueError:
        return ip
    if a.version == 6 and not (a.is_loopback or a.is_link_local):
        return str(ipaddress.ip_network(f"{a}/64", strict=False).network_address)
    return str(a)


class Guard:
    """The handler's rfile: reads straight from the socket with a hard deadline for the whole request (idle wait,
    request line, headers and body together) and a cap on the header block, so neither a stalled nor a trickling
    client holds a slot or memory beyond the budget."""

    closed = False

    def __init__(self, sock, cfg):
        self.sock, self.cfg, self.buf, self.deadline, self.hdr_left, self.body = sock, cfg, b"", 0.0, 0, False
        self.nlines, self.bad_header = 0, False

    def begin(self):
        self.deadline = time.monotonic() + self.cfg["request_deadline_s"]
        self.hdr_left = self.cfg["max_header_bytes"]
        self.body, self.nlines, self.bad_header = False, 0, False

    def _fill(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("request deadline")
        self.sock.settimeout(min(left, self.cfg["client_timeout_s"]))
        d = self.sock.recv(4096)
        self.buf += d
        return bool(d)

    def readline(self, limit=-1):
        limit = 1 << 30 if limit is None or limit < 0 else limit
        while True:
            i = self.buf.find(b"\n")
            cap = min(limit, self.hdr_left + 1) if not self.body else limit
            if 0 <= i < cap:
                n = i + 1
                break
            if len(self.buf) >= cap:
                n = cap
                break
            if not self._fill():
                n = len(self.buf)
                break
        line, self.buf = self.buf[:n], self.buf[n:]
        if not self.body:
            self.nlines += 1
            # header lines the stdlib parser would silently mangle (whitespace before the colon, obs-fold continuation):
            # http.client drops such a line and everything after it, which desynchronises framing. Flag, then refuse.
            if self.nlines > 1 and line not in (b"\r\n", b"\n") and (line[:1] in (b" ", b"\t") or re.match(rb"[^:\r\n]*[ \t]:", line)):
                self.bad_header = True
            self.hdr_left -= len(line)
            if self.hdr_left < 0:
                raise http.client.LineTooLong("header block")
        return line

    def read(self, n):
        self.body = True
        while len(self.buf) < n:
            if not self._fill():
                break
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def flush(self):
        pass

    def close(self):
        self.closed = True


def forward_once(cfg, body, rid):
    """One POST to the node, never retried. -> (200, answer bytes) | (502, None): connection failed, request NOT written |
    (504, None): the request may have been written and no complete, valid JSON-RPC answer for `rid` came back."""
    u = cfg["upstream_rpc"].split("//", 1)[1]
    host, port = u.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port), timeout=cfg["upstream_timeout_s"])
    try:
        try:
            conn.connect()
        except OSError:
            return 502, None
        try:
            conn.request("POST", "/", body=body, headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            data = r.read(cfg["max_response_bytes"] + 1)
            if r.status != 200 or len(data) > cfg["max_response_bytes"]:
                return 504, None
            ans = json.loads(data)
            if not (isinstance(ans, dict) and ans.get("id") == rid and ("result" in ans) != ("error" in ans)):
                return 504, None
            return 200, data
        except Exception:  # noqa: BLE001  anything after the write (even RecursionError on a hostile reply): unknown outcome
            return 504, None
    finally:
        conn.close()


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
            # the TLS handshake runs in the connection's own thread under a hard deadline (a dripping ClientHello)
            wd = threading.Timer(cfg["request_deadline_s"], self.connection.close)
            wd.start()
            try:
                self.connection.do_handshake()
            finally:
                wd.cancel()
            self.rfile = Guard(self.connection, cfg)

        def handle_one_request(self):
            self.rfile.begin()
            try:
                super().handle_one_request()
            except http.client.LineTooLong:  # a request line over the header budget
                self.close_connection = True
                self.request_version, self.command = "HTTP/1.1", "GET"  # parse_request never ran
                self.send_error(414, "request line too long")

        def parse_request(self):
            # An HTTP/0.9 request line ("GET /path", no version) has no headers. Refuse it BEFORE the stdlib parser runs:
            # Python <= 3.12 would block reading headers that never come (3.14 skips them), leaving the client unanswered.
            words = str(self.raw_requestline, "iso-8859-1").rstrip("\r\n").split()
            if len(words) == 2:
                self.command, self.path, self.request_version = words[0], words[1], "HTTP/1.1"
                self.send_error(400, "HTTP/0.9 is not supported")
                return False
            ok = super().parse_request()
            if ok and self.request_version == "HTTP/0.9":  # no headers at all: refuse in the normal shape
                self.request_version = "HTTP/1.1"
                self.send_error(400, "HTTP/0.9 is not supported")
                return False
            return ok

        def send_error(self, code, message=None, explain=None):
            """Protocol-level errors of http.server (431, 414, 400, 501...) in the gateway's own shape and marked."""
            self.close_connection = True
            self._send(code, {"jsonrpc": "2.0", "id": None, "error": {"code": -32010, "message": (message or "bad request")[:80]}})

        def handle_expect_100(self):  # no interim "100 Continue" (it could not carry the marker): refuse
            self.close_connection = True
            self._refuse(417, "Expect is not supported")
            return False

        def log_message(self, *a):  # request lines are never logged
            pass

        _mark = "refused"  # Yap-Gateway-Status of the response being written; anything not set otherwise is a refusal

        def send_response(self, code, message=None):  # no Server header (no version leak)
            self.send_response_only(code, message)
            self.send_header("Date", self.date_time_string())
            self.send_header("Yap-Gateway-Status", self._mark)  # every response this process writes carries it

        def _send(self, status, body, ctype="application/json", cors=None, extra=(), mark="refused"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self._mark = mark
            self.send_response(status)
            self._mark = "refused"
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            if cors:
                self.send_header("Access-Control-Allow-Origin", cors)
                self.send_header("Access-Control-Expose-Headers", "Retry-After, Yap-Gateway-Status")
            self.send_header("Vary", "Origin")
            for k, v in extra:
                self.send_header(k, v)
            if self.close_connection:
                self.send_header("Connection", "close")
            # absolute deadline for the write path too: a client that never reads cannot hold the slot (the watchdog
            # closes the socket; if a thread cannot be had under pids pressure the per-operation timeout still applies)
            wd = threading.Timer(cfg["request_deadline_s"], self.connection.close)
            try:
                wd.start()
            except RuntimeError:
                wd = None
            try:
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
                self.wfile.flush()
            finally:
                if wd is not None:
                    wd.cancel()

        def _refuse(self, status, msg, cors=None, rid=None, code=-32010, unread=True, extra=(), mark="refused"):
            self.close_connection = self.close_connection or unread  # an unread body would desynchronise keep-alive
            self._send(status, {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}}, cors=cors,
                       extra=extra, mark=mark)

        def _audit(self, ip, what, status, t0):
            log(f"{ip} {what} -> {status} {int((time.monotonic() - t0) * 1000)}ms")

        def _handle(self):
            t0 = time.monotonic()
            ip = client_ip(self.client_address[0], self.headers.get("X-Forwarded-For", ""), cfg)
            key = ip_key(ip)
            if self.rfile.bad_header or self.headers.defects:
                return self._refuse(400, "malformed header line")
            cls = self.headers.get_all("Content-Length") or []
            if len(cls) > 1 or (cls and not re.fullmatch(r"[0-9]{1,10}", cls[0])) or self.headers.get("Transfer-Encoding"):
                # duplicate/conflicting/non-ASCII Content-Length or any Transfer-Encoding, on EVERY method: request smuggling
                return self._refuse(400, "invalid Content-Length or Transfer-Encoding")
            if self.command != "POST" and cls and cls[0].lstrip("0") != "":
                self.close_connection = True  # a body on GET/OPTIONS is never read: do not parse it as the next request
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
            if path == "/healthz" and self.command == "GET" and not qs:
                return self._send(200, b"ok\n", "text/plain", cors, mark="local")
            if path not in ("/", "/rpc") or qs:
                self._audit(ip, "route refused", 404, t0)
                return self._refuse(404, "not found", cors)
            if self.command == "OPTIONS":
                return self._preflight(ip, cors, t0)
            if self.command != "POST":
                return self._refuse(405, "POST a JSON-RPC 2.0 request", cors, extra=(("Allow", "POST, OPTIONS"),))
            if self.headers.get("Expect"):
                return self._refuse(400, "no Expect", cors)
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return self._refuse(415, "Content-Type must be application/json", cors)
            n = self.headers.get("Content-Length")
            if n is None or not re.fullmatch(r"[0-9]{1,10}", n) or len(self.headers.get_all("Content-Length")) != 1:
                return self._refuse(411, "Content-Length required", cors)
            if int(n) > cfg["max_body_bytes"]:
                self._audit(ip, "body too large", 413, t0)
                return self._refuse(413, "request too large", cors)
            if not query.allow(key):  # per address first; the global bucket is charged only by requests that passed it
                self._audit(ip, "rate limited", 429, t0)
                return self._refuse(429, "too many requests", cors, extra=(("Retry-After", "5"),))
            if not glob.allow("*"):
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
            if method == "broadcast_tx_sync" and not bcast.allow(key):
                self._audit(ip, "broadcast rate limited", 429, t0)
                return self._refuse(429, "too many broadcasts", cors, rid, unread=False, extra=(("Retry-After", "30"),))
            if not slots.acquire(blocking=False):
                return self._refuse(503, "busy", cors, rid, unread=False, extra=(("Retry-After", "2"),))
            try:
                fwd = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}).encode()
                status, data = forward_once(cfg, fwd, rid)
            finally:
                slots.release()
            self._audit(ip, method, status, t0)
            if status == 502:  # the request was never written
                return self._refuse(502, "upstream unreachable: the request was not sent", cors, rid, -32001, unread=False,
                                    mark="not-sent")
            if status == 504:  # written, no complete valid answer: the outcome is unknown
                return self._refuse(504, "outcome unknown: the request reached the node", cors, rid, -32002, unread=False,
                                    mark="outcome-unknown")
            return self._send(200, data, cors=cors, mark="forwarded")

        def _preflight(self, ip, cors, t0):
            h = {k.lower() for k in (x.strip() for x in self.headers.get("Access-Control-Request-Headers", "").split(","))
                 if k}
            if (cors is None or not pre.allow(ip_key(ip)) or self.headers.get("Access-Control-Request-Method") != "POST"
                    or h - {"content-type"}):
                self._audit(ip, "preflight refused", 403, t0)
                return self._refuse(403, "preflight refused")
            self._send(204, b"", "text/plain", cors, mark="local",
                       extra=(("Access-Control-Allow-Methods", "POST"), ("Access-Control-Allow-Headers", "Content-Type"),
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
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, handler)
        self.cfg, self.lock, self.live = cfg, threading.Lock(), {}

    def process_request(self, request, client_address):
        ip = ip_key(client_address[0])  # the peer (an IPv6 /64 is one holder); behind a trusted proxy shared by its clients
        evict = None
        with self.lock:
            total, mine = sum(len(v) for v in self.live.values()), len(self.live.get(ip, ()))
            ok = mine < self.cfg["max_connections_per_ip"]
            if ok and total >= self.cfg["max_connections"]:
                # Full: serve the newcomer by closing the OLDEST connection of the address that holds the most
                # (max-min fairness), so a flood from many addresses cannot lock out a newcomer holding none.
                # The evicted thread frees its slot as soon as it notices; the transient overshoot is bounded.
                big = max(self.live, key=lambda k: len(self.live[k]))
                ok = len(self.live[big]) > mine + 1 and total < self.cfg["max_connections"] + 32
                if ok:
                    evict = next(iter(self.live[big].values()))
            if ok:
                self.live.setdefault(ip, {})[id(request)] = request
        if evict is not None:
            try:
                evict.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if not ok:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)  # may raise: no thread for the slot (pids_limit)
        except BaseException:
            self._release(request, client_address)
            self.shutdown_request(request)
            raise

    def _release(self, request, client_address):
        k = ip_key(client_address[0])
        with self.lock:
            conns = self.live.get(k)
            if conns is not None:
                conns.pop(id(request), None)
                if not conns:
                    del self.live[k]

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(request, client_address)


def serve(cfg):
    host, port = cfg["listen"].rsplit(":", 1)
    host = host.strip("[]")  # "[::1]:8443" listens on IPv6
    st = os.stat(cfg["tls_key"])
    if st.st_mode & 0o077:
        raise ConfigError(f"{cfg['tls_key']} is readable by others (chmod 600)")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"])
    srv = Server((host, int(port)), make_handler(cfg), cfg)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    def stats(*_):  # kill -USR1: one line with live connections, threads and RSS (used by the resource tests)
        rss = next((x.split()[1] for x in open("/proc/self/status") if x.startswith("VmRSS")), "?")
        gc.collect()  # live objects AFTER a full collection: a leak keeps growing, allocator retention does not
        nobj, nfd = len(gc.get_objects()), len(os.listdir("/proc/self/fd"))
        # one os.write: the handler runs in the main thread, possibly inside a buffered stderr write (log() would be reentrant)
        os.write(2, (time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + f"stats connections={sum(len(v) for v in srv.live.values())} addresses={len(srv.live)} threads={threading.active_count()} rss_kib={rss} fds={nfd} gc_objects={nobj}\n").encode())
    signal.signal(signal.SIGUSR1, stats)
    if cfg.get("ipv6_experimental") is True:
        log("WARNING: ipv6_experimental: listening on IPv6 is an UNSUPPORTED, unvalidated configuration (IPv4-only testnet)")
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
