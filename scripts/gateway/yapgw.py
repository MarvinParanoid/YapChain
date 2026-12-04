#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yapgw — the authenticated HTTPS gateway of the single-host closed testnet (M2.9a; standard library only).

The only public endpoint of a deployment. It terminates TLS and forwards:
  POST /rpc               one JSON-RPC 2.0 request to the full node's CometBFT RPC, if its method is allow-listed;
                          requires "Authorization: Bearer <integrator token>" (scope "rpc")
  /faucet/v1/...          to the faucet API unchanged (the faucet checks its own invitation credentials)
  GET  /healthz           "ok" (no authentication, no information)

Integrator tokens: random, shown once at creation, stored only as SHA-256 hashes in the tokens file, which is re-read
when it changes (revocation without restart). Tokens never appear in logs, URLs or process arguments; a token in a
query string is refused. Validator RPC, unsafe CometBFT methods, searches, subscriptions and anything not on the list
are never reachable.

    yapgw.py serve --config gateway.json
    yapgw.py token new --tokens-file FILE --id NAME [--scope rpc]   # prints the token once
    yapgw.py token revoke --tokens-file FILE --id NAME
    yapgw.py token list --tokens-file FILE
"""
import argparse
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Read-only CometBFT methods plus the one broadcast the contract uses. Everything else is refused.
ALLOWED_METHODS = frozenset({
    "status", "health", "net_info", "abci_info", "abci_query", "block", "block_results", "blockchain", "header",
    "commit", "validators", "consensus_params", "tx", "num_unconfirmed_txs", "broadcast_tx_sync",
})
ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
SCOPES = ("rpc",)


class ConfigError(Exception):
    pass


def log(msg):
    sys.stderr.write(time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + msg + "\n")
    sys.stderr.flush()


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------------------------------------ tokens file
def read_tokens(path):
    with open(path) as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("tokens"), list):
        raise ConfigError(f"{path}: not a version 1 tokens file")
    seen = set()
    for t in doc["tokens"]:
        if not (isinstance(t, dict) and isinstance(t.get("id"), str) and ID_RE.fullmatch(t["id"])
                and isinstance(t.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", t["sha256"])
                and isinstance(t.get("revoked"), bool) and isinstance(t.get("scopes"), list)
                and all(s in SCOPES for s in t["scopes"])):
            raise ConfigError(f"{path}: malformed token entry")
        if t["id"] in seen:
            raise ConfigError(f"{path}: duplicate id {t['id']}")
        seen.add(t["id"])
    return doc


def write_tokens(path, doc):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class TokenStore:
    """Re-reads the file when its (mtime, size, inode) changes; a broken file keeps the last good one and is logged."""

    def __init__(self, path):
        self.path, self.sig, self.by_hash, self.lock = path, None, {}, threading.Lock()
        self.reload(force=True)

    def reload(self, force=False):
        st = os.stat(self.path)
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        if not force and sig == self.sig:
            return
        if st.st_mode & 0o077:
            raise ConfigError(f"{self.path} is readable by others (chmod 600)")
        doc = read_tokens(self.path)
        self.by_hash = {t["sha256"]: t for t in doc["tokens"]}
        self.sig = sig

    def check(self, token, scope):
        """Returns the token id, or None. Constant-time comparison of the hash."""
        with self.lock:
            try:
                self.reload()
            except (OSError, ValueError, ConfigError) as e:
                log(f"tokens file not reloaded: {type(e).__name__}")  # keeps the last good set
            h = token_hash(token)
            for k, t in self.by_hash.items():
                if hmac.compare_digest(k, h):
                    return t["id"] if not t["revoked"] and scope in t["scopes"] else None
            return None


# ------------------------------------------------------------------------------------------------ rate limiting
class Buckets:
    """Token buckets keyed by a string, bounded in number (oldest dropped)."""

    def __init__(self, per_minute, max_keys=4096):
        self.rate, self.cap, self.max_keys, self.b, self.lock = per_minute / 60.0, float(per_minute), max_keys, {}, threading.Lock()

    def allow(self, key):
        now = time.monotonic()
        with self.lock:
            tokens, last = self.b.get(key, (self.cap, now))
            tokens = min(self.cap, tokens + (now - last) * self.rate)
            if len(self.b) >= self.max_keys and key not in self.b:
                self.b.pop(next(iter(self.b)))
            if tokens < 1:
                self.b[key] = (tokens, now)
                return False
            self.b[key] = (tokens - 1, now)
            return True


# ------------------------------------------------------------------------------------------------ server
def load_config(path):
    with open(path) as f:
        c = json.load(f)
    need = {"listen": str, "tls_cert": str, "tls_key": str, "tokens_file": str, "upstream_rpc": str}
    for k, t in need.items():
        if not isinstance(c.get(k), t):
            raise ConfigError(f"{path}: '{k}' missing")
    c.setdefault("faucet", "")
    c.setdefault("max_body_bytes", 1 << 20)
    c.setdefault("max_response_bytes", 16 << 20)
    c.setdefault("upstream_timeout_s", 30)
    c.setdefault("rate_per_minute", 600)
    c.setdefault("unauth_rate_per_minute", 30)
    c.setdefault("max_concurrent", 64)
    for u in ("upstream_rpc", "faucet"):
        if c[u] and not re.fullmatch(r"http://[A-Za-z0-9.-]+:\d{1,5}", c[u]):
            raise ConfigError(f"{path}: '{u}' must be http://host:port on the private network")
    return c


def make_handler(cfg, tokens, rate, unauth, slots):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "yapgw"
        sys_version = ""
        timeout = 30  # socket timeout: slow clients are dropped
        wbufsize = 1 << 16  # headers and body leave in one segment (flushed after each request): no Nagle/delayed-ACK stall

        def setup(self):
            super().setup()
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        def log_message(self, *a):  # the default logger prints the request line (paths, query strings): never
            pass

        def _send(self, status, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            self.wfile.write(data)

        def _audit(self, who, what, status, t0):
            log(f"{self.client_address[0]} id={who} {what} -> {status} {int((time.monotonic() - t0) * 1000)}ms")

        def _body(self):
            n = self.headers.get("Content-Length")
            if n is None or not n.isdigit():
                return None, 411
            if int(n) > cfg["max_body_bytes"]:
                return None, 413
            return self.rfile.read(int(n)), 200

        def _bearer(self):
            a = self.headers.get("Authorization", "")
            return a[7:].strip() if a.startswith("Bearer ") else None

        def _dispatch(self):
            t0 = time.monotonic()
            path, _, query = self.path.partition("?")
            if not slots.acquire(blocking=False):
                return self._send(503, {"error": "busy"})
            try:
                if path == "/healthz" and self.command == "GET":
                    return self._send(200, b"ok\n", "text/plain")
                if path == "/rpc":
                    return self._rpc(query, t0)
                if path.startswith("/faucet/v1/") or path == "/faucet/v1":
                    return self._faucet(path, query, t0)
                return self._send(404, {"error": "not found"})
            finally:
                slots.release()

        def _rpc(self, query, t0):
            ip = self.client_address[0]
            if self.command != "POST":
                return self._send(405, {"error": "POST a JSON-RPC 2.0 request"})
            if query:
                self._audit("-", "rpc query-string", 400, t0)
                return self._send(400, {"error": "no query strings (credentials belong in the Authorization header)"})
            tok = self._bearer()
            who = tokens.check(tok, "rpc") if tok else None
            if who is None:
                if not unauth.allow(ip):
                    return self._send(429, {"error": "too many requests"})
                self._audit("-", "rpc", 401, t0)
                return self._send(401, {"error": "unauthorized"})
            if not rate.allow(who):
                self._audit(who, "rpc", 429, t0)
                return self._send(429, {"error": "too many requests"})
            body, st = self._body()
            if body is None:
                return self._send(st, {"error": "missing or too large body"})
            try:
                req = json.loads(body)
            except ValueError:
                return self._send(400, {"error": "not JSON"})
            if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
                return self._send(400, {"error": "one JSON-RPC 2.0 request object (no batches)"})
            method = req["method"]
            if method not in ALLOWED_METHODS:
                self._audit(who, f"rpc {method[:40]!r}", 403, t0)
                return self._send(403, {"jsonrpc": "2.0", "id": req.get("id"),
                                        "error": {"code": -32601, "message": "method not available through the gateway"}})
            fwd = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "method": method,
                              "params": req.get("params", {})}).encode()
            status, data = forward(cfg["upstream_rpc"], "POST", "/", fwd, {"Content-Type": "application/json"}, cfg)
            self._audit(who, f"rpc {method}", status, t0)
            return self._send(status, data)

        def _faucet(self, path, query, t0):
            if not cfg["faucet"]:
                return self._send(404, {"error": "no faucet"})
            if self.command not in ("GET", "POST"):
                return self._send(405, {"error": "method not allowed"})
            if not unauth.allow("faucet:" + self.client_address[0]):
                return self._send(429, {"error": "too many requests"})
            body = b""
            if self.command == "POST":
                body, st = self._body()
                if body is None:
                    return self._send(st, {"error": "missing or too large body"})
            hdrs = {"Content-Type": self.headers.get("Content-Type", "application/json"),
                    "X-Forwarded-For": self.client_address[0]}
            for h in ("Authorization", "Idempotency-Key"):
                if self.headers.get(h):
                    hdrs[h] = self.headers[h]
            target = path[len("/faucet"):] + (("?" + query) if query else "")
            status, data = forward(cfg["faucet"], self.command, target, body, hdrs, cfg)
            self._audit("-", f"faucet {self.command} {path[:60]}", status, t0)
            return self._send(status, data)

        def do_GET(self):
            self._dispatch()

        def do_POST(self):
            self._dispatch()

        def do_PUT(self):
            self._send(405, {"error": "method not allowed"})

        do_DELETE = do_PATCH = do_PUT

    return H


def forward(base, method, target, body, headers, cfg):
    u = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=cfg["upstream_timeout_s"])
    try:
        conn.request(method, target, body=body or None, headers=headers)
        r = conn.getresponse()
        data = r.read(cfg["max_response_bytes"] + 1)
        if len(data) > cfg["max_response_bytes"]:
            return 502, {"error": "upstream response too large"}
        return r.status, data
    except (OSError, http.client.HTTPException):
        return 502, {"error": "upstream unavailable"}
    finally:
        conn.close()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):  # no tracebacks with request data in the log
        log(f"{client_address[0]} connection error: {sys.exc_info()[0].__name__}")


def serve(cfg):
    tokens = TokenStore(cfg["tokens_file"])
    host, port = cfg["listen"].rsplit(":", 1)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"])
    handler = make_handler(cfg, tokens, Buckets(cfg["rate_per_minute"]), Buckets(cfg["unauth_rate_per_minute"]),
                           threading.BoundedSemaphore(cfg["max_concurrent"]))
    srv = Server((host, int(port)), handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log(f"yapgw listening on {cfg['listen']} (TLS); upstream {cfg['upstream_rpc']}; faucet {cfg['faucet'] or 'none'}")
    srv.serve_forever()


# ------------------------------------------------------------------------------------------------ token admin
def token_cmd(a):
    path = a.tokens_file
    doc = read_tokens(path) if os.path.exists(path) else {"version": 1, "tokens": []}
    if a.action == "list":
        for t in doc["tokens"]:
            print(f"{t['id']}\t{'revoked' if t['revoked'] else 'active'}\t{','.join(t['scopes'])}")
        return 0
    if not a.id or not ID_RE.fullmatch(a.id):
        raise ConfigError("--id: lower-case letters, digits, '_', '.', '-' (1..64)")
    if a.action == "new":
        if any(t["id"] == a.id for t in doc["tokens"]):
            raise ConfigError(f"id {a.id} exists (revoke it and use a new id)")
        tok = "yg1_" + secrets.token_urlsafe(32)
        doc["tokens"].append({"id": a.id, "sha256": token_hash(tok), "revoked": False, "scopes": [a.scope]})
        write_tokens(path, doc)
        print(tok)  # shown once; store it in a mode-600 file on the integrator's side
        return 0
    if a.action == "revoke":
        for t in doc["tokens"]:
            if t["id"] == a.id:
                t["revoked"] = True
                write_tokens(path, doc)
                return 0
        raise ConfigError(f"no token with id {a.id}")
    return 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="yapgw")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--config", required=True)
    t = sub.add_parser("token")
    t.add_argument("action", choices=["new", "revoke", "list"])
    t.add_argument("--tokens-file", required=True)
    t.add_argument("--id")
    t.add_argument("--scope", default="rpc", choices=SCOPES)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "serve":
            serve(load_config(a.config))
            return 0
        return token_cmd(a)
    except (ConfigError, OSError, ValueError) as e:
        print(f"yapgw: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    socket.setdefaulttimeout(60)
    sys.exit(main())
