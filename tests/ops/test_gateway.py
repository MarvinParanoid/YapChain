#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yapgw, the authenticated HTTPS gateway (M2.9a, acceptance A-4 and A-8; the live deployment test repeats the
essentials against real CometBFT).

G1 TLS only; /healthz without authentication
G2 a missing, malformed, wrong or revoked token is refused (401); revocation takes effect without a restart
G3 only allow-listed JSON-RPC methods reach the upstream: unsafe, search, subscribe, async broadcast and batches are
   refused (403/400) and never forwarded
G4 no credentials in query strings; body limit; rate limit per token
G5 the token never appears in the gateway's log or arguments
G6 the faucet path is forwarded with its own Authorization and Idempotency-Key headers
G7 the `yap` CLI works through the gateway with --rpc-token-file and --ca-file

    test_gateway.py [<yap>]
"""
import http.client
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "cli"))
from mock_rpc import MockRpc, chain_answer, query_result, status_result  # noqa: E402

GW = os.path.join(ROOT, "scripts", "gateway", "yapgw.py")
FAILS = []
CHAIN = "yapchain-localnet-1"


class FaucetMock:
    """Records requests; answers 200 {"ok": true}."""

    def __init__(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        outer = self
        self.requests = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                outer.requests.append({"path": self.path, "headers": dict(self.headers), "body": self.rfile.read(n)})
                data = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


def main(yap=None):
    with tempfile.TemporaryDirectory() as d:
        cert, key = os.path.join(d, "tls.crt"), os.path.join(d, "tls.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        tokens = os.path.join(d, "tokens.json")

        def tok(*args):
            r = subprocess.run([sys.executable, "-I", GW, "token", *args, "--tokens-file", tokens],
                               capture_output=True, text=True)
            return r

        a = tok("new", "--id", "alice").stdout.strip()
        b = tok("new", "--id", "bob").stdout.strip()
        check(a.startswith("yg1_") and len(a) > 40 and a != b, "token format")
        check(oct(os.stat(tokens).st_mode & 0o777) == "0o600", "tokens file mode 600")
        check(a not in open(tokens).read(), "the tokens file stores hashes only")
        check(tok("new", "--id", "alice").returncode == 2, "duplicate id refused")

        upstream_seen, faucet_seen = [], []

        def rpc_handler(method, params):
            upstream_seen.append(method)
            if method == "status":
                return ("result", status_result(CHAIN))
            return ("result", query_result(chain_answer(CHAIN)))

        with MockRpc(rpc_handler) as up, FaucetMock() as fc:
            import socket
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            cfg = os.path.join(d, "gw.json")
            json.dump({"listen": f"127.0.0.1:{port}", "tls_cert": cert, "tls_key": key, "tokens_file": tokens,
                       "upstream_rpc": up.url, "faucet": fc.url, "rate_per_minute": 30,
                       "unauth_rate_per_minute": 1000, "max_body_bytes": 4096}, open(cfg, "w"))
            logf = open(os.path.join(d, "gw.log"), "w")
            p = subprocess.Popen([sys.executable, "-I", GW, "serve", "--config", cfg], stderr=logf, stdout=logf)
            try:
                ctx = ssl.create_default_context(cafile=cert)
                for _ in range(100):
                    try:
                        c = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=5)
                        c.request("GET", "/healthz")
                        if c.getresponse().status == 200:
                            break
                    except OSError:
                        time.sleep(0.1)

                def req(method, path, body=None, token=None, headers=None):
                    c = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=10)
                    h = dict(headers or {})
                    if token:
                        h["Authorization"] = f"Bearer {token}"
                    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
                    if data is not None:
                        h["Content-Type"] = "application/json"
                    c.request(method, path, body=data, headers=h)
                    r = c.getresponse()
                    return r.status, r.read()

                rpc = lambda m, **kw: req("POST", "/rpc", {"jsonrpc": "2.0", "id": 1, "method": m, "params": {}}, **kw)  # noqa: E731
                # G1
                plain = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    plain.request("GET", "/healthz")
                    plain.getresponse()
                    check(False, "G1 plain http must fail")
                except (OSError, http.client.HTTPException):
                    pass
                # G2
                check(rpc("status")[0] == 401, "G2 no token")
                check(rpc("status", token="yg1_wrong")[0] == 401, "G2 wrong token")
                check(req("POST", "/rpc", {"jsonrpc": "2.0", "id": 1, "method": "status"},
                          headers={"Authorization": f"Basic {a}"})[0] == 401, "G2 not a bearer token")
                st, body = rpc("status", token=a)
                check(st == 200 and json.loads(body)["result"]["node_info"]["network"] == CHAIN, f"G2 valid token {st}")
                tok("revoke", "--id", "alice")
                check(rpc("status", token=a)[0] == 401, "G2 revoked without restart")
                check(rpc("status", token=b)[0] == 200, "G2 other token unaffected")
                # G3
                n = len(upstream_seen)
                for m in ("unsafe_flush_mempool", "dial_peers", "tx_search", "block_search", "subscribe",
                          "broadcast_tx_async", "broadcast_tx_commit", "dump_consensus_state", "unconfirmed_txs",
                          "genesis"):
                    check(rpc(m, token=b)[0] == 403, f"G3 {m} refused")
                check(req("POST", "/rpc", [{"jsonrpc": "2.0", "id": 1, "method": "status"}], token=b)[0] == 400,
                      "G3 batch refused")
                check(req("GET", "/rpc", token=b)[0] == 405, "G3 GET /rpc refused")
                check(len(upstream_seen) == n, f"G3 nothing refused reached the upstream: {upstream_seen[n:]}")
                check(rpc("abci_query", token=b)[0] == 200 and rpc("broadcast_tx_sync", token=b)[0] == 200,
                      "G3 allow-listed methods pass")
                # G4
                check(req("POST", f"/rpc?token={b}", {"jsonrpc": "2.0", "id": 1, "method": "status"})[0] == 400,
                      "G4 query string refused")
                check(req("POST", "/rpc", b"x" * 5000, token=b)[0] == 413, "G4 body limit")
                codes = [rpc("status", token=b)[0] for _ in range(40)]
                check(429 in codes, f"G4 per-token rate limit: {codes.count(429)} of 40 refused")
                # G6
                st, body = req("POST", "/faucet/v1/requests", {"address": "tyap1x"}, token="inv-token-xyz",
                               headers={"Idempotency-Key": "k1", "X-Forwarded-For": "6.6.6.6, 7.7.7.7"})
                check(st == 200, f"G6 faucet forwarded: {st}")
                fh = fc.requests[-1]["headers"] if fc.requests else {}
                check(fh.get("Authorization") == "Bearer inv-token-xyz" and fh.get("Idempotency-Key") == "k1"
                      and fc.requests[-1]["path"] == "/v1/requests", f"G6 faucet headers and path: {fc.requests[-1:]}")
                check(fh.get("X-Forwarded-For") == "127.0.0.1",
                      f"G6 the gateway replaces a client-supplied X-Forwarded-For: {fh.get('X-Forwarded-For')}")
                # G7
                if yap:
                    tf = os.path.join(d, "tok")
                    fd = os.open(tf, os.O_WRONLY | os.O_CREAT, 0o600)
                    c7 = tok("new", "--id", "carol").stdout.strip()  # bob's bucket is drained by G4
                    os.write(fd, (c7 + "\n").encode())
                    os.close(fd)
                    r = subprocess.run([yap, "--home", os.path.join(d, "h"), "network", "--rpc",
                                        f"https://localhost:{port}/rpc", "--ca-file", cert, "--rpc-token-file", tf,
                                        "--chain-id", CHAIN, "status", "--json"], capture_output=True, text=True,
                                       timeout=60)
                    check(r.returncode == 0 and json.loads(r.stdout)["chain_id"] == CHAIN,
                          f"G7 yap through the gateway: {r.returncode} {r.stdout} {r.stderr}")
            finally:
                p.terminate()
                p.wait(10)
                logf.close()
            text = open(os.path.join(d, "gw.log")).read()
            check(a not in text and b not in text and "inv-token-xyz" not in text, "G5 no token in the log")
            check("id=bob rpc status -> 200" in text, f"G5 the log names the token id: {text[-500:]}")
            check(all(a not in x and b not in x for x in p.args), "G5 no token in the arguments")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("gateway: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(*(os.path.abspath(x) for x in sys.argv[1:2])))
