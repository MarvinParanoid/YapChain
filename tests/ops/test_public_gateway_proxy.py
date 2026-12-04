#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The intended reverse-proxy topology of the public gateway (docs/public-rpc.md): ONE TLS-terminating proxy (nginx,
pinned image) in front, `trusted_proxies` set to the proxy's address, the proxy REPLACING X-Forwarded-For with the
client address it sees. Loopback only (clients bind 127.0.0.2 / 127.0.0.3 as source addresses).

X1 per-client rate buckets through the proxy: client A is limited, client B is not
X2 a client-supplied X-Forwarded-For through the proxy is replaced by the proxy: no bypass of A's limit
X3 a client-supplied X-Forwarded-For sent DIRECTLY to the gateway by a NON-trusted peer is ignored
X4 the shared connection cap: with the default per-address cap behind a proxy, 4 slow requests from one client lock the
   proxy's connections out for everybody (the documented limitation); the documented remedy (cap raised on the gateway,
   per-client limit_conn on the proxy) keeps a legitimate client served during the same attack
Needs Docker and the image nginx:1.30-alpine (override $YAP_TEST_NGINX_IMAGE); exit 77 (skip) otherwise.
"""
import base64
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rpc_fault_stub import Stub  # noqa: E402
from test_public_gateway import free_port  # noqa: E402

GW = os.path.join(HERE, "..", "..", "scripts", "gateway", "yappub.py")
IMAGE = os.environ.get("YAP_TEST_NGINX_IMAGE", "nginx:1.30-alpine")
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        FAILS.append(msg)


CTX = ssl.create_default_context()
CTX.check_hostname, CTX.verify_mode = False, ssl.CERT_NONE
STATUS = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "status", "params": {}}).encode()


def req(port, src, body=STATUS, xff=None, timeout=15):
    """One POST from source address `src`. -> HTTP status (0: no HTTP answer)."""
    try:
        raw = socket.socket()
        raw.bind((src, 0))
        raw.settimeout(timeout)
        raw.connect(("127.0.0.1", port))
        c = http.client.HTTPSConnection("localhost", port, context=CTX, timeout=timeout)
        c.sock = CTX.wrap_socket(raw, server_hostname="localhost")
        h = {"Content-Type": "application/json"}
        if xff:
            h["X-Forwarded-For"] = xff
        c.request("POST", "/", body, h)
        r = c.getresponse()
        r.read()
        return r.status
    except (OSError, http.client.HTTPException):
        return 0
    finally:
        try:
            c.close()
        except Exception:  # noqa: BLE001
            pass


def main():
    if shutil.which("docker") is None or subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        print(f"SKIP: docker or image {IMAGE} not available; the proxy topology is NOT verified here")
        return 77
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
        os.chmod(key, 0o644)  # read by nginx as root in the container; the gateway's own key check needs 600 (below)
        gkey = os.path.join(d, "gk.pem")
        shutil.copy(key, gkey)
        os.chmod(gkey, 0o600)
        stub = Stub(slow_s=6.0)
        # gateway 1: defaults behind a proxy (cap 4 per address), no limit at the proxy; gateway 2: the documented remedy
        ports = {k: free_port() for k in ("g1", "g2", "p1", "p2")}
        procs = []
        for name, over in (("g1", {"max_connections_per_ip": 4}), ("g2", {"max_connections_per_ip": 256})):
            cfg = {"listen": f"127.0.0.1:{ports[name]}", "tls_cert": cert, "tls_key": gkey, "upstream_rpc": stub.url,
                   "allowed_origins": [], "trusted_proxies": ["127.0.0.1/32"], "query_per_minute": 5, "broadcast_per_minute": 1000,
                   "upstream_timeout_s": 10, "max_tx_bytes": 4096}
            cfg.update(over)
            json.dump(cfg, open(os.path.join(d, name + ".json"), "w"))
            procs.append(subprocess.Popen([sys.executable, "-I", GW, "serve", "--config", os.path.join(d, name + ".json")],
                                          stderr=subprocess.DEVNULL))
        conf = f"""pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events {{ worker_connections 256; }}
http {{
  access_log off;
  limit_conn_zone $binary_remote_addr zone=perip:1m;
  proxy_ssl_verify off;
  server {{ listen 127.0.0.1:{ports['p1']} ssl; ssl_certificate /t/c.pem; ssl_certificate_key /t/k.pem;
    location / {{ proxy_pass https://127.0.0.1:{ports['g1']}; proxy_http_version 1.1; proxy_set_header Connection "";
      proxy_set_header X-Forwarded-For $remote_addr; proxy_read_timeout 20s; }} }}
  server {{ listen 127.0.0.1:{ports['p2']} ssl; ssl_certificate /t/c.pem; ssl_certificate_key /t/k.pem; limit_conn perip 8;
    location / {{ proxy_pass https://127.0.0.1:{ports['g2']}; proxy_http_version 1.1; proxy_set_header Connection "";
      proxy_set_header X-Forwarded-For $remote_addr; proxy_read_timeout 20s; }} }}
}}
"""
        open(os.path.join(d, "nginx.conf"), "w").write(conf)
        name = "ygw-proxy-" + os.path.basename(d)[-6:].lower()
        subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "--network", "host", "-v", f"{d}:/t:ro", IMAGE,
                        "nginx", "-c", "/t/nginx.conf", "-g", "daemon off;"], check=True, capture_output=True)
        try:
            for _ in range(100):
                if req(ports["p1"], "127.0.0.2") in (200, 429) and req(ports["p2"], "127.0.0.3") in (200, 429):
                    break
                time.sleep(0.2)
            time.sleep(0.5)
            # fresh buckets for the real checks: restart the limit by using new source addresses
            A, B, C = "127.0.0.12", "127.0.0.13", "127.0.0.14"
            codes_a = [req(ports["p1"], A) for _ in range(8)]
            codes_b = [req(ports["p1"], B) for _ in range(3)]
            check(codes_a[:5] == [200] * 5 and set(codes_a[5:]) == {429}, f"X1 client A limited through the proxy: {codes_a}")
            check(codes_b == [200] * 3, f"X1 client B has its own bucket: {codes_b}")
            forged = [req(ports["p1"], A, xff=f"203.0.113.{i}") for i in range(4)]
            check(set(forged) == {429}, f"X2 a forged X-Forwarded-For through the proxy does not reset A's limit: {forged}")
            direct = [req(ports["g1"], C, xff=f"198.51.100.{i}") for i in range(8)]
            check(direct[:5] == [200] * 5 and set(direct[5:]) == {429},
                  f"X3 forged X-Forwarded-For from a NON-trusted peer is ignored (keyed by the real peer): {direct}")
            # X4
            slow = base64.b64encode(bytes([2]) + b"slow" + b"\x00" * 60).decode()
            sbody = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "broadcast_tx_sync", "params": {"tx": slow}}).encode()
            ok_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "broadcast_tx_sync",
                                  "params": {"tx": base64.b64encode(bytes([0]) + b"ok" + b"\x00" * 60).decode()}}).encode()

            def attack(port, n, src):
                ts = [threading.Thread(target=req, args=(port, src, sbody), kwargs={"timeout": 20}, daemon=True) for _ in range(n)]
                [t.start() for t in ts]
                return ts
            ts = attack(ports["p1"], 4, "127.0.0.21")
            time.sleep(1.5)
            legit = req(ports["p1"], "127.0.0.22", ok_body)
            check(legit != 200, f"X4 default per-address cap behind a proxy: 4 slow requests from one client lock out a legitimate client (got {legit}); documented limitation")
            [t.join(30) for t in ts]
            time.sleep(0.5)
            check(req(ports["p1"], "127.0.0.23", ok_body) == 200, "X4 service recovers when the slow requests end")
            ts = attack(ports["p2"], 12, "127.0.0.31")  # more than the proxy's limit_conn of 8
            time.sleep(1.5)
            legit = [req(ports["p2"], "127.0.0.32", ok_body) for _ in range(1)]
            check(legit == [200], f"X4 remedy (gateway cap raised, limit_conn at the proxy): the legitimate client is served during the attack: {legit}")
            [t.join(30) for t in ts]
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            for p in procs:
                p.terminate()
                p.wait(10)
            stub.close()
    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("public gateway proxy topology: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
