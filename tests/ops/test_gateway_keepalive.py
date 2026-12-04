#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression test for yapgw.py keep-alive latency (M2.11d finding): headers and body were separate small writes without
TCP_NODELAY, so on a keep-alive connection Nagle plus delayed ACK stalled every second response by ~40 ms.
Many sequential GET /healthz on ONE TLS connection must have a p50 far below 40 ms and a p95 below 40 ms."""
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(HERE, "..", "..", "scripts", "gateway", "yapgw.py")


def main():
    with tempfile.TemporaryDirectory() as d:
        cert, key = os.path.join(d, "c"), os.path.join(d, "k")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        tokens = os.path.join(d, "t.json")
        subprocess.run([sys.executable, "-I", GW, "token", "new", "--tokens-file", tokens, "--id", "x"], check=True, capture_output=True)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        cfg = os.path.join(d, "g.json")
        json.dump({"listen": f"127.0.0.1:{port}", "tls_cert": cert, "tls_key": key, "tokens_file": tokens,
                   "upstream_rpc": "http://127.0.0.1:9"}, open(cfg, "w"))
        p = subprocess.Popen([sys.executable, "-I", GW, "serve", "--config", cfg], stderr=subprocess.DEVNULL)
        try:
            ctx = ssl.create_default_context(cafile=cert)
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.1)
            c = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=10)
            lat = []
            for _ in range(60):
                t0 = time.perf_counter()
                c.request("GET", "/healthz")
                r = c.getresponse()
                r.read()
                assert r.status == 200
                lat.append((time.perf_counter() - t0) * 1000)
            lat.sort()
            p50, p95 = lat[len(lat) // 2], lat[int(len(lat) * 0.95)]
            print(f"keep-alive /healthz: p50 {p50:.2f} ms, p95 {p95:.2f} ms")
            if p50 > 10 or p95 > 35:
                print(f"FAIL: keep-alive latency p50 {p50:.1f} ms / p95 {p95:.1f} ms (Nagle/delayed-ACK stall)", file=sys.stderr)
                return 1
        finally:
            p.terminate()
            p.wait(10)
    print("gateway keep-alive: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
