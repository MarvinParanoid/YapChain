#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""IPv6 listening of the public gateway: `listen: "[::1]:PORT"` serves HTTPS over IPv6 and applies the same limits.
Exit 77 (a visible CTest SKIP with the reason) when this host has no usable IPv6 loopback; never a silent pass.
The initial testnet is IPv4-only (docs/public-rpc.md): this test only backs the statement that the code can listen on IPv6."""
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
sys.path.insert(0, HERE)
from test_public_gateway import free_port  # noqa: E402


def main():
    try:
        s = socket.socket(socket.AF_INET6)
        s.bind(("::1", 0))
        s.close()
    except (OSError, AttributeError) as e:
        print(f"SKIP: no usable IPv6 loopback on this host ({e}); IPv6 listening is NOT verified here")
        return 77
    fails = []
    with tempfile.TemporaryDirectory() as d:
        cert, key = os.path.join(d, "c"), os.path.join(d, "k")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:::1"], check=True, capture_output=True)
        port = free_port()
        cfg = {"listen": f"[::1]:{port}", "tls_cert": cert, "tls_key": key, "upstream_rpc": "http://127.0.0.1:9",
               "allowed_origins": []}
        # Without the explicit opt-in an IPv6 listener is refused: IPv4-only is the supported deployment.
        json.dump(cfg, open(os.path.join(d, "v6-plain.json"), "w"))
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "..", "scripts", "gateway", "yappub.py"), "serve",
                            "--config", os.path.join(d, "v6-plain.json")], capture_output=True, text=True, timeout=30)
        if r.returncode != 2 or "not a supported deployment" not in r.stderr:
            fails.append(f"an IPv6 listen without ipv6_experimental must be refused: rc {r.returncode} {r.stderr!r}")
        cfg["ipv6_experimental"] = True
        json.dump(cfg, open(os.path.join(d, "v6.json"), "w"))
        p = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "..", "..", "scripts", "gateway", "yappub.py"), "serve",
                              "--config", os.path.join(d, "v6.json")], stderr=subprocess.DEVNULL)
        try:
            ctx = ssl.create_default_context(cafile=cert)
            ok = False
            for _ in range(50):
                try:
                    raw = socket.create_connection(("::1", port), timeout=3)
                    c = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=5)
                    c.sock = ctx.wrap_socket(raw, server_hostname="localhost")
                    c.request("GET", "/healthz")
                    r = c.getresponse()
                    ok = r.status == 200 and r.getheader("Yap-Gateway-Status") == "local"
                    break
                except OSError:
                    time.sleep(0.1)
            if not ok:
                fails.append("GET /healthz over IPv6")
            # IPv4 is not served by an IPv6-only listener on ::1
            try:
                socket.create_connection(("127.0.0.1", port), timeout=2).close()
                fails.append("an IPv6 listener on ::1 must not answer on 127.0.0.1")
            except OSError:
                pass
        finally:
            p.terminate()
            p.wait(10)
    for f in fails:
        print("FAIL:", f, file=sys.stderr)
    print("public gateway IPv6: " + ("FAILED" if fails else "OK"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
