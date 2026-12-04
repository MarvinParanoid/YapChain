#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Adversarial client workload against the public gateway (run INSIDE a container on the gateway's network by
test_public_gateway_compose.py; standard library only). All phases run concurrently for the given time:
  header flood      many connections each sending ~100 KB of headers and stalling
  slowloris         connections trickling one byte per second (headers, then body)
  connection flood  up to 1000 idle TLS connections held open
  rate flood        keep-alive POSTs as fast as possible from one address
  bypass attempts   forbidden methods / paths / batches, repeatedly
usage: gw_attack.py HOST PORT SECONDS [full|hold]   prints one JSON line of counters.
`hold` (many containers = many source addresses) runs only the connection-holding phases, to reach the global caps.
"""
import json
import socket
import ssl
import sys
import threading
import time

host, port, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
mode = sys.argv[4] if len(sys.argv) > 4 else "full"
end = time.monotonic() + secs
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
cnt = {}
lock = threading.Lock()


def bump(k, n=1):
    with lock:
        cnt[k] = cnt.get(k, 0) + n


def conn(timeout=10):
    s = socket.create_connection((host, port), timeout=timeout)
    return ctx.wrap_socket(s, server_hostname="localhost")


def header_flood():
    while time.monotonic() < end:
        try:
            c = conn()
            c.sendall(b"POST / HTTP/1.1\r\nHost: x\r\n" + b"".join(b"X-%d: %s\r\n" % (i, b"a" * 1000) for i in range(100)))
            bump("header_flood_conns")
            try:
                if c.recv(16).startswith(b"HTTP/1.1 431"):
                    bump("header_flood_431")
            except OSError:
                pass
            time.sleep(0.5)
            c.close()
        except OSError:
            bump("header_flood_refused")
            time.sleep(0.2)


def slowloris(kind):
    while time.monotonic() < end:
        try:
            c = conn()
            c.sendall(b"POST / HTTP/1.1\r\n" if kind == "h" else
                      b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 3000\r\n\r\n")
            bump("slowloris_conns")
            while time.monotonic() < end:
                c.sendall(b"x")
                time.sleep(1)
        except OSError:
            bump("slowloris_cut")


def conn_flood():
    held = []
    while time.monotonic() < end:
        try:
            held.append(conn(timeout=5))
            bump("flood_open")
        except OSError:
            bump("flood_refused")
            time.sleep(0.05)
        if len(held) > 1000:
            break
    time.sleep(max(0, end - time.monotonic()))
    for c in held:
        try:
            c.close()
        except OSError:
            pass


def rate_flood():
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "status", "params": {}}).encode()
    req = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    c = None
    while time.monotonic() < end:
        try:
            if c is None:
                c = conn()
            c.sendall(req)
            r = c.recv(65536)
            bump("rate_%s" % r[9:12].decode("latin1"))
        except OSError:
            c = None
            bump("rate_conn_lost")
            time.sleep(0.05)


BAD = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode() for m, p in (
    ("net_info", {}), ("unsafe_flush_mempool", {}), ("dial_peers", {}), ("broadcast_tx_async", {"tx": "AA=="}),
    ("broadcast_tx_commit", {"tx": "AA=="}), ("tx_search", {}), ("abci_query", {"path": "/store/x"}),
    ("abci_query", {"path": "/account/../chain"}))] + [b'[{"jsonrpc":"2.0","id":1,"method":"status"}]',
                                                      b'{"jsonrpc":"2.0","id":null,"method":"status"}',
                                                      b'{"jsonrpc":"2.0","id":1,"method":"net_info","method":"status"}']


def bypass():
    while time.monotonic() < end:
        try:
            c = conn()
            for b in BAD:
                c.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
                r = c.recv(65536)
                code = int(r[9:12])
                bump("bypass_refused" if 400 <= code < 500 else "bypass_NOT_REFUSED_%d" % code)
            c.close()
        except (OSError, ValueError):
            pass
        time.sleep(0.3)


if mode == "hold":
    threads = ([threading.Thread(target=header_flood) for _ in range(6)] +
               [threading.Thread(target=slowloris, args=(k,)) for k in "hb" * 3] + [threading.Thread(target=conn_flood)])
else:
    threads = ([threading.Thread(target=header_flood) for _ in range(24)] +
               [threading.Thread(target=slowloris, args=(k,)) for k in "hb" * 12] +
               [threading.Thread(target=conn_flood)] + [threading.Thread(target=rate_flood) for _ in range(4)] +
               [threading.Thread(target=bypass) for _ in range(2)])
[t.start() for t in threads]
[t.join() for t in threads]
print(json.dumps(cnt, sort_keys=True), flush=True)
