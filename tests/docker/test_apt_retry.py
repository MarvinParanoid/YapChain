#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bounded APT transport retries of the image build (M2.9.1a), on the real `ubuntu-base` build stage.

R1 the pinned apt honours the options (apt-config dump) and `--error-on=any`
R2 with the snapshot service available, `yap-apt update` succeeds
R3 transient HTTP failures (a local CONNECT proxy answering 503 to the first N tunnels) are retried and recovered
R4 exhaustion fails explicitly (exit 100, message), within the update budget, even when apt's own per-file retries
   would take longer (the budget bounds the nested retries)
R5 incomplete package indexes: plain `apt-get update` accepts them (exit 0, "old ones used"); `yap-apt update` rejects
   them (exit 100)
R6 `yap-apt install` fails explicitly when packages cannot be fetched

    test_apt_retry.py [--image yap-ubuntu-base:test]   (built with: docker build --target ubuntu-base -t … .)
"""
import argparse
import select
import socket
import subprocess
import sys
import threading
import time

FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


class FlakyProxy:
    """HTTP CONNECT proxy on 127.0.0.1: the first `fail_first` tunnels (or all, if None) get 503."""

    def __init__(self, fail_first=None):
        self.fail_first, self.connects, self.failed = fail_first, 0, 0
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        try:
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = c.recv(4096)
                if not chunk:
                    return
                req += chunk
            line = req.split(b"\r\n", 1)[0].decode()
            method, target, _ = line.split(" ", 2)
            with self.lock:
                self.connects += 1
                fail = self.fail_first is None or self.failed < self.fail_first
                if fail:
                    self.failed += 1
            if method != "CONNECT" or fail:
                c.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host, port = target.rsplit(":", 1)
            up = socket.create_connection((host, int(port)), timeout=30)
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            socks = [c, up]
            while True:
                r, _, _ = select.select(socks, [], [], 120)
                if not r:
                    return
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (up if s is c else c).sendall(data)
        except OSError:
            return
        finally:
            c.close()


def run(image, script, env=None, network="host", timeout=1500):
    cmd = ["docker", "run", "--rm", "--network", network]
    for k, v in (env or {}).items():
        cmd += ["-e", f"{k}={v}"]
    cmd += [image, "sh", "-c", script]
    t0 = time.monotonic()
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr, time.monotonic() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="yap-ubuntu-base:test")
    a = ap.parse_args()
    img = a.image

    rc, out, _ = run(img, "apt-config dump | grep -E 'Acquire::(Retries|https?::Timeout)'", network="none")
    check(all(x in out for x in ('Acquire::Retries "10"', 'Acquire::Retries::Delay "true"',
                                 'Acquire::Retries::Delay::Maximum "120"', 'Acquire::http::Timeout "60"',
                                 'Acquire::https::Timeout "60"')), f"R1 the options are in effect: {out.strip()}")
    rc, out, _ = run(img, "grep -h '^URIs:' /etc/apt/sources.list.d/ubuntu.sources | sort -u", network="none")
    check(out.strip().splitlines() and all("snapshot.ubuntu.com/ubuntu/" in x for x in out.strip().splitlines()),
          f"R1 only the dated snapshot is configured (no fallback mirror): {out.strip()}")

    rc, out, el = run(img, "yap-apt update")
    check(rc == 0, f"R2 snapshot available: yap-apt update succeeds ({el:.0f} s): {out[-300:]}")

    p = FlakyProxy(fail_first=4)
    proxy = f"echo 'Acquire::https::Proxy \"http://127.0.0.1:{p.port}\";' > /etc/apt/apt.conf.d/99test-proxy; "
    rc, out, el = run(img, proxy + "yap-apt update", env={"YAP_APT_DELAYS": "5 5"})
    check(rc == 0 and p.failed == 4 and p.connects > 4,
          f"R3 recovered after {p.failed} transient 503s ({p.connects} tunnels, {el:.0f} s): rc {rc} {out[-300:]}")

    p = FlakyProxy(fail_first=None)
    proxy = f"echo 'Acquire::https::Proxy \"http://127.0.0.1:{p.port}\";' > /etc/apt/apt.conf.d/99test-proxy; "
    rc, out, el = run(img, proxy + "yap-apt update",
                      env={"YAP_APT_UPDATE_BUDGET_S": "45", "YAP_APT_DELAYS": "5 5"})
    check(rc == 100 and "ERROR" in out and "unavailable" in out and el < 45 + 30,
          f"R4 exhaustion fails explicitly within the budget ({el:.0f} s for a 45 s budget, {p.connects} tunnels): "
          f"rc {rc} {out[-250:]}")

    rc, out, _ = run(img, "apt-get update -o Acquire::Retries=0 >/dev/null 2>&1; echo plain=$?; "
                          "YAP_APT_UPDATE_BUDGET_S=20 YAP_APT_DELAYS='1 1' yap-apt update >/dev/null 2>&1; echo helper=$?",
                     network="none")
    check("plain=0" in out and "helper=100" in out,
          f"R5 incomplete indexes: plain apt-get update accepts them, yap-apt rejects them: {out.strip()}")

    rc, out, _ = run(img, "YAP_APT_INSTALL_BUDGET_S=30 yap-apt install hello", network="none")
    check(rc == 100 and "ERROR" in out, f"R6 install failure is explicit: rc {rc} {out[-200:]}")

    print(f"{len(FAILS)} failure(s)" if FAILS else "apt retry: OK")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
