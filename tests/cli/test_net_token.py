#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bearer token for an authenticating RPC gateway (M2.9a): `--rpc-token-file`, `$YAP_RPC_TOKEN_FILE`, config key
`rpc_token_file`.

T1 the token travels only as "Authorization: Bearer" over https (and to this machine over http)
T2 never over plain http to another host; never from a file readable by others; one token per file
T3 never shown: not in `config show`, not in errors, not in the process arguments
T4 without a token file no Authorization header is sent

    test_net_token.py <yap>
"""
import json
import os
import ssl
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mock_rpc import MockRpc, chain_answer, query_result, status_result  # noqa: E402

FAILS = []
CHAIN = "yapchain-localnet-1"
TOKEN = "yg1_" + "AbCdEf0123456789-_" * 2


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


def handler(method, params):
    if method == "status":
        return ("result", status_result(CHAIN))
    return ("result", query_result(chain_answer(CHAIN)))


def main(yap):
    with tempfile.TemporaryDirectory() as d:
        cert, key = os.path.join(d, "tls.crt"), os.path.join(d, "tls.key")
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=DNS:localhost"], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"openssl: {r.stderr}", file=sys.stderr)
            return 1
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        tok = os.path.join(d, "token")
        fd = os.open(tok, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, (TOKEN + "\n").encode())
        os.close(fd)
        home = os.path.join(d, "home")

        def run(*args, env=None):
            e = dict(os.environ, **(env or {}))
            e.pop("YAP_RPC_TOKEN_FILE", None) if env is None or "YAP_RPC_TOKEN_FILE" not in env else None
            return subprocess.run([yap, "--home", home, "network", "--chain-id", CHAIN, *args], capture_output=True,
                                  text=True, env=e, timeout=60, stdin=subprocess.DEVNULL)

        def auths(m):
            return [r["headers"].get("Authorization") for r in m.requests]

        with MockRpc(handler, tls_context=ctx) as m:
            # T1 https: the header on every request
            r = run("--rpc", m.url, "--ca-file", cert, "--rpc-token-file", tok, "status")
            check(r.returncode == 0, f"T1 status over https with a token: {r.returncode} {r.stderr}")
            check(m.requests and all(a == f"Bearer {TOKEN}" for a in auths(m)), f"T1 header on every request: {auths(m)}")
            # T1 from the environment and from the config file
            n = len(m.requests)
            r = run("--rpc", m.url, "--ca-file", cert, "status", env={"YAP_RPC_TOKEN_FILE": tok})
            check(r.returncode == 0 and all(a == f"Bearer {TOKEN}" for a in auths(m)[n:]), "T1 token from $YAP_RPC_TOKEN_FILE")
            r = run("--rpc", m.url, "--ca-file", cert, "--rpc-token-file", tok, "config", "set")
            check(r.returncode == 0, f"T1 config set: {r.stderr}")
            n = len(m.requests)
            r = run("--rpc", m.url, "--ca-file", cert, "status")
            check(r.returncode == 0 and all(a == f"Bearer {TOKEN}" for a in auths(m)[n:]), "T1 token from the config file")
            # T3 never shown
            r = run("config", "show", "--json")
            j = json.loads(r.stdout)
            check(j.get("rpc_token") == "(set; not shown)" and TOKEN not in r.stdout + r.stderr,
                  f"T3 config show hides the token: {r.stdout}")
            check(TOKEN not in open(os.path.join(home, "network.json")).read(), "T3 the config stores the path only")
            os.remove(os.path.join(home, "network.json"))

        with MockRpc(handler) as m:  # plain http on 127.0.0.1: allowed (this machine)
            r = run("--rpc", m.url, "--rpc-token-file", tok, "status")
            check(r.returncode == 0 and auths(m) and all(a == f"Bearer {TOKEN}" for a in auths(m)),
                  f"T1 loopback http with a token: {r.returncode} {r.stderr}")
            # T4 no token file → no header
            n = len(m.requests)
            r = run("--rpc", m.url, "status")
            check(r.returncode == 0 and all(a is None for a in auths(m)[n:]), "T4 no Authorization without a token")

        # T2 plain http to another host: refused before any connection (usage error)
        r = run("--rpc", "http://192.0.2.1:26657", "--rpc-token-file", tok, "status", "--json")
        check(r.returncode == 1 and "plain http" in r.stdout + r.stderr and TOKEN not in r.stdout + r.stderr,
              f"T2 plain http to another host refused: {r.returncode} {r.stdout} {r.stderr}")
        # T2 a file readable by others
        os.chmod(tok, 0o644)
        r = run("--rpc", "https://localhost:1", "--rpc-token-file", tok, "status")
        check(r.returncode == 1 and "readable by others" in r.stderr, f"T2 group/world-readable file refused: {r.stderr}")
        os.chmod(tok, 0o600)
        # T2 not a single token
        bad = os.path.join(d, "bad")
        fd = os.open(bad, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b"two tokens\nhere\n")
        os.close(fd)
        r = run("--rpc", "https://localhost:1", "--rpc-token-file", bad, "status")
        check(r.returncode == 1 and "does not hold one token" in r.stderr and "two tokens" not in r.stderr,
              f"T2 malformed token file refused without echoing it: {r.stderr}")
        r = run("--rpc", "https://localhost:1", "--rpc-token-file", os.path.join(d, "missing"), "status")
        check(r.returncode == 1, "T2 missing token file refused")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("RPC gateway token: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(os.path.abspath(sys.argv[1])))
