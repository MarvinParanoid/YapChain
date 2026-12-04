#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Live E2E of the public RPC gateway (M2.11d): real CometBFT v0.40.0 + yapd (one validator and one non-validator
full node that serves as the public RPC source), yappub in front of the full node with TLS (local self-signed
certificate) and one allowed origin. The browser flow goes through the gateway only: status, the five abci_query
paths, broadcast of a transfer signed by the native `yap` CLI; the administrative and unsafe routes are blocked.

    test_live_public_gateway.py <yap> <yapd> <cometbft>
"""
import base64
import calendar
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "localnet"))
import localnet as ln  # noqa: E402

GW = os.path.join(ROOT, "scripts", "gateway", "yappub.py")
ORIGIN = "https://wallet.example"
FAILS = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr, flush=True)
    return cond


def step(t):
    print(f"[live-gw] {t}", flush=True)


class Client:
    def __init__(self, port, cert):
        self.port, self.ctx = port, ssl.create_default_context(cafile=cert)

    def raw(self, method, path, body=None, headers=None):
        c = http.client.HTTPSConnection("localhost", self.port, context=self.ctx, timeout=15)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            c.close()

    def rpc(self, method, params=None, origin=ORIGIN):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        h = {"Content-Type": "application/json", "Origin": origin}
        st, h, data = self.raw("POST", "/", json.dumps(body).encode(), h)
        return st, json.loads(data)

    def query(self, path):
        st, j = self.rpc("abci_query", {"path": path, "data": "", "height": "0", "prove": False})
        check(st == 200 and "result" in j, f"abci_query {path}: {st} {j}")
        r = j["result"]["response"]
        check(int(r.get("code", 0)) == 0, f"abci_query {path}: code {r.get('code')} {r.get('log')}")
        return json.loads(base64.b64decode(r["value"]))


def main(yap, yapd, cometbft):
    d = tempfile.mkdtemp(prefix="ygw-", dir="/tmp")
    procs = []
    try:
        step("localnet: one validator + one full node")
        ln.init_network(d, yap, cometbft, 1, heartbeat="1s")
        full = ln.add_full_node(d, cometbft)
        for nd in ln.node_dirs(d):
            ln.start_yapd(nd, yapd)
        for nd in ln.node_dirs(d):
            ln.start_cometbft(nd, cometbft)
        net = ln.load_network(d)
        full_meta = ln.load_meta(full["dir"])
        ln.wait_for(lambda: ln.height(full_meta) >= 3 and not ln.rpc(full_meta, "status")["sync_info"]["catching_up"],
                    120, "full node synced")
        chain = net["chain_id"]

        cert, key = os.path.join(d, "tls.crt"), os.path.join(d, "tls.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        port = ln.free_port()
        cfg = os.path.join(d, "gw.json")
        json.dump({"listen": f"127.0.0.1:{port}", "tls_cert": cert, "tls_key": key, "upstream_rpc": full_meta["rpc"],
                   "allowed_origins": [ORIGIN]}, open(cfg, "w"))
        logf = open(os.path.join(d, "gw.log"), "w")
        gwp = subprocess.Popen([sys.executable, "-I", GW, "serve", "--config", cfg], stderr=logf, stdout=logf)
        procs.append(gwp)
        gw = Client(port, cert)
        ln.wait_for(lambda: gw.raw("GET", "/healthz")[0] == 200, 20, "gateway")

        step("status and the four read paths through the gateway")
        st, j = gw.rpc("status", {})
        check(st == 200 and j["result"]["node_info"]["network"] == chain, f"status: {st} {j}")
        c = gw.query("/chain")
        check(c["chain_id"] == chain and c["query_api"] == "1", f"/chain: {c}")
        p = gw.query("/params")
        check("min_fee" in p, f"/params: {p}")
        alice, bob = net["addresses"]["alice"], net["addresses"]["bob"]
        a0 = gw.query(f"/account/{alice}")
        check(a0["exists"] and int(a0["balance"]) > 0, f"/account: {a0}")
        b0 = gw.query(f"/account/{bob}")

        step("transfer signed by the native yap CLI, broadcast through the gateway")
        out = os.path.join(d, "tx.hex")
        st_full = ln.rpc(full_meta, "status")
        expires = calendar.timegm(time.strptime(st_full["sync_info"]["latest_block_time"][:19],
                                                "%Y-%m-%dT%H:%M:%S")) * 1000 + 1_200_000
        nonce = int(a0["nonce"])
        r = subprocess.run([yap, "--home", net["wallet_home"], "--password-file", net["password_file"], "tx", "transfer",
                            "--from", "alice", "--to", bob, "--amount", "5YAP", "--fee", str(int(p["min_fee"])),
                            "--nonce", str(nonce), "--expires", str(expires), "--chain-id", chain, "--out", out, "--yes"],
                           capture_output=True, text=True)
        check(r.returncode == 0, f"yap tx transfer: {r.stdout} {r.stderr}")
        tx = bytes.fromhex(open(out).read().strip())
        ins = subprocess.run([yap, "tx", "inspect", out], capture_output=True, text=True).stdout
        txid = [ln_.split(": ")[1] for ln_ in ins.splitlines() if ln_.startswith("tx_id: ")][0]  # not the CometBFT hash
        check(txid != hashlib.sha256(tx).hexdigest(), "tx_id differs from the CometBFT hash")
        st, j = gw.rpc("broadcast_tx_sync", {"tx": base64.b64encode(tx).decode()})
        check(st == 200 and int(j["result"]["code"]) == 0, f"broadcast: {st} {j}")
        res = {}

        def done():
            t = gw.query(f"/tx/{txid}")
            res.update(t)
            return t["executed"]
        ln.wait_for(done, 60, "transfer executed (through the gateway)")
        e = gw.query(f"/executed/{alice}/{nonce}")
        check(e["exists"] and e["tx_id"] == txid, f"/executed: {e}")
        b1 = gw.query(f"/account/{bob}")
        check(int(b1["balance"]) - int(b0["balance"]) == 5_000_000, f"bob's balance changed by 5 YAP: {b0} {b1}")
        check(int(gw.query(f"/account/{alice}")["nonce"]) == nonce + 1, "alice's nonce advanced")
        # no automatic replacement: the same bytes again are refused by the node, nothing is resent by the gateway
        st, j = gw.rpc("broadcast_tx_sync", {"tx": base64.b64encode(tx).decode()})
        check(st in (200, 502) and (st == 502 or "error" in j or int(j["result"]["code"]) != 0),
              f"rebroadcast of an executed transaction is not accepted: {st} {j}")

        step("the CLI reads through the gateway with --ca-file")
        r = subprocess.run([yap, "--home", os.path.join(d, "h"), "network", "--rpc", f"https://localhost:{port}",
                            "--ca-file", cert, "--chain-id", chain, "status", "--json"], capture_output=True, text=True)
        check(r.returncode == 0 and json.loads(r.stdout)["chain_id"] == chain, f"yap network status: {r.stdout} {r.stderr}")

        step("administrative, unsafe and read-everything routes are blocked and the node itself would answer them")
        direct = {"net_info": {}, "dump_consensus_state": {}, "unconfirmed_txs": {}, "num_unconfirmed_txs": {},
                  "genesis": {}, "block": {"height": "1"}, "health": {}, "consensus_state": {},
                  "tx_search": {"query": "\"tx.height=1\"", "prove": False}}
        for m, prm in direct.items():
            st, j = gw.rpc(m, prm)
            check(st == 403 and "result" not in j, f"{m} through the gateway: {st} {j}")
        for m in ("unsafe_flush_mempool", "dial_peers", "dial_seeds", "unsafe_start_cpu_profiler", "subscribe",
                  "broadcast_tx_async", "broadcast_tx_commit", "broadcast_evidence", "check_tx"):
            st, j = gw.rpc(m, {})
            check(st == 403, f"{m} through the gateway: {st}")
        for path in ("/unsafe_flush_mempool", "/dial_peers?peers=[]", "/websocket", "/net_info", "/status", "/genesis",
                     "/abci_query?path=\"/chain\"", "/broadcast_tx_sync?tx=0x00", "/dump_consensus_state"):
            st, h, body = gw.raw("GET", path)
            check(st in (404, 400, 405), f"GET {path} through the gateway: {st}")
        st, h, body = gw.raw("POST", "/", json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "status"}]).encode(),
                             {"Content-Type": "application/json"})
        check(st == 400, f"batch: {st}")
        st, h, body = gw.raw("POST", "/", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "abci_query",
                                                      "params": {"path": "/store/x"}}).encode(),
                             {"Content-Type": "application/json"})
        check(st == 403, f"unlisted abci path: {st}")
        for m in ("net_info", "unconfirmed_txs"):  # the node does answer these: it is the gateway that blocks them
            check("result" in json.loads(urllib.request.urlopen(full_meta["rpc"] + "/" + m).read()),
                  f"control: the node answers {m} directly")
        st, h, _ = gw.raw("OPTIONS", "/", None, {"Origin": ORIGIN, "Access-Control-Request-Method": "POST",
                                                  "Access-Control-Request-Headers": "content-type"})
        check(st == 204 and h.get("access-control-allow-origin") == ORIGIN, f"preflight: {st} {h}")
        st, j = gw.rpc("status", {}, origin="https://evil.example")
        check(st == 403, f"foreign origin: {st}")
        cmt_cfg = open(os.path.join(full["cometbft_home"], "config", "config.toml")).read()
        check('cors_allowed_origins = []' in cmt_cfg, "the node's own cors_allowed_origins stays empty")
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        try:
            ln.stop(d)
        except Exception as ex:  # noqa: BLE001
            print(f"stop: {ex}", file=sys.stderr)
        if FAILS or os.environ.get("YGW_KEEP"):
            print(f"logs kept in {d}", file=sys.stderr)
        else:
            shutil.rmtree(d, ignore_errors=True)
    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("live public gateway: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(*(os.path.abspath(x) for x in sys.argv[1:4])))
