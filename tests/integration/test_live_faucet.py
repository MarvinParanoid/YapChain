#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Faucet acceptance (M2.9b, F-1…F-18) on a real network: CometBFT v0.40.0 + yapd, four validators, heartbeat 3 s.

The faucet (scripts/faucet/yapfaucet.py) runs as its own process with its own keystore, funded by an ordinary
transfer from the operator budget (the localnet's "alice"). Every expectation is checked independently of the
faucet: balances, nonces and history are read with the CLI from the chain and compared with exact arithmetic
(grant + min_fee [+ account_creation_fee]); no mocked success.

The global limit is lowered to 60 YAP so that the boundary is reached quickly; the approved values (10 YAP, 1 per
address and invitation per 24 h, 500 YAP per 24 h) are what the deployment configuration uses and are the defaults.

    test_live_faucet.py <yap> <yapd> <cometbft>
"""
import concurrent.futures
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import livenet  # noqa: E402
from livenet import Fail, check, step, note, wait_until, ln  # noqa: E402

FAUCET = os.path.join(ROOT, "scripts", "faucet", "yapfaucet.py")
YIP = 1_000_000
GRANT = 10 * YIP
MIN_FEE = livenet.FEE
CREATION = livenet.CREATION_FEE
HB = 3


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main(yap, yapd, cometbft):
    base = os.environ.get("YAP_LIVE_DIR") or tempfile.mkdtemp(prefix="yc-faucet-")
    livenet.N = 4
    net, procs, ok = None, [], False
    try:
        net = livenet.Net(os.path.join(base, "net"), yap, yapd, cometbft, heartbeat=f"{HB}s")
        for n in net.nodes:
            n.start()
        net.wait_height(2)
        rpc = net.nodes[0].meta["rpc"]
        chain_id = net.info["chain_id"]
        op_home, op_pw = net.info["wallet_home"], net.info["password_file"]

        def cli(*args, home=op_home, pw=op_pw):
            return subprocess.run([yap, "--home", home, "--password-file", pw, *args], capture_output=True, text=True,
                                  timeout=120, stdin=subprocess.DEVNULL)

        def q(*args):
            r = cli("network", "--rpc", rpc, "--chain-id", chain_id, *args, "--json")
            return r.returncode, json.loads(r.stdout)

        genesis = q("query", "chain")[1]["genesis_hash"]

        def balance(addr):
            rc, a = q("query", "account", addr)
            check(rc == 0, f"query account {addr}: {a}")
            return int(a["balance_yip"]), int(a["nonce"])

        # ---- the faucet's own keystore (isolated from the operator wallet), funded by an ordinary transfer
        fhome = os.path.join(base, "faucet-wallet")
        fpw = os.path.join(base, "faucet.password")
        fd = os.open(fpw, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b"faucet-password-for-tests-1\n")
        os.close(fd)
        r = cli("keys", "create", "faucet", home=fhome, pw=fpw)
        check(r.returncode == 0, f"faucet key: {r.stderr}")
        faucet_addr = ln.kv(r.stdout)["address"]
        r = cli("network", "--rpc", rpc, "--chain-id", chain_id, "transfer", "--from", "alice", "--to", faucet_addr,
                "--amount", "5000YAP", "--max-fee", "2YAP", "--yes", "--wait")
        check(r.returncode == 0, f"funding the faucet: {r.stdout} {r.stderr}")
        bal0, n0 = balance(faucet_addr)
        check(bal0 == 5000 * YIP and n0 == 0, f"faucet funded with exactly 5000 YAP: {bal0}")

        def new_key(name):
            r = cli("keys", "create", name)
            check(r.returncode == 0, f"key {name}")
            return ln.kv(r.stdout)["address"]

        inv_file = os.path.join(base, "invitations.json")
        invites = {}

        def invite(name):
            r = subprocess.run([sys.executable, "-I", FAUCET, "invite", "new", "--invitations-file", inv_file, "--id", name],
                               capture_output=True, text=True)
            check(r.returncode == 0, f"invite {name}: {r.stderr}")
            invites[name] = r.stdout.strip()
            return invites[name]

        for i in range(50):
            invite(f"user-{i:02d}")
        db = os.path.join(base, "faucet.sqlite")
        port = free_port()
        cfg_path = os.path.join(base, "faucet.json")
        cfg = {"listen": f"127.0.0.1:{port}", "rpc": rpc, "chain_id": chain_id, "genesis_hash": genesis, "db": db,
               "yap": yap, "wallet_home": fhome, "password_file": fpw, "invitations_file": inv_file,
               "key_name": "faucet", "heartbeat_s": HB, "window_s": HB + 60, "poll_s": 1, "global_max_yip": 60 * YIP,
               "client_rate_per_minute": 10_000, "allow_test_hooks": True,
               "startup_quarantine": False}  # quarantine: step Q
        json.dump(cfg, open(cfg_path, "w"))

        def start(crash_at=None, config=cfg_path, expect_exit=None):
            env = dict(os.environ)
            env.pop("YAPFAUCET_TEST_CRASH_AT", None)
            if crash_at:
                env["YAPFAUCET_TEST_CRASH_AT"] = crash_at
            logf = open(os.path.join(base, "faucet.log"), "a")
            p = subprocess.Popen([sys.executable, "-I", FAUCET, "serve", "--config", config], env=env, stdout=logf,
                                 stderr=logf)
            procs.append(p)
            if expect_exit is None:
                wait_until(lambda: http_ok(port), 30, "the faucet listens")
            return p

        def http_ok(pt):
            try:
                c = http.client.HTTPConnection("127.0.0.1", pt, timeout=2)
                c.request("GET", "/v1/status")
                return c.getresponse().status == 200
            except OSError:
                return False

        def api(method, path, body=None, token=None, key=None, pt=None):
            c = http.client.HTTPConnection("127.0.0.1", pt or port, timeout=60)
            h = {"Content-Type": "application/json"}
            if token:
                h["Authorization"] = f"Bearer {token}"
            if key:
                h["Idempotency-Key"] = key
            c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
            r = c.getresponse()
            return r.status, json.loads(r.read() or b"{}")

        def ask(inv, key, addr, pt=None):
            return api("POST", "/v1/requests", {"address": addr}, token=invites[inv], key=key, pt=pt)

        def st():
            return api("GET", "/v1/status")[1]

        def wait_done(inv, iid, timeout=120):
            res = {}

            def done():
                res.update(api("GET", f"/v1/requests/{iid}", token=invites[inv])[1])
                return res.get("status") in ("EXECUTED", "REFUSED")
            wait_until(done, timeout, f"issuance {iid} final")
            return res

        def journal():
            con = __import__("sqlite3").connect(db)
            con.row_factory = __import__("sqlite3").Row
            rows = [dict(r) for r in con.execute("SELECT * FROM issuance ORDER BY id")]
            atts = [dict(r) for r in con.execute("SELECT * FROM attempt ORDER BY id")]
            aud = [dict(r) for r in con.execute("SELECT * FROM audit ORDER BY id")]
            con.close()
            return rows, atts, aud

        def stop(p):
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

        # ================================================================ F-12 identity (start refused)
        step("F-12", "wrong network identity: start refused; missing identity: config refused")
        bad = dict(cfg, genesis_hash="0" * 64)
        json.dump(bad, open(os.path.join(base, "bad.json"), "w"))
        r = subprocess.run([sys.executable, "-I", FAUCET, "serve", "--config", os.path.join(base, "bad.json")],
                           capture_output=True, text=True, timeout=60)
        check(r.returncode == 2 and "refusing to start" in r.stderr, f"F-12 wrong genesis refused: {r.returncode} {r.stderr}")
        miss = {k: v for k, v in cfg.items() if k != "genesis_hash"}
        json.dump(miss, open(os.path.join(base, "miss.json"), "w"))
        r = subprocess.run([sys.executable, "-I", FAUCET, "serve", "--config", os.path.join(base, "miss.json")],
                           capture_output=True, text=True, timeout=60)
        check(r.returncode == 2 and "genesis_hash" in r.stderr, f"F-12 missing genesis hash refused: {r.stderr}")

        p = start()
        wait_until(lambda: st().get("balance_yip") == str(5000 * YIP), 30, "the faucet observed its balance")

        # ================================================================ F-14 credentials
        step("F-14", "missing, invalid and revoked invitations refused")
        r1 = new_key("r1")
        check(api("POST", "/v1/requests", {"address": r1}, key="k-noauth-1")[0] == 401, "F-14 no invitation")
        check(api("POST", "/v1/requests", {"address": r1}, token="yfi1_" + "x" * 43, key="k-bad-0001")[0] == 401,
              "F-14 invalid invitation")
        subprocess.run([sys.executable, "-I", FAUCET, "invite", "revoke", "--invitations-file", inv_file, "--id",
                        "user-39"], check=True, capture_output=True)
        check(ask("user-39", "k-revoked-1", r1)[0] == 401, "F-14 revoked invitation (no restart)")
        check(api("POST", "/v1/requests", {"address": r1, "seed": "a b c"}, token=invites["user-00"],
                  key="k-extra-001")[0] == 400, "F-14 extra fields refused")
        check(api("POST", "/v1/requests", {"address": "abandon " * 12}, token=invites["user-00"],
                  key="k-seed-0001")[0] == 400, "F-14 a seed phrase is refused")
        check(api("POST", "/v1/requests", {"address": "ab" * 32}, token=invites["user-00"],
                  key="k-hex-00001")[0] == 400, "F-14 a hex secret is refused")
        check(ask("user-00", "k-self-0001", faucet_addr)[0] == 400, "F-14 the faucet's own address is refused")
        check(st()["queued"] == 0, "F-14 nothing reserved by refused requests")

        # ================================================================ F-1 amounts and fees
        step("F-1", "new and existing recipients: exactly 10 YAP received; faucet pays the fee (+ creation)")
        b_f, _ = balance(faucet_addr)
        s, a = ask("user-00", "k-f1-new-01", r1)
        check(s == 202 and a["status"] == "QUEUED", f"F-1 accepted: {s} {a}")
        res = wait_done("user-00", a["id"])
        check(res["status"] == "EXECUTED", f"F-1 executed: {res}")
        check(balance(r1)[0] == GRANT, "F-1 new recipient got exactly 10 YAP")
        check(b_f - balance(faucet_addr)[0] == GRANT + MIN_FEE + CREATION, "F-1 faucet paid grant + min_fee + creation")
        alice = net.addresses["alice"]
        b_a, b_f = balance(alice)[0], balance(faucet_addr)[0]
        s, a = ask("user-01", "k-f1-old-01", alice)
        res = wait_done("user-01", a["id"])
        check(res["status"] == "EXECUTED" and balance(alice)[0] - b_a == GRANT, "F-1 existing recipient +10 YAP exactly")
        check(b_f - balance(faucet_addr)[0] == GRANT + MIN_FEE, "F-1 faucet paid grant + min_fee only")

        # ================================================================ F-3 idempotency
        step("F-3", "idempotency: same key returns the original; same key with another payload is rejected")
        s2, a2 = ask("user-01", "k-f1-old-01", alice)
        check(s2 == 200 and a2["id"] == a["id"] and a2["status"] == "EXECUTED", f"F-3 retry returns original: {a2}")
        check(ask("user-01", "k-f1-old-01", r1)[0] == 409, "F-3 same key, other payload: 409")

        # ================================================================ F-2 concurrency and quotas
        step("F-2", "concurrent requests at the quota boundaries (address, invitation, global 60 YAP)")
        addrs = [new_key(f"c{i}") for i in range(12)]
        used_global = sum(int(x["amount_yip"]) for x in journal()[0] if x["status"] in ("QUEUED", "SIGNED", "SENT", "EXECUTED"))
        jobs = [(f"user-{i + 2:02d}", f"k-conc-{i:04d}", addrs[i]) for i in range(12)]
        jobs += [("user-30", "k-dup-addr-1", addrs[0]), ("user-02", "k-dup-inv-01", new_key("dupinv"))]
        unresolved_seen = []
        with concurrent.futures.ThreadPoolExecutor(16) as ex:
            futs = [ex.submit(ask, *j) for j in jobs]
            for _ in range(20):
                unresolved_seen.append(st()["unresolved"])
            results = [f.result() for f in futs]
        accepted = [r for r in results if r[0] == 202]
        capacity = (60 * YIP - used_global) // GRANT
        check(len(accepted) == capacity, f"F-2 exactly the remaining global capacity accepted: {len(accepted)} vs {capacity}")
        check(all(r[0] in (202, 429) for r in results), f"F-2 only 202/429: {[r[0] for r in results]}")
        rows = journal()[0]
        per_addr = {}
        for x in rows:
            if x["status"] != "REFUSED":
                per_addr[x["address"]] = per_addr.get(x["address"], 0) + 1
        check(max(per_addr.values()) == 1, "F-2 per-address limit held")
        per_inv = {}
        for x in rows:
            per_inv[x["invite_id"]] = per_inv.get(x["invite_id"], 0) + 1
        check(max(per_inv.values()) == 1, "F-2 per-invitation limit held")
        check(sum(int(x["amount_yip"]) for x in rows) <= 60 * YIP, "F-2 global limit held")
        for r_ in accepted:
            inv = next(j[0] for j, rr in zip(jobs, results) if rr is r_)
            wait_done(inv, r_[1]["id"], timeout=240)
        for _ in range(5):
            unresolved_seen.append(st()["unresolved"])
        check(max(unresolved_seen) <= 1, f"F-2 at most one unresolved issuance: {max(unresolved_seen)}")
        check(ask("user-20", "k-over-0001", new_key("over"))[0] == 429, "F-2 the global limit refuses further grants")

        # ================================================================ F-10 sequential nonces after finality
        step("F-10", "each independent grant takes the next nonce only after the previous one is final")
        rows, atts, aud = journal()
        execd = sorted((x["nonce"], x["executed_tx_id"]) for x in rows if x["status"] == "EXECUTED")
        check([n for n, _ in execd] == list(range(len(execd))), f"F-10 nonces 0..k-1: {[n for n, _ in execd]}")
        order = [(e["event"], json.loads(e["detail"]).get("nonce")) for e in aud if e["event"] in ("signed", "executed")]
        for i, (ev, n) in enumerate(order):
            if ev == "signed" and n > 0:
                check(("executed", n - 1) in order[:i], f"F-10 nonce {n} signed only after {n - 1} executed")
        for n, txid in execd:
            rc, e = q("query", "executed", faucet_addr, str(n))
            check(e.get("tx_id") == txid, f"F-10 chain agrees on nonce {n}")
        stop(p)

        # Lift the global limit for the recovery scenarios (a new rolling window is not waited for).
        cfg["global_max_yip"] = 500 * YIP
        json.dump(cfg, open(cfg_path, "w"))

        # ================================================================ F-4 / F-6 / F-7 crash before broadcast
        step("F-4", "crash after signing, before broadcast: the stored bytes are sent after restart; once")
        _, nonce_before = balance(faucet_addr)
        p = start(crash_at="after_sign")
        r4 = new_key("r4")
        s, a = ask("user-21", "k-f4-000001", r4)
        check(s == 202, f"F-4 accepted {s}")
        p.wait(60)
        check(p.returncode == 137, f"F-4 crashed at the hook: {p.returncode}")
        rows, atts, _ = journal()
        att = [x for x in atts if x["issuance_id"] == a["id"]]
        check(len(att) == 1 and att[0]["sent_at"] is None, "F-4 signed and persisted, not sent")
        time.sleep(2 * HB + 1)
        check(balance(faucet_addr)[1] == nonce_before, "F-4 nothing executed while the faucet was down")
        r = cli("network", "--rpc", rpc, "--chain-id", chain_id, "tx", att[0]["hash"])
        check(r.returncode == 7, f"F-4 not in the chain's index: {r.returncode}")
        # F-6: a second request queued while unresolved must not be signed before the first resolves
        p = start()
        r6 = new_key("r6")
        s6, a6 = ask("user-22", "k-f6-000001", r6)
        res = wait_done("user-21", a["id"])
        check(res["status"] == "EXECUTED" and res["tx_id"] == att[0]["tx_id"], f"F-4 the stored bytes executed: {res}")
        wait_done("user-22", a6["id"])
        aud = journal()[2]
        ev = [(e["event"], json.loads(e["detail"]).get("issuance")) for e in aud]
        check(ev.index(("signed", a6["id"])) > ev.index(("executed", a["id"])),
              "F-6 no new signing until the unresolved issuance resolved")
        # F-7: identical bytes again: never a second execution
        f7 = os.path.join(base, "f7.hex")
        open(f7, "w").write(att[0]["tx_hex"] + "\n")
        r = cli("network", "--rpc", rpc, "--chain-id", chain_id, "send", f7, "--json")
        check(r.returncode in (0, 8), f"F-7 resend: {r.returncode} {r.stdout}")
        time.sleep(2 * HB + 1)
        rc, h = q("query", "tx-id", att[0]["tx_id"])
        check(sum(1 for i in h["inclusions"] if i["code"] == "0") == 1 and balance(r4)[0] == GRANT,
              f"F-7 executed exactly once: {h}")
        stop(p)

        # ================================================================ F-5 crash after broadcast
        step("F-5", "crash after broadcast, before the result is stored: resolved by query after restart")
        p = start(crash_at="after_send")
        r5 = new_key("r5")
        s, a = ask("user-23", "k-f5-000001", r5)
        p.wait(60)
        check(p.returncode == 137, "F-5 crashed after sending")
        p = start()
        res = wait_done("user-23", a["id"])
        check(res["status"] == "EXECUTED" and balance(r5)[0] == GRANT, f"F-5 one execution: {res}")
        check(ask("user-34", "k-f15-quota1", r1)[0] == 429, "F-15 per-address quota survives restarts")
        stop(p)

        # ================================================================ F-9 proof of non-execution, same-nonce replacement
        step("F-9", "window closes unsent; §6.3 proof; replacement with the SAME nonce; the old bytes never execute")
        p = start(crash_at="after_sign")
        r9 = new_key("r9")
        s, a = ask("user-24", "k-f9-000001", r9)
        p.wait(60)
        att1 = [x for x in journal()[1] if x["issuance_id"] == a["id"]][0]
        wait_until(lambda: int(q("query", "chain")[1]["last_block_time_ms"]) > att1["expires_at_ms"], 180,
                   "consensus time past the first attempt's expiry")
        p = start()
        res = wait_done("user-24", a["id"], timeout=180)
        atts = [x for x in journal()[1] if x["issuance_id"] == a["id"]]
        check(len(atts) == 2 and atts[1]["nonce"] == atts[0]["nonce"] and atts[0]["proof_height"] is not None
              and atts[0]["proof_block_time_ms"] > atts[0]["expires_at_ms"] and atts[0]["proof_nonce"] <= atts[0]["nonce"],
              f"F-9 proof recorded, same nonce: {atts}")
        check(res["tx_id"] == atts[1]["tx_id"] and balance(r9)[0] == GRANT, "F-9 the replacement executed once")
        f9 = os.path.join(base, "f9.hex")
        open(f9, "w").write(atts[0]["tx_hex"] + "\n")
        r = cli("network", "--rpc", rpc, "--chain-id", chain_id, "send", f9, "--json")
        rc, h = q("query", "tx-id", atts[0]["tx_id"])
        check(h["executed"] is False and balance(r9)[0] == GRANT, f"F-9 the expired attempt never executes: {r.stdout}")

        # ================================================================ F-8 consensus stall
        step("F-8", "quorum loss: no signing on a stale chain; an unresolved issuance stays unresolved; resolves after")
        stop(p)
        p = start(crash_at="after_sign")
        r8 = new_key("r8")
        s, a = ask("user-25", "k-f8-000001", r8)
        p.wait(60)
        att8 = [x for x in journal()[1] if x["issuance_id"] == a["id"]][0]
        for n in net.nodes[2:4]:
            n.kill("cometbft")
        stalled_at = time.time()
        p = start()
        r8b = new_key("r8b")
        s, a8b = ask("user-26", "k-f8-000002", r8b)
        # hold the stall past the attempt's window in WALL CLOCK: consensus time does not move, so no proof is possible
        wait_until(lambda: time.time() > att8["expires_at_ms"] / 1000 + 10, 240, "wall clock past the expiry")
        sx = st()
        rows = journal()[0]
        check(sx["unresolved"] == 1 and sx["chain"].get("stale") is True, f"F-8 stalled: unresolved stays: {sx}")
        check([x["status"] for x in rows if x["id"] == a8b["id"]] == ["QUEUED"], "F-8 nothing new signed during the stall")
        check(len([x for x in journal()[1] if x["issuance_id"] == a["id"]]) == 1, "F-8 no replacement without a proof")
        note(f"stalled {time.time() - stalled_at:.0f} s; wall clock past expires_at_ms; still unresolved (correct)")
        for n in net.nodes[2:4]:
            n.start_cometbft()
        res = wait_done("user-25", a["id"], timeout=300)
        check(res["status"] == "EXECUTED" and balance(r8)[0] == GRANT, f"F-8 resolved after recovery, once: {res}")
        wait_done("user-26", a8b["id"], timeout=300)
        check(balance(r8b)[0] == GRANT, "F-8 the queued grant issued after recovery")

        # ================================================================ F-11 foreign nonce consumption
        step("F-11", "a transaction signed with the faucet key outside the faucet: signing halts")
        stop(p)
        _, fn = balance(faucet_addr)
        x = os.path.join(base, "foreign.hex")
        t_ms = int(q("query", "chain")[1]["last_block_time_ms"])
        r = cli("tx", "transfer", "--from", "faucet", "--to", alice, "--amount", "1", "--fee", str(MIN_FEE),
                "--nonce", str(fn), "--expires", str(t_ms + 600_000), "--chain-id", chain_id, "--out", x, "--yes",
                home=fhome, pw=fpw)
        check(r.returncode == 0, f"foreign signature: {r.stderr}")
        r = cli("network", "--rpc", rpc, "--chain-id", chain_id, "send", x, "--wait")
        check(r.returncode == 0, f"foreign tx executed: {r.stdout}")
        p = start()
        wait_until(lambda: st()["halted"], 60, "the faucet halts")
        check("foreign" in st()["halt_reason"], f"F-11 reason: {st()['halt_reason']}")
        r11 = new_key("r11")
        check(ask("user-27", "k-f11-00002", r11)[0] == 503, "F-11 new requests refused while halted")
        time.sleep(2 * HB + 2)
        check(balance(faucet_addr)[1] == fn + 1, "F-11 nothing signed while halted")
        r = subprocess.run([sys.executable, "-I", FAUCET, "unhalt", "--config", cfg_path, "--expected-nonce",
                            str(fn), "--note", "wrong nonce"], capture_output=True, text=True)
        check(r.returncode == 2, "F-11 unhalt with a nonce that does not match the chain is refused")
        r = subprocess.run([sys.executable, "-I", FAUCET, "unhalt", "--config", cfg_path, "--expected-nonce",
                            str(fn + 1), "--note", "test: foreign transfer of 1 yip verified"], capture_output=True, text=True)
        check(r.returncode == 0, f"F-11 operator unhalt: {r.stderr}")
        s, a11 = ask("user-27", "k-f11-00001", r11)
        res = wait_done("user-27", a11["id"], timeout=120)
        check(res["status"] == "EXECUTED", "F-11 resumes after the operator's review")

        # ================================================================ F-11b foreign use of an UNRESOLVED nonce
        step("F-11b", "a foreign transaction consumes the nonce of an unresolved issuance: halt; closed by the operator")
        stop(p)
        p = start(crash_at="after_sign")
        rb = new_key("r11c")
        s, ab = ask("user-40", "k-f11b-0001", rb)
        p.wait(60)
        attb = [x for x in journal()[1] if x["issuance_id"] == ab["id"]][0]
        t_ms = int(q("query", "chain")[1]["last_block_time_ms"])
        x2 = os.path.join(base, "foreign2.hex")
        r = cli("tx", "transfer", "--from", "faucet", "--to", alice, "--amount", "2", "--fee", str(MIN_FEE),
                "--nonce", str(attb["nonce"]), "--expires", str(t_ms + 600_000), "--chain-id", chain_id, "--out", x2,
                "--yes", home=fhome, pw=fpw)
        r = cli("network", "--rpc", rpc, "--chain-id", chain_id, "send", x2, "--wait")
        check(r.returncode == 0, f"F-11b foreign tx at the unresolved nonce executed: {r.stdout}")
        p = start()
        wait_until(lambda: st()["halted"], 60, "halt on the foreign tx at the unresolved nonce")
        check("did not sign" in st()["halt_reason"] and st()["unresolved"] == 1, f"F-11b: {st()}")
        r = subprocess.run([sys.executable, "-I", FAUCET, "unhalt", "--config", cfg_path, "--expected-nonce",
                            str(attb["nonce"] + 1), "--note", "x"], capture_output=True, text=True)
        check(r.returncode == 2 and "unresolved" in r.stderr, "F-11b unhalt refused while unresolved")
        r = subprocess.run([sys.executable, "-I", FAUCET, "close-foreign", "--config", cfg_path, "--issuance",
                            str(ab["id"]), "--note", "foreign transfer of 2 yip verified"], capture_output=True, text=True)
        check(r.returncode == 0, f"F-11b close-foreign: {r.stderr}")
        r = subprocess.run([sys.executable, "-I", FAUCET, "unhalt", "--config", cfg_path, "--expected-nonce",
                            str(attb["nonce"] + 1), "--note", "closed"], capture_output=True, text=True)
        check(r.returncode == 0, f"F-11b unhalt after closing: {r.stderr}")
        check([x["status"] for x in journal()[0] if x["id"] == ab["id"]] == ["HALTED"] and balance(rb)[0] == 0,
              "F-11b the closed issuance paid nothing")
        rq = new_key("r11d")
        s, ad = ask("user-41", "k-f11b-0002", rq)
        check(wait_done("user-41", ad["id"])["status"] == "EXECUTED", "F-11b issuing resumes")
        stop(p)

        # ================================================================ Q startup quarantine
        step("Q", "startup quarantine: no new nonce until consensus time passes the first observation + window")
        qcfg = dict(cfg, startup_quarantine=True)
        qp = os.path.join(base, "quarantine.json")
        json.dump(qcfg, open(qp, "w"))
        t_start = int(q("query", "chain")[1]["last_block_time_ms"])
        p = start(config=qp)
        rq2 = new_key("rq2")
        s, aq = ask("user-42", "k-q-000001", rq2)
        time.sleep(10)
        check([x["status"] for x in journal()[0] if x["id"] == aq["id"]] == ["QUEUED"], "Q nothing signed at once")
        res = wait_done("user-42", aq["id"], timeout=240)
        signed_at_ms = [x for x in journal()[1] if x["issuance_id"] == aq["id"]][0]["expires_at_ms"] - cfg["window_s"] * 1000
        check(res["status"] == "EXECUTED" and signed_at_ms > t_start + cfg["window_s"] * 1000 - 5_000,
              f"Q signed only after the quarantine: {signed_at_ms - t_start} ms after start")
        stop(p)
        p = start()

        # ================================================================ F-16 status without secrets
        step("F-16", "status: balance, reservations, limits, counts; no secrets")
        raw = json.dumps(st())
        check(all(k in st() for k in ("balance_yip", "reserved_yip", "queued", "unresolved", "limits", "low_balance",
                                     "fees_spent_yip", "halted")), "F-16 fields")
        check("yfi1_" not in raw and "faucet-password" not in raw and "tx_hex" not in raw, "F-16 no secrets")
        stop(p)

        # ================================================================ F-17 fee bound
        step("F-17", "a node fee above the configured bound: nothing signed, halt")
        low = dict(cfg, max_fee_yip=MIN_FEE - 1)
        lp = os.path.join(base, "lowfee.json")
        json.dump(low, open(lp, "w"))
        p = start(config=lp)
        _, nb = balance(faucet_addr)
        s, a17 = ask("user-29", "k-f17-00001", new_key("r17"))
        wait_until(lambda: st()["halted"], 60, "halt on fee bound")
        check("exceed" in st()["halt_reason"] and balance(faucet_addr)[1] == nb, "F-17 nothing signed above the bound")
        stop(p)
        subprocess.run([sys.executable, "-I", FAUCET, "unhalt", "--config", cfg_path, "--expected-nonce", str(nb),
                        "--note", "fee bound test"], check=True, capture_output=True)
        p = start()
        wait_done("user-29", a17["id"])

        # ================================================================ F-18 stale journal after restore
        step("F-18", "restore of an older faucet database: reconciliation halts instead of signing from a stale nonce")
        bk = os.path.join(base, "faucet-backup.sqlite")
        r = subprocess.run([sys.executable, "-I", FAUCET, "backup", "--config", cfg_path, "--out", bk], capture_output=True,
                           text=True)
        check(r.returncode == 0 and oct(os.stat(bk).st_mode & 0o777) == "0o600", f"F-18 backup: {r.stderr}")
        s, a18 = ask("user-31", "k-f18-00001", new_key("r18"))
        wait_done("user-31", a18["id"])
        stop(p)
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(db + suffix):
                os.remove(db + suffix)
        shutil.copy(bk, db)
        p = start()
        s, a18b = ask("user-32", "k-f18-00002", new_key("r18b"))
        wait_until(lambda: st()["halted"], 60, "halt on the stale journal")
        check("stale journal" in st()["halt_reason"], f"F-18 reason: {st()['halt_reason']}")
        stop(p)

        # ================================================================ F-13 insufficient funding
        step("F-13", "insufficient funding: refused before signing")
        ehome = os.path.join(base, "empty-wallet")
        r = cli("keys", "create", "faucet", home=ehome, pw=fpw)
        empty = ln.kv(r.stdout)["address"]
        cli("network", "--rpc", rpc, "--chain-id", chain_id, "transfer", "--from", "alice", "--to", empty,
            "--amount", "5YAP", "--max-fee", "2YAP", "--yes", "--wait")
        port2 = free_port()
        e_cfg = dict(cfg, listen=f"127.0.0.1:{port2}", db=os.path.join(base, "empty.sqlite"), wallet_home=ehome)
        ep = os.path.join(base, "empty.json")
        json.dump(e_cfg, open(ep, "w"))
        env = dict(os.environ)
        env.pop("YAPFAUCET_TEST_CRASH_AT", None)
        p2 = subprocess.Popen([sys.executable, "-I", FAUCET, "serve", "--config", ep], env=env,
                              stdout=open(os.path.join(base, "faucet2.log"), "w"), stderr=subprocess.STDOUT)
        procs.append(p2)
        wait_until(lambda: http_ok(port2), 30, "the second faucet listens")
        wait_until(lambda: api("GET", "/v1/status", pt=port2)[1].get("balance_yip") is not None, 30, "balance seen")
        s, a13 = ask("user-33", "k-f13-00001", new_key("r13"), pt=port2)
        sx = api("GET", "/v1/status", pt=port2)[1]
        check(s == 503 and "insufficient" in a13.get("error", "") and sx["low_balance"] is True and sx["queued"] == 0,
              f"F-13 refused before signing: {s} {a13} {sx}")
        stop(p2)

        # ================================================================ F-15 exactly once, durable quotas
        step("F-15", "exactly-once issuance; quotas durable across restarts; journal and chain agree")
        os.remove(db)
        for suffix in ("-wal", "-shm"):
            if os.path.exists(db + suffix):
                os.remove(db + suffix)
        # (F-18 replaced the journal; the chain is the authority for the final cross-check)
        _, final_nonce = balance(faucet_addr)
        seen = set()
        for n in range(final_nonce):
            rc, e = q("query", "executed", faucet_addr, str(n))
            check(rc == 0 and e["exists"] and e["tx_id"] not in seen, f"F-15 nonce {n} executed exactly once")
            seen.add(e["tx_id"])
        recipients = {"r1": r1, "r4": r4, "r5": r5, "r6": r6, "r8": r8, "r8b": r8b, "r9": r9, "r11": r11, "r11d": rq,
                      "rq2": rq2}
        for name, addr in recipients.items():
            check(balance(addr)[0] == GRANT, f"F-15 {name} holds exactly one grant")
        note(f"faucet nonces 0..{final_nonce - 1} each executed once (one foreign transfer at nonce {fn})")
        ok = True
        print("FAUCET ACCEPTANCE PASSED")
        return 0
    except Fail as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
        if net is not None:
            try:
                net.stop_all()
            except Exception as e:  # noqa: BLE001
                print(f"cleanup: {e}", file=sys.stderr)
            ln.kill_all(os.path.join(base, "net"))
        if ok and not os.environ.get("YAP_LIVE_KEEP") and not os.environ.get("YAP_LIVE_DIR"):
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
