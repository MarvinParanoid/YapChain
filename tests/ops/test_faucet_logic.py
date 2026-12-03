#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Faucet decision logic against scripted CLI answers (M2.9b; review findings of the independent faucet review).
Real SQLite, real code paths; only the `yap` subprocess is replaced. The financial acceptance itself is live
(integration:live_faucet).

L1 a deterministic signing refusal marks the issuance REFUSED; the queue continues (no poison request)
L2 the faucet's own address is refused at admission
L3 a proof observation with a nonce below the issued nonce halts (inconsistent evidence)
L4 a halt set while signing: nothing recorded, nothing broadcast
L5 no replacement when the balance does not cover it
L6 the worker survives a halt that cannot be persisted at once; the halt is persisted on the next loop
L7 unreadable invitations refuse requests (fail closed)
L8 startup quarantine: no new nonce until consensus time passes start + window; resolution is not blocked
L9 a node answering the tx_id in upper case is matched (no false foreign-nonce halt)
L10 X-Forwarded-For is ignored unless trusted; a non-ASCII Content-Length is refused, not a crash
L11 close-foreign: only with chain evidence of a foreign transaction at the issuance's nonce
L12 forwarded client identity only from the configured gateway; spoofed headers ignored; address limits independent

    test_faucet_logic.py
"""
import http.client
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "faucet"))
import yapfaucet as yf  # noqa: E402

FAILS = []
ME = "tyap1" + "q" * 58
BOB = "tyap1" + "p" * 58
GEN = "ab" * 32


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


class FakeChain:
    def __init__(self):
        self.t = int(time.time() * 1000) - 2_000   # consensus time (ms), fresh
        self.h = 10
        self.nonce = 0
        self.balance = 10_000 * yf.YIP
        self.executed = {}          # nonce -> tx_id
        self.account_overrides = []  # list of dicts applied to the next account answers
        self.sign_rc = 0
        self.sent = []
        self.addr = ME
        self.tx_counter = 0
        self.upper_ids = False

    def faucet_address(self):
        return self.addr

    def net(self, *args, timeout=60):
        if args[:2] == ("query", "chain"):
            return 0, {"chain_id": "c-1", "genesis_hash": GEN, "height": str(self.h), "last_block_time_ms": str(self.t)}
        if args[:2] == ("query", "account"):
            a = {"address": args[2], "height": str(self.h), "exists": True,
                 "nonce": str(self.nonce if args[2] == ME else 0), "balance_yip": str(self.balance if args[2] == ME else 0)}
            if self.account_overrides and args[2] == ME:
                a.update(self.account_overrides.pop(0))
            return 0, a
        if args[:2] == ("query", "params"):
            return 0, {"min_fee_yip": "1000", "account_creation_fee_yip": "1000000"}
        if args[:2] == ("query", "executed"):
            n = int(args[3])
            if n in self.executed:
                tid = self.executed[n].upper() if self.upper_ids else self.executed[n]
                return 0, {"exists": True, "tx_id": tid, "executed_height": str(self.h)}
            return 0, {"exists": False}
        if args[:2] == ("query", "tx-id"):
            return 0, {"executed": True}
        if args[0] == "send":
            self.sent.append(open(args[1]).read().strip())
            return 0, {"status": "accepted_mempool"}
        raise AssertionError(args)

    def local(self, *args, timeout=60):
        if args[:2] == ("tx", "transfer"):
            if self.sign_rc:
                return self.sign_rc, "", "error: recipient must differ from the sender"
            a = dict(zip(args[2::2], args[3::2]))
            self.tx_counter += 1
            self._last = a
            open(a["--out"], "w").write(f"{self.tx_counter:064x}\n")
            return 0, "", ""
        if args[:2] == ("tx", "inspect"):
            a = self._last
            import hashlib
            raw = bytes.fromhex(open(args[2]).read().strip())
            out = {"kind": "signed_transaction", "type": "transfer", "chain_id": a["--chain-id"], "sender": ME,
                   "nonce": a["--nonce"], "expires_at_ms": a["--expires"], "to": a["--to"],
                   "amount": f"x ({a['--amount']} yip)", "fee": f"x ({a['--fee']} yip)", "signature": "valid",
                   "tx_id": f"{self.tx_counter:064x}", "hash": hashlib.sha256(raw).hexdigest().upper()}
            return 0, "".join(f"{k}: {v}\n" for k, v in out.items()), ""
        raise AssertionError(args)


def make(tmp, **over):
    inv = os.path.join(tmp, "inv.json")
    if not os.path.exists(inv):
        fd = os.open(inv, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b'{"version": 1, "invitations": []}')
        os.close(fd)
    c = {"rpc": "http://x:1", "chain_id": "c-1", "genesis_hash": GEN, "db": os.path.join(tmp, "f.sqlite"),
         "wallet_home": "/w", "password_file": "/p", "invitations_file": inv, "heartbeat_s": 3, "window_s": 63,
         "startup_quarantine": False}
    c.update(over)
    path = os.path.join(tmp, "c.json")
    json.dump(c, open(path, "w"))
    f = yf.Faucet(yf.load_config(path))
    f.chain = FakeChain()
    with f.db() as db:
        db.execute("BEGIN IMMEDIATE")
        f.set_meta(db, "balance_yip", f.chain.balance)
        db.execute("COMMIT")
    return f


def rows(f):
    with f.db() as db:
        return [dict(r) for r in db.execute("SELECT * FROM issuance ORDER BY id")]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        # L1 / L2
        f = make(tmp)
        check(f.admit("i1", "key-00001", ME, "c")[0] == 400, "L2 the faucet's own address refused")
        check(f.admit("i1", "key-00001", BOB, "c")[0] == 202, "L1 first request")
        check(f.admit("i2", "key-00002", "tyap1" + "z" * 58, "c")[0] == 202, "L1 second request")
        f.chain.sign_rc = 2
        f.tick()
        r = rows(f)
        check(r[0]["status"] == "REFUSED" and "refused to sign" in r[0]["reason"], f"L1 refused: {r[0]}")
        f.chain.sign_rc = 0
        f.tick()
        check(rows(f)[1]["status"] in ("SIGNED", "SENT"), f"L1 the queue continues: {rows(f)[1]}")
        # L9 upper-case tx_id from the node: matched, executed
        with f.db() as db:
            tid = db.execute("SELECT tx_id FROM attempt ORDER BY id DESC LIMIT 1").fetchone()[0]
        f.chain.executed[0] = tid
        f.chain.nonce = 1
        f.chain.upper_ids = True
        f.tick()
        check(rows(f)[1]["status"] == "EXECUTED" and not f.halted(), f"L9 upper-case tx_id matched: {rows(f)[1]}")
        f.chain.upper_ids = False

    with tempfile.TemporaryDirectory() as tmp:
        # L3 lower nonce in the proof observation
        f = make(tmp)
        f.admit("i1", "key-00001", BOB, "c")
        f.tick()
        att = rows(f)[0]
        f.chain.nonce = 0
        with f.db() as db:
            exp = db.execute("SELECT expires_at_ms FROM attempt").fetchone()[0]
        f.chain.t = exp + 1
        f.chain.h += 5
        # first account read (tick) is consistent; the proof read reports a lower nonce
        f.chain.nonce = 0
        with f.db() as db:
            db.execute("UPDATE issuance SET nonce = 1 WHERE id = ?", (att["id"],))
            db.execute("UPDATE attempt SET nonce = 1")
        f.chain.account_overrides = [{"nonce": "1"}, {"nonce": "0"}]
        try:
            f.tick()
            halted = False
        except yf.Halt as h:
            halted = "below the issued nonce" in str(h)
        check(halted, "L3 a lower nonce in the proof observation halts")
        with f.db() as db:
            n_att = db.execute("SELECT COUNT(*) FROM attempt").fetchone()[0]
        check(n_att == 1, "L3 no replacement on inconsistent evidence")

    with tempfile.TemporaryDirectory() as tmp:
        # L4 halt between signing and recording
        f = make(tmp)
        f.admit("i1", "key-00001", BOB, "c")
        orig = f.chain.local

        def local_then_halt(*args, **kw):
            r = orig(*args, **kw)
            if args[:2] == ("tx", "inspect"):
                f.halt("operator test")
            return r
        f.chain.local = local_then_halt
        f.tick()
        with f.db() as db:
            n_att = db.execute("SELECT COUNT(*) FROM attempt").fetchone()[0]
        check(n_att == 0 and f.chain.sent == [] and rows(f)[0]["status"] == "QUEUED",
              "L4 halted while signing: nothing recorded or sent")

    with tempfile.TemporaryDirectory() as tmp:
        # L5 replacement without funds
        f = make(tmp)
        f.admit("i1", "key-00001", BOB, "c")
        f.tick()
        with f.db() as db:
            exp = db.execute("SELECT expires_at_ms FROM attempt").fetchone()[0]
        f.chain.t, f.chain.h = exp + 1, f.chain.h + 3
        f.chain.balance = 5 * yf.YIP
        f.tick()
        with f.db() as db:
            n_att = db.execute("SELECT COUNT(*) FROM attempt").fetchone()[0]
            proof = db.execute("SELECT proof_height FROM attempt").fetchone()[0]
        check(n_att == 1 and proof is not None and not f.halted(), "L5 proven, but no unfunded replacement")

    with tempfile.TemporaryDirectory() as tmp:
        # L6 the worker survives a halt that cannot be persisted at once
        f = make(tmp)
        calls = {"n": 0}
        real_halt = f.halt

        def flaky(reason):
            calls["n"] += 1
            if calls["n"] == 1:
                raise sqlite3.OperationalError("database is locked")
            real_halt(reason)
        f.halt = flaky
        raised = {"n": 0}

        def tick_once():
            if raised["n"] == 0:
                raised["n"] += 1
                raise yf.Halt("test halt")
        f.tick = tick_once
        f.c["poll_s"] = 0
        th = threading.Thread(target=f.run_forever, daemon=True)
        th.start()
        deadline = time.time() + 5
        while time.time() < deadline:
            with f.db() as db:
                if f.meta(db, "halted"):
                    break
            time.sleep(0.05)
        f.stop.set()
        th.join(5)
        with f.db() as db:
            check(f.meta(db, "halted") == "test halt" and calls["n"] >= 2, "L6 halt persisted on retry; worker alive")

    with tempfile.TemporaryDirectory() as tmp:
        # L7 unreadable invitations
        f = make(tmp)
        os.chmod(f.c["invitations_file"], 0o644)
        os.utime(f.c["invitations_file"], (time.time() + 5, time.time() + 5))
        check(f.inv.check("anything") is None, "L7 unreadable (world-readable) invitations refuse")

    with tempfile.TemporaryDirectory() as tmp:
        # L8 startup quarantine
        f = make(tmp, startup_quarantine=True)
        f.admit("i1", "key-00001", BOB, "c")
        f.tick()
        check(rows(f)[0]["status"] == "QUEUED" and f.quarantine_until_ms == f.chain.t + 63_000,
              "L8 nothing signed during the quarantine")
        f.chain.t += 63_000
        f.tick()
        check(rows(f)[0]["status"] == "QUEUED", "L8 still quarantined at exactly start + window (strict)")
        f.chain.t += 1
        f.tick()
        check(rows(f)[0]["status"] in ("SIGNED", "SENT"), "L8 signing after the quarantine")

    with tempfile.TemporaryDirectory() as tmp:
        # L11 close-foreign requires chain evidence
        f = make(tmp)
        f.admit("i1", "key-00001", BOB, "c")
        f.tick()
        iid = rows(f)[0]["id"]
        try:
            f.close_foreign(iid, "x")
            check(False, "L11 refused while the nonce is unconsumed")
        except yf.ConfigError:
            pass
        f.chain.nonce = 1
        f.chain.executed[0] = "f" * 64
        f.close_foreign(iid, "foreign transfer verified")
        with f.db() as db:
            check(rows(f)[0]["status"] == "HALTED" and f.meta(db, "next_nonce") == "1", "L11 closed as HALTED")

    with tempfile.TemporaryDirectory() as tmp:
        # L10 HTTP: X-Forwarded-For not trusted by default; non-ASCII Content-Length
        f = make(tmp, client_rate_per_minute=2)
        srv = yf.Server(("127.0.0.1", 0), yf.make_handler(f))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        def post(xff, length=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.putrequest("POST", "/v1/requests")
            c.putheader("X-Forwarded-For", xff)
            c.putheader("Content-Length", length or "2")
            c.endheaders()
            c.send(b"{}")
            return c.getresponse().status
        codes = [post(f"10.0.0.{i}") for i in range(4)]
        check(codes.count(429) >= 2, f"L10 spoofed X-Forwarded-For does not evade the client limit: {codes}")
        f.client_hits.clear()
        check(post("x", "²".encode().decode("latin-1")) in (400, 401, 413), "L10 non-ASCII Content-Length")
        srv.shutdown()

    with tempfile.TemporaryDirectory() as tmp:
        # L12 forwarded identity only from the configured gateway; address limits independent of it
        try:
            make(tmp, trust_forwarded_for=True)
            check(False, "L12 trust without trusted_proxies must be refused")
        except yf.ConfigError:
            pass
        for proxies, expect_spread in ((["127.0.0.1"], True), (["192.0.2.1"], False)):
            f = make(tmp, client_rate_per_minute=2, trust_forwarded_for=True, trusted_proxies=proxies)
            srv = yf.Server(("127.0.0.1", 0), yf.make_handler(f))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            port = srv.server_address[1]

            def post2(xff):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("POST", "/v1/requests", b"{}", {"X-Forwarded-For": xff, "Content-Length": "2"})
                return c.getresponse().status
            codes = [post2(f"10.9.0.{i}") for i in range(4)]
            if expect_spread:
                check(429 not in codes, f"L12 behind the trusted gateway each real client has its own limit: {codes}")
            else:
                check(codes.count(429) >= 2, f"L12 a header from an untrusted peer is ignored (spoofing): {codes}")
            srv.shutdown()
        f = make(tmp)
        check(f.admit("i1", "key-0000a", BOB, "10.0.0.1")[0] == 202 and f.admit("i2", "key-0000b", BOB, "10.0.0.2")[0] == 429,
              "L12 the per-address limit does not depend on the client identity")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("faucet logic: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
