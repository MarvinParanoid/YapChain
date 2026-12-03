#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Integration contract v1, clarification revision 1 (M2.8.5a): the consumer procedures against the real `yap` CLI
and a deterministic node model.

The node model serves blocks, state and the node-local history computed by the independent reference
(tools/refgen: exec_ref, the same code that produces test-vectors/blocks.json, whose `repeated_inclusion` scenario
the C++ engine is checked against in tests/vectors/blocks_vectors_test.cpp). Its CometBFT hash index follows
CometBFT v0.40.0 exactly: state/txindex/indexer_service.go calls kv.TxIndex.AddBatch, which overwrites the hash
entry with every later inclusion of the same bytes (state/txindex/kv/kv.go, AddBatch).

Repeated inclusions of identical bytes exist only in decided blocks that an honest ProcessProposal rejects
(protocol.md §10, ADR-0010: ≥ 1/3 Byzantine voting power or an implementation bug). They cannot be produced on a
live honest network; see tests/integration/test_live_contract.py C8–C9 for the live side.

D1 fail-then-success: the superseded hash-only scan credits twice (negative control); the corrected scan once
D2 success-then-failure (the canonical repeated_inclusion vector): the hash index reports a later failure for an
   executed transaction; the superseded scan misses deposits; the corrected scan credits each one exactly once
D3 idempotency: repeated and overlapping scans, a crash inside the block transaction, restart
D4 conflicting or missing evidence stops the scan without a credit
N1 non-execution observation: strict time, account height ≥ proof height, missing/inconsistent heights, failures
E1 exit 0: accepted_mempool is not finality; exit 6 from a query after an ambiguous broadcast proves nothing
I1 financial-service identity profile: chain id and genesis hash both mandatory, mismatch refused

    test_contract_consumer.py <yap>
"""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tests", "integration"))
sys.path.insert(0, os.path.join(ROOT, "tools", "refgen"))
from mock_rpc import MockRpc, chain_answer, query_result, status_result  # noqa: E402
import bech32m_ref  # noqa: E402
import contract_consumer as cc  # noqa: E402
import exec_ref  # noqa: E402
import refgen  # noqa: E402
import state_ref  # noqa: E402
import tx_ref  # noqa: E402

FAILS = []
CHAIN = refgen.CHAIN_ID
YAP = refgen.YAP
CODES = {"OK": 0, "ERR_EXPIRED": 8, "ERR_NONCE": 10, "ERR_INSUFFICIENT_FUNDS": 11, "ERR_CREATION_FEE": 28}


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


def addr(aid):
    return bech32m_ref.encode_address("tyap", aid)


class NodeModel:
    """Re-executes a reference scenario block by block and keeps a snapshot per height."""

    def __init__(self, sc):
        self.g = sc.g
        self.genesis_hash = state_ref.genesis_hash(sc.g).hex()
        chain = exec_ref.Chain(sc.g)
        self.blocks = {}
        self.snap = {}
        for b in sc.blocks:
            h = int(b["height"])
            votes = [(bytes.fromhex(v["address"]), int(v["power"]), v["flag"]) for v in b["last_commit"]]
            txs = [bytes.fromhex(t) for t in b["txs"]]
            codes, root, _ = chain.execute_block(h, int(b["time_ms"]), votes, txs)
            assert codes == b["codes"] and root.hex() == b["state_root"], "the scenario replays identically"
            self.blocks[h] = {"time_ms": int(b["time_ms"]), "txs": txs, "codes": codes}
            self.snap[h] = {"accounts": copy.deepcopy(chain.accounts), "inclusions": copy.deepcopy(chain.inclusions),
                            "executed": copy.deepcopy(chain.executed), "root": root}
        self.tip = max(self.blocks)
        self.over = {}

    def kv_index(self):
        """CometBFT v0.40.0 AddBatch: every inclusion overwrites the hash entry, in block order."""
        idx = {}
        for h in range(1, self.tip + 1):
            for i, (t, c) in enumerate(zip(self.blocks[h]["txs"], self.blocks[h]["codes"])):
                idx[hashlib.sha256(t).hexdigest().upper()] = (h, i, CODES[c], t)
        return idx

    def handler(self, method, p):
        tip, over = self.tip, self.over
        if over.get("down") == method or over.get("down") == "*":
            return ("close",)
        if method == "status":
            return ("result", status_result(CHAIN, tip))
        if method == "broadcast_tx_sync":
            raw = base64.b64decode(p["tx"])
            if over.get("broadcast") == "close":
                return ("close",)
            return ("result", {"code": 0, "log": "", "hash": hashlib.sha256(raw).hexdigest().upper()})
        if method == "abci_query":
            path = p["path"]
            if over.get("down_path") and path.startswith(over["down_path"]):
                return ("close",)
            if path == "/chain":
                a = chain_answer(CHAIN, tip, block_time_ms=self.blocks[tip]["time_ms"])
                a["genesis_hash"] = self.genesis_hash
                return ("result", query_result(a, tip))
            if path == "/params":
                return ("result", query_result({"min_fee": "1000", "account_creation_fee": "1000000",
                                                "max_tx_ttl_ms": "3600000"}, tip))
            if path.startswith("/account/"):
                a = path[len("/account/"):]
                aid = bytes(bech32m_ref.decode_address(a.encode(), "tyap"))
                acct = self.snap[tip]["accounts"].get(aid)
                ans = {"address": over.get("account_address", a), "account_id": aid.hex(), "exists": acct is not None,
                       "balance": str(acct["balance"] if acct else 0), "nonce": str(acct["nonce"] if acct else 0)}
                r = query_result(ans, tip + over.get("account_height_delta", 0))
                if over.get("account_no_height"):
                    del r["response"]["height"]
                return ("result", r)
            if path.startswith("/tx/"):
                tid = bytes.fromhex(path[4:])
                incs = self.snap[tip]["inclusions"].get(tid, [])
                return ("result", query_result({"tx_id": path[4:], "executed": any(c == "OK" for _, _, c in incs),
                                                "inclusions": [{"height": str(h), "index": i, "code": CODES[c],
                                                                "code_name": c} for h, i, c in incs]}, tip))
            if path.startswith("/executed/"):
                a, n = path[len("/executed/"):].split("/")
                aid = bytes(bech32m_ref.decode_address(a.encode(), "tyap"))
                ex = self.snap[tip]["executed"].get((aid, int(n)))
                ans = {"sender": a, "nonce": n, "exists": ex is not None}
                if ex:
                    ans.update(tx_id=ex[0].hex(), height=str(ex[1]), index=ex[2])
                return ("result", query_result(ans, tip))
        if method == "tx":
            hx = base64.b64decode(p["hash"]).hex().upper()
            hit = self.kv_index().get(hx)
            if hit is None:
                return ("error", -32603, "Internal error", f"tx ({hx}) not found")
            h, i, code, t = hit
            return ("result", {"hash": hx, "height": str(h), "index": i, "tx_result": {"code": code, "log": ""},
                               "tx": base64.b64encode(t).decode()})
        if method == "block":
            h = int(p.get("height") or tip)
            if h > tip or h not in self.blocks:
                return ("error", -32603, "Internal error", f"height {h} must be less than or equal to {tip}")
            return ("result", {"block_id": {"hash": "CC" * 32},
                               "block": {"header": {"chain_id": CHAIN, "height": str(h), "time": "t",
                                                    "app_hash": "DD" * 32, "last_results_hash": "E3" * 32,
                                                    "proposer_address": "EE" * 20},
                                         "data": {"txs": [base64.b64encode(t).decode() for t in self.blocks[h]["txs"]]},
                                         "last_commit": {"signatures": [{}, {}, {}, {}]}}})
        return ("error", -32601, "Method not found", "")


def scenario_fail_then_success():
    """Built with the reference (not a canonical vector): failure at h2, funding at h3, the same bytes at h4."""
    sc = refgen.Scenario("fail_then_success",
                         refgen.reference_genesis(extra_accounts=[(refgen.uid(0), 5 * YAP), (refgen.uid(3), 1000)]))
    sc.block([])
    poor = refgen.transfer(3, refgen.uid(0), YAP, 0, sc=sc)
    assert sc.block([poor]) == ["ERR_INSUFFICIENT_FUNDS"]
    assert sc.block([refgen.transfer(0, refgen.uid(3), YAP, 0, sc=sc)]) == ["OK"]
    assert sc.block([poor]) == ["OK"]
    return sc, poor


def main(yap):
    with tempfile.TemporaryDirectory() as home:
        def make_cli(url, chain=CHAIN, genesis=None):
            def cli(*args):
                cmd = [yap, "--home", home, "network", "--rpc", url, "--chain-id", chain]
                if genesis:
                    cmd += ["--genesis-hash", genesis]
                r = subprocess.run(cmd + list(args) + ["--json"], capture_output=True, text=True, timeout=60,
                                   stdin=subprocess.DEVNULL)
                try:
                    return r.returncode, json.loads(r.stdout)
                except ValueError:
                    return r.returncode, {"_unparsed": r.stdout, "_stderr": r.stderr}
            return cli

        # ------------------------------------------------------------------------------------------ D1
        sc1, poor = scenario_fail_then_success()
        m1 = NodeModel(sc1)
        watched = {addr(refgen.uid(0))}
        poor_id = tx_ref.tx_id(poor).hex()
        with MockRpc(m1.handler) as m:
            cli = make_cli(m.url, genesis=m1.genesis_hash)
            rc, t = cli("tx", hashlib.sha256(poor).hexdigest().upper())
            check(rc == 0 and t["height"] == "4" and t["code"] == "0",
                  f"D1: the hash index resolves h2's bytes to the later success at h4: {rc} {t}")
            rc, hist = cli("query", "tx-id", poor_id)
            check([(x["height"], x["index"], x["code"]) for x in hist["inclusions"]] == [("2", "0", "11"), ("4", "0", "0")],
                  f"D1: the native history distinguishes both inclusions: {hist}")
            legacy = cc.LegacyHashScanner(cli, watched)
            legacy.scan(1, m1.tip)
            check([c[:2] for c in legacy.credited] == [(poor_id, 2), (poor_id, 4)],
                  f"D1 negative control: the superseded procedure credits one deposit twice: {legacy.credited}")
            db = os.path.join(home, "d1.sqlite")
            s = cc.DepositScanner(db, cli, watched)
            s.scan_to(m1.tip)
            cr = s.credits()
            check(len(cr) == 1 and cr[0][0] == poor_id and cr[0][4] == YAP and (cr[0][5], cr[0][6]) == (4, 0),
                  f"D1: the corrected procedure credits only the successful inclusion (4, 0): {cr}")
            bal = m1.snap[4]["accounts"][refgen.uid(0)]["balance"] - m1.snap[1]["accounts"][refgen.uid(0)]["balance"]
            check(bal == YAP - YAP - 1000, f"D1: reference balance of the depositee: +1 YAP received, 1 YAP + fee sent: {bal}")
            check(m1.snap[4]["accounts"][refgen.uid(3)]["nonce"] == 1, "D1: exactly one state transition of the sender")

            # -------------------------------------------------------------------------------------- D3
            s.rescan(1, m1.tip)
            s.rescan(2, 4)
            check(len(s.credits()) == 1, f"D3: repeated and overlapping scans add nothing: {s.credits()}")
            s.close()
            db2 = os.path.join(home, "d3.sqlite")
            s2 = cc.DepositScanner(db2, cli, watched)
            s2.crash_after = 1
            try:
                s2.scan_to(m1.tip)
                check(False, "D3: the simulated crash fired")
            except cc.SimulatedCrash:
                pass
            check(s2.credits() == [] and s2.next_height() == 4,
                  f"D3: a crash inside block 4's transaction keeps neither its credit nor its cursor: "
                  f"{s2.credits()} {s2.next_height()}")
            s2.close()
            s3 = cc.DepositScanner(db2, cli, watched)       # restart on the same database
            s3.scan_to(m1.tip)
            s3.rescan(1, m1.tip)
            check(len(s3.credits()) == 1 and s3.next_height() == 5, f"D3: restart credits once: {s3.credits()}")
            s3.close()

            # -------------------------------------------------------------------------------------- N1
            sender = addr(refgen.uid(3))
            m1.tip = 3
            t3 = m1.blocks[3]["time_ms"]
            v, d = cc.observe_non_execution(cli, sender, 0, t3)
            check(v == "UNKNOWN" and "not past" in d, f"N1: T == expires_at_ms is not a proof (strict >): {v} {d}")
            v, d = cc.observe_non_execution(cli, sender, 0, t3 - 1)
            check(v == "NOT_EXECUTED" and d["height"] == 3 and d["account_nonce"] == 0, f"N1: proof at height 3: {v} {d}")
            m1.over = {"account_height_delta": -1}
            v, d = cc.observe_non_execution(cli, sender, 0, t3 - 1)
            check(v == "UNKNOWN" and "below the proof height" in d, f"N1: account observed below H: {v} {d}")
            m1.over = {"account_no_height": True}
            v, d = cc.observe_non_execution(cli, sender, 0, t3 - 1)
            check(v == "UNKNOWN", f"N1: an account answer without a height is not a proof: {v} {d}")
            m1.over = {"account_address": addr(refgen.uid(1))}
            v, d = cc.observe_non_execution(cli, sender, 0, t3 - 1)
            check(v == "UNKNOWN", f"N1: an answer for another address is inconsistent: {v} {d}")
            m1.over = {"down": "abci_query"}
            v, d = cc.observe_non_execution(cli, sender, 0, t3 - 1)
            check(v == "UNKNOWN", f"N1: a failed query is not a proof: {v} {d}")
            m1.over = {}
            m1.tip = 4
            v, d = cc.observe_non_execution(cli, sender, 0, m1.blocks[4]["time_ms"] - 1)
            check(v == "EXECUTED_TX" and d == poor_id, f"N1: a used nonce names its executing transaction: {v} {d}")
            m1.tip = 1
            rc, t = cli("tx", hashlib.sha256(poor).hexdigest().upper())
            check(rc == 7, f"N1: an empty hash index (exit 7) is not a proof: {rc}")
            v, d = cc.observe_non_execution(cli, sender, 0, m1.blocks[1]["time_ms"])
            check(v == "UNKNOWN", f"N1: a missing index entry with T not past the expiry proves nothing: {v}")
            m1.tip = 4

            # -------------------------------------------------------------------------------------- E1
            fresh = refgen.transfer(0, refgen.uid(5), YAP, 1, fee=refgen.CREATE_FEE, expires=m1.blocks[4]["time_ms"] + 600_000)
            fpath = os.path.join(home, "fresh.hex")
            with open(fpath, "w") as f:
                f.write(fresh.hex() + "\n")
            rc, r = cli("send", fpath)
            check(rc == 0 and r["status"] == "accepted_mempool" and cc.classify_send(rc, r) == "PENDING",
                  f"E1: exit 0 accepted_mempool is not final: {rc} {r}")
            fund = sc1.blocks[2]["txs"][0]
            fund_path = os.path.join(home, "fund.hex")
            with open(fund_path, "w") as f:
                f.write(fund + "\n")
            rc, r = cli("send", fund_path, "--wait", "--wait-timeout", "5", "--poll-ms", "100")
            check(rc == 0 and r["status"] == "finalized" and cc.classify_send(rc, r) == "FINAL",
                  f"E1: exit 0 finalized is final: {rc} {r}")
            m1.over = {"broadcast": "close"}
            rc, r = cli("send", fpath)
            state = cc.classify_send(rc, r)
            check(rc == 8 and state == "UNKNOWN", f"E1: a broadcast without an answer is ambiguous: {rc} {r}")
            m1.over = {"down": "*"}
            rc2, _ = cli("tx", hashlib.sha256(fresh).hexdigest().upper())
            check(rc2 == 6 and cc.after_query_failure(state) == "UNKNOWN",
                  f"E1: exit 6 from a later query leaves the earlier broadcast UNKNOWN: {rc2}")
            m1.over = {}

            # -------------------------------------------------------------------------------------- I1
            for ch, gh, why in ((CHAIN, None, "genesis hash missing"), (None, m1.genesis_hash, "chain id missing"),
                                (CHAIN, "0" * 64, "genesis mismatch")):
                try:
                    cc.require_identity(make_cli(m.url), ch, gh)
                    check(False, f"I1: {why} must be refused")
                except cc.Refused:
                    pass
            try:
                cc.require_identity(make_cli(m.url, chain="yapchain-other-1"), "yapchain-other-1", m1.genesis_hash)
                check(False, "I1: another chain id must be refused")
            except cc.Refused:
                pass
            check(cc.require_identity(make_cli(m.url), CHAIN, m1.genesis_hash)["genesis_hash"] == m1.genesis_hash,
                  "I1: matching identity accepted")
            rc, _ = make_cli(m.url, genesis="0" * 64)("query", "chain")
            check(rc == 10, f"I1: the CLI's own genesis pin refuses a mismatch (exit 10): {rc}")

        # ------------------------------------------------------------------------------------------ D2
        sc2 = refgen.scenario_repeated_inclusion()
        canonical = json.load(open(os.path.join(ROOT, "test-vectors", "blocks.json")))
        vec = [s for s in canonical["vectors"]["scenarios"] if s["name"] == "repeated_inclusion"][0]
        check(sc2.to_json() == vec, "D2: the scenario is the canonical vector the C++ engine is checked against")
        m2 = NodeModel(sc2)
        u = refgen.uid
        watched2 = {addr(u(0)), addr(u(1)), addr(u(3))}
        rich = bytes.fromhex(vec["blocks"][1]["txs"][1])
        poor2 = bytes.fromhex(vec["blocks"][1]["txs"][0])
        fund2 = bytes.fromhex(vec["blocks"][2]["txs"][0])
        with MockRpc(m2.handler) as m:
            cli = make_cli(m.url, genesis=m2.genesis_hash)
            rc, t = cli("tx", hashlib.sha256(rich).hexdigest().upper())
            check(rc == 9 and t["status"] == "finalized_failed" and t["height"] == "5",
                  f"D2: the hash index reports a later failed inclusion of an executed transaction: {rc} {t}")
            rc, e = cli("query", "executed", addr(u(0)), "0")
            check(e["tx_id"] == tx_ref.tx_id(rich).hex() and e["executed_height"] == "2",
                  f"D2: the native executed index keeps the success at (2, 1): {e}")
            legacy = cc.LegacyHashScanner(cli, watched2)
            legacy.scan(1, m2.tip)
            check([c[0] for c in legacy.credited] == [tx_ref.tx_id(fund2).hex()],
                  f"D2 negative control: the superseded procedure misses two executed deposits: {legacy.credited}")
            s = cc.DepositScanner(os.path.join(home, "d2.sqlite"), cli, watched2)
            s.scan_to(m2.tip)
            s.rescan(1, m2.tip)
            got = [(c[0], c[5], c[6]) for c in s.credits()]
            want = [(tx_ref.tx_id(rich).hex(), 2, 1), (tx_ref.tx_id(fund2).hex(), 3, 0), (tx_ref.tx_id(poor2).hex(), 4, 0)]
            check(got == want, f"D2: each executed deposit credited exactly once at its successful inclusion: {got}")
            total = sum(c[4] for c in s.credits())
            check(total == 2 * YAP + YAP + YAP, f"D2: credited amounts equal the reference transfers: {total}")
            check(m2.snap[5]["root"].hex() == vec["blocks"][4]["state_root"], "D2: reference state root at the tip")
            s.close()

            # -------------------------------------------------------------------------------------- D4
            s = cc.DepositScanner(os.path.join(home, "d4.sqlite"), cli, watched2)
            m2.over = {"down_path": "/tx/"}
            try:
                s.scan_to(m2.tip)
                check(False, "D4: missing history must stop the scan")
            except cc.ScanStopped as e:
                check(e.height == 2 and s.credits() == [] and s.next_height() == 2,
                      f"D4: stopped at height 2 without a credit or cursor move: {e} {s.credits()}")
            m2.over = {}
            s.db.execute("INSERT INTO credit VALUES (?, ?, 0, ?, 5, 9, 9)",
                         ("ff" * 32, addr(u(0)), addr(u(1))))   # a conflicting record for (sender u0, nonce 0)
            try:
                s.scan_to(m2.tip)
                check(False, "D4: conflicting (sender, nonce) evidence must stop the scan")
            except cc.ScanStopped as e:
                check("conflicting" in e.reason and s.next_height() == 2, f"D4: conflict refused: {e}")
            s.close()

    if FAILS:
        print(f"{len(FAILS)} check(s) failed", file=sys.stderr)
        return 1
    print("CONTRACT CONSUMER PROCEDURES: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
