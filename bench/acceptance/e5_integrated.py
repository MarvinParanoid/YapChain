#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""M2.8.4e E5 — final integrated acceptance on one network at the production cadence (heartbeat 5 min,
settlement period 1 h), protocol v2.

    e5_integrated.py --profile p4f --base DIR [--load-rounds 12]

Steps (each a check; any failure fails the run):
  I1  v2 identity: chain id, genesis hash and protocol version agree between abci_info, /chain, the CLI and the
      genesis; the CLI with another expected chain id refuses (exit 10).
  I2  v1 rejection: a genuine v1 transaction (test-vectors/v1) and a v2-layout transaction with version 1 are refused
      by CheckTx on every node and never included.
  I3  CLI: network status / info / query chain / params / balance / account / block / tx, transfer creating an
      account with --wait, burn with --wait, the same signed bytes sent again (never executed twice), network wait.
  I4  reference-signed load (new accounts) with crashes: SIGKILL of a whole validator and of the full node during
      the load, restart; every accepted transaction executed exactly once (unless lost with a crashed mempool and
      superseded), across at least one settlement boundary.
  I5  D17 completeness on every node: every included transaction resolves through /tx/<tx_id> (one inclusion,
      height, code 0, executed) and /executed/<sender>/<nonce>; an unknown tx_id has no inclusion.
  I6  D17 reconstruction: validator-2's application database is moved aside (nothing deleted); CometBFT replays the
      chain into an empty database; its D17 answers equal node 0's for every transaction.
  I7  storage monitoring and expansion: `yap storage status` on a running node; validator-1 stopped, `yap storage
      expand` to a larger map, restarted: status shows the new map, the node signs again.
  I8  final verification (acc.final_verify): same chain, the independent model and reference roots at every height
      and at every node's durable tip, issuance and settlements, verify-state (supply invariants, D17 indexes) and
      D16 verify-history of every node; no secrets in logs.
Signing protections and backup/restore are exercised by E3 / E4 and the container suite (not repeated here).
"""
import argparse
import json
import os
import subprocess
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import acc  # noqa: E402
from acc import livenet, ln, check, Fail, Net, Model, wait_until  # noqa: E402
sys.path.insert(0, os.path.join(acc.ROOT, "scripts", "ops"))
import recovery  # noqa: E402
import test_live_storage as tls  # noqa: E402
import test_live_recovery as tlr  # noqa: E402
import tx_ref  # noqa: E402


def cli(net, *args, home=None, ok=(0,)):
    cmd = [net.yap, "--home", home or net.info["wallet_home"], "--password-file", net.info["password_file"], *args]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    check(r.returncode in ok, f"{' '.join(args[:4])}… -> {r.returncode}\n{r.stdout[-800:]}{r.stderr[-800:]}")
    return r


def net_args(net, node, chain_id=None):
    return ["network", "--rpc", node.meta["rpc"], "--chain-id", chain_id or net.info["chain_id"], "--json"]


def jcli(net, node, *args, ok=(0,), chain_id=None):
    r = cli(net, *net_args(net, node, chain_id), *args, ok=ok)
    try:
        return r.returncode, json.loads(r.stdout)
    except ValueError:
        return r.returncode, {"raw": r.stdout}


def d17(node, tx_bytes, sender_addr, nonce):
    tid = tx_ref.tx_id(tx_bytes).hex()
    _, t = node.query("/tx/" + tid)
    _, e = node.query(f"/executed/{sender_addr}/{nonce}")
    return tid, t, e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="p4f", choices=sorted(acc.PROFILES))
    ap.add_argument("--base", required=True)
    ap.add_argument("--load-rounds", type=int, default=12)
    ap.add_argument("--no-settlement-wait", action="store_true", help="smoke runs only; the acceptance run waits")
    a = ap.parse_args()
    b = acc.binaries()
    validators, full = acc.PROFILES[a.profile]
    check(validators == 4 and full == 1, "E5 runs on p4f (crash of one of four validators keeps the quorum)")
    out = os.path.join(os.path.abspath(a.base), a.profile)
    acc.prepare_dir(out)
    d = os.path.join(out, "net")
    result = {"experiment": "E5", "profile": a.profile, "settlement_wait": not a.no_settlement_wait, "heartbeat": acc.HEARTBEAT, "provenance": acc.provenance(b),
              "started": time.time(), "status": "running", "steps": {}}
    acc.write_json(os.path.join(out, "result.json"), result)
    R = result["steps"]
    livenet.N = validators
    net = None
    try:
        senders = [tls.Sender(k) for k in range(tls.SENDERS)]
        net = Net(d, b["yap"], b["yapd"], b["cometbft"], timeout_commit="1s", heartbeat=acc.HEARTBEAT,
                  extra_accounts={s.addr: tls.SENDER_BALANCE for s in senders})
        fn = net.add_full_node()
        for n in net.nodes:
            n.start()
        net.wait_height(1, timeout=120)
        model = Model(net)
        v0, v1, v2, v3 = net.validators
        g = net.yap_genesis()

        # I1 identity
        info = {n.i: n.rpc("abci_info")["response"] for n in net.nodes}
        _, chain = v0.query("/chain")
        rc, st = jcli(net, fn, "status")
        rc_bad, _ = jcli(net, fn, "status", ok=(10,), chain_id="yapchain-testnet-1")
        check(chain["chain_id"] == g["chain_id"] == net.info["chain_id"] and st.get("chain_id") == g["chain_id"],
              f"chain identity {chain['chain_id']} / {g['chain_id']} / {st.get('chain_id')}")
        check(chain["genesis_hash"] == net.info["genesis_hash"], f"genesis hash {chain['genesis_hash']}")
        vers = {i: (x.get("app_version"), x.get("version")) for i, x in info.items()}
        check(len(set(vers.values())) == 1, f"app versions differ {vers}")
        R["I1_identity"] = {"chain_id": chain["chain_id"], "genesis_hash": chain["genesis_hash"],
                            "abci_info": info[0], "cli_status": st, "other_chain_id_exit": rc_bad}

        # I2 v1 rejection
        v1vec = json.load(open(os.path.join(acc.ROOT, "test-vectors", "v1", "tx.json")))["vectors"]["encode"][0]
        codes_v1 = {str(n): livenet.broadcast_result(n, v1vec["tx_hex"]) for n in net.nodes}
        body = {"version": 1, "chain_id": net.info["chain_id"], "sender_pubkey": senders[0].pub, "nonce": 0,
                "fee": acc.FEE, "expires_at_ms": acc.chain_time_ms(v0) + acc.TTL_MS, "memo": b"",
                "payload": {"type": "burn", "amount": 1}}
        raw = tx_ref.encode_body(body) + tx_ref.ed.sign(senders[0].seed, tx_ref.TX_PREFIX + tx_ref.encode_body(body))
        codes_ver1 = {str(n): livenet.broadcast_result(n, raw.hex()) for n in net.nodes}
        check(all(c not in (0, "cache") for c in codes_v1.values()), f"a v1 transaction accepted: {codes_v1}")
        check(all(c not in (0, "cache") for c in codes_ver1.values()), f"version-1 transaction accepted: {codes_ver1}")
        R["I2_v1_rejection"] = {"v1_vector_codes": codes_v1, "version1_v2_layout_codes": codes_ver1}

        # I3 CLI flows
        cli_rec = {}
        cli_rec["info_peers"] = len(jcli(net, fn, "info")[1].get("peers", []) or [])
        cli_rec["chain"] = jcli(net, v0, "query", "chain")[1]
        cli_rec["params"] = jcli(net, v0, "query", "params")[1]
        to_id, to_addr = acc.new_account("e5-cli", 0)
        f_out = os.path.join(out, "cli-transfer.hex")
        rc, tr = jcli(net, fn, "transfer", "--from", "alice", "--to", to_addr, "--amount", "2500000", "--max-fee",
                      "2YAP", "--out", f_out, "--yes", "--wait", "--wait-timeout", "600")
        tx_hex = open(f_out).read().strip()
        bodyd, _ = tx_ref.decode_tx(bytes.fromhex(tx_hex))
        model.register_raw(tx_hex, "transfer", net.addresses["alice"], 2_500_000, bodyd["fee"], to_addr)
        check(tr.get("status") == "finalized" and bodyd["fee"] == acc.FEE + acc.CREATION_FEE,
              f"CLI transfer creating an account: {tr}, fee {bodyd['fee']}")
        rc, again = jcli(net, v1, "send", f_out, ok=(0, 2, 8))
        cli_rec["send_same_bytes_again"] = {"exit": rc, "status": again.get("status")}
        check(again.get("status") in ("finalized", "already_known"), f"resend of executed bytes: {again}")
        b_out = os.path.join(out, "cli-burn.hex")
        rc, br = jcli(net, v2, "burn", "--from", "bob", "--amount", "7000", "--out", b_out, "--yes", "--wait",
                      "--wait-timeout", "600")
        bhex = open(b_out).read().strip()
        model.register_raw(bhex, "burn", net.addresses["bob"], 7_000, tx_ref.decode_tx(bytes.fromhex(bhex))[0]["fee"])
        check(br.get("status") == "finalized", f"CLI burn: {br}")
        th = tr.get("hash")
        cli_rec["tx"] = jcli(net, v3, "tx", th)[1]
        cli_rec["wait"] = jcli(net, v0, "wait", th)[1]
        cli_rec["block"] = jcli(net, v0, "query", "block", str(cli_rec["tx"].get("height")))[1]
        cli_rec["balance_new"] = jcli(net, fn, "query", "balance", to_addr)[1]
        cli_rec["account_bob"] = jcli(net, fn, "query", "account", net.addresses["bob"])[1]
        check(cli_rec["balance_new"].get("balance_yip") == "2500000", f"balance via CLI {cli_rec['balance_new']}")
        check(th.lower() in json.dumps(cli_rec["block"]).lower(), "the block via CLI does not list the transfer")
        R["I3_cli"] = cli_rec

        # I4 load with crashes across a settlement boundary
        load = tls.Load(net, model, senders)
        g0 = int(g["genesis_time_ms"])
        def boundary_passed():
            model.extend(net.min_height(), v0)
            return len(model.settlements) >= 1
        crashes = []
        for k in range(a.load_rounds):
            load.batch(tlr.PER_BATCH)
            net.wait_height(v0.height() + 2, nodes=[v0, v1, v2], timeout=900)
            if k == 2:
                load.mempool_lost(v3)
                v3.kill("cometbft")
                v3.kill("yapd")
                crashes.append(("validator-3 SIGKILL", v0.height()))
            if k == 4:
                v3.start()
            if k == 6:
                load.mempool_lost(fn)
                fn.kill("cometbft")
                fn.kill("yapd")
                crashes.append(("fullnode SIGKILL", v0.height()))
            if k == 8:
                fn.start()
            time.sleep(20)
        wait_until(lambda: fn.alive("cometbft") and not fn.rpc("status")["sync_info"]["catching_up"], 900,
                   "full node caught up")
        # keep a light load until at least one settlement boundary is crossed (≤ 1 h)
        deadline = time.time() + 3900
        while not a.no_settlement_wait and not boundary_passed():
            check(time.time() < deadline, "no settlement within 65 minutes")
            load.batch(5)
            time.sleep(60)
        wait_until(net.mempools_empty, 900, "empty mempools")
        hi = acc.settle_heights(net)
        model.extend(hi, v0)
        executed = {(load.meta[t][0], load.meta[t][1]) for t in model.included if t in load.meta}
        unexec = [t for t, exp in load.accepted.items() if t not in model.included and exp >= hi]
        superseded = [t for t in unexec if load.lost_eligible(t) and load.meta[t][:2] in executed]
        missing = [t for t in unexec if t not in superseded]
        check(not missing, f"{len(missing)} accepted, unexpired transactions never executed")
        R["I4_load_crash"] = {"accepted": len(load.accepted), "included_total": len(model.included),
                              "superseded_after_crash": len(superseded), "rejected": load.rejected,
                              "crashes": crashes, "settlements": sorted(model.settlements), "height": hi}

        # I5 D17 completeness on every node
        blocks = {}
        for h in range(1, hi + 1):
            txs = v0.block(h)["block"]["data"]["txs"] or []
            blocks[h] = [livenet.base64.b64decode(x) for x in txs]
        def d17_all(node):
            ans = {}
            for h, txs in blocks.items():
                for idx, raw_tx in enumerate(txs):
                    body_, _ = tx_ref.decode_tx(raw_tx)
                    sender = livenet.bech32m_ref.encode_address("tyap", tx_ref.account_id(body_["sender_pubkey"]))
                    tid, t, e = d17(node, raw_tx, sender, body_["nonce"])
                    check(t["executed"] and len(t["inclusions"]) == 1 and int(t["inclusions"][0]["height"]) == h
                          and int(t["inclusions"][0]["code"]) == 0 and int(t["inclusions"][0]["index"]) == idx,
                          f"{node}: /tx/{tid} = {t} (expected height {h} index {idx})")
                    check(e["exists"] and e["tx_id"] == tid and int(e["height"]) == h,
                          f"{node}: /executed/{sender}/{body_['nonce']} = {e}")
                    ans[tid] = (t, e)
            _, t0 = node.query("/tx/" + "00" * 32)
            check(not t0["inclusions"] and not t0["executed"], f"{node}: unknown tx_id answered {t0}")
            return ans
        ref_ans = None
        for n in net.nodes:
            ans = d17_all(n)
            if ref_ans is None:
                ref_ans = ans
            check(ans == ref_ans, f"{n}: D17 answers differ from node 0")
        R["I5_d17_completeness"] = {"transactions": len(ref_ans), "nodes": len(net.nodes), "height": hi}

        # I6 D17 reconstruction by replay into an empty application database
        tlr.stop(v2, load)
        q, moved = recovery.quarantine(v2.dir, [tlr.app_data(v2)], "e5-d17-replay")
        tlr.rotate_yapd_log(v2, "before-e5-replay")
        t0 = time.time()
        v2.start()
        wait_until(lambda: v2.alive("cometbft") and v2.height() >= hi and
                   not v2.rpc("status")["sync_info"]["catching_up"], 900, "validator-2 replayed")
        replay_s = time.time() - t0
        check(min(v2.roots()) <= 1, "validator-2 did not replay from genesis")
        ans2 = d17_all(v2)
        check(ans2 == ref_ans, "validator-2's reconstructed D17 answers differ")
        R["I6_d17_reconstruction"] = {"quarantine": os.path.relpath(q, out), "replayed_to": hi,
                                      "replay_s": round(replay_s, 1), "transactions": len(ans2)}

        # I7 storage monitoring and expansion
        st_run = tls.storage_status(net, v1)
        tlr.stop(v1, load)
        st_stop = tls.storage_status(net, v1)
        cur = int(st_stop["capacity_mib"])
        new = cur + 4096
        cli(net, "storage", "expand", "--map-size-mib", str(new), home=v1.meta["yapd_home"])
        st_new = tls.storage_status(net, v1)
        h = v0.height()
        v1.start()
        load.batch(5)
        signed = tlr.wait_signs(net, v0, v1, h, timeout=900)
        R["I7_storage"] = {"running_status": st_run, "before": st_stop, "after_expand": st_new, "map_mib": [cur, new],
                           "signs_again_at": signed}
        check(int(st_new["capacity_mib"]) == new and st_new["level"] == "ok", f"storage after expand {st_new}")

        # I8 final verification
        R["I8_final"] = acc.final_verify(net, model, [s.addr for s in senders[:4]] + [to_addr])
        result["status"] = "PASS"
        print("E5: PASS", flush=True)
        return 0
    except Exception as e:  # noqa: BLE001 — every failure is recorded in result.json
        result["status"] = "FAIL"
        result["error"] = f"{type(e).__name__}: {e}"[:3000]
        print(f"E5: FAIL {e}", file=sys.stderr, flush=True)
        traceback.print_exc()
        return 1
    finally:
        result["finished"] = time.time()
        acc.write_json(os.path.join(out, "result.json"), result)
        if net is not None:
            try:
                net.stop_all()
            except Exception as e:  # noqa: BLE001
                print(f"cleanup: {e}", file=sys.stderr)
            ln.kill_all(d)


if __name__ == "__main__":
    sys.exit(main())
