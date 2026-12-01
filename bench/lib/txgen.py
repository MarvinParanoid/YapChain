# SPDX-License-Identifier: Apache-2.0
"""Transactions for benchmarks: seed-derived test keys (never written to disk), signed by the independent Python
reference (tools/refgen/tx_ref.py); funding from the network wallet through the real CLI."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "refgen"))
import bech32m_ref  # noqa: E402
import ed25519_ref  # noqa: E402
import tx_ref  # noqa: E402

FEE = 1_000


class Key:
    def __init__(self, tag, k):
        self.seed = hashlib.sha256(f"yapchain-m282/{tag}/{k}".encode()).digest()
        self.pub = ed25519_ref.public_key(self.seed)
        self.id = tx_ref.account_id(self.pub)
        self.addr = bech32m_ref.encode_address("tyap", self.id)
        self.nonce = 0


def sign(net, s, payload, expires, nonce=None, fee=FEE):
    body = {"version": 1, "chain_id": net.spec["chain_id"], "sender_pubkey": s.pub,
            "nonce": s.nonce if nonce is None else nonce, "fee": fee, "expires_at_height": expires, "memo": b"",
            "payload": payload}
    raw = tx_ref.sign_tx(body, s.seed)
    return raw.hex(), hashlib.sha256(raw).hexdigest().upper()


def transfer(to_id, amount):
    return {"type": "transfer", "to": to_id, "amount": amount}


def account(net, addr, i=0):
    r = net.rpc("abci_query", i, path=f'"/account/{addr}"')["response"]
    j = json.loads(base64.b64decode(r["value"]))
    return {"balance": int(j["balance"]), "nonce": int(j["nonce"]), "exists": j["exists"]}


def fund(net, keys, amount, workdir, i=0, timeout=120):
    """alice (CLI wallet) -> every key; waits until all balances are positive."""
    m = net.meta(0)
    nonce = account(net, m["addresses"]["alice"], i)["nonce"]
    h = net.height(i)
    for k, s in enumerate(keys):
        out = os.path.join(workdir, f"fund-{nonce + k}.hex")
        args = [net.bin["yap"], "--home", m["wallet_home"], "--password-file", m["password_file"], "tx", "transfer",
                "--from", "alice", "--to", s.addr, "--amount", str(amount), "--fee", str(FEE), "--nonce",
                str(nonce + k), "--expires", str(h + 1000), "--chain-id", net.spec["chain_id"], "--out", out, "--yes"]
        r = subprocess.run(args, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"funding transfer failed: {r.stdout}{r.stderr}")
        net.broadcast(open(out).read().strip(), i)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if all(account(net, s.addr, i)["balance"] > 0 for s in keys):
            return
        time.sleep(0.3)
    raise RuntimeError("keys not funded in time")


# ---------------------------------------------------------------- protocol v2 (M2.8.4c+)
# The functions above build v1 transactions (expires_at_height) for the M2.8.2 research tools and the R-idle
# prototype. Protocol v2 networks use the ones below: expires_at_ms inside the 1-hour admission window, counted
# from the node's last block time (never the host clock), and the account-creation fee (rule T8).
CREATION_FEE = 1_000_000  # account_creation_fee of the testnet parameters (1 YAP)
TTL_MS = 30 * 60 * 1000


def chain_time_ms(net, i=0):
    from datetime import datetime, timezone
    s = net.rpc("status", i)["sync_info"]["latest_block_time"].rstrip("Z")
    base, _, frac = s.partition(".")
    secs = int(datetime.fromisoformat(base).replace(tzinfo=timezone.utc).timestamp())
    return secs * 1000 + int((frac + "000000000")[:9]) // 1_000_000


def sign2(net, s, payload, expires_ms, nonce=None, fee=FEE):
    body = {"version": 2, "chain_id": net.spec["chain_id"], "sender_pubkey": s.pub,
            "nonce": s.nonce if nonce is None else nonce, "fee": fee, "expires_at_ms": expires_ms, "memo": b"",
            "payload": payload}
    raw = tx_ref.sign_tx(body, s.seed)
    return raw.hex(), hashlib.sha256(raw).hexdigest().upper()


def fund2(net, keys, amount, workdir, i=0, timeout=120):
    """alice (CLI wallet) -> every key (each a new account: the creation fee is paid); waits for the balances."""
    m = net.meta(0)
    nonce = account(net, m["addresses"]["alice"], i)["nonce"]
    expires = chain_time_ms(net, i) + TTL_MS
    for k, s in enumerate(keys):
        out = os.path.join(workdir, f"fund-{nonce + k}.hex")
        args = [net.bin["yap"], "--home", m["wallet_home"], "--password-file", m["password_file"], "tx", "transfer",
                "--from", "alice", "--to", s.addr, "--amount", str(amount), "--fee", str(FEE + CREATION_FEE),
                "--nonce", str(nonce + k), "--expires", str(expires), "--chain-id", net.spec["chain_id"],
                "--out", out, "--yes"]
        r = subprocess.run(args, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"funding transfer failed: {r.stdout}{r.stderr}")
        net.broadcast(open(out).read().strip(), i)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if all(account(net, s.addr, i)["balance"] > 0 for s in keys):
            return
        time.sleep(0.3)
    raise RuntimeError("keys not funded in time")
