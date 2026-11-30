#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic tests of the live tests' independent model (livenet.Model) without any node (audit
M2.8.1 M2, L4): a fake network whose blocks, last commits and header app hashes are built here from
tools/refgen only.

    test_model.py

A valid chain passes. Every mutation must fail: a same-nonce conflict pair executed twice (across blocks and
within one block), a nonce gap / reordering, execution after expiry, a TTL above the limit, another chain
id, a bad signature, a transaction that differs from its registration, an unregistered transaction, a wrong
header app hash, and a model whose own arithmetic is wrong. The reference executor also catches the
replay on its own, so the protection does not depend on one implementation.
"""
import base64
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tools", "refgen"))
import livenet  # noqa: E402
import bech32m_ref  # noqa: E402
import ed25519_ref  # noqa: E402
import exec_ref  # noqa: E402
import state_ref  # noqa: E402
import tx_ref  # noqa: E402

FAILS = []
CHAIN = "yapchain-model-1"
GENESIS_MS = 1_795_000_000_000
YIP = livenet.YIP


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def seed(name):
    return (name.encode() * 32)[:32]


USERS = {n: seed(n) for n in livenet.GENESIS}
IDS = {n: tx_ref.account_id(ed25519_ref.public_key(s)) for n, s in USERS.items()}
ADDR = {n: bech32m_ref.encode_address("tyap", i) for n, i in IDS.items()}
VSEEDS = [seed(f"validator{i}") for i in range(4)]
VPUBS = [ed25519_ref.public_key(s) for s in VSEEDS]
VREWARD = [tx_ref.account_id(ed25519_ref.public_key(seed(f"reward{i}"))) for i in range(4)]


def genesis_json():
    vals = [{"consensus_pubkey": VPUBS[i], "power": livenet.POWER, "reward_account": VREWARD[i], "name": f"v{i}"}
            for i in range(4)]
    vals.sort(key=lambda v: state_ref.consensus_address(v["consensus_pubkey"]))
    g = {"chain_id": CHAIN, "genesis_time_ms": GENESIS_MS, "initial_height": 1, "params": dict(tx_ref.TESTNET_PARAMS),
         "accounts": sorted(({"account_id": IDS[n], "balance": b} for n, b in livenet.GENESIS.items()),
                            key=lambda a: a["account_id"]),
         "validators": vals, "issuers": [], "achievements": []}
    assert state_ref.validate_genesis(g) is None
    return state_ref.to_json_obj(g)


GENESIS_JSON = genesis_json()
VALSET = sorted(state_ref.consensus_address(p).hex().upper() for p in VPUBS)  # equal power: address order


class FakeValidator:
    def __init__(self, i):
        self.address = state_ref.consensus_address(VPUBS[i]).hex().upper()
        self.reward = bech32m_ref.encode_address("tyap", VREWARD[i])


class FakeNet:
    def __init__(self):
        self.addresses = dict(ADDR)
        self.extra_accounts = {}
        self.validators = [FakeValidator(i) for i in range(4)]

    def yap_genesis(self):
        return copy.deepcopy(GENESIS_JSON)


class FakeNode:
    """Blocks of a fake chain: txs per height, every validator signing, header app hashes from an
    independent exec_ref.Chain (or overridden)."""

    def __init__(self, blocks, app_hash_override=None):
        self.blocks = {}
        truth = exec_ref.Chain(state_ref.parse_genesis_json(json.dumps(GENESIS_JSON)))
        root = truth.root().hex()
        for h, txs in enumerate(blocks, start=1):
            t_ms = GENESIS_MS + (h - 1) * 1000 + (500 if h > 1 else 0)  # block 1 at the genesis time (v2)
            stamp = __import__("time").strftime("%Y-%m-%dT%H:%M:%S", __import__("time").gmtime(t_ms // 1000))
            hdr = {"height": str(h), "time": f"{stamp}.{t_ms % 1000:03d}Z",
                   "app_hash": (app_hash_override or {}).get(h, root).upper()}
            sigs = [] if h == 1 else [{"validator_address": a, "block_id_flag": livenet.COMMIT} for a in VALSET]
            self.blocks[h] = {"block": {"header": hdr, "data": {"txs": [base64.b64encode(t).decode() for t in txs]},
                                        "last_commit": {"signatures": sigs}}}
            votes = [(bytes.fromhex(a), livenet.POWER, livenet.COMMIT) for a in VALSET] if h > 1 else []
            _, r, _changed = truth.execute_block(h, t_ms, votes, txs)
            root = r.hex()

    def block(self, h):
        return self.blocks[h]

    def rpc(self, method, **kw):
        assert method == "validators"
        return {"validators": [{"address": a, "voting_power": str(livenet.POWER)} for a in VALSET]}


def tx(sender, nonce, amount, to=None, fee=livenet.FEE, expires=GENESIS_MS + 600_000, chain=CHAIN, corrupt=False):
    body = {"version": 2, "chain_id": chain, "sender_pubkey": ed25519_ref.public_key(USERS[sender]), "nonce": nonce,
            "fee": fee, "expires_at_ms": expires, "memo": b"",
            "payload": {"type": "transfer", "to": IDS[to], "amount": amount} if to else {"type": "burn", "amount": amount}}
    raw = bytearray(tx_ref.sign_tx(body, USERS[sender]))
    if corrupt:
        raw[-1] ^= 1
    return bytes(raw)


def register(model, raw, sender, amount, to=None, fee=livenet.FEE, kind=None):
    model.register_raw(raw.hex(), kind or ("transfer" if to else "burn"), ADDR[sender], amount, fee,
                       ADDR[to] if to else None)


def run(blocks, registrations, app_hash_override=None, model_hook=None):
    """Returns None when Model.extend accepts the chain, else the failure text."""
    model = livenet.Model(FakeNet())
    if model_hook:
        model_hook(model)
    for args in registrations:
        register(model, *args)
    node = FakeNode(blocks, app_hash_override)
    try:
        model.extend(len(blocks), node)
    except livenet.Fail as e:
        return str(e)
    return None


def main():
    a0 = tx("alice", 0, 5 * YIP, to="bob")
    a1 = tx("alice", 1, 7 * YIP, to="carol")
    b0 = tx("bob", 0, 2 * YIP)
    regs = [(a0, "alice", 5 * YIP, "bob"), (a1, "alice", 7 * YIP, "carol"), (b0, "bob", 2 * YIP)]
    err = run([[a0], [a1, b0], []], regs)
    check(err is None, f"a valid chain passes (model, reference roots, cross-check): {err}")

    conflict = tx("alice", 0, 6 * YIP, to="bob")  # same nonce 0, different transaction
    regs_c = regs + [(conflict, "alice", 6 * YIP, "bob")]
    err = run([[a0], [conflict]], regs_c)
    check(err is not None and "T3" in err, f"same-nonce conflict pair executed in two blocks fails: {err}")
    err = run([[a0, conflict]], regs_c)
    check(err is not None and "T3" in err, f"same-nonce conflict pair in one block fails: {err}")
    err = run([[a1], [a0]], regs)
    check(err is not None and "nonce 1" in err and "T3" in err, f"nonce gap / reordering fails: {err}")
    late = tx("alice", 0, YIP, to="bob", expires=1)
    err = run([[], [late]], [(late, "alice", YIP, "bob")])
    check(err is not None and "after its expiry" in err, f"execution after expiry fails: {err}")
    ttl = tx("alice", 0, YIP, to="bob", expires=GENESIS_MS + tx_ref.TESTNET_PARAMS["max_tx_ttl_ms"] + 1)
    err = run([[ttl]], [(ttl, "alice", YIP, "bob")])
    check(err is not None and "T2" in err, f"TTL above the limit fails: {err}")
    other = tx("alice", 0, YIP, to="bob", chain="other-chain-1")
    err = run([[other]], [(other, "alice", YIP, "bob")])
    check(err is not None and "ERR_CHAIN_ID" in err, f"another chain id fails: {err}")
    bad = tx("alice", 0, YIP, to="bob", corrupt=True)
    err = run([[bad]], [(bad, "alice", YIP, "bob")])
    check(err is not None and "ERR_SIGNATURE" in err, f"a bad signature fails: {err}")
    err = run([[a0]], [(a0, "alice", 4 * YIP, "bob")])
    check(err is not None and "does not match its registration" in err, f"amount differing from the registration fails: {err}")
    err = run([[a0]], [(a0, "bob", 5 * YIP, "carol")])
    check(err is not None and "signed by" in err, f"sender differing from the registration fails: {err}")
    err = run([[a0]], [])
    check(err is not None and "unknown transaction" in err, f"an unregistered transaction fails: {err}")
    err = run([[a0], [], []], regs, app_hash_override={3: "ab" * 32})
    check(err is not None and "reference root of 2" in err, f"a wrong header app hash fails: {err}")

    # Defence in depth: with the model's own transaction checks disabled, the reference executor still
    # refuses the replayed nonce; with the reference disabled, the model's checks still refuse it.
    def no_model_checks(m):
        m.check_tx = lambda *a, **k: None
    err = run([[a0], [conflict]], regs_c, model_hook=no_model_checks)
    check(err is not None and "reference rejects a committed transaction" in err,
          f"the reference alone catches the replay: {err}")

    class AnyRoot(str):  # compares equal to any header app hash: the reference is switched off
        def __eq__(self, other):
            return True

        __hash__ = str.__hash__

    class NoReference:
        roots = type("AnyRoots", (dict,), {"__getitem__": lambda self, k: AnyRoot("")})()
        chain = None

        def apply_block(self, *a, **k):
            return None

    def no_reference(m):
        m.ref = NoReference()
    saved = livenet.reference_chain.cross_check
    livenet.reference_chain.cross_check = lambda *a, **k: None
    try:
        err = run([[a0], [conflict]], regs_c, model_hook=no_reference)
    finally:
        livenet.reference_chain.cross_check = saved
    check(err is not None and "T3" in err, f"the model alone catches the replay: {err}")

    # A model with wrong arithmetic (fee burn share) is caught by the reference cross-check.
    saved_bps = livenet.FEE_BURN_BPS
    livenet.FEE_BURN_BPS = 4_000
    try:
        err = run([[a0]], regs)
    finally:
        livenet.FEE_BURN_BPS = saved_bps
    check(err is not None and "disagree" in err, f"a model arithmetic mutation is caught by the cross-check: {err}")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("live model: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
