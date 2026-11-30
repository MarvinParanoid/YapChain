# SPDX-License-Identifier: Apache-2.0
"""Independent reference execution of protocol v2 blocks (protocol.md §6.5, §7.3, §7.5, §9; ADR-0021,
ADR-0033, ADR-0035, ADR-0036).

Keeps a structured state model and serialises it to raw state entries only to compute the state root, so it
shares no data path with the C++ overlay implementation. It also models the node-local transaction history
(Inclusions, Executed) of storage schema 2, which is not part of the state root.
"""
import copy

import economics_ref as econ
import merkle_ref
import state_ref
import tx_ref

U64_MAX = 2**64 - 1


class Overflow(Exception):
    pass


def _add(a, b):
    if a + b > U64_MAX:
        raise Overflow()
    return a + b


def _sub(a, b):
    if b > a:
        raise Overflow()
    return a - b


class Chain:
    def __init__(self, genesis):
        self.g = genesis
        self.chain_id = genesis["chain_id"]
        self.params = dict(genesis["params"])
        self.accounts = {a["account_id"]: {"balance": a["balance"], "nonce": 0} for a in genesis["accounts"]}
        self.validators = {state_ref.consensus_address(v["consensus_pubkey"]): v for v in genesis["validators"]}
        self.genesis_supply = sum(a["balance"] for a in genesis["accounts"])
        self.cs = state_ref.genesis_chain_state(genesis)
        static = state_ref.initial_state(genesis)
        self.static = {k: v for k, v in static.items() if k[:1] in (b"\x04", b"\x06")}
        # Node-local metadata (not state): durable height A and its block time T(A).
        self.last_height = 0
        self.last_block_time_ms = genesis["genesis_time_ms"]
        # Node-local history (storage schema 2, ADR-0036).
        self.records = {0: {"state_root": self.root(), "changed": True, "time_ms": genesis["genesis_time_ms"],
                            "txs": []}}
        self.inclusions = {}   # tx_id -> [(height, index, code)]
        self.executed = {}     # (sender, nonce) -> (tx_id, height, index)

    # -------------------------------------------------------------- commitments
    def entries(self):
        st = dict(self.static)
        st[state_ref.key_params()] = tx_ref.encode_params(self.params)
        st[state_ref.key_chain_state()] = state_ref.enc_chain_state(self.cs)
        for aid, a in self.accounts.items():
            st[state_ref.key_account(aid)] = state_ref.enc_account(a["balance"], a["nonce"])
        for addr, v in self.validators.items():
            st[state_ref.key_validator(addr)] = state_ref.enc_validator(v)
        return st

    def root(self):
        return merkle_ref.state_root(self.entries())

    def check_invariants(self):
        p, cs = self.params, self.cs
        assert sum(a["balance"] for a in self.accounts.values()) == cs["total_supply"]            # 1
        assert cs["total_supply"] == cs["total_minted"] - cs["total_burned"]                       # 2
        assert cs["total_minted"] <= p["max_issuance"]                                              # 3
        assert cs["skipped_periods"] <= cs["closed_periods"]                                        # 5 / EI2
        eligible = cs["closed_periods"] - cs["skipped_periods"]
        g = self.genesis_supply
        assert cs["total_minted"] == g + min(eligible * p["issuance_per_period"], p["max_issuance"] - g)  # EI1
        assert cs["closed_periods"] <= econ.completed(p, self.g["genesis_time_ms"], cs["last_change_time_ms"])

    # -------------------------------------------------------------- execution
    def _credit(self, accounts, aid, amount):
        if amount == 0:
            return  # ADR-0021
        a = accounts.setdefault(aid, {"balance": 0, "nonce": 0})
        a["balance"] = _add(a["balance"], amount)

    def execute_tx(self, tx_bytes, time_ms):
        """Returns (code, (sender, nonce) or None)."""
        code = tx_ref.validate(tx_bytes, time_ms, self.chain_id, self.accounts, self.params)
        if code != "OK":
            return code, None
        body, _ = tx_ref.decode_tx(tx_bytes)
        accounts = copy.deepcopy(self.accounts)
        cs = dict(self.cs)
        sender = tx_ref.account_id(body["sender_pubkey"])
        p = body["payload"]
        fee = body["fee"]
        created = tx_ref.creates(body, self.accounts)
        try:
            s = accounts[sender]
            s["balance"] = _sub(s["balance"], _add(p["amount"], fee))         # sender_debit = amount + fee
            if p["type"] == "transfer":
                self._credit(accounts, p["to"], p["amount"])
            else:  # burn (claims never reach this point before M3)
                cs["total_burned"] = _add(cs["total_burned"], p["amount"])     # explicit burn
                cs["total_supply"] = _sub(cs["total_supply"], p["amount"])
            fee_burn, treasury_credit, _ = tx_ref.fee_split(fee, created, self.params)
            assert fee_burn + treasury_credit == fee                            # EI7
            self._credit(accounts, econ.TREASURY, treasury_credit)
            cs["total_burned"] = _add(cs["total_burned"], fee_burn)
            cs["total_supply"] = _sub(cs["total_supply"], fee_burn)
            accounts[sender]["nonce"] = _add(accounts[sender]["nonce"], 1)
        except Overflow:
            return "ERR_OVERFLOW", None
        self.accounts, self.cs = accounts, cs  # atomic commit of the transaction
        return "OK", (sender, body["nonce"])

    def execute_block(self, height, time_ms, last_commit, txs):
        """last_commit: list of (address, power, flag). Returns (codes, root, changed)."""
        # Node-local sequencing (storage metadata), then the state context checks of §9.2 step 1.
        assert height == self.last_height + 1 and time_ms >= self.last_block_time_ms
        assert height > self.cs["last_change_height"]
        if height == 1:
            assert time_ms == self.cs["last_change_time_ms"] and not last_commit
        else:
            assert time_ms >= self.cs["last_change_time_ms"]
        seen = set()
        for addr, power, flag in last_commit:
            assert flag in (1, 2, 3) and addr not in seen and self.validators[addr]["power"] == power
            seen.add(addr)
        snapshot = [(a, v["power"], v["reward_account"]) for a, v in sorted(self.validators.items())]
        before = self.entries()
        codes, ok = [], 0
        tx_list = []
        for i, t in enumerate(txs):
            code, ex = self.execute_tx(t, time_ms)
            codes.append(code)
            tid = tx_ref.tx_id(t)
            tx_list.append((tid, code))
            self.inclusions.setdefault(tid, []).append((height, i, code))
            if code == "OK":
                ok += 1
                assert ex not in self.executed, "duplicate successful execution"
                self.executed[ex] = (tid, height, i)
        is_due = econ.due(self.params, self.cs, self.g["genesis_time_ms"], time_ms)
        if is_due:
            credits, amount, closed, skipped = econ.settle(self.params, self.cs, self.g["genesis_time_ms"], time_ms,
                                                           snapshot)
            for aid, x in credits.items():
                self._credit(self.accounts, aid, x)
            self.cs["total_minted"] += amount
            self.cs["total_supply"] += amount
            self.cs["closed_periods"], self.cs["skipped_periods"] = closed, skipped
        changed = ok > 0 or is_due
        if changed:
            self.cs["last_change_height"] = height
            self.cs["last_change_time_ms"] = time_ms
        else:
            assert self.entries() == before, "P1: a block without changes wrote state"
        self.check_invariants()
        root = self.root()
        assert changed == (root != self.records[height - 1]["state_root"])
        self.last_height, self.last_block_time_ms = height, time_ms
        self.records[height] = {"state_root": root, "changed": changed, "time_ms": time_ms, "txs": tx_list}
        return codes, root, changed
