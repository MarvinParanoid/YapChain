# SPDX-License-Identifier: Apache-2.0
"""Independent reference execution of a live chain from consensus data only (M2.7.2, generalised in
M2.8.1a for audit findings M2, M3, L4).

ReferenceRoots feeds the CometBFT blocks of a network — never a node's application state — through the
reference executor of tools/refgen (exec_ref: protocol rules S1–S11, T1–T7, fees, emission; merkle_ref:
state root) and yields the expected state root after every height. Every transaction of a committed block
must execute with OK under the reference (ADR-0010: a block with a failing transaction is never valid).
"""
import base64
import calendar
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REFGEN = os.path.normpath(os.path.join(HERE, "..", "..", "tools", "refgen", "v1"))  # TEMP-V1-PIN (M2.8.4c C1, flipped in C3)
if REFGEN not in sys.path:
    sys.path.insert(0, REFGEN)
import bech32m_ref  # noqa: E402
import exec_ref  # noqa: E402
import state_ref  # noqa: E402


class ReferenceError_(AssertionError):
    pass


def time_ms(rfc3339):
    """CometBFT block time (RFC 3339, up to nanoseconds, UTC) -> Unix milliseconds, truncated like the ABCI
    adapter (seconds * 1000 + nanos / 1e6)."""
    s = rfc3339.rstrip("Z")
    main, _, frac = s.partition(".")
    secs = calendar.timegm(time.strptime(main, "%Y-%m-%dT%H:%M:%S"))
    nanos = int((frac + "000000000")[:9]) if frac else 0
    return secs * 1000 + nanos // 1_000_000


class ReferenceRoots:
    """Expected state roots from the genesis document and consensus blocks only (never from a node's
    application state)."""

    error = ReferenceError_

    def __init__(self, yap_genesis):
        g = state_ref.parse_genesis_json(json.dumps(yap_genesis))
        self.genesis = g
        self.chain = exec_ref.Chain(g)
        self.roots = {0: self.chain.root().hex()}

    @property
    def top(self):
        return max(self.roots)

    def apply_block(self, block, valset):
        """block: CometBFT /block result["block"]; valset: validator addresses (hex) in CometBFT order.
        Returns the reference root after this height."""
        hdr = block["header"]
        h = int(hdr["height"])
        if h != self.top + 1:
            raise self.error(f"reference roots: block {h} after height {self.top}")
        votes = []
        if h > 1:
            sigs = block["last_commit"]["signatures"]
            if len(sigs) != len(valset):
                raise self.error(f"height {h}: {len(sigs)} signatures for {len(valset)} validators")
            for i, s in enumerate(sigs):
                addr = bytes.fromhex(valset[i])
                if addr not in self.chain.validators:
                    raise self.error(f"height {h}: validator {valset[i]} is not in the genesis")
                votes.append((addr, self.chain.validators[addr]["power"], int(s["block_id_flag"])))
        txs = [base64.b64decode(t) for t in (block["data"]["txs"] or [])]
        codes, root = self.chain.execute_block(h, time_ms(hdr["time"]), votes, txs)
        if any(c != "OK" for c in codes):
            raise self.error(f"height {h}: the reference rejects a committed transaction: {codes}")
        self.roots[h] = root.hex()
        return self.roots[h]


def cross_check(model_state, chain, hrp="tyap"):
    """The suite's balance model and the reference executor, both built from the same blocks, must agree
    on every balance, nonce, the issuance and the burns (two independent implementations)."""
    errors = []
    for addr, bal in model_state["bal"].items():
        aid = bech32m_ref.decode_address(addr.encode(), hrp)
        got = chain.accounts.get(aid, {"balance": 0, "nonce": 0})
        if got["balance"] != bal:
            errors.append(f"{addr}: model balance {bal} != reference {got['balance']}")
        if got["nonce"] != model_state["nonce"].get(addr, 0):
            errors.append(f"{addr}: model nonce {model_state['nonce'].get(addr, 0)} != reference {got['nonce']}")
    if chain.cs["total_minted"] != model_state["minted"] or chain.cs["total_burned"] != model_state["burned"]:
        errors.append(f"minted/burned: model {model_state['minted']}/{model_state['burned']} != reference "
                      f"{chain.cs['total_minted']}/{chain.cs['total_burned']}")
    if errors:
        raise ReferenceError_("model and reference executor disagree: " + "; ".join(errors))
