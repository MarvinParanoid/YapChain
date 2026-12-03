# SPDX-License-Identifier: Apache-2.0
"""A reference downstream consumer of integration contract v1, clarification revision 1 (M2.8.5a).

It implements the contract's normative consumer procedures exactly as written in docs/integration-contract.md and
nothing more, using only the `yap network ... --json` surface (standard library only):

- `require_identity`        §2.1 financial-service profile: both chain id and genesis hash are mandatory;
- `classify_send`           §7 exit 0 is not finality; exit 6 is "not sent" only for the broadcast operation itself;
- `observe_non_execution`   §6.3 the safe observation procedure (heights, strict time, one trusted node);
- `DepositScanner`          §7.2 deposit scanning by inclusion (h, i), never by the CometBFT hash index alone, with
                            durable, transactional deduplication by tx_id and by (sender, nonce);
- `LegacyHashScanner`       the superseded v1 procedure ("for each hash, `tx <hash>`, count code 0"), kept only as a
                            negative control.

`cli(*args)` runs `yap network <args> --json` against one trusted node and returns (exit code, JSON object).
"""
import sqlite3


class Refused(Exception):
    """The financial-service profile refuses to operate (identity missing or mismatched)."""


class ScanStopped(Exception):
    """Required evidence is missing or inconsistent: the item is not credited and the cursor does not move."""

    def __init__(self, height, index, reason):
        super().__init__(f"scan stopped at height {height} index {index}: {reason}")
        self.height, self.index, self.reason = height, index, reason


class SimulatedCrash(Exception):
    """Raised by the tests inside a scan transaction to model a crash before commit."""


def u64(obj, key):
    """A contract u64 (decimal string). Missing or malformed values raise ValueError."""
    v = obj.get(key) if isinstance(obj, dict) else None
    if not isinstance(v, str) or not v.isdigit() or len(v) > 20 or int(v) >= 2**64:
        raise ValueError(f"missing or malformed u64 '{key}': {v!r}")
    return int(v)


# ------------------------------------------------------------------------------------------------ identity (§2.1)
def require_identity(cli, chain_id, genesis_hash):
    """Fail closed unless both expected values are configured and the node reports exactly them."""
    if not chain_id or not genesis_hash:
        raise Refused("the financial-service profile needs both the expected chain id and genesis hash")
    if len(genesis_hash) != 64 or any(c not in "0123456789abcdef" for c in genesis_hash):
        raise Refused("the expected genesis hash must be 64 lower-case hex characters")
    rc, c = cli("query", "chain")
    if rc != 0:
        raise Refused(f"network identity not established (exit {rc})")
    if c.get("chain_id") != chain_id or c.get("genesis_hash") != genesis_hash:
        raise Refused(f"network identity mismatch: {c.get('chain_id')!r} {c.get('genesis_hash')!r}")
    return c


# ------------------------------------------------------------------------------------------------ outcomes (§7)
def classify_send(rc, report):
    """The consumer's reading of one `transfer|burn|send` result. Only FINAL may finalize a withdrawal."""
    status = report.get("status") if isinstance(report, dict) else None
    if rc == 0 and status == "finalized":
        return "FINAL"
    if rc == 0 and status in ("accepted_mempool", "already_known"):
        return "PENDING"               # exit 0 without finality: resolve by query, never credit or finalize
    if rc == 6:
        return "NOT_SENT"              # this broadcast operation never left the machine; nothing else is implied
    if rc == 9:
        return "FAILED_INCLUSION"      # not final while the window is open
    return "UNKNOWN"                   # 2, 7, 8 and anything else: resolve by query before any replacement


def after_query_failure(state):
    """A failed query or wait (any exit, including 6) never changes what is known about an earlier broadcast."""
    return state


# ------------------------------------------------------------------------------------------------ non-execution (§6.3)
def observe_non_execution(cli, sender, nonce, expires_at_ms):
    """Returns (verdict, detail). verdict ∈ NOT_EXECUTED (detail: the proof) | EXECUTED_TX (detail: the tx_id that
    executed this nonce: the caller's own tx_id means executed, another one means superseded) | UNKNOWN.

    One trusted, synchronized node (the `cli` endpoint). Steps 1–6 of the contract; anything inconclusive is
    UNKNOWN, never NOT_EXECUTED."""
    rc, c = cli("query", "chain")
    if rc != 0:
        return "UNKNOWN", f"chain query failed (exit {rc})"
    try:
        h, t = u64(c, "height"), u64(c, "last_block_time_ms")
    except ValueError as e:
        return "UNKNOWN", str(e)
    if not t > expires_at_ms:
        return "UNKNOWN", f"block time {t} is not past expires_at_ms {expires_at_ms}"
    rc, a = cli("query", "account", sender)
    if rc != 0:
        return "UNKNOWN", f"account query failed (exit {rc})"
    if a.get("address") != sender:
        return "UNKNOWN", "account answer for another address"
    try:
        ha, n = u64(a, "height"), u64(a, "nonce")
    except ValueError as e:
        return "UNKNOWN", str(e)
    if ha < h:
        return "UNKNOWN", f"account observed at height {ha}, below the proof height {h}"
    if n <= nonce:
        return "NOT_EXECUTED", {"height": h, "block_time_ms": t, "account_height": ha, "account_nonce": n}
    rc, e = cli("query", "executed", sender, str(nonce))
    if rc != 0 or e.get("exists") is not True or not isinstance(e.get("tx_id"), str):
        return "UNKNOWN", f"nonce {nonce} is used but its executing transaction is not known (exit {rc})"
    try:
        if u64(e, "height") < ha:
            return "UNKNOWN", "executed index observed below the account height"
    except ValueError as err:
        return "UNKNOWN", str(err)
    return "EXECUTED_TX", e["tx_id"]


# ------------------------------------------------------------------------------------------------ deposits (§7.2)
_SCHEMA = """
CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY CHECK (id = 1), next_height INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS credit (
    tx_id TEXT PRIMARY KEY, sender TEXT NOT NULL, nonce INTEGER NOT NULL, recipient TEXT NOT NULL,
    amount_yip INTEGER NOT NULL CHECK (amount_yip > 0), height INTEGER NOT NULL, idx INTEGER NOT NULL,
    UNIQUE (sender, nonce), UNIQUE (height, idx));
"""


class DepositScanner:
    """Credits executed transfers to `watched` addresses exactly once.

    Per block, in one SQLite transaction: every credit of the block and the cursor move together (crash-safe).
    Rescanning, overlapping ranges and restarts are idempotent; conflicting evidence stops the scan."""

    def __init__(self, db_path, cli, watched, start_height=1):
        self.cli, self.watched = cli, set(watched)
        self.db = sqlite3.connect(db_path, isolation_level=None)
        self.db.executescript(_SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO cursor (id, next_height) VALUES (1, ?)", (start_height,))
        self.crash_after = None   # tests: raise SimulatedCrash after this many credits inside a transaction

    def close(self):
        self.db.close()

    def next_height(self):
        return self.db.execute("SELECT next_height FROM cursor").fetchone()[0]

    def credits(self):
        return self.db.execute("SELECT tx_id, sender, nonce, recipient, amount_yip, height, idx FROM credit "
                               "ORDER BY height, idx").fetchall()

    def scan_to(self, tip):
        """From the cursor up to `tip` (a committed height of the same node)."""
        while self.next_height() <= tip:
            self._block(self.next_height())

    def rescan(self, first, last):
        """An overlapping or repeated range: must never add a credit twice."""
        for h in range(first, last + 1):
            self._block(h)

    def _block(self, height):
        evidence = self._evidence(height)          # all RPC before the transaction; any doubt raises
        self.db.execute("BEGIN IMMEDIATE")
        try:
            added = 0
            for item in evidence:
                if self._credit(item):
                    added += 1
                    if self.crash_after is not None and added >= self.crash_after:
                        raise SimulatedCrash(f"after {added} credit(s) at height {height}")
            self.db.execute("UPDATE cursor SET next_height = MAX(next_height, ?)", (height + 1,))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def _evidence(self, height):
        rc, b = self.cli("query", "block", str(height))
        if rc != 0 or u64(b, "height") != height or not isinstance(b.get("tx_hashes"), list):
            raise ScanStopped(height, None, f"block unavailable or inconsistent (exit {rc})")
        out = []
        for i, txh in enumerate(b["tx_hashes"]):
            # Identity of the signed bytes: `tx` verifies SHA-256(bytes) = hash and computes tx_id from the bytes.
            rc, t = self.cli("tx", txh)
            if rc not in (0, 9) or t.get("hash") != txh or not isinstance(t.get("tx_id"), str):
                raise ScanStopped(height, i, f"transaction {txh} not resolvable from the index (exit {rc})")
            if t.get("decoded") == "no":
                raise ScanStopped(height, i, "committed bytes are not a YapChain transaction")
            # The authoritative inclusion record (D17): exactly one inclusion at (height, i).
            rc, hist = self.cli("query", "tx-id", t["tx_id"])
            if rc != 0 or not isinstance(hist.get("inclusions"), list):
                raise ScanStopped(height, i, f"history of {t['tx_id']} unavailable (exit {rc})")
            if u64(hist, "height") < height:
                raise ScanStopped(height, i, "history observed below the scanned height")
            here = [x for x in hist["inclusions"] if x.get("height") == str(height) and x.get("index") == str(i)]
            if len(here) != 1:
                raise ScanStopped(height, i, f"no unique inclusion of {t['tx_id']} at ({height}, {i})")
            if here[0].get("code") != "0":
                continue                            # a failed inclusion is never credited
            if t.get("type") != "transfer" or t.get("to") not in self.watched:
                continue
            out.append({"tx_id": t["tx_id"], "sender": t["sender"], "nonce": u64(t, "nonce"), "recipient": t["to"],
                        "amount_yip": u64(t, "amount_yip"), "height": height, "idx": i})
        return out

    def _credit(self, it):
        row = self.db.execute("SELECT tx_id, height, idx FROM credit WHERE tx_id = ? OR (sender = ? AND nonce = ?)",
                              (it["tx_id"], it["sender"], it["nonce"])).fetchall()
        if row:
            if row == [(it["tx_id"], it["height"], it["idx"])]:
                return False                        # already credited: idempotent
            raise ScanStopped(it["height"], it["idx"], f"conflicting credit evidence {row} for {it['tx_id']}")
        self.db.execute("INSERT INTO credit (tx_id, sender, nonce, recipient, amount_yip, height, idx) "
                        "VALUES (:tx_id, :sender, :nonce, :recipient, :amount_yip, :height, :idx)", it)
        return True


class LegacyHashScanner:
    """NEGATIVE CONTROL ONLY: the procedure superseded in M2.8.5a (contract v1 as published at b5b5ecf, §7):
    "scan `query block <height>`; for each `tx_hashes[i]`, `tx <hash>` gives ... code; count only code 0"."""

    def __init__(self, cli, watched):
        self.cli, self.watched, self.credited = cli, set(watched), []

    def scan(self, first, last):
        for h in range(first, last + 1):
            rc, b = self.cli("query", "block", str(h))
            for txh in b.get("tx_hashes", []):
                rc, t = self.cli("tx", txh)
                if rc == 0 and t.get("code") == "0" and t.get("type") == "transfer" and t.get("to") in self.watched:
                    self.credited.append((t["tx_id"], h, u64(t, "amount_yip")))
