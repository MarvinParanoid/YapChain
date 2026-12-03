#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yapfaucet — the minimal testnet faucet of the closed testnet (M2.9b; standard library + SQLite).

It distributes ordinary native testnet YAP from its own funded account by ordinary signed transfers. It mints
nothing and uses no protocol exception. Transactions are built, signed, sent and resolved only through the `yap` CLI
and integration contract v1, clarification revision 1 (no encoding or cryptography of its own).

Financial rules (docs/plans/m2.9-closed-testnet-readiness.md §7):
- identity: chain id AND genesis hash are mandatory; checked before every signing and broadcast; a mismatch halts;
- one signer, at most ONE unresolved issuance (enforced by a unique partial index in the database);
- before any broadcast the exact signed bytes, tx_id, hash, nonce, expiry, recipient, amount, fee and the reserved
  amount are committed to SQLite;
- an unresolved issuance is never replaced with a new nonce; identical bytes are re-sent while the window is open;
  a same-nonce replacement only after the proof of non-execution (contract §6.3: same node, block time strictly past
  the expiry, account observed at a height >= the chain observation height);
- the next independent issuance takes the next nonce only after the previous one is executed and reconciled;
- foreign consumption of the faucet's nonce, inconsistent evidence or an identity mismatch halts signing;
- there is no wall-clock bound on executability during a consensus stall: unknown stays unknown.

    yapfaucet.py serve --config faucet.json
    yapfaucet.py invite new|revoke|list --invitations-file FILE [--id ID]
    yapfaucet.py status --config faucet.json
    yapfaucet.py unhalt --config faucet.json --expected-nonce N --note TEXT   (operator, after investigation)
    yapfaucet.py backup --config faucet.json --out FILE                       (consistent SQLite copy)
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

YIP = 1_000_000
ADDRESS_RE = re.compile(r"tyap1[02-9ac-hj-np-z]{6,90}")
KEY_RE = re.compile(r"[A-Za-z0-9_-]{8,128}")
ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
UNRESOLVED = ("SIGNED", "SENT")
COUNTED = ("QUEUED", "SIGNED", "SENT", "EXECUTED")   # statuses that use quota
RESEND_EVERY_S = 30

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS issuance (
    id INTEGER PRIMARY KEY,
    request_key TEXT NOT NULL UNIQUE,          -- invitation id ':' idempotency key
    payload_sha256 TEXT NOT NULL,
    invite_id TEXT NOT NULL,
    address TEXT NOT NULL,
    amount_yip INTEGER NOT NULL CHECK (amount_yip > 0),
    reserved_yip INTEGER NOT NULL CHECK (reserved_yip >= amount_yip),
    client TEXT,
    created_at REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('QUEUED','SIGNED','SENT','EXECUTED','REFUSED','HALTED')),
    nonce INTEGER,
    fee_yip INTEGER,
    executed_tx_id TEXT,
    executed_height INTEGER,
    reason TEXT,
    updated_at REAL NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS one_unresolved ON issuance ((1)) WHERE status IN ('SIGNED','SENT');
CREATE UNIQUE INDEX IF NOT EXISTS one_executed_per_nonce ON issuance (nonce) WHERE status = 'EXECUTED';
CREATE INDEX IF NOT EXISTS issuance_addr ON issuance (address, created_at);
CREATE INDEX IF NOT EXISTS issuance_invite ON issuance (invite_id, created_at);
CREATE TABLE IF NOT EXISTS attempt (
    id INTEGER PRIMARY KEY,
    issuance_id INTEGER NOT NULL REFERENCES issuance (id),
    attempt_no INTEGER NOT NULL,
    nonce INTEGER NOT NULL,
    tx_hex TEXT NOT NULL,
    tx_id TEXT NOT NULL UNIQUE,
    hash TEXT NOT NULL UNIQUE,
    expires_at_ms INTEGER NOT NULL,
    fee_yip INTEGER NOT NULL,
    recipient TEXT NOT NULL,
    amount_yip INTEGER NOT NULL,
    signed_at REAL NOT NULL,
    sent_at REAL,
    last_send_rc INTEGER,
    proof_height INTEGER,
    proof_block_time_ms INTEGER,
    proof_nonce INTEGER,
    UNIQUE (issuance_id, attempt_no));
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at REAL NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL);
"""

DEFAULTS = {
    "listen": "0.0.0.0:8080",
    "yap": "/usr/local/bin/yap",
    "key_name": "faucet",
    "grant_yip": 10 * YIP,                 # the RECIPIENT amount; fees are paid by the faucet on top
    "per_address_max": 1, "per_address_window_s": 86400,
    "per_invite_max": 1, "per_invite_window_s": 86400,
    "global_max_yip": 500 * YIP, "global_window_s": 86400,
    "low_balance_yip": 1000 * YIP,
    "max_fee_yip": 100_000,                # bound on min_fee answered by the node
    "max_creation_fee_yip": 1 * YIP,       # bound on account_creation_fee answered by the node
    "heartbeat_s": 300,
    "window_s": 600,
    "max_chain_ahead_s": 120,
    "client_rate_per_minute": 10,
    "poll_s": 5,
    "allow_test_hooks": False,
    "trust_forwarded_for": False,          # true only behind yapgw, and only for peers in trusted_proxies
    "trusted_proxies": [],                 # host names or IPs of the gateway (resolved every 30 s)
    "startup_quarantine": True,            # no new nonce until consensus time passes start + window (see Faucet)
}
INT_KEYS = [k for k, v in DEFAULTS.items() if isinstance(v, int) and not isinstance(v, bool)]
BOOL_KEYS = [k for k, v in DEFAULTS.items() if isinstance(v, bool)]


class ConfigError(Exception):
    pass


class Halt(Exception):
    """Stop signing until an operator investigates (foreign nonce use, inconsistent evidence, identity)."""


class SignRefused(Exception):
    """The CLI deterministically refused to sign this issuance (usage or validation error): it can never succeed."""


def now():
    return time.time()


def log(msg):
    sys.stderr.write(time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + msg + "\n")
    sys.stderr.flush()


# ------------------------------------------------------------------------------------------------ configuration
def load_config(path):
    with open(path) as f:
        c = json.load(f)
    if not isinstance(c, dict):
        raise ConfigError("config: not an object")
    for k in ("rpc", "chain_id", "genesis_hash", "db", "wallet_home", "password_file", "invitations_file"):
        if not isinstance(c.get(k), str) or not c[k]:
            raise ConfigError(f"config: '{k}' is required (financial-service profile, contract §2.1)")
    if not re.fullmatch(r"[0-9a-f]{64}", c["genesis_hash"]):
        raise ConfigError("config: genesis_hash must be 64 lower-case hex characters")
    for k, v in DEFAULTS.items():
        c.setdefault(k, v)
    for k in INT_KEYS:
        if not isinstance(c[k], int) or isinstance(c[k], bool) or c[k] < 0:
            raise ConfigError(f"config: '{k}' must be a non-negative integer (yip or seconds)")
    for k in BOOL_KEYS:
        if not isinstance(c[k], bool):
            raise ConfigError(f"config: '{k}' must be true or false")
    if not isinstance(c["trusted_proxies"], list) or not all(isinstance(x, str) and x for x in c["trusted_proxies"]):
        raise ConfigError("config: 'trusted_proxies' must be a list of host names or addresses")
    if c["trust_forwarded_for"] and not c["trusted_proxies"]:
        raise ConfigError("config: trust_forwarded_for needs trusted_proxies (the gateway); refusing to trust anyone")
    for k in ("grant_yip", "global_max_yip", "per_address_max", "per_invite_max", "heartbeat_s", "window_s"):
        if c[k] <= 0:
            raise ConfigError(f"config: '{k}' must be positive")
    if c["grant_yip"] > c["global_max_yip"]:
        raise ConfigError("config: grant_yip exceeds global_max_yip")
    min_window = c["heartbeat_s"] + 60          # contract §5: window >= heartbeat + 60 s
    if c["window_s"] < min_window:
        raise ConfigError(f"config: window_s must be >= heartbeat_s + 60 = {min_window}")
    if c["window_s"] > 3600:
        raise ConfigError("config: window_s must be <= 3600 (max_tx_ttl)")
    c["max_chain_lag_s"] = c.get("max_chain_lag_s", 2 * c["heartbeat_s"] + 60)
    return c


# ------------------------------------------------------------------------------------------------ invitations
def read_invitations(path):
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise ConfigError(f"{path} is readable by others (chmod 600)")
    with open(path) as f:
        doc = json.load(f)
    if doc.get("version") != 1 or not isinstance(doc.get("invitations"), list):
        raise ConfigError(f"{path}: not a version 1 invitations file")
    for i in doc["invitations"]:
        if not (isinstance(i.get("id"), str) and ID_RE.fullmatch(i["id"]) and isinstance(i.get("sha256"), str)
                and re.fullmatch(r"[0-9a-f]{64}", i["sha256"]) and isinstance(i.get("revoked"), bool)):
            raise ConfigError(f"{path}: malformed invitation")
    return doc


class Invitations:
    def __init__(self, path):
        self.path, self.sig, self.items, self.lock = path, None, {}, threading.Lock()
        self._reload(force=True)

    def _reload(self, force=False):
        st = os.stat(self.path)
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        if force or sig != self.sig:
            self.items = {i["sha256"]: i for i in read_invitations(self.path)["invitations"]}
            self.sig = sig

    def check(self, token):
        if not token:
            return None
        with self.lock:
            try:
                self._reload()
            except (OSError, ValueError, ConfigError) as e:
                # Fail closed: a revocation that cannot be read must not leave old invitations usable.
                log(f"invitations unreadable ({type(e).__name__}): refusing requests until fixed")
                return None
            h = hashlib.sha256(token.encode()).hexdigest()
            for k, i in self.items.items():
                if hmac.compare_digest(k, h):
                    return None if i["revoked"] else i["id"]
        return None


def invite_cmd(a):
    path = a.invitations_file
    doc = read_invitations(path) if os.path.exists(path) else {"version": 1, "invitations": []}
    if a.action == "list":
        for i in doc["invitations"]:
            print(f"{i['id']}\t{'revoked' if i['revoked'] else 'active'}")
        return 0
    if not a.id or not ID_RE.fullmatch(a.id):
        raise ConfigError("--id: lower-case letters, digits, '_', '.', '-'")
    if a.action == "new":
        if any(i["id"] == a.id for i in doc["invitations"]):
            raise ConfigError(f"invitation {a.id} exists")
        tok = "yfi1_" + secrets.token_urlsafe(32)
        doc["invitations"].append({"id": a.id, "sha256": hashlib.sha256(tok.encode()).hexdigest(), "revoked": False})
    else:
        hit = [i for i in doc["invitations"] if i["id"] == a.id]
        if not hit:
            raise ConfigError(f"no invitation {a.id}")
        hit[0]["revoked"] = True
        tok = None
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    if tok:
        print(tok)  # shown once
    return 0


# ------------------------------------------------------------------------------------------------ the CLI (contract v1)
class Chain:
    """Every chain interaction goes through `yap` with the identity pinned (contract §2.1)."""

    def __init__(self, c):
        self.c = c
        self.addr = None

    def _base(self):
        return [self.c["yap"], "--home", self.c["wallet_home"], "--password-file", self.c["password_file"]]

    def net(self, *args, timeout=60):
        cmd = self._base() + ["network", "--rpc", self.c["rpc"], "--chain-id", self.c["chain_id"],
                              "--genesis-hash", self.c["genesis_hash"], *args, "--json"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return 6, {"error": "timeout"}
        try:
            j = json.loads(r.stdout)
        except ValueError:
            j = {"error": "no JSON answer"}
        if r.returncode == 10:
            raise Halt("network identity mismatch (exit 10): " + str(j.get("error", ""))[:200])
        return r.returncode, j

    def local(self, *args, timeout=60):
        r = subprocess.run(self._base() + list(args), capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr

    def faucet_address(self):
        if self.addr is None:
            rc, out, err = self.local("keys", "show", self.c["key_name"])
            addr = kv(out).get("address", "")
            if rc != 0 or not ADDRESS_RE.fullmatch(addr):
                raise ConfigError(f"faucet key {self.c['key_name']!r} not found in the keystore")
            self.addr = addr
        return self.addr


def kv(text):
    """`key: value` lines printed by the local `yap` commands."""
    out = {}
    for line in text.splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            out[k] = v
    return out


def yip_of(text):
    """"10.000000 YAP (10000000 yip)" -> 10000000."""
    m = re.search(r"\((\d+) yip\)", text or "")
    if not m:
        raise ValueError(f"not an amount: {text!r}")
    return int(m.group(1))


def u64(j, k):
    v = j.get(k) if isinstance(j, dict) else None
    if not isinstance(v, str) or not v.isdigit():
        raise ValueError(f"missing or malformed '{k}'")
    return int(v)


# ------------------------------------------------------------------------------------------------ service
class Faucet:
    def __init__(self, c, invitations=None):
        self.c = c
        self.chain = Chain(c)
        self.inv = invitations or Invitations(c["invitations_file"])
        self.db_path = c["db"]
        self.lock = threading.Lock()          # serialises request admission
        self.stop = threading.Event()
        self.client_hits = {}
        self.hits_lock = threading.Lock()
        self.proxies, self.proxies_at = set(), 0.0
        self.worker_tick_at = None            # last completed worker loop (liveness, /v1/status)
        self.pending_halt = None              # a halt that could not be persisted yet (retried every loop)
        # Startup quarantine: a restored (stale) journal may not know a transaction the faucet signed after the backup.
        # Until consensus time passes (first observation at start + window), any such transaction has either executed
        # (the chain nonce then exceeds the journal: halt) or can never execute; only then is a new nonce signed.
        self.quarantine_until_ms = None
        with self.db() as db:
            db.executescript(SCHEMA)
        self.observed = {}                    # last chain observation (status endpoint)

    def db(self):
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    # ---- meta
    def meta(self, db, k, default=None):
        r = db.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
        return r[0] if r else default

    def set_meta(self, db, k, v):
        db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v", (k, str(v)))

    def audit(self, db, event, detail):
        db.execute("INSERT INTO audit (at, event, detail) VALUES (?, ?, ?)", (now(), event, json.dumps(detail)))

    def halt(self, reason):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            first = self.meta(db, "halted") is None
            if first:
                self.set_meta(db, "halted", reason)
                self.audit(db, "halt", {"reason": reason})
            db.execute("COMMIT")
        if first:
            log(f"SIGNING HALTED: {reason}")

    def test_hook(self, point):
        if self.c.get("allow_test_hooks") and os.environ.get("YAPFAUCET_TEST_CRASH_AT") == point:
            log(f"test hook: crash at {point}")
            os._exit(137)

    # ---- request admission (HTTP thread)
    def trusted_proxy(self, peer):
        """True if the TCP peer is one of the configured gateways (names re-resolved every 30 s)."""
        if not self.c["trust_forwarded_for"]:
            return False
        if now() - self.proxies_at > 30:
            ips = set()
            for host in self.c["trusted_proxies"]:
                try:
                    ips |= {ai[4][0] for ai in socket.getaddrinfo(host, None)}
                except OSError:
                    pass
            self.proxies, self.proxies_at = ips, now()
        return peer in self.proxies

    def admit(self, invite_id, key, address, client):
        if address == self.chain.faucet_address():
            return 400, {"error": "the faucet cannot pay itself"}
        payload = hashlib.sha256(json.dumps({"address": address}, sort_keys=True).encode()).hexdigest()
        rkey = f"{invite_id}:{key}"
        grant = self.c["grant_yip"]
        reserve = grant + self.c["max_fee_yip"] + self.c["max_creation_fee_yip"]
        t = now()
        with self.lock, self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                old = db.execute("SELECT * FROM issuance WHERE request_key = ?", (rkey,)).fetchone()
                if old is not None:
                    db.execute("COMMIT")
                    if old["payload_sha256"] != payload:
                        return 409, {"error": "idempotency key reused with a different request"}
                    return 200, self.view(old)
                if self.meta(db, "halted") is not None:
                    db.execute("COMMIT")
                    return 503, {"error": "the faucet is halted for operator review"}

                def used(col, val, window):
                    return db.execute(f"SELECT COUNT(*) FROM issuance WHERE {col} = ? AND created_at > ? AND status IN "
                                      f"({','.join('?' * len(COUNTED))})", (val, t - window, *COUNTED)).fetchone()[0]
                if used("address", address, self.c["per_address_window_s"]) >= self.c["per_address_max"]:
                    db.execute("COMMIT")
                    return 429, {"error": "this address already received a grant in the last 24 hours"}
                if used("invite_id", invite_id, self.c["per_invite_window_s"]) >= self.c["per_invite_max"]:
                    db.execute("COMMIT")
                    return 429, {"error": "this invitation already received a grant in the last 24 hours"}
                g = db.execute(f"SELECT COALESCE(SUM(amount_yip), 0) FROM issuance WHERE created_at > ? AND status IN "
                               f"({','.join('?' * len(COUNTED))})", (t - self.c["global_window_s"], *COUNTED)).fetchone()[0]
                if g + grant > self.c["global_max_yip"]:
                    db.execute("COMMIT")
                    return 429, {"error": "the faucet's daily limit is reached"}
                balance = self.meta(db, "balance_yip")
                reserved = db.execute(f"SELECT COALESCE(SUM(reserved_yip), 0) FROM issuance WHERE status IN "
                                      f"('QUEUED','SIGNED','SENT')").fetchone()[0]
                if balance is None or int(balance) - reserved < reserve:
                    db.execute("COMMIT")
                    return 503, {"error": "the faucet has insufficient funds"}
                cur = db.execute("INSERT INTO issuance (request_key, payload_sha256, invite_id, address, amount_yip, "
                                 "reserved_yip, client, created_at, status, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                 (rkey, payload, invite_id, address, grant, reserve, client, t, "QUEUED", t))
                self.audit(db, "accepted", {"issuance": cur.lastrowid, "invite": invite_id})
                row = db.execute("SELECT * FROM issuance WHERE id = ?", (cur.lastrowid,)).fetchone()
                db.execute("COMMIT")
                return 202, self.view(row)
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def view(self, row, db=None):
        out = {"id": row["id"], "status": row["status"], "address": row["address"],
               "amount_yip": str(row["amount_yip"])}
        if row["executed_tx_id"]:
            out.update(tx_id=row["executed_tx_id"], height=str(row["executed_height"]))
        if row["reason"]:
            out["reason"] = row["reason"]
        return out

    def status(self):
        with self.db() as db:
            q = lambda s, *a: db.execute(s, a).fetchone()[0]  # noqa: E731
            t = now()
            return {
                "chain_id": self.c["chain_id"], "genesis_hash": self.c["genesis_hash"],
                "halted": self.meta(db, "halted") is not None, "halt_reason": self.meta(db, "halted"),
                "balance_yip": self.meta(db, "balance_yip"), "next_nonce": self.meta(db, "next_nonce"),
                "reserved_yip": str(q("SELECT COALESCE(SUM(reserved_yip),0) FROM issuance WHERE status IN "
                                      "('QUEUED','SIGNED','SENT')")),
                "queued": q("SELECT COUNT(*) FROM issuance WHERE status = 'QUEUED'"),
                "unresolved": q("SELECT COUNT(*) FROM issuance WHERE status IN ('SIGNED','SENT')"),
                "unresolved_since": q("SELECT MIN(updated_at) FROM issuance WHERE status IN ('SIGNED','SENT')"),
                "executed_total": q("SELECT COUNT(*) FROM issuance WHERE status = 'EXECUTED'"),
                "issued_window_yip": str(q("SELECT COALESCE(SUM(amount_yip),0) FROM issuance WHERE created_at > ? AND "
                                           "status IN ('QUEUED','SIGNED','SENT','EXECUTED')",
                                           t - self.c["global_window_s"])),
                "fees_spent_yip": str(q("SELECT COALESCE(SUM(fee_yip),0) FROM issuance WHERE status = 'EXECUTED'")),
                "low_balance": self.meta(db, "balance_yip") is not None
                and int(self.meta(db, "balance_yip")) < self.c["low_balance_yip"],
                "limits": {"grant_yip": str(self.c["grant_yip"]), "per_address": self.c["per_address_max"],
                           "per_invite": self.c["per_invite_max"], "global_max_yip": str(self.c["global_max_yip"]),
                           "window_s": self.c["global_window_s"]},
                "chain": self.observed,
                "worker_last_tick_age_s": None if self.worker_tick_at is None else round(t - self.worker_tick_at, 1),
                "quarantine_until_ms": self.quarantine_until_ms,
            }

    # ---- the signing worker (one thread, the only signer)
    def observe(self):
        """Chain observation with identity check (raises Halt on exit 10). None if unavailable or inconsistent."""
        rc, ch = self.chain.net("query", "chain")
        if rc != 0:
            return None
        if ch.get("chain_id") != self.c["chain_id"] or ch.get("genesis_hash") != self.c["genesis_hash"]:
            raise Halt(f"network identity mismatch: {ch.get('chain_id')!r} {ch.get('genesis_hash')!r}")
        try:
            obs = {"height": u64(ch, "height"), "block_time_ms": u64(ch, "last_block_time_ms")}
        except ValueError:
            return None
        lag = now() - obs["block_time_ms"] / 1000
        obs["lag_s"] = round(lag, 1)
        obs["stale"] = lag > self.c["max_chain_lag_s"] or -lag > self.c["max_chain_ahead_s"]
        self.observed = obs
        return obs

    def account(self, address):
        rc, a = self.chain.net("query", "account", address)
        if rc != 0 or a.get("address") != address:
            return None
        try:
            return {"height": u64(a, "height"), "nonce": u64(a, "nonce"), "balance": u64(a, "balance_yip"),
                    "exists": a.get("exists") is True}
        except ValueError:
            return None

    def run_forever(self):
        while not self.stop.is_set():
            try:
                if self.pending_halt is not None:
                    self.halt(self.pending_halt)
                    self.pending_halt = None
                self.tick()
            except Halt as h:
                self.pending_halt = str(h)
                try:
                    self.halt(self.pending_halt)
                    self.pending_halt = None
                except Exception as e:  # noqa: BLE001 - retried next loop; tick() refuses to sign meanwhile
                    log(f"halt not persisted yet ({type(e).__name__}); retrying")
            except Exception as e:  # noqa: BLE001 - the worker never dies silently; nothing is signed after an error
                log(f"worker error: {type(e).__name__}: {e}")
            self.worker_tick_at = now()
            self.stop.wait(self.c["poll_s"])

    def halted(self, db=None):
        if self.pending_halt is not None:
            return True
        if db is not None:
            return self.meta(db, "halted") is not None
        with self.db() as d:
            return self.meta(d, "halted") is not None

    def tick(self):
        if self.halted():
            return
        obs = self.observe()
        if obs is None:
            return
        if self.quarantine_until_ms is None:
            self.quarantine_until_ms = (obs["block_time_ms"] + self.c["window_s"] * 1000
                                        if self.c["startup_quarantine"] else 0)
        me = self.chain.faucet_address()
        acct = self.account(me)
        if acct is None or acct["height"] < obs["height"]:
            return
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            self.set_meta(db, "balance_yip", acct["balance"])
            db.execute("COMMIT")
            open_ = db.execute("SELECT * FROM issuance WHERE status IN ('SIGNED','SENT')").fetchone()
        if open_ is not None:
            return self.resolve(open_, obs, acct)
        self.reconcile_nonce(acct)
        if obs["stale"]:
            return                                    # no new signing on a stalled or skewed chain
        if obs["block_time_ms"] <= self.quarantine_until_ms:
            return                                    # startup quarantine (consensus time)
        with self.db() as db:
            nxt = db.execute("SELECT * FROM issuance WHERE status = 'QUEUED' ORDER BY id LIMIT 1").fetchone()
        if nxt is not None:
            try:
                self.issue(nxt, obs, acct)
            except SignRefused as e:
                with self.db() as db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("UPDATE issuance SET status = 'REFUSED', reason = ?, updated_at = ? WHERE id = ? AND "
                               "status = 'QUEUED'", (str(e)[:200], now(), nxt["id"]))
                    self.audit(db, "refused_unsignable", {"issuance": nxt["id"], "reason": str(e)[:200]})
                    db.execute("COMMIT")

    def reconcile_nonce(self, acct):
        """With nothing unresolved, the chain nonce must equal the journal's next nonce."""
        with self.db() as db:
            expected = self.meta(db, "next_nonce")
            if expected is None:
                db.execute("BEGIN IMMEDIATE")
                self.set_meta(db, "next_nonce", acct["nonce"])
                self.audit(db, "nonce_initialised", {"nonce": acct["nonce"]})
                db.execute("COMMIT")
                return
        expected = int(expected)
        if acct["nonce"] != expected:
            raise Halt(f"the faucet account's nonce is {acct['nonce']}, the journal expects {expected}: foreign use "
                       f"of the faucet key or a stale journal (restored backup); operator review required")

    def fees(self, recipient_exists):
        rc, p = self.chain.net("query", "params")
        if rc != 0:
            return None
        try:
            min_fee, creation = u64(p, "min_fee_yip"), u64(p, "account_creation_fee_yip")
        except ValueError:
            return None
        if min_fee > self.c["max_fee_yip"] or creation > self.c["max_creation_fee_yip"]:
            raise Halt(f"the node's fees ({min_fee}, {creation}) exceed the configured bounds")
        return min_fee + (0 if recipient_exists else creation)

    def issue(self, row, obs, acct):
        rcp = self.account(row["address"])
        if rcp is None:
            return
        fee = self.fees(rcp["exists"])
        if fee is None:
            return
        if acct["balance"] < row["amount_yip"] + fee:
            with self.db() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE issuance SET status = 'REFUSED', reason = 'insufficient funds', updated_at = ? "
                           "WHERE id = ? AND status = 'QUEUED'", (now(), row["id"]))
                self.audit(db, "refused_funds", {"issuance": row["id"]})
                db.execute("COMMIT")
            return
        nonce = acct["nonce"]
        self.sign_and_record(row, nonce, fee, obs, attempt_no=1)

    def sign_and_record(self, row, nonce, fee, obs, attempt_no):
        expires = obs["block_time_ms"] + self.c["window_s"] * 1000
        fd, path = tempfile.mkstemp(prefix="tx-", suffix=".hex", dir=os.path.dirname(os.path.abspath(self.db_path)))
        os.close(fd)
        os.remove(path)
        try:
            rc, out, err = self.chain.local(
                "tx", "transfer", "--from", self.c["key_name"], "--to", row["address"], "--amount", str(row["amount_yip"]),
                "--fee", str(fee), "--nonce", str(nonce), "--expires", str(expires), "--chain-id", self.c["chain_id"],
                "--max-fee", str(self.c["max_fee_yip"] + self.c["max_creation_fee_yip"]), "--out", path, "--yes")
            if rc in (1, 2) and attempt_no == 1:
                raise SignRefused(f"the CLI refused to sign (exit {rc}): {err.strip()[-160:]}")
            if rc != 0:
                raise RuntimeError(f"offline signing failed (exit {rc}): {err.strip()[-200:]}")
            rc, out, err = self.chain.local("tx", "inspect", path)
            if rc != 0:
                raise RuntimeError(f"tx inspect failed (exit {rc})")
            info = kv(out)
            info["tx_id"] = info.get("tx_id", "").lower()
            info["hash"] = info.get("hash", "").upper()
            tx_hex = open(path).read().strip()
        finally:
            if os.path.exists(path):
                os.remove(path)
        want = {"to": row["address"], "nonce": str(nonce), "chain_id": self.c["chain_id"],
                "expires_at_ms": str(expires), "sender": self.chain.faucet_address()}
        got = {k: info.get(k) for k in want}
        try:
            amounts_ok = yip_of(info.get("amount")) == row["amount_yip"] and yip_of(info.get("fee")) == fee
        except ValueError:
            amounts_ok = False
        if got != want or not amounts_ok or info.get("signature") != "valid" or info.get("type") != "transfer" \
                or info.get("kind") != "signed_transaction" or not re.fullmatch(r"[0-9a-f]{64}", info.get("tx_id", "")):
            raise Halt(f"the signed transaction does not match the issuance: {got} vs {want}")
        if hashlib.sha256(bytes.fromhex(tx_hex)).hexdigest().upper() != info["hash"]:
            raise Halt("signed bytes and their reported hash differ")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if self.halted(db):
                    db.execute("ROLLBACK")
                    return                         # halted meanwhile: nothing recorded, nothing sent
                db.execute("INSERT INTO attempt (issuance_id, attempt_no, nonce, tx_hex, tx_id, hash, expires_at_ms, fee_yip,"
                           " recipient, amount_yip, signed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           (row["id"], attempt_no, nonce, tx_hex, info["tx_id"], info["hash"], expires, fee,
                            row["address"], row["amount_yip"], now()))
                db.execute("UPDATE issuance SET status = 'SIGNED', nonce = ?, fee_yip = ?, updated_at = ? WHERE id = ? "
                           "AND status IN ('QUEUED','SIGNED','SENT')", (nonce, fee, now(), row["id"]))
                self.audit(db, "signed", {"issuance": row["id"], "attempt": attempt_no, "nonce": nonce,
                                          "tx_id": info["tx_id"], "expires_at_ms": expires})
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        self.test_hook("after_sign")
        self.send(row["id"])

    def latest_attempt(self, db, issuance_id):
        return db.execute("SELECT * FROM attempt WHERE issuance_id = ? ORDER BY attempt_no DESC LIMIT 1",
                          (issuance_id,)).fetchone()

    def send(self, issuance_id):
        """Broadcasts the identical persisted bytes of the latest attempt (never anything else)."""
        with self.db() as db:
            if self.halted(db):
                return                             # halted: never broadcast (the issuance stays unresolved)
            att = self.latest_attempt(db, issuance_id)
        fd, path = tempfile.mkstemp(prefix="send-", suffix=".hex", dir=os.path.dirname(os.path.abspath(self.db_path)))
        with os.fdopen(fd, "w") as f:
            f.write(att["tx_hex"] + "\n")
        try:
            rc, j = self.chain.net("send", path)
        finally:
            os.remove(path)
        self.test_hook("after_send")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE attempt SET sent_at = ?, last_send_rc = ? WHERE id = ?", (now(), rc, att["id"]))
            if rc != 6:  # exit 6 of `send`: these bytes did not leave the machine in THIS operation (§7.1)
                db.execute("UPDATE issuance SET status = 'SENT', updated_at = ? WHERE id = ? AND status = 'SIGNED'",
                           (now(), issuance_id))
            self.audit(db, "sent", {"issuance": issuance_id, "attempt": att["attempt_no"], "rc": rc,
                                    "status": j.get("status")})
            db.execute("COMMIT")

    def resolve(self, row, obs, acct):
        nonce = row["nonce"]
        with self.db() as db:
            ours = {r["tx_id"].lower(): r for r in db.execute("SELECT * FROM attempt WHERE issuance_id = ?", (row["id"],))}
            att = self.latest_attempt(db, row["id"])
        if acct["nonce"] > nonce:
            rc, e = self.chain.net("query", "executed", self.chain.faucet_address(), str(nonce))
            if rc != 0 or e.get("exists") is not True or not isinstance(e.get("tx_id"), str):
                return                                     # inconclusive: stays unresolved
            e["tx_id"] = e["tx_id"].lower()
            if e["tx_id"] not in ours:
                raise Halt(f"nonce {nonce} of the faucet was consumed by a transaction it did not sign "
                           f"({e.get('tx_id')}); issuance {row['id']} is left unresolved for review")
            done = ours[e["tx_id"]]
            rc, h = self.chain.net("query", "tx-id", e["tx_id"])
            ok = rc == 0 and h.get("executed") is True
            if not ok or done["recipient"] != row["address"] or done["amount_yip"] != row["amount_yip"]:
                raise Halt(f"inconsistent execution evidence for issuance {row['id']}")
            with self.db() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE issuance SET status = 'EXECUTED', executed_tx_id = ?, executed_height = ?, fee_yip = ?,"
                           " updated_at = ? WHERE id = ? AND status IN ('SIGNED','SENT')",
                           (e["tx_id"], int(e["executed_height"]), done["fee_yip"], now(), row["id"]))
                self.set_meta(db, "next_nonce", nonce + 1)
                self.audit(db, "executed", {"issuance": row["id"], "tx_id": e["tx_id"], "nonce": nonce})
                db.execute("COMMIT")
            return
        if acct["nonce"] < nonce:
            raise Halt(f"the chain nonce {acct['nonce']} is below the issued nonce {nonce}: inconsistent journal")
        # Not executed so far (nonce == ours). Window open: (re)send the identical bytes.
        if obs["block_time_ms"] <= att["expires_at_ms"]:
            if att["sent_at"] is None or att["last_send_rc"] == 6 or now() - att["sent_at"] >= RESEND_EVERY_S:
                self.send(row["id"])
            return
        # Window closed in consensus time: prove non-execution (§6.3) before any same-nonce replacement.
        proof_obs = self.observe()
        if proof_obs is None or not proof_obs["block_time_ms"] > att["expires_at_ms"]:
            return
        a2 = self.account(self.chain.faucet_address())
        if a2 is None or a2["height"] < proof_obs["height"]:
            return                                          # observation below the proof height: UNKNOWN
        if a2["nonce"] > nonce:
            return                                          # executed meanwhile: resolved on the next tick
        if a2["nonce"] < nonce:
            raise Halt(f"the chain nonce {a2['nonce']} is below the issued nonce {nonce} in the proof observation: "
                       f"inconsistent evidence")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE attempt SET proof_height = ?, proof_block_time_ms = ?, proof_nonce = ? WHERE id = ? AND "
                       "proof_height IS NULL", (proof_obs["height"], proof_obs["block_time_ms"], a2["nonce"], att["id"]))
            self.audit(db, "not_executed", {"issuance": row["id"], "attempt": att["attempt_no"], "tx_id": att["tx_id"],
                                            "proof_height": proof_obs["height"],
                                            "proof_block_time_ms": proof_obs["block_time_ms"], "nonce": a2["nonce"]})
            db.execute("COMMIT")
        if proof_obs["stale"]:
            return                                          # replace only on a live chain
        rcp = self.account(row["address"])
        if rcp is None:
            return
        fee = self.fees(rcp["exists"])
        if fee is None:
            return
        if a2["balance"] < row["amount_yip"] + fee:
            log(f"issuance {row['id']}: proven not executed, but the balance does not cover a replacement; waiting")
            return
        self.sign_and_record(row, nonce, fee, proof_obs, attempt_no=att["attempt_no"] + 1)

    # ---- operator
    def close_foreign(self, issuance_id, note):
        """Operator: an unresolved issuance whose nonce a foreign transaction consumed (verified on the chain) is
        closed as HALTED (nothing was paid by it); the journal's next nonce follows the chain. Signing stays halted."""
        obs = self.observe()
        me = self.chain.faucet_address()
        acct = self.account(me)
        if obs is None or acct is None or acct["height"] < obs["height"]:
            raise ConfigError("chain unavailable; cannot verify")
        with self.db() as db:
            row = db.execute("SELECT * FROM issuance WHERE id = ? AND status IN ('SIGNED','SENT')", (issuance_id,)).fetchone()
            if row is None:
                raise ConfigError(f"issuance {issuance_id} is not unresolved")
            ours = {r["tx_id"].lower() for r in db.execute("SELECT tx_id FROM attempt WHERE issuance_id = ?", (issuance_id,))}
        if acct["nonce"] <= row["nonce"]:
            raise ConfigError("its nonce is not consumed on the chain; it may still execute (never closed by hand)")
        rc, e = self.chain.net("query", "executed", me, str(row["nonce"]))
        if rc != 0 or e.get("exists") is not True or str(e.get("tx_id", "")).lower() in ours:
            raise ConfigError("the chain does not show a foreign transaction at this nonce")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE issuance SET status = 'HALTED', reason = ?, updated_at = ? WHERE id = ?",
                       (f"nonce consumed by foreign transaction {e['tx_id']}", now(), issuance_id))
            self.set_meta(db, "next_nonce", acct["nonce"])
            self.audit(db, "closed_foreign", {"issuance": issuance_id, "foreign_tx_id": e["tx_id"], "note": note})
            db.execute("COMMIT")

    def unhalt(self, expected_nonce, note):
        obs = self.observe()
        acct = self.account(self.chain.faucet_address())
        if obs is None or acct is None or acct["height"] < obs["height"]:
            raise ConfigError("chain unavailable; cannot verify the faucet account")
        with self.db() as db:
            if db.execute("SELECT COUNT(*) FROM issuance WHERE status IN ('SIGNED','SENT')").fetchone()[0]:
                raise ConfigError("an issuance is unresolved; resolve it first (it is never replaced automatically)")
            if acct["nonce"] != expected_nonce:
                raise ConfigError(f"the chain nonce is {acct['nonce']}, not {expected_nonce}")
            db.execute("BEGIN IMMEDIATE")
            self.set_meta(db, "next_nonce", expected_nonce)
            db.execute("DELETE FROM meta WHERE k = 'halted'")
            self.audit(db, "unhalt", {"expected_nonce": expected_nonce, "note": note})
            db.execute("COMMIT")


# ------------------------------------------------------------------------------------------------ HTTP API
SUSPICIOUS = re.compile(r"(^[0-9a-fA-F]{64,}$)|(\s\S+\s)")  # hex secrets, or a list of words (seed phrase)


def make_handler(f):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "yapfaucet"
        sys_version = ""
        timeout = 30

        def log_message(self, *a):
            pass

        def _send(self, status, obj):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _client(self):
            # The forwarded address counts only when the TCP peer is the gateway, which sets it itself; anyone else
            # (or a spoofed header) is limited by its own address.
            peer = self.client_address[0]
            if self.headers.get("X-Forwarded-For") and f.trusted_proxy(peer):
                return self.headers["X-Forwarded-For"].split(",")[0].strip()[:64]
            return peer

        def _rate(self):
            c, t = self._client(), now()
            with f.hits_lock:
                hits = [x for x in f.client_hits.get(c, []) if t - x < 60]
                if len(hits) >= f.c["client_rate_per_minute"]:
                    f.client_hits[c] = hits
                    return False
                hits.append(t)
                if len(f.client_hits) > 4096:
                    f.client_hits.clear()
                f.client_hits[c] = hits
                return True

        def _invite(self):
            a = self.headers.get("Authorization", "")
            return f.inv.check(a[7:].strip()) if a.startswith("Bearer ") else None

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/v1/status":
                return self._send(200, f.status())
            m = re.fullmatch(r"/v1/requests/(\d{1,12})", path)
            if m:
                inv = self._invite()
                if inv is None:
                    return self._send(401, {"error": "invitation required"})
                with f.db() as db:
                    row = db.execute("SELECT * FROM issuance WHERE id = ? AND invite_id = ?", (int(m.group(1)), inv)).fetchone()
                return self._send(200, f.view(row)) if row else self._send(404, {"error": "not found"})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if "?" in self.path:
                return self._send(400, {"error": "no query strings"})
            if path != "/v1/requests":
                return self._send(404, {"error": "not found"})
            if not self._rate():
                return self._send(429, {"error": "too many requests from this client"})
            inv = self._invite()
            if inv is None:
                return self._send(401, {"error": "a valid invitation is required"})
            key = self.headers.get("Idempotency-Key", "")
            if not KEY_RE.fullmatch(key):
                return self._send(400, {"error": "Idempotency-Key header required (8..128 of [A-Za-z0-9_-])"})
            n = self.headers.get("Content-Length", "")
            if not (n.isascii() and n.isdigit()) or int(n) > 1024:
                return self._send(413, {"error": "body required, at most 1 KiB"})
            try:
                body = json.loads(self.rfile.read(int(n)))
            except ValueError:
                return self._send(400, {"error": "not JSON"})
            if not isinstance(body, dict) or set(body) != {"address"} or not isinstance(body["address"], str):
                return self._send(400, {"error": "exactly one field: address (never send keys or seed phrases)"})
            addr = body["address"].strip()
            if SUSPICIOUS.search(body["address"]) or not ADDRESS_RE.fullmatch(addr):
                return self._send(400, {"error": "not a testnet address (never send private keys or seed phrases)"})
            try:
                rc, a = f.chain.net("query", "account", addr)
            except Halt as h:
                f.halt(str(h))
                return self._send(503, {"error": "the faucet is halted for operator review"})
            if rc == 2 or (rc == 0 and a.get("address") != addr):
                return self._send(400, {"error": "invalid address checksum"})
            if rc != 0:
                return self._send(503, {"error": "the chain is not reachable; try later"})
            try:
                status, obj = f.admit(inv, key, addr, self._client())
            except sqlite3.Error:
                return self._send(503, {"error": "temporarily unavailable"})
            return self._send(status, obj)

    return H


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        log(f"connection error: {sys.exc_info()[0].__name__}")


def serve(c):
    # Fail closed on another network (contract §2.1), before anything else: an identity mismatch refuses to start. An
    # unreachable node does not: the worker checks the identity before every signing and broadcast anyway.
    try:
        rc, ch = Chain(c).net("query", "chain")
        if rc == 0 and (ch.get("chain_id") != c["chain_id"] or ch.get("genesis_hash") != c["genesis_hash"]):
            raise Halt(f"network identity mismatch: {ch.get('chain_id')!r} {ch.get('genesis_hash')!r}")
    except Halt as h:
        raise ConfigError(f"refusing to start: {h}")
    f = Faucet(c)
    f.chain.faucet_address()  # the key must exist before serving
    worker = threading.Thread(target=f.run_forever, name="signer", daemon=True)
    worker.start()
    host, port = c["listen"].rsplit(":", 1)
    srv = Server((host, int(port)), make_handler(f))
    log(f"yapfaucet on {c['listen']}: chain {c['chain_id']} genesis {c['genesis_hash'][:16]}…, account "
        f"{f.chain.faucet_address()}, grant {c['grant_yip']} yip")
    srv.serve_forever()


def backup(c, out):
    src = sqlite3.connect(c["db"])
    fd = os.open(out + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    dst = sqlite3.connect(out + ".tmp")
    src.backup(dst)
    dst.close()
    src.close()
    os.replace(out + ".tmp", out)
    with open(out, "rb") as fh:
        print(hashlib.sha256(fh.read()).hexdigest())


def main(argv=None):
    ap = argparse.ArgumentParser(prog="yapfaucet")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--config", required=True)
    st = sub.add_parser("status")
    st.add_argument("--config", required=True)
    i = sub.add_parser("invite")
    i.add_argument("action", choices=["new", "revoke", "list"])
    i.add_argument("--invitations-file", required=True)
    i.add_argument("--id")
    u = sub.add_parser("unhalt")
    u.add_argument("--config", required=True)
    u.add_argument("--expected-nonce", type=int, required=True)
    u.add_argument("--note", required=True)
    cf = sub.add_parser("close-foreign")
    cf.add_argument("--config", required=True)
    cf.add_argument("--issuance", type=int, required=True)
    cf.add_argument("--note", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--config", required=True)
    b.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "invite":
            return invite_cmd(a)
        c = load_config(a.config)
        if a.cmd == "serve":
            serve(c)
        elif a.cmd == "status":
            print(json.dumps(Faucet(c).status(), indent=2))
        elif a.cmd == "unhalt":
            Faucet(c).unhalt(a.expected_nonce, a.note)
            print("unhalted")
        elif a.cmd == "backup":
            backup(c, a.out)
        elif a.cmd == "close-foreign":
            Faucet(c).close_foreign(a.issuance, a.note)
            print("closed; signing stays halted until `unhalt`")
        return 0
    except (ConfigError, OSError, ValueError, Halt) as e:
        print(f"yapfaucet: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
