#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yapbackup — daily encrypted off-site backups of the single-host testnet (M2.9c; owner decision O-9).

    yapbackup.py run --dir NET --dest OFFSITE_DIR --recipients AGE_RECIPIENTS_FILE --state STATE_DIR
    yapbackup.py restore-check --dest OFFSITE_DIR --identity AGE_IDENTITY_FILE --out DIR   (operator machine)

What is backed up, and what never is:
- chain data: the STOPPED full node only (`yapnode.py backup`, offline, verified with verify-state and verify-backup;
  no private keys). Validators are never stopped for a backup;
- faucet financial state: a consistent SQLite copy (online backup API) of the faucet journal. A restored journal is
  reconciled by the faucet against the chain before it signs (startup quarantine, nonce reconciliation);
- NEVER validator keys or signing state: validator identities move only by the explicit handover (operations §18).

Each set is encrypted with `age` to the owner's public recipients (the private identity is never on the VPS), hashed
(SHA-256 of the plaintext and of the ciphertext in a manifest), copied to the off-site destination (a mounted
remote path: the transport is the owner's choice), re-hashed there, and pruned to 7 daily, 4 weekly and 3 monthly
sets. The result is written to STATE_DIR/backup.json for the monitor; a failure is recorded, never hidden.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
YAPNODE = os.path.join(HERE, "yapnode.py")
COMPOSE = os.path.join(ROOT, "deploy", "compose", "testnet.yml")
SET_RE = re.compile(r"^yaptestnet-(\d{8}T\d{6}Z)$")
KEEP = {"daily": 7, "weekly": 4, "monthly": 3}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise RuntimeError(f"{os.path.basename(cmd[0])} {cmd[1] if len(cmd) > 1 else ''} failed ({r.returncode}): "
                           f"{r.stderr.strip()[-300:]}")
    return r


def write_state(state, obj):
    os.makedirs(state, exist_ok=True)
    tmp = os.path.join(state, "backup.json.tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, os.path.join(state, "backup.json"))


def prune(dest, today=None):
    """Keep the newest set of each of the last 7 days, 4 ISO weeks and 3 months; delete the rest (our sets only)."""
    sets = sorted((m.group(1), name) for name in os.listdir(dest) if (m := SET_RE.match(name)))
    when = {name: datetime.datetime.strptime(ts, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
            for ts, name in sets}
    keep = set()
    for kind, n in KEEP.items():
        buckets = {}
        for name, t in sorted(when.items(), key=lambda x: x[1], reverse=True):
            key = {"daily": t.date(), "weekly": tuple(t.isocalendar()[:2]), "monthly": (t.year, t.month)}[kind]
            if key not in buckets and len(buckets) < n:
                buckets[key] = name
        keep |= set(buckets.values())
    removed = []
    for name in when:
        if name not in keep:
            shutil.rmtree(os.path.join(dest, name))
            removed.append(name)
    return sorted(keep), removed


def backup_faucet_db(src, out):
    s = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    t = sqlite3.connect(out)
    s.backup(t)
    t.close()
    s.close()
    chk = sqlite3.connect(out)
    ok = chk.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    chk.close()
    if not ok:
        raise RuntimeError("faucet journal copy failed its integrity check")


def run_backup(a):
    d = os.path.abspath(a.dir)
    dep = json.load(open(os.path.join(d, "deploy.json")))
    started = time.time()
    st = {"last_attempt_at": started, "last_success_at": None, "last_verified": None, "last_error": None}
    prev = {}
    try:
        prev = json.load(open(os.path.join(a.state, "backup.json")))
    except (OSError, ValueError):
        pass
    st["last_success_at"] = prev.get("last_success_at")
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"yaptestnet-{ts}"
    if not os.path.isdir(a.dest):
        raise SystemExit(f"yapbackup: off-site destination {a.dest} is not mounted")
    if os.path.realpath(a.dest).startswith(os.path.realpath(d) + os.sep):
        raise SystemExit("yapbackup: the destination is inside the deployment directory: not off-site")
    recipients = a.recipients
    if not os.path.exists(recipients) or "AGE-SECRET-KEY" in open(recipients).read():
        raise SystemExit("yapbackup: the recipients file must hold age PUBLIC keys only (never the identity)")
    staging = tempfile.mkdtemp(prefix="yapbackup-", dir=a.staging)
    dc = ["docker", "compose", "--env-file", os.path.join(d, "compose.env"), "-f", COMPOSE]
    try:
        # 1. chain data: stop the full node only (validators keep committing), back up offline, start again
        full = next(n for n, i in dep["nodes"].items() if i["role"] == "full")
        plain = {}
        try:
            run(dc + ["stop", "--timeout", "60", full, f"{full}-yapd"], timeout=300)
            arch = os.path.join(staging, f"{full}.tar")
            run([sys.executable, "-I", YAPNODE, "backup", "--dir", dep["nodes"][full]["dir"], "--out", arch], timeout=3600)
        finally:
            subprocess.run(dc + ["start", f"{full}-yapd", full], capture_output=True, timeout=300)
        v = run([sys.executable, "-I", YAPNODE, "verify-backup", arch], timeout=3600)
        plain[f"{full}.tar"] = {"class": "chain-data", "sha256": sha256(arch), "verify": v.stdout.strip()[-400:]}
        # 2. faucet financial state (consistent online copy)
        fdb = os.path.join(d, "faucet", "data", "faucet.sqlite")
        if os.path.exists(fdb):
            fcopy = os.path.join(staging, "faucet.sqlite")
            backup_faucet_db(fdb, fcopy)
            plain["faucet.sqlite"] = {"class": "faucet-state", "sha256": sha256(fcopy)}
        # 3. encrypt, hash, copy off-site, re-hash there
        out = os.path.join(a.dest, name + ".partial")
        os.makedirs(out)
        files = {}
        for fn, meta in plain.items():
            enc = os.path.join(staging, fn + ".age")
            run(["age", "-R", recipients, "-o", enc, os.path.join(staging, fn)], timeout=3600)
            os.remove(os.path.join(staging, fn))
            shutil.copyfile(enc, os.path.join(out, fn + ".age"))
            h = sha256(enc)
            if sha256(os.path.join(out, fn + ".age")) != h:
                raise RuntimeError(f"off-site copy of {fn} differs")
            files[fn + ".age"] = dict(meta, sha256_encrypted=h, bytes=os.path.getsize(enc))
        manifest = {"set": name, "created_at": ts, "chain_id": dep["chain_id"], "genesis_hash": dep["genesis_hash"],
                    "files": files, "excludes": "validator keys and signing state (handover only)", "encryption": "age"}
        with open(os.path.join(out, "MANIFEST.json"), "w") as f:
            json.dump(manifest, f, indent=2)
        os.rename(out, os.path.join(a.dest, name))
        kept, removed = prune(a.dest)
        st.update(last_success_at=time.time(), last_verified=True, last_set=name, kept=len(kept), pruned=removed,
                  duration_s=round(time.time() - started, 1))
        write_state(a.state, st)
        print(json.dumps({"set": name, "kept": kept, "pruned": removed}, indent=2))
        return 0
    except Exception as e:  # noqa: BLE001 - recorded for the monitor, exit non-zero
        st.update(last_verified=False, last_error=f"{type(e).__name__}: {str(e)[:300]}")
        write_state(a.state, st)
        print(f"yapbackup: FAILED: {st['last_error']}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def restore_check(a):
    """Operator machine: decrypt the newest set, check every hash and the archive, leave plaintext in --out."""
    sets = sorted(n for n in os.listdir(a.dest) if SET_RE.match(n))
    if not sets:
        raise SystemExit("no backup set")
    src = os.path.join(a.dest, sets[-1])
    man = json.load(open(os.path.join(src, "MANIFEST.json")))
    os.makedirs(a.out, mode=0o700, exist_ok=True)
    for fn, meta in man["files"].items():
        enc = os.path.join(src, fn)
        if sha256(enc) != meta["sha256_encrypted"]:
            raise SystemExit(f"{fn}: ciphertext hash mismatch")
        dst = os.path.join(a.out, fn[:-4])
        run(["age", "-d", "-i", a.identity, "-o", dst, enc])
        if sha256(dst) != meta["sha256"]:
            raise SystemExit(f"{fn}: plaintext hash mismatch")
        if meta["class"] == "chain-data":
            run([sys.executable, "-I", YAPNODE, "verify-backup", dst])
        if meta["class"] == "faucet-state":
            c = sqlite3.connect(dst)
            if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise SystemExit("faucet journal integrity check failed")
            c.close()
    print(json.dumps({"set": sets[-1], "verified": sorted(man["files"]), "out": a.out}, indent=2))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="yapbackup")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--dir", required=True)
    r.add_argument("--dest", required=True)
    r.add_argument("--recipients", required=True)
    r.add_argument("--state", required=True)
    r.add_argument("--staging", default=None)
    c = sub.add_parser("restore-check")
    c.add_argument("--dest", required=True)
    c.add_argument("--identity", required=True)
    c.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    return run_backup(a) if a.cmd == "run" else restore_check(a)


if __name__ == "__main__":
    sys.exit(main())
