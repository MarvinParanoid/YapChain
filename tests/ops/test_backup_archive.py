#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Backup archive validation and restore extraction of scripts/ops/yapnode.py (audit M2.8.1 M1), without
Docker or privileges: the container calls are replaced by stubs, everything happens in a temporary
directory.

    test_backup_archive.py

Malicious archives (absolute paths after the `node/` prefix, traversal, empty and `.` components,
symlinks, hard links, directories, devices, FIFOs, duplicates, file/directory conflicts, a missing or
tampered manifest, an injected moniker) must be refused by `verify-backup` and by `restore`, nothing may
be written outside the restore directory, and no partial node directory may be left behind. A valid
backup still restores bit for bit.
"""
import base64
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "ops"))
import yapnode  # noqa: E402

FAILS = []
VS = {"status": "ok", "height": "42", "state_root": "ab" * 32}


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def node_record(**over):
    n = {"tool_version": 1, "role": "validator", "moniker": "v0", "chain_id": "yapchain-test-1",
         "node_id": "0" * 40, "validator_address": "A" * 40, "validator_pubkey": "1" * 64,
         "uid": os.getuid(), "gid": os.getgid(), "genesis_sha256": None, "created_utc": "2026-11-27T00:00:00Z"}
    n.update(over)
    return n


def make_node(d):
    files = {
        "node.json": json.dumps(node_record()).encode(),
        "cometbft/config/node_key.json": b'{"priv_key": "node"}',
        "cometbft/config/priv_validator_key.json": json.dumps({"address": "A" * 40, "pub_key": {
            "type": "tendermint/PubKeyEd25519", "value": "AAAA"}}).encode(),
        "cometbft/config/config.toml": b"moniker = \"v0\"\n[consensus]\ndouble_sign_check_height = 0\n",
        "cometbft/data/priv_validator_state.json": b'{"height": "40", "round": 0, "step": 3}',
        "cometbft/data/blockstore.db/000001.ldb": os.urandom(3000),
        "yapd/data/data.mdb": os.urandom(8192),
    }
    for rel, data in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    return files


class Stubs:
    """Replaces every Docker interaction of the backup/restore path."""

    def __init__(self, verify_state=None):
        self.vs = dict(verify_state or VS)

    def install(self):
        yapnode.require_stopped = lambda d: None
        yapnode._verify_state = lambda *a, **k: dict(self.vs)
        yapnode.cometbft = self.cometbft
        yapnode.runtime_ids = lambda uid=None, gid=None: (os.getuid(), os.getgid())

    @staticmethod
    def cometbft(args, mounts=(), uid=None, gid=None, check=True):
        class R:
            stdout = "f" * 40 + "\n"
        if args[:1] == ["init"]:
            host = mounts[0][0]
            os.makedirs(os.path.join(host, "config"), exist_ok=True)
            with open(os.path.join(host, "config", "priv_validator_key.json"), "w") as f:
                json.dump({"address": "B" * 40, "pub_key": {"type": "tendermint/PubKeyEd25519",
                                                            "value": base64.b64encode(bytes(32)).decode()}}, f)
            with open(os.path.join(host, "config", "node_key.json"), "w") as f:
                f.write('{"priv_key": "fresh"}')
        return R()


def tar_with(path, members, manifest=None, manifest_files=None):
    """members: list of (TarInfo, bytes or None). The manifest lists the regular file members (or
    manifest_files) with their real hashes unless `manifest` is given."""
    if manifest is None:
        files = manifest_files if manifest_files is not None else {
            ti.name[5:]: hashlib.sha256(data).hexdigest() for ti, data in members if ti.isreg() and ti.name.startswith("node/")}
        manifest = {"format": yapnode.BACKUP_FORMAT, "node": node_record(), "verify_state": VS,
                    "includes_private_keys": False, "files": files}
    with tarfile.open(path, "w") as t:
        m = json.dumps(manifest).encode()
        ti = tarfile.TarInfo("MANIFEST.json")
        ti.size = len(m)
        t.addfile(ti, io.BytesIO(m))
        for ti, data in members:
            t.addfile(ti, io.BytesIO(data) if data is not None else None)
    return path


def reg(name, data=b"x"):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    return ti, data


def special(name, kind, target=""):
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.linkname = target
    return ti, None


def snapshot(root):
    out = set()
    for r, ds, fs in os.walk(root):
        for x in ds + fs:
            out.add(os.path.relpath(os.path.join(r, x), root))
    return out


def main():
    Stubs().install()
    with tempfile.TemporaryDirectory(prefix="yap-backup-") as tmp:
        src = os.path.join(tmp, "node-src")
        files = make_node(src)
        good = os.path.join(tmp, "good.tar")
        yapnode.backup(src, good, include_keys=False)
        m = yapnode.verify_backup(good)
        check(set(m["files"]) == set(files) - set(yapnode.KEY_FILES),
              "valid backup verifies; private keys (validator and node key) are excluded")

        # ---- a valid backup restores bit for bit (as full: fresh validator key, signing state reset)
        dst = os.path.join(tmp, "restored")
        yapnode.restore(good, dst, "full")
        for rel in m["files"]:
            if rel in ("node.json", "cometbft/data/priv_validator_state.json"):
                continue
            with open(os.path.join(dst, rel), "rb") as f:
                same = hashlib.sha256(f.read()).hexdigest() == m["files"][rel]
            check(same, f"restored {rel} matches the manifest")
        check(yapnode.load_node(dst)["role"] == "full", "restored node record says full")
        check(json.load(open(os.path.join(dst, "cometbft/data/priv_validator_state.json")))["height"] == "0",
              "fresh signing state for the fresh key")
        # a full node restored from a backup WITH keys gets a new P2P identity unless asked (audit L15)
        kb = os.path.join(tmp, "keys.tar")
        yapnode.backup(src, kb, include_keys=True)
        orig_nk = open(os.path.join(src, "cometbft/config/node_key.json")).read()
        yapnode.restore(kb, os.path.join(tmp, "fresh-nk"), "full")
        check(open(os.path.join(tmp, "fresh-nk", "cometbft/config/node_key.json")).read() != orig_nk,
              "restore --as full: fresh node key by default (audit L15)")
        yapnode.restore(kb, os.path.join(tmp, "kept-nk"), "full", keep_node_key=True)
        check(open(os.path.join(tmp, "kept-nk", "cometbft/config/node_key.json")).read() == orig_nk,
              "restore --as full --keep-node-key keeps the archived node key")
        # a malformed handover record is a clean refusal, not a traceback (M2.8.5 OPS-L)
        bad_h = os.path.join(tmp, "bad-handover.tar")
        with tarfile.open(kb) as t:
            members = [(ti, t.extractfile(ti).read() if ti.isreg() else None) for ti in t.getmembers()
                       if ti.name != "MANIFEST.json"]
            man = json.load(t.extractfile("MANIFEST.json"))
        man["handover"] = "yes"
        tar_with(bad_h, members, manifest=man)
        try:
            yapnode.restore(bad_h, os.path.join(tmp, "bad-h"), "validator", handover=True, no_peers=True)
            check(False, "a malformed handover record was accepted")
        except yapnode.OpsError as e:
            check("malformed handover" in str(e) and not os.path.exists(os.path.join(tmp, "bad-h")),
                  f"malformed handover record refused: {str(e)[:70]}")

        # ---- malicious archives
        victim_dir = os.path.join(tmp, "victim")
        os.makedirs(victim_dir)
        victim = os.path.join(victim_dir, "authorized_keys")
        with open(victim, "w") as f:
            f.write("original\n")
        escape = os.path.join(tmp, "escaped.txt")
        base_files = [reg("node/node.json", json.dumps(node_record()).encode()),
                      reg("node/cometbft/config/node_key.json", b"{}")]
        cases = {
            "absolute path after the prefix (node//…)": [reg("node/" + escape, b"pwned")],
            "absolute victim overwrite": [reg("node/" + victim, b"pwned")],
            "parent traversal": [reg("node/cometbft/../../escaped.txt", b"pwned")],
            "traversal with dot": [reg("node/./../escaped.txt", b"pwned")],
            "empty component": [reg("node/cometbft//config/x", b"x")],
            "dot component": [reg("node/cometbft/./x", b"x")],
            "absolute member name": [reg(escape, b"pwned")],
            "outside node/": [reg("other/x", b"x")],
            "unknown top-level entry": [reg("node/evil.sh", b"x")],
            "node.json as a directory": [reg("node/node.json/x", b"x")],
            "backslash in a name": [reg("node/cometbft/a\\b", b"x")],
            "control character in a name": [reg("node/cometbft/a\nb", b"x")],
            "symlink member": [special("node/cometbft/data/link", tarfile.SYMTYPE, victim)],
            "symlink to a directory then a file through it": [special("node/yapd/out", tarfile.SYMTYPE, victim_dir),
                                                              reg("node/yapd/out/authorized_keys", b"pwned")],
            "hard link member": [special("node/cometbft/data/hl", tarfile.LNKTYPE, victim)],
            "directory member": [special("node/cometbft/data/d", tarfile.DIRTYPE)],
            "character device": [special("node/cometbft/data/dev", tarfile.CHRTYPE)],
            "FIFO": [special("node/cometbft/data/fifo", tarfile.FIFOTYPE)],
            "duplicate member": [reg("node/yapd/data/data.mdb", b"one"), reg("node/yapd/data/data.mdb", b"two")],
            "file used as a directory": [reg("node/yapd/data", b"x"), reg("node/yapd/data/data.mdb", b"y")],
        }
        archives = {}
        for name, members in cases.items():
            archives[name] = tar_with(os.path.join(tmp, f"bad-{len(archives)}.tar"), base_files + members)
        # Manifest problems.
        archives["file missing from the manifest"] = tar_with(
            os.path.join(tmp, "bad-nm.tar"), base_files + [reg("node/yapd/data/data.mdb", b"y")],
            manifest_files={"node.json": hashlib.sha256(base_files[0][1]).hexdigest(),
                            "cometbft/config/node_key.json": hashlib.sha256(b"{}").hexdigest()})
        archives["moniker injection in the manifest"] = tar_with(
            os.path.join(tmp, "bad-mon.tar"), base_files,
            manifest={"format": yapnode.BACKUP_FORMAT, "verify_state": VS,
                      "node": node_record(moniker='x"\n[rpc]\nunsafe = true\n#'),
                      "files": {ti.name[5:]: hashlib.sha256(d).hexdigest() for ti, d in base_files}})
        archives["uid of the wrong type"] = tar_with(
            os.path.join(tmp, "bad-uid.tar"), base_files,
            manifest={"format": yapnode.BACKUP_FORMAT, "verify_state": VS, "node": node_record(uid="0; rm"),
                      "files": {ti.name[5:]: hashlib.sha256(d).hexdigest() for ti, d in base_files}})
        archives["wrong format"] = tar_with(
            os.path.join(tmp, "bad-fmt.tar"), base_files,
            manifest={"format": "something-else", "node": node_record(), "files": {}})
        no_manifest = os.path.join(tmp, "bad-nomanifest.tar")
        with tarfile.open(no_manifest, "w") as t:
            ti, data = reg("node/node.json", b"{}")
            t.addfile(ti, io.BytesIO(data))
        archives["no manifest"] = no_manifest

        before = snapshot(tmp)
        for name, path in archives.items():
            try:
                yapnode.verify_backup(path)
                check(False, f"verify-backup accepted: {name}")
            except yapnode.OpsError as e:
                check(True, f"verify-backup refuses {name}: {str(e)[len(path) + 2:][:70]}")
            target = os.path.join(tmp, "restore-" + hashlib.sha256(name.encode()).hexdigest()[:8])
            try:
                yapnode.restore(path, target, "full")
                check(False, f"restore accepted: {name}")
            except yapnode.OpsError:
                check(not os.path.exists(target), f"restore refuses {name}; no node directory left")
        after = snapshot(tmp)
        leftovers = sorted(x for x in after - before)
        check(not leftovers, f"nothing written anywhere by the refused restores {leftovers[:5]}")
        check(not os.path.exists(escape), "no file escaped the restore directory")
        check(open(victim).read() == "original\n", "the victim file is unchanged")

        # ---- second line of defence: extraction checks real paths and never follows or replaces files
        planted = os.path.join(tmp, "planted")
        os.makedirs(planted)
        os.symlink(victim_dir, os.path.join(planted, "yapd"))
        with tarfile.open(good) as t:
            mm, members = yapnode._archive_members(t, good)
            try:
                yapnode._extract_into(t, {"yapd/data/data.mdb": members["yapd/data/data.mdb"]}, m, planted)
                check(False, "extraction followed a symlink planted inside the restore directory")
            except (yapnode.OpsError, OSError) as e:
                check("outside" in str(e), f"extraction refuses a directory that resolves outside: {e}")
            os.remove(os.path.join(planted, "yapd"))
            os.makedirs(os.path.join(planted, "yapd", "data"))
            os.symlink(victim, os.path.join(planted, "yapd", "data", "data.mdb"))
            try:
                yapnode._extract_into(t, {"yapd/data/data.mdb": members["yapd/data/data.mdb"]}, m, planted)
                check(False, "extraction wrote through a planted file symlink")
            except OSError:
                check(open(victim).read() == "original\n", "extraction never opens an existing path (O_EXCL|O_NOFOLLOW)")

        # ---- a restore that fails late (database does not verify) leaves nothing behind
        Stubs(verify_state={"status": "ok", "height": "41", "state_root": "cd" * 32}).install()
        late = os.path.join(tmp, "late")
        before = snapshot(tmp)
        try:
            yapnode.restore(good, late, "full")
            check(False, "restore with a mismatching verify-state was accepted")
        except yapnode.OpsError as e:
            check("verifies as" in str(e), "a late failure (verify-state mismatch) is reported")
        check(snapshot(tmp) == before and not os.path.exists(late), "a late failure leaves no partial node directory")
        Stubs().install()

        # ---- restore never writes into a non-empty target
        busy = os.path.join(tmp, "busy")
        os.makedirs(busy)
        open(os.path.join(busy, "keep"), "w").close()
        try:
            yapnode.restore(good, busy, "full")
            check(False, "restore into a non-empty directory was accepted")
        except yapnode.OpsError:
            check(os.listdir(busy) == ["keep"], "restore refuses a non-empty target and leaves it untouched")

        # ---- a tampered node.json in a node directory is refused wherever the tool loads it
        with open(os.path.join(dst, "node.json"), "w") as f:
            json.dump(node_record(moniker='a"b'), f)
        try:
            yapnode.load_node(dst)
            check(False, "load_node accepted an injected moniker")
        except yapnode.OpsError:
            check(True, "load_node refuses an injected moniker")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("backup archive: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
