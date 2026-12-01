# SPDX-License-Identifier: Apache-2.0
"""Validator recovery decisions (M2.8.4d, docs/plans/m2.8.4d-validator-recovery.md, ADR-0037).

Pure logic and file operations with no Docker, so the same code runs in yapnode.py (containerised
nodes), in the process-based live tests and in the unit tests. Nothing here lowers or resets a signing
state, deletes data or starts a process. Every decision fails closed: a fact that cannot be established
is a refusal with a reason, never a default.

Trusted signing evidence (design §2.2) is only:
  T1  the validator's own priv_validator_state.json at its original location, written by CometBFT;
  T2  a handover snapshot (`backup --handover` of a stopped validator whose source is then retired).
Everything read from peers or from local databases is an inferred observation: it may refuse a recovery
(it proves staleness or a key that still signs) and may bound a floor from below when the validator's
power is not needed, but it never proves that something was not signed.
"""
import base64
import binascii
import datetime
import json
import os
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_ROUND = 2147483647       # int32 max: a floor at height H refuses every round of H
STEP_PRECOMMIT = 3           # CometBFT FilePV steps: 1 propose, 2 prevote, 3 precommit
COMMIT_FLAG = 2              # BlockIDFlagCommit in a commit's signatures
RETIRED = "RETIRED"          # marker file in the CometBFT data directory of a retired node
PVS = "priv_validator_state.json"
DEFAULT_WINDOW = 10          # commits scanned for the key's signatures
DEFAULT_MARGIN = 10          # a floor must be at least this far above the highest height peers report
DEFAULT_OBSERVE_S = 60       # how long a floor restore waits to observe a commit without the key
RESTORE_DOUBLE_SIGN_CHECK = 20   # double_sign_check_height written by a floor restore (design R4)


class Refusal(RuntimeError):
    """A recovery step that cannot be shown to be safe. `reasons` lists every reason found."""

    def __init__(self, reasons):
        self.reasons = list(reasons) if isinstance(reasons, (list, tuple)) else [reasons]
        super().__init__("; ".join(self.reasons))


# ------------------------------------------------------------------ signing state (FilePV)

class SigningState:
    def __init__(self, height, round_, step, sign_bytes, signature):
        self.height, self.round, self.step = height, round_, step
        self.sign_bytes, self.signature = sign_bytes, signature

    @property
    def floor(self):
        """A floor written by yapnode: (H, int32 max, precommit) and no stored signature."""
        return self.round == MAX_ROUND and self.step == STEP_PRECOMMIT and not self.sign_bytes

    @property
    def zero(self):
        return self.height == 0 and self.round == 0 and self.step == 0

    def as_dict(self):
        return {"height": self.height, "round": self.round, "step": self.step, "floor": self.floor,
                "has_signature": bool(self.signature)}

    def above_or_equal(self, other):
        """(height, round, step) ordering of CometBFT's CheckHRS."""
        return (self.height, self.round, self.step) >= (other.height, other.round, other.step)


def parse_signing_state(text, where="priv_validator_state.json"):
    """Strict reading of a FilePV state. Refuses what CometBFT would reject or panic on, and anything
    with a field that is not what CometBFT writes."""
    try:
        obj = json.loads(text)
    except ValueError as e:
        raise Refusal(f"{where}: not valid JSON ({e})") from None
    if not isinstance(obj, dict):
        raise Refusal(f"{where}: not a JSON object")
    for key in ("height", "round", "step"):
        if key not in obj:
            raise Refusal(f"{where}: field {key!r} missing (a truncated or hand-written state is never trusted)")
    h = obj["height"]
    if isinstance(h, str) and h.isdigit() and (h == "0" or not h.startswith("0")):
        height = int(h)
    elif isinstance(h, int) and not isinstance(h, bool) and h >= 0:
        height = h        # CometBFT writes int64 as a string; a plain integer is read the same way
    else:
        raise Refusal(f"{where}: height {h!r} is not a non-negative integer")
    r, s = obj["round"], obj["step"]
    if not (isinstance(r, int) and not isinstance(r, bool) and 0 <= r <= MAX_ROUND):
        raise Refusal(f"{where}: round {r!r} is not in 0..{MAX_ROUND}")
    if not (isinstance(s, int) and not isinstance(s, bool) and 0 <= s <= STEP_PRECOMMIT):
        raise Refusal(f"{where}: step {s!r} is not in 0..3")
    if height >= 2 ** 63:
        raise Refusal(f"{where}: height {height} exceeds int64")
    sb, sig = obj.get("signbytes"), obj.get("signature")
    if sb is not None:
        if not isinstance(sb, str):
            raise Refusal(f"{where}: signbytes is not a hex string")
        try:
            binascii.unhexlify(sb)
        except (binascii.Error, ValueError):
            raise Refusal(f"{where}: signbytes is not hex") from None
    if sig is not None:
        if not isinstance(sig, str):
            raise Refusal(f"{where}: signature is not base64")
        try:
            base64.b64decode(sig, validate=True)
        except (binascii.Error, ValueError):
            raise Refusal(f"{where}: signature is not base64") from None
    if sb and not sig:
        raise Refusal(f"{where}: sign bytes without a signature (CometBFT panics on this state)")
    if height == 0 and (r or s):
        raise Refusal(f"{where}: height 0 with round {r} step {s} is not a state CometBFT writes")
    return SigningState(height, r, s, sb or None, sig or None)


def read_signing_state(path):
    """The signing state at `path`, or Refusal: missing and unreadable files are refused, never treated
    as "nothing signed"."""
    try:
        with open(path) as f:
            text = f.read()
    except FileNotFoundError:
        raise Refusal(f"{path}: missing — the signing state is never recreated; recover with a handover archive or "
                      f"a floor restore (docs/operations.md §18)") from None
    except OSError as e:
        raise Refusal(f"{path}: unreadable ({e})") from None
    return parse_signing_state(text, path)


def floor_state(height):
    return {"height": str(height), "round": MAX_ROUND, "step": STEP_PRECOMMIT}


# ------------------------------------------------------------------ retire marker (T2 fence)

def retired(cometbft_data):
    p = os.path.join(cometbft_data, RETIRED)
    if not os.path.exists(p):
        return None
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"reason": "unreadable marker"}


def write_retired(cometbft_data, reason, extra=None):
    """Marks a node as retired: the container entrypoint and every recovery decision refuse it. The marker is
    written atomically and never removed by the tooling."""
    p = os.path.join(cometbft_data, RETIRED)
    if os.path.exists(p):
        return retired(cometbft_data)
    rec = {"reason": reason, "retired_utc": utc_now(), **(extra or {})}
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(rec, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    fd = os.open(cometbft_data, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return rec


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ quarantine (resync)

def quarantine(node_dir, paths, label="resync"):
    """Moves `paths` (inside node_dir) into node_dir/quarantine/<UTC time>-<label>/ keeping their relative
    layout. A rename on the same filesystem: nothing is copied or deleted. Returns the quarantine dir."""
    node_dir = os.path.abspath(node_dir)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    q = os.path.join(node_dir, "quarantine", f"{stamp}-{label}")
    os.makedirs(q, mode=0o700)
    moved = []
    for p in paths:
        p = os.path.abspath(p)
        if os.path.commonpath([p, node_dir]) != node_dir or p == node_dir:
            raise Refusal(f"{p} is not inside {node_dir}")
        if not os.path.lexists(p):
            continue
        rel = os.path.relpath(p, node_dir)
        dst = os.path.join(q, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        os.rename(p, dst)
        moved.append(rel)
    with open(os.path.join(q, "QUARANTINE.json"), "w") as f:
        json.dump({"label": label, "moved": moved, "created_utc": utc_now(),
                   "note": "moved aside by yapnode, nothing deleted; remove only after the node is verified"}, f,
                  indent=2)
    return q, moved


def resync_targets(cometbft_data, app_data_paths):
    """Everything a resync moves aside: every entry of CometBFT's data directory except the signing state (and
    the retire marker, which a resync never touches), plus the application database paths."""
    out = []
    for x in sorted(os.listdir(cometbft_data)) if os.path.isdir(cometbft_data) else []:
        if x in (PVS, RETIRED) or x.startswith(PVS):
            continue
        out.append(os.path.join(cometbft_data, x))
    return out + [p for p in app_data_paths if os.path.lexists(p)]


# ------------------------------------------------------------------ peers (inferred observations)

def http_get(base, path, timeout=5):
    """JSON-RPC over URI. Replaced in unit tests."""
    with urllib.request.urlopen(base.rstrip("/") + path, timeout=timeout) as r:
        body = json.load(r)
    if "error" in body:
        raise RuntimeError(f"RPC {path}: {body['error']}")
    return body["result"]


def _get(base, path):
    try:
        return http_get(base, path)
    except (OSError, ValueError, RuntimeError, urllib.error.URLError) as e:
        raise Refusal(f"peer {base}: {path} failed ({e})") from None


def _commit_signers(base, h):
    c = _get(base, f"/commit?height={h}")
    sh = c["signed_header"]
    return sh["header"]["chain_id"], sh["commit"]["block_id"]["hash"], {
        str(s.get("validator_address") or "").upper() for s in sh["commit"]["signatures"]
        if int(s.get("block_id_flag", 0)) == COMMIT_FLAG}


def _evidence(base, h):
    b = _get(base, f"/block?height={h}")
    return (b["block"].get("evidence") or {}).get("evidence") or []


def observe_peers(peers, address, window=DEFAULT_WINDOW, min_peers=2, observe_s=0.0, poll_s=1.0,
                  clock=None, sleep=None):
    """Facts from peers about `address` (hex, any case). Refuses fewer than min_peers distinct nodes, different
    chain ids, or different block hashes at their common height. Scans the last `window` commits of the highest
    peer for the key's commit signatures and for evidence. If observe_s > 0, waits up to observe_s for a commit
    above the first tip and records whether the key signed it (a commit without the key proves that the other
    validators hold > 2/3 of the power: quorum without this validator)."""
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    address = address.upper()
    reasons, st = [], {}
    for p in peers:
        try:
            s = _get(p, "/status")
            st[p] = {"node_id": s["node_info"]["id"], "network": s["node_info"]["network"],
                     "height": int(s["sync_info"]["latest_block_height"]),
                     "catching_up": bool(s["sync_info"].get("catching_up"))}
        except Refusal as e:
            reasons += e.reasons
        except (KeyError, ValueError, TypeError) as e:
            reasons.append(f"peer {p}: unexpected /status ({e})")
    if reasons:
        raise Refusal(reasons)
    ids = {v["node_id"] for v in st.values()}
    if len(ids) < min_peers:
        raise Refusal(f"{len(ids)} distinct peer node(s) {sorted(ids)}; at least {min_peers} independent peers are "
                      f"required (the same node through two addresses does not count)")
    nets = {v["network"] for v in st.values()}
    if len(nets) != 1:
        raise Refusal(f"peers are on different networks: {sorted(nets)}")
    common = min(v["height"] for v in st.values())
    if common < 1:
        raise Refusal("a peer has no blocks yet")
    hashes = {}
    for p in peers:
        chain, bh, _ = _commit_signers(p, common)
        hashes[p] = bh
        if chain not in nets:
            raise Refusal(f"peer {p}: commit chain id {chain} differs from its network {nets}")
    if len(set(hashes.values())) != 1:
        raise Refusal(f"peers disagree on the block at height {common}: {hashes}")
    best = max(peers, key=lambda p: st[p]["height"])
    tip = st[best]["height"]
    lo = max(1, tip - window + 1)
    signed, evidence = [], []
    for h in range(lo, tip + 1):
        _, _, signers = _commit_signers(best, h)
        if address in signers:
            signed.append(h)
        for ev in _evidence(best, h):
            evidence.append({"height": h, "type": ev.get("type"), "value": ev.get("value", {})})
    facts = {"network": nets.pop(), "peers": st, "tip": tip, "window": [lo, tip], "signed_in_window": signed,
             "last_signed": max(signed) if signed else None, "evidence": evidence, "progress": None}
    if observe_s > 0:
        t0 = clock()
        while True:
            now_tip = max(int(_get(p, "/status")["sync_info"]["latest_block_height"]) for p in peers)
            if now_tip > tip:
                new = []
                for h in range(tip + 1, now_tip + 1):
                    _, _, signers = _commit_signers(_peer_at(peers, h), h)
                    new.append({"height": h, "key_signed": address in signers})
                facts["progress"] = {"from": tip, "to": now_tip, "commits": new}
                facts["tip"] = now_tip
                for c in new:
                    if c["key_signed"]:
                        facts["signed_in_window"].append(c["height"])
                        facts["last_signed"] = c["height"]
                break
            if clock() - t0 >= observe_s:
                facts["progress"] = {"from": tip, "to": tip, "commits": []}
                break
            sleep(poll_s)
    return facts


def _peer_at(peers, h):
    for p in peers:
        try:
            if int(_get(p, "/status")["sync_info"]["latest_block_height"]) >= h:
                return p
        except Refusal:
            continue
    raise Refusal(f"no peer has height {h} any more")


# ------------------------------------------------------------------ decisions

def check_start(role, state_path, cometbft_data, app_height=None, peer_facts=None):
    """May this existing node start (AUTO) with its own signing state? Returns the signing state or raises
    Refusal. For a validator the state must be T1-looking: present, well-formed, not retired; not zero when the
    node's database shows history; not below commit signatures peers show for this key (stale)."""
    reasons = []
    m = retired(cometbft_data)
    if m is not None:
        reasons.append(f"node is retired ({m.get('reason')}, {m.get('retired_utc')}); a retired node never starts "
                       f"again — its signing state moved with a handover archive")
    try:
        s = read_signing_state(state_path)
    except Refusal as e:
        raise Refusal(reasons + e.reasons) from None
    if role == "validator":
        if s.zero and (app_height or 0) > 0:
            reasons.append(f"signing state is zero but the application database is at height {app_height}: a reset or "
                           f"replaced signing state is never trusted (raise a floor above the network tip with "
                           f"signing-floor, or restore a handover archive)")
        if peer_facts:
            reasons += _stale_reasons(s, peer_facts)
    if reasons:
        raise Refusal(reasons)
    return s


def _stale_reasons(s, facts):
    out = []
    above = [h for h in facts.get("signed_in_window", []) if h > s.height]
    if above:
        out.append(f"peers show this key's commit signatures at heights {above} above the signing state's height "
                   f"{s.height}: the signing state is stale or another instance of this validator signs")
    if facts.get("evidence"):
        out.append(f"evidence in blocks {facts['window']}: {facts['evidence'][:3]} — "
                   f"investigate before starting any validator")
    return out


def check_resync(role, state_path, cometbft_data, app_height=None, peer_facts=None):
    """resync keeps the signing state, so it requires the same as a start (the state must be trustworthy)."""
    return check_start(role, state_path, cometbft_data, app_height, peer_facts)


def check_floor_restore(floor, backup_heights, facts, margin=DEFAULT_MARGIN, require_progress=True):
    """Floor restore of a validator whose original was decommissioned (operator statement), design §2.3, R2.
    backup_heights: heights the archive itself shows (database, archived signing state)."""
    reasons = []
    if floor <= max(backup_heights):
        reasons.append(f"floor {floor} is not above the heights the backup shows {sorted(backup_heights)}")
    if floor < facts["tip"] + margin:
        reasons.append(f"floor {floor} is below the highest peer height {facts['tip']} + margin {margin}; use at "
                       f"least {facts['tip'] + margin}")
    if facts.get("signed_in_window"):
        reasons.append(f"this key signed commits at {facts['signed_in_window']} (last {facts['window']}): the original "
                       f"may still be signing; decommission it and wait until it is absent from the window")
    if facts.get("evidence"):
        reasons.append(f"evidence in recent blocks: {facts['evidence'][:3]}")
    if require_progress:
        pr = facts.get("progress")
        if not pr or pr["to"] <= pr["from"]:
            reasons.append("no new commit observed: the network is halted or idle. A floor restore is refused when the "
                           "network may need this validator's power — a floor above the stuck height can never sign it "
                           "(audit H3). Bring back validators with their own signing state, use a handover archive, or "
                           "if the network is only idle, send a transaction and retry")
        elif any(c["key_signed"] for c in pr["commits"]):
            reasons.append("this key signed a commit while the restore was being checked: the original is running")
    if reasons:
        raise Refusal(reasons)
    return True


def check_handover_restore(archived_state, facts=None):
    """Handover restore: the archive's signing state is T2. With peers, refuses if the key signed above it (the
    source was started again after the handover)."""
    reasons = []
    if facts:
        above = [h for h in facts.get("signed_in_window", []) if h > archived_state.height]
        if above:
            reasons.append(f"this key signed commits at {above} after the handover snapshot (height "
                           f"{archived_state.height}): the retired source was started again — never restore this archive")
        if facts.get("evidence"):
            reasons.append(f"evidence in recent blocks: {facts['evidence'][:3]}")
    if reasons:
        raise Refusal(reasons)
    return True
