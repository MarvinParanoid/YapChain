#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""SBOM, vulnerability scan and release gate for the runtime images (M2.9a, owner decision O-10).

    sbom_scan.py scan --image yapchain:local --name yapchain --out DIR [--db-volume yap-grype-db] [--update-db]
    sbom_scan.py gate --exceptions deploy/security/exceptions.json DIR/*/report.json

`scan` writes DIR/<name>/{sbom.spdx.json, grype.json, report.json}:
- Syft and Grype run as containers pinned by version AND digest (below); the image is handed over with
  `docker save` (no Docker socket in the scanner);
- the report records the scanner versions and digests, the vulnerability database build time and checksum, the image
  id, its architecture and revision label;
- every finding: id, severity, package, type, installed version, fix state and fixed versions, and an EXPOSURE note
  derived from the image itself: a shared library linked by a shipped binary (ldd + dpkg -S), a Go module compiled
  into a shipped binary, the Python runtime of the services, or a base-image package not loaded by the shipped
  programs. Exposure is triage information, never a reason to drop a finding;
- a scanner failure, an unavailable or stale database, or an unparsable result gives status "failed" and exit 3:
  never "clean".

`gate` exits 1 if any report is not "complete", or any Critical/High finding is not covered by an exception that the
owner approved, with a reason, for that exact (vulnerability, package), and that has not expired. Scanning is not a
security audit.
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
import tempfile

SYFT_IMAGE = "anchore/syft:v1.38.0@sha256:825cad3a952c87676a6d07e9a3bb05ac9c401d598360070e970aa46d54c1727e"
GRYPE_IMAGE = "anchore/grype:v0.104.0@sha256:e4e8ddb34f01da61a7b25155dcd71a1851802077a564b624c61f2f534d9c9c0b"
DOCKER = os.environ.get("DOCKER", "docker")
BLOCKING = ("Critical", "High")
# Fail-closed start-up guards of the CometBFT entrypoint (M2.9.1). A configuration-dependent exception applies only to
# an image whose entrypoint carries every guard it names ("requires_guards"); the scan records what the image holds.
ENTRYPOINT = "/usr/local/bin/cometbft-entrypoint"
GUARDS = {"no-grpc-listener": "rpc.grpc_laddr must be empty", "abci-socket": "abci must be",
          "no-libp2p": "p2p.libp2p.enabled must be false", "file-signer-only": "priv_validator_laddr must be empty",
          "no-cmt-env": "CMT_* environment overrides are refused"}
SHIPPED = {"yapchain": ["/usr/local/bin/yapd", "/usr/local/bin/yap", "/usr/local/bin/yap-abci-probe"],
           "cometbft": ["/usr/local/bin/cometbft", "/usr/local/bin/yap-abci-probe"],
           "services": ["/usr/local/bin/yap", "/usr/bin/python3"]}


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def linked_packages(image, binaries):
    """Debian packages owning the shared libraries the shipped binaries load (exposure triage)."""
    script = ("set -e; for b in " + " ".join(binaries) + "; do [ -e \"$b\" ] && ldd \"$b\" 2>/dev/null | "
              "awk '/=>/ {print $3} /^\\t\\// {print $1}'; done | sort -u | while read -r f; do "
              "dpkg -S \"$(readlink -f \"$f\")\" 2>/dev/null || dpkg -S \"$f\" 2>/dev/null || true; done")
    r = run([DOCKER, "run", "--rm", "--network", "none", "--entrypoint", "/bin/sh", image, "-c", script])
    pkgs = set()
    for line in r.stdout.splitlines():
        if ":" in line:
            pkgs.add(line.split(":", 1)[0].split(":")[0].strip())
    return pkgs


def exposure(f, linked, name):
    pkg, ptype = f["package"], f["type"]
    if ptype == "go-module":
        return "Go module compiled into a shipped binary (cometbft); reachable as far as CometBFT uses it"
    if pkg in linked:
        return "shared library loaded by a shipped binary"
    if name == "services" and pkg.startswith(("python3", "libpython3")):
        return "Python runtime of the gateway/faucet (network-facing through the gateway)"
    return "base-image package, not loaded by the shipped binaries"


def scan(a):
    out = os.path.join(a.out, a.name)
    os.makedirs(out, exist_ok=True)
    report = {"name": a.name, "image": a.image, "status": "failed", "scanned_at": datetime.datetime.now(
        datetime.timezone.utc).isoformat(timespec="seconds"), "syft_image": SYFT_IMAGE, "grype_image": GRYPE_IMAGE,
        "note": "vulnerability scanning is not a security audit"}

    def fail(reason):
        report["error"] = reason
        with open(os.path.join(out, "report.json"), "w") as fh:
            json.dump(report, fh, indent=2)
        print(f"{a.name}: SCAN FAILED: {reason}", file=sys.stderr)
        return 3

    insp = run([DOCKER, "image", "inspect", a.image])
    if insp.returncode != 0:
        return fail("image not found")
    info = json.loads(insp.stdout)[0]
    report.update(image_id=info["Id"], architecture=info.get("Architecture"),
                  revision=(info["Config"].get("Labels") or {}).get("org.opencontainers.image.revision", ""))
    db = ["-v", f"{a.db_volume}:/.cache/grype", "-e", "GRYPE_DB_AUTO_UPDATE=false", "-e", "GRYPE_DB_VALIDATE_AGE=true"]
    if a.update_db:
        r = run([DOCKER, "run", "--rm", *db[:2], GRYPE_IMAGE, "db", "update"], timeout=1800)
        if r.returncode != 0:
            return fail(f"database update failed: {r.stderr.strip()[-300:]}")
    r = run([DOCKER, "run", "--rm", *db, GRYPE_IMAGE, "db", "status", "-o", "json"])
    try:
        st = json.loads(r.stdout)
    except ValueError:
        return fail("database status unreadable")
    if r.returncode != 0 or not st.get("valid"):
        return fail(f"vulnerability database unavailable or invalid: {st}")
    report["db"] = {"built": st.get("built"), "schema": st.get("schemaVersion"), "from": st.get("from")}
    for img, cmd in ((SYFT_IMAGE, ["version", "-o", "json"]), (GRYPE_IMAGE, ["version", "-o", "json"])):
        v = run([DOCKER, "run", "--rm", img, *cmd])
        try:
            report.setdefault("scanner_versions", {})[img.split("@")[0]] = json.loads(v.stdout).get("version")
        except ValueError:
            return fail(f"cannot read the version of {img}")
    with tempfile.TemporaryDirectory(dir=a.tmp) as tmp:
        tar = os.path.join(tmp, "image.tar")
        r = run([DOCKER, "save", "-o", tar, a.image], timeout=1800)
        if r.returncode != 0:
            return fail("docker save failed")
        os.chmod(tmp, 0o755)
        os.chmod(tar, 0o644)
        mount = ["-v", f"{tmp}:/in:ro"]
        r = run([DOCKER, "run", "--rm", "--network", "none", *mount, SYFT_IMAGE, "docker-archive:/in/image.tar",
                 "-o", "spdx-json"], timeout=1800)
        if r.returncode != 0 or not r.stdout.strip().startswith("{"):
            return fail(f"syft failed: {r.stderr.strip()[-300:]}")
        with open(os.path.join(out, "sbom.spdx.json"), "w") as fh:
            fh.write(r.stdout)
        r = run([DOCKER, "run", "--rm", "--network", "none", *db, *mount, GRYPE_IMAGE, "docker-archive:/in/image.tar",
                 "-o", "json"], timeout=1800)
        if r.returncode != 0:
            return fail(f"grype failed: {r.stderr.strip()[-300:]}")
        try:
            g = json.loads(r.stdout)
        except ValueError:
            return fail("grype output unparsable")
    with open(os.path.join(out, "grype.json"), "w") as fh:
        json.dump(g, fh)
    linked = linked_packages(a.image, SHIPPED.get(a.name, []))
    ep = run([DOCKER, "run", "--rm", "--network", "none", "--entrypoint", "/bin/cat", a.image, ENTRYPOINT])
    report["entrypoint_guards"] = sorted(g for g, text in GUARDS.items() if ep.returncode == 0 and text in ep.stdout)
    findings = []
    for m in g.get("matches", []):
        v, art = m.get("vulnerability", {}), m.get("artifact", {})
        f = {"id": v.get("id"), "severity": v.get("severity"), "package": art.get("name"), "type": art.get("type"),
             "version": art.get("version"), "fix_state": (v.get("fix") or {}).get("state"),
             "fixed_versions": (v.get("fix") or {}).get("versions") or []}
        f["exposure"] = exposure(f, linked, a.name)
        findings.append(f)
    findings.sort(key=lambda f: (["Critical", "High", "Medium", "Low", "Negligible", "Unknown"].index(f["severity"])
                                 if f["severity"] in ("Critical", "High", "Medium", "Low", "Negligible", "Unknown") else 9,
                                 f["package"] or "", f["id"] or ""))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    report.update(status="complete", counts=counts, findings=findings,
                  packages=len(json.load(open(os.path.join(out, "sbom.spdx.json"))).get("packages", [])),
                  linked_packages=sorted(linked))
    with open(os.path.join(out, "report.json"), "w") as fh:
        json.dump(report, fh, indent=2)
    print(f"{a.name}: {report['architecture']} {report['packages']} packages; findings {counts or 'none'}; "
          f"db built {report['db']['built']}")
    return 0


def gate(a):
    today = datetime.date.fromisoformat(a.today) if a.today else datetime.date.today()
    exc = []
    if os.path.exists(a.exceptions):
        doc = json.load(open(a.exceptions))
        exc = doc.get("exceptions", [])
    bad = []
    for path in a.reports:
        rep = json.load(open(path))
        if rep.get("status") != "complete":
            bad.append(f"{path}: scan not complete ({rep.get('error', rep.get('status'))}) — never treated as clean")
            continue
        for f in rep["findings"]:
            if f["severity"] not in BLOCKING:
                continue
            cover = [e for e in exc if e.get("id") == f["id"] and e.get("package") == f["package"]
                     and e.get("owner_approved") is True and e.get("reason") and e.get("expires")]
            valid = [e for e in cover if datetime.date.fromisoformat(e["expires"]) >= today]
            guarded = [e for e in valid if set(e.get("requires_guards", [])) <= set(rep.get("entrypoint_guards", []))]
            if not guarded:
                why = ("expired exception" if cover and not valid else
                       f"configuration-dependent exception, but the image lacks guards "
                       f"{sorted(set(valid[0].get('requires_guards', [])) - set(rep.get('entrypoint_guards', [])))}"
                       if valid else "no owner-approved exception")
                bad.append(f"{rep['name']}: {f['severity']} {f['id']} in {f['package']} {f['version']} "
                           f"(fix: {f['fix_state']}, {f['exposure']}): {why}")
    for b in bad:
        print(f"BLOCKED {b}")
    if bad:
        print(f"release gate: BLOCKED ({len(bad)})")
        return 1
    print("release gate: passed (no unexcepted Critical/High finding; all scans complete)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sbom_scan")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--image", required=True)
    s.add_argument("--name", required=True, choices=sorted(SHIPPED))
    s.add_argument("--out", required=True)
    s.add_argument("--db-volume", default="yap-grype-db")
    s.add_argument("--update-db", action="store_true")
    s.add_argument("--tmp", default=None, help="directory for the temporary image archive")
    g = sub.add_parser("gate")
    g.add_argument("--exceptions", required=True)
    g.add_argument("--today", help="YYYY-MM-DD (tests)")
    g.add_argument("reports", nargs="+")
    a = ap.parse_args(argv)
    return scan(a) if a.cmd == "scan" else gate(a)


if __name__ == "__main__":
    sys.exit(main())
