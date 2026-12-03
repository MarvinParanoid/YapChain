#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Release gate of tools/ci/sbom_scan.py (M2.9a, A-3): synthetic reports, no scanner needed.

S1 an unexcepted High blocks; Medium does not
S2 an owner-approved, unexpired exception for exactly (id, package) passes; expired, unapproved, reasonless or for
   another package does not
S3 a report whose scan did not complete blocks (never treated as clean)
S4 with Docker available: a scan of a missing image writes status "failed" and exits 3
S5 a configuration-dependent exception applies only to an image whose entrypoint carries all its guards
S6 every finding needs its own exception
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
TOOL = os.path.join(ROOT, "tools", "ci", "sbom_scan.py")
FAILS = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


def gate(tmp, reports, exceptions, today="2026-12-03"):
    paths = []
    for i, r in enumerate(reports):
        p = os.path.join(tmp, f"r{i}.json")
        json.dump(r, open(p, "w"))
        paths.append(p)
    ex = os.path.join(tmp, "ex.json")
    json.dump({"exceptions": exceptions}, open(ex, "w"))
    return subprocess.run([sys.executable, "-I", TOOL, "gate", "--exceptions", ex, "--today", today, *paths],
                          capture_output=True, text=True).returncode


def main():
    high = {"id": "CVE-1", "severity": "High", "package": "libx", "version": "1", "fix_state": "fixed",
            "exposure": "shared library loaded by a shipped binary"}
    med = dict(high, id="CVE-2", severity="Medium")
    rep = {"name": "yapchain", "status": "complete", "findings": [high, med]}
    good = {"id": "CVE-1", "package": "libx", "reason": "not reachable: …", "owner_approved": True,
            "approved_on": "2026-12-01", "expires": "2026-12-31"}
    with tempfile.TemporaryDirectory() as tmp:
        check(gate(tmp, [dict(rep, findings=[med])], []) == 0, "S1 Medium only passes")
        check(gate(tmp, [rep], []) == 1, "S1 unexcepted High blocks")
        check(gate(tmp, [rep], [good]) == 0, "S2 approved unexpired exception passes")
        check(gate(tmp, [rep], [dict(good, expires="2026-12-02")]) == 1, "S2 expired exception blocks")
        check(gate(tmp, [rep], [dict(good, owner_approved=False)]) == 1, "S2 unapproved exception blocks")
        check(gate(tmp, [rep], [dict(good, reason="")]) == 1, "S2 exception without a reason blocks")
        check(gate(tmp, [rep], [dict(good, package="liby")]) == 1, "S2 exception for another package blocks")
        check(gate(tmp, [{"name": "x", "status": "failed", "error": "db unavailable"}], []) == 1,
              "S3 an incomplete scan blocks")
        cfgdep = dict(good, requires_guards=["no-grpc-listener", "abci-socket"])
        check(gate(tmp, [rep], [cfgdep]) == 1, "S5 a configuration-dependent exception without the image's guards blocks")
        check(gate(tmp, [dict(rep, entrypoint_guards=["no-grpc-listener"])], [cfgdep]) == 1,
              "S5 a partial set of guards blocks")
        check(gate(tmp, [dict(rep, entrypoint_guards=["abci-socket", "no-grpc-listener", "no-libp2p"])], [cfgdep]) == 0,
              "S5 a configuration-dependent exception applies to an image with every required guard")
        two = dict(rep, findings=[high, dict(high, id="CVE-9")])
        check(gate(tmp, [two], [good]) == 1, "S6 exceptions match individually: an unexcepted second High blocks")
        if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
            r = subprocess.run([sys.executable, "-I", TOOL, "scan", "--image", "yap-no-such-image:never", "--name",
                                "yapchain", "--out", tmp], capture_output=True, text=True)
            st = json.load(open(os.path.join(tmp, "yapchain", "report.json")))
            check(r.returncode == 3 and st["status"] == "failed", "S4 a failed scan is reported as failed")
    if FAILS:
        return 1
    print("sbom gate: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
