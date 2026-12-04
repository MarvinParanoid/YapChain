#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Packaging of the optional public gateway (M2.11d): yappub.py is in the Docker build context, in the services image, in
the image inventory, and the Compose overlay runs it from where the image puts it; the DEFAULT deployment (testnet.yml,
yapnode testnet-init) does not mention it and `docker compose config` of testnet.yml is unaffected by the overlay file.
Static checks always run; the compose-config comparison needs `docker compose` (otherwise reported as skipped)."""
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FAILS = []


def check(c, m):
    print(("ok   " if c else "FAIL ") + m)
    if not c:
        FAILS.append(m)


def read(*p):
    return open(os.path.join(ROOT, *p)).read()


def main():
    df, ig, yn = read("docker", "Dockerfile"), read(".dockerignore"), read("scripts", "ops", "yapnode.py")
    ov, tn = read("deploy", "compose", "public-gateway.yml"), read("deploy", "compose", "testnet.yml")
    services = df[df.index("AS services"):]
    check("yappub.py" in services.split("USER 10001")[0] and re.search(r"COPY .*yappub\.py .*/opt/yapchain/gateway/", services) is not None,
          "the services image copies yappub.py to /opt/yapchain/gateway/")
    check(re.search(r"py_compile[^\n]*yappub\.py", services) is not None, "the services image byte-compiles yappub.py (syntax checked at build)")
    check("!scripts/gateway/yappub.py" in ig.splitlines(), ".dockerignore whitelists scripts/gateway/yappub.py (else the build context lacks it)")
    check('"/opt/yapchain/gateway/yappub.py"' in yn, "yapnode's image inventory (IMAGE_BINARIES['services']) lists yappub.py")
    check("/opt/yapchain/gateway/yappub.py" in ov, "the overlay runs yappub.py from the path the image installs it at")
    check("yappub" not in tn and "public-gateway" not in tn and "yappub" not in yn.replace('"/opt/yapchain/gateway/yappub.py"', ""),
          "the default deployment (testnet.yml, yapnode) does not reference the public gateway: it stays optional")
    check(os.path.exists(os.path.join(ROOT, "deploy", "gateway", "public-gateway.json.example")), "the example configuration exists")
    if shutil.which("docker") and subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0:
        env = dict(os.environ, NET_DIR="/tmp/none", RPC_PORT_VALIDATOR0="1", RPC_PORT_VALIDATOR1="2", RPC_PORT_VALIDATOR2="3",
                   RPC_PORT_VALIDATOR3="4", RPC_PORT_FULLNODE0="5")
        base = ["docker", "compose", "-f", os.path.join(ROOT, "deploy/compose/testnet.yml")]
        a = subprocess.run(base + ["config", "--format", "json"], capture_output=True, text=True, env=env)
        b = subprocess.run(base + ["-f", os.path.join(ROOT, "deploy/compose/public-gateway.yml"), "config", "--format", "json"],
                           capture_output=True, text=True, env=env)
        if a.returncode == 0 and b.returncode == 0:
            ja, jb = json.loads(a.stdout), json.loads(b.stdout)
            added = set(jb["services"]) - set(ja["services"])
            check(added == {"public-gateway"}, f"the overlay adds exactly one service: {added}")
            same = all(ja["services"][k] == jb["services"][k] for k in ja["services"])
            check(same and ja.get("networks") == jb.get("networks"), "the effective configuration of every existing service and network is identical with or without the overlay")
            check("public-gateway" not in ja["services"], "testnet.yml alone defines no public gateway")
        else:
            check(False, f"docker compose config failed: {a.stderr[-200:]} {b.stderr[-200:]}")
    else:
        print("SKIP (part): docker compose not available; the effective-config comparison was not run")
    print(f"{len(FAILS)} failure(s)" if FAILS else "public gateway packaging: OK")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
