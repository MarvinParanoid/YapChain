#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Single-host deployment acceptance (M2.9a, A-1…A-9) on the real images and real CometBFT, locally.

This verifies the deployment ARTIFACTS on one machine (template verification). It is not the operational validation
on the target VPS (M2.9d) and says nothing about independent-host resilience.

    test_testnet_deploy.py <yap> --base DIR [--keep]

Needs Docker and the images yapchain:local, yapchain-cometbft:local, yapchain-services:local built from a clean
commit (`yapnode.py build`). Uses the compose project "yapm29" on 172.31.233.0/24, RPC ports 36657+ and the gateway on
127.0.0.1:18443.
"""
import argparse
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "ops"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "localnet"))
import yapnode  # noqa: E402

YAPNODE = os.path.join(ROOT, "scripts", "ops", "yapnode.py")
GW = os.path.join(ROOT, "scripts", "gateway", "yapgw.py")
FAUCET = os.path.join(ROOT, "scripts", "faucet", "yapfaucet.py")
COMPOSE = os.path.join(ROOT, "deploy", "compose", "testnet.yml")
PROJECT, PREFIX, GW_PORT, RPC_BASE = "yapm29", "172.31.233", 18443, 36657
SERVICES = "yapchain-services:local"
FAILS, DONE = [], []
YIP = 1_000_000


def check(cond, msg):
    if cond:
        DONE.append(msg)
    else:
        FAILS.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)


def sh(cmd, check_rc=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> {r.returncode}\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yap")
    ap.add_argument("--base", required=True)
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    yap = os.path.abspath(a.yap)
    base = os.path.abspath(a.base)
    if os.path.exists(base):
        shutil.rmtree(base)
    os.makedirs(base)
    d = os.path.join(base, "net")
    dc = ["docker", "compose", "--env-file", os.path.join(d, "compose.env"), "-f", COMPOSE]
    up = False
    try:
        # ---- the operator's own machine: reward and budget keys never touch the "host"
        off = os.path.join(base, "operator-wallet")
        opw = os.path.join(base, "operator.password")
        fd = os.open(opw, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b"operator-password-123\n")
        os.close(fd)

        def ocli(*args):
            return sh([yap, "--home", off, "--password-file", opw, *args], check_rc=False, timeout=120)
        addrs = {}
        for n in ["budget", "reward0", "reward1", "reward2", "reward3", "user1"]:
            addrs[n] = yapnode.localnet.kv(ocli("keys", "create", n).stdout)["address"]

        # ---- A-5 default profile: 5 min heartbeat (init only, not started)
        dflt = os.path.join(base, "default")
        sh([sys.executable, "-I", YAPNODE, "testnet-init", "--dir", dflt, "--chain-id", "yapchain-m29-default-1",
            "--subnet-prefix", "172.31.234", "--project", "yapm29d"]
           + [f"--reward-address=validator{i}={addrs[f'reward{i}']}" for i in range(4)], timeout=600)
        cfg = open(os.path.join(dflt, "validator0", "cometbft", "config", "config.toml")).read()
        check('create_empty_blocks_interval = "5m0s"' in cfg or 'create_empty_blocks_interval = "5m"' in cfg,
              "A-5 the production profile has the 5 min heartbeat")
        fj = json.load(open(os.path.join(dflt, "faucet.json")))
        check(fj["window_s"] >= 360 and fj["trust_forwarded_for"] is True and fj["trusted_proxies"] == ["gateway"]
              and fj["genesis_hash"] and fj["chain_id"],
              "A-5 faucet profile: window >= 360 s, identity pinned, per-client limit behind the gateway")
        shutil.rmtree(dflt, ignore_errors=True)

        # ---- the running rehearsal (3 s heartbeat to keep it short)
        r = sh([sys.executable, "-I", YAPNODE, "testnet-init", "--dir", d, "--chain-id", "yapchain-m29-rehearsal-1",
                "--heartbeat", "3s", "--subnet-prefix", PREFIX, "--project", PROJECT, "--rpc-port-base", str(RPC_BASE),
                "--gateway-port", str(GW_PORT), "--gateway-bind", "127.0.0.1", f"--account={addrs['budget']}=6000YAP"]
               + [f"--reward-address=validator{i}={addrs[f'reward{i}']}" for i in range(4)], timeout=600)
        dep = json.load(open(os.path.join(d, "deploy.json")))
        genesis_hash = dep["genesis_hash"]

        # A-5 keys only in their node directory; nothing secret in the manifest; no dev wallet
        found = {}
        for root, dirs, files in os.walk(d):
            for f in files:
                if f in ("priv_validator_key.json", "node_key.json"):
                    found.setdefault(f, []).append(os.path.relpath(root, d))
        check(sorted(found.get("priv_validator_key.json", [])) ==
              sorted(f"{n}/cometbft/config" for n in dep["nodes"]), f"A-5 validator keys per node only: {found}")
        check(not os.path.exists(os.path.join(d, "wallet")) and not os.path.exists(os.path.join(d, "wallet.password")),
              "A-5 no dev wallet")
        man = open(os.path.join(d, "deploy.json")).read()
        check("priv_key" not in man and "password" not in man.lower(), "A-5 the deployment record holds no secret")
        for img in ("yapchain:local", "yapchain-cometbft:local", SERVICES):
            out = sh(["docker", "run", "--rm", "--network", "none", "--entrypoint", "/usr/bin/find", img, "/", "-xdev",
                      "(", "-name", "priv_validator_key.json", "-o", "-name", "node_key.json", "-o", "-name",
                      "*.keystore.json", "-o", "-name", "*.password", ")"], check_rc=False).stdout.strip()
            check(out == "", f"A-5 no key material in image {img}: {out}")

        # secrets: gateway TLS + an integrator token; a faucet invitation
        sg = os.path.join(d, "secrets", "gateway")
        sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout",
            os.path.join(sg, "tls.key"), "-out", os.path.join(sg, "tls.crt"), "-days", "2", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost"])
        os.chmod(os.path.join(sg, "tls.key"), 0o600)
        tokens = os.path.join(sg, "rpc-tokens.json")
        tok_op = sh([sys.executable, "-I", GW, "token", "new", "--tokens-file", tokens, "--id", "operator"]).stdout.strip()
        tok_x = sh([sys.executable, "-I", GW, "token", "new", "--tokens-file", tokens, "--id", "integrator"]).stdout.strip()
        tokfile = os.path.join(base, "rpc.token")
        fd = os.open(tokfile, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, (tok_op + "\n").encode())
        os.close(fd)
        # Rehearsal only: the faucet's window (and so its startup quarantine) follows the 3 s heartbeat (>= hb + 60 s)
        # instead of the production 600 s, to keep the test short.
        fcfg = json.load(open(os.path.join(d, "faucet.json")))
        fcfg["window_s"] = 63
        json.dump(fcfg, open(os.path.join(d, "faucet.json"), "w"), indent=2)
        inv_file = os.path.join(d, "secrets", "faucet", "invitations.json")
        invite = sh([sys.executable, "-I", FAUCET, "invite", "new", "--invitations-file", inv_file, "--id",
                     "tester-1"]).stdout.strip()

        # ---- start (A-6 ordering via health dependencies)
        up = True
        r = sh(dc + ["up", "-d", "--wait", "--wait-timeout", "600"], check_rc=False, timeout=900)
        check(r.returncode == 0, f"A-6 the stack starts and becomes healthy: {r.stderr[-800:]}")
        ps = json.loads("[" + ",".join(sh(dc + ["ps", "--format", "json"]).stdout.split("\n")[:-1]) + "]") \
            if not sh(dc + ["ps", "--format", "json"]).stdout.strip().startswith("[") else json.loads(sh(dc + ["ps", "--format", "json"]).stdout)
        cids = {p["Service"]: p["ID"] for p in ps}
        insp = {s: json.loads(sh(["docker", "inspect", c]).stdout)[0] for s, c in cids.items()}
        check(len(insp) == 12, f"A-6 12 containers (5 yapd, 5 cometbft, faucet, gateway): {sorted(insp)}")
        started = {s: i["State"]["StartedAt"] for s, i in insp.items()}
        for n in dep["nodes"]:
            check(started[f"{n}-yapd"] < started[n], f"A-6 {n}: yapd started before CometBFT")
        check(started["fullnode0"] < started["faucet"] < started["gateway"], "A-6 full node, then faucet, then gateway")
        for s, i in insp.items():
            hc = i["HostConfig"]
            check(hc.get("Memory", 0) > 0 and hc.get("NanoCpus", 0) > 0 and (hc.get("PidsLimit") or 0) > 0,
                  f"A-6 {s}: memory, CPU and pids limits")
            check(hc.get("ReadonlyRootfs") is True and hc.get("CapDrop") == ["ALL"]
                  and "no-new-privileges:true" in (hc.get("SecurityOpt") or []), f"A-6 {s}: read-only, no capabilities")
            check(i["Config"]["User"] not in ("", "0", "root", "0:0"), f"A-6 {s}: non-root")
            if s in dep["nodes"]:   # every CometBFT container runs through the guarded entrypoint (M2.9.1)
                check(i["Config"]["Entrypoint"] == ["/usr/local/bin/cometbft-entrypoint"] and i["Config"]["Cmd"] == ["start"]
                      and not any(e.startswith("CMT_") for e in i["Config"].get("Env") or []),
                      f"M2.9.1 {s}: protected entrypoint, `start`, no CMT_* overrides")

        # ---- A-9 secrets never in environment or command lines
        secret_values = [tok_op, tok_x, invite, open(os.path.join(d, "secrets", "faucet", "wallet.password")).read().strip()]
        blob = json.dumps({s: {"Env": i["Config"].get("Env"), "Cmd": i["Config"].get("Cmd"),
                               "Entrypoint": i["Config"].get("Entrypoint"), "Args": i.get("Args")} for s, i in insp.items()})
        check(not any(v in blob for v in secret_values), "A-9 no secret in any container's environment or command")
        for f in ("tls.key", "rpc-tokens.json"):
            check(oct(os.stat(os.path.join(sg, f)).st_mode & 0o777) == "0o600", f"A-9 {f} mode 600")
        mounts = {m["Destination"]: m for m in insp["gateway"]["Mounts"]}
        check(mounts["/run/secrets/gateway"]["RW"] is False, "A-9 gateway secrets mounted read-only")
        mounts = {m["Destination"]: m for m in insp["faucet"]["Mounts"]}
        check(mounts["/run/secrets/faucet"]["RW"] is False, "A-9 faucet secrets mounted read-only")

        # ---- A-4 network isolation
        published = {}
        for s, i in insp.items():
            for port, binds in (i["HostConfig"].get("PortBindings") or {}).items():
                for b in binds or []:
                    published.setdefault(s, []).append((port, b.get("HostIp")))
        check(all(ip == "127.0.0.1" for s, v in published.items() for _, ip in v),
              f"A-4 every published port is bound to an explicit address (here loopback): {published}")
        check(not any(p.startswith("26656") for v in published.values() for p, _ in v), "A-4 P2P never published")
        check(set(published) == set(dep["nodes"]) | {"gateway"}, f"A-4 only node RPCs (loopback) and the gateway: {published}")
        check(all("8080" not in p for p, _ in published.get("faucet", [])), "A-4 the faucet is not published")
        for net in ("p2p", "rpc", "edge"):
            ni = json.loads(sh(["docker", "network", "inspect", f"{PROJECT}-{net}"]).stdout)[0]
            check(ni["Options"].get("com.docker.network.bridge.enable_ip_masquerade") == "false",
                  f"A-4 {net}: no IP masquerading (no outbound internet from containers)")
        for s in ("validator0-yapd", "fullnode0-yapd"):
            check(insp[s]["HostConfig"]["NetworkMode"] == "none", f"A-4 {s} has no network")
        probe = ("import socket,sys\nres=[]\nfor h,p in [(a.split(':')[0],int(a.split(':')[1])) for a in sys.argv[1:]]:\n"
                 "  try:\n    socket.create_connection((h,p),3).close(); res.append('open')\n"
                 "  except OSError: res.append('closed')\nprint(' '.join(res))")
        targets = [f"{PREFIX}.21:26657", f"{PREFIX}.10:26657", "fullnode0:26657", "faucet:8080", f"{PREFIX}.10:26656"]
        edge = sh(["docker", "run", "--rm", "--network", f"{PROJECT}-edge", "--entrypoint", "/usr/bin/python3", SERVICES,
                   "-I", "-c", probe, *targets]).stdout.split()
        check(edge == ["closed"] * 5, f"A-4 from the edge network nothing behind the gateway is reachable: {edge}")
        rpcn = sh(["docker", "run", "--rm", "--network", f"{PROJECT}-rpc", "--entrypoint", "/usr/bin/python3", SERVICES,
                   "-I", "-c", probe, "fullnode0:26657", f"{PREFIX}.10:26657", "faucet:8080"]).stdout.split()
        check(rpcn == ["open", "closed", "open"], f"A-4 rpc network: full node and faucet only, never a validator: {rpcn}")
        spoof = ("import http.client,json\ncodes=[]\nfor i in range(12):\n"
                 "  c=http.client.HTTPConnection('faucet',8080,timeout=5)\n"
                 "  c.request('POST','/v1/requests',b'{}',{'X-Forwarded-For':'10.8.0.%d'%i,'Content-Length':'2'})\n"
                 "  codes.append(c.getresponse().status)\nprint(json.dumps(codes))")
        codes = json.loads(sh(["docker", "run", "--rm", "--network", f"{PROJECT}-rpc", "--entrypoint", "/usr/bin/python3",
                               SERVICES, "-I", "-c", spoof]).stdout)
        check(codes.count(429) >= 2, f"A-8 a non-gateway peer cannot spoof X-Forwarded-For past the client limit: {codes}")
        nft_conf = os.path.join(ROOT, "deploy", "host", "nftables.conf")
        r = sh(["unshare", "-rn", "nft", "-c", "-f", nft_conf], check_rc=False)
        if r.returncode != 0 and shutil.which("sudo"):   # CI runners restrict unprivileged user namespaces
            r = sh(["sudo", "-n", "nft", "-c", "-f", nft_conf], check_rc=False)
        check(r.returncode == 0, f"A-4 nftables template valid (nft -c): {r.stderr}")

        # ---- A-8 gateway with the real chain
        gw = f"https://localhost:{GW_PORT}/rpc"
        ca = os.path.join(sg, "tls.crt")

        def gcli(*args, token_file=tokfile):
            return sh([yap, "--home", off, "--password-file", opw, "network", "--rpc", gw, "--ca-file", ca,
                       "--rpc-token-file", token_file, "--chain-id", dep["chain_id"], "--genesis-hash", genesis_hash,
                       *args], check_rc=False, timeout=180)
        r = gcli("status", "--json")
        check(r.returncode == 0 and json.loads(r.stdout)["chain_id"] == dep["chain_id"],
              f"A-8 yap through the gateway (token, TLS, pinned identity): {r.stdout[-300:]} {r.stderr[-300:]}")
        ctx = ssl.create_default_context(cafile=ca)

        def raw(method, body, token):
            c = http.client.HTTPSConnection("localhost", GW_PORT, context=ctx, timeout=10)
            c.request("POST", "/rpc", json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": body}),
                      {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
            rr = c.getresponse()
            return rr.status, rr.read()
        for m in ("unsafe_flush_mempool", "dial_seeds", "tx_search", "broadcast_tx_async", "dump_consensus_state"):
            check(raw(m, {}, tok_x)[0] == 403, f"A-8 {m} refused by the gateway")
        check(raw("status", {}, tok_x)[0] == 200, "A-8 integrator token works")
        sh([sys.executable, "-I", GW, "token", "revoke", "--tokens-file", tokens, "--id", "integrator"])
        time.sleep(1.1)
        check(raw("status", {}, tok_x)[0] == 401, "A-8 revocation without restart (file re-read)")
        logs = sh(["docker", "logs", cids["gateway"]]).stderr + sh(["docker", "logs", cids["gateway"]]).stdout
        check(tok_op not in logs and tok_x not in logs and "id=integrator" in logs, "A-8 tokens never in the gateway log")

        # ---- the faucet end to end through the gateway (A-7 identity is pinned in faucet.json)
        r = gcli("transfer", "--from", "budget", "--to", dep["faucet_address"], "--amount", "5000YAP", "--max-fee",
                 "2YAP", "--yes", "--wait", "--json")
        check(r.returncode == 0 and json.loads(r.stdout)["status"] == "finalized", f"faucet funded through the gateway: {r.stdout[-300:]}")

        def fapi(method, path, body=None, token=None, key=None):
            c = http.client.HTTPSConnection("localhost", GW_PORT, context=ctx, timeout=30)
            h = {"Content-Type": "application/json"}
            if token:
                h["Authorization"] = f"Bearer {token}"
            if key:
                h["Idempotency-Key"] = key
            c.request(method, "/faucet" + path, json.dumps(body) if body is not None else None, h)
            rr = c.getresponse()
            return rr.status, json.loads(rr.read() or b"{}")
        deadline = time.time() + 60
        while time.time() < deadline and fapi("GET", "/v1/status")[1].get("balance_yip") != str(5000 * YIP):
            time.sleep(1)
        s, req = fapi("POST", "/v1/requests", {"address": addrs["user1"]}, token=invite, key="deploy-test-0001")
        check(s == 202, f"faucet request through the gateway: {s} {req}")
        deadline = time.time() + 300   # includes the startup quarantine (63 s of consensus time)
        while time.time() < deadline:
            st = fapi("GET", f"/v1/requests/{req.get('id')}", token=invite)[1]
            if st.get("status") == "EXECUTED":
                break
            time.sleep(2)
        r = gcli("query", "account", addrs["user1"], "--json")
        check(st.get("status") == "EXECUTED" and json.loads(r.stdout)["balance_yip"] == str(10 * YIP),
              f"faucet grant executed: recipient holds exactly 10 YAP: {st}")
        bad = json.load(open(os.path.join(d, "faucet.json")))
        bad["genesis_hash"] = "0" * 64
        badp = os.path.join(base, "faucet-bad.json")
        json.dump(bad, open(badp, "w"))
        r = sh(["docker", "run", "--rm", "--network", f"{PROJECT}-rpc", "--read-only", "--user",
                f"{dep['uid']}:{dep['gid']}", "-v", f"{badp}:/etc/yapchain/faucet.json:ro",
                "-v", f"{os.path.join(d, 'secrets', 'faucet')}:/run/secrets/faucet:ro", "--tmpfs", f"/var/lib/yapsvc:uid={dep['uid']},gid={dep['gid']},mode=0700",
                SERVICES, "/opt/yapchain/faucet/yapfaucet.py", "serve", "--config", "/etc/yapchain/faucet.json"],
               check_rc=False, timeout=120)
        check(r.returncode == 2 and "refusing to start" in r.stderr, f"A-7 faucet refuses another genesis: {r.returncode} {r.stderr[-300:]}")

        # ---- A-1 / A-2 inventory
        manifest = os.path.join(base, "inventory.json")
        r = sh([sys.executable, "-I", YAPNODE, "inventory", "--dir", d, "--out", manifest], check_rc=False, timeout=300)
        check(r.returncode == 0, f"A-1 inventory of the deployment: {r.stderr[-400:]}")
        inv = json.load(open(manifest))
        check(re.fullmatch(r"[0-9a-f]{40}", inv["source_commit"]) and not inv["dirty"], f"A-1 clean revision {inv['source_commit']}")
        check(all(len(h) == 64 for i in inv["images"].values() for h in i["files"].values())
              and "/usr/local/bin/yapd" in inv["images"]["yapchain"]["files"], "A-1 binary hashes from inside the images")
        emb = sh(["docker", "run", "--rm", "--network", "none", "--entrypoint", "/bin/cat", "yapchain:local",
                  "/usr/local/share/yapchain/SHA256SUMS"]).stdout
        check(f"{inv['images']['yapchain']['files']['/usr/local/bin/yapd']}  yapd" in emb,
              "A-1 the yapd hash equals the build's own SHA256SUMS")
        check(os.path.exists(os.path.join(base, "SHA256SUMS")), "A-1 SHA256SUMS written")
        r = sh([sys.executable, "-I", YAPNODE, "inventory", "--dir", d, "--verify", manifest], check_rc=False, timeout=300)
        check(r.returncode == 0, f"A-2 the running deployment matches: {r.stdout[-400:]}")
        check(all(nd["supported_configuration"] for nd in inv["nodes"].values())
              and all(nd["profile"].get("rpc.grpc_laddr") == '""' and nd["profile"].get(".abci") == '"socket"'
                      and nd["profile"].get("p2p.libp2p.enabled") == "false"
                      and nd["profile"].get(".priv_validator_laddr") == '""' for nd in inv["nodes"].values()),
              "M2.9.1 the inventory records the supported configuration on every node (no gRPC listener or ABCI client, "
              "no libp2p, file signer)")
        cfgp = os.path.join(d, "validator1", "cometbft", "config", "config.toml")
        orig_cfg = open(cfgp).read()
        open(cfgp, "w").write(re.sub(r'(?m)^grpc_laddr = ""', 'grpc_laddr = "tcp://0.0.0.0:9090"', orig_cfg))
        r = sh([sys.executable, "-I", YAPNODE, "inventory", "--dir", d, "--verify", manifest], check_rc=False, timeout=300)
        open(cfgp, "w").write(orig_cfg)
        check(r.returncode == 1 and "invalidates the M2.9.1 vulnerability exceptions" in r.stdout,
              f"M2.9.1 an unsupported configuration is reported by inventory --verify: {r.stdout[-300:]}")
        for what, mutate in (("image id", lambda m: m["images"]["services"].__setitem__("id", "sha256:" + "0" * 64)),
                             ("binary hash", lambda m: m["images"]["yapchain"]["files"].__setitem__("/usr/local/bin/yapd", "0" * 64)),
                             ("genesis", lambda m: m.__setitem__("genesis_sha256", "0" * 64)),
                             ("profile", lambda m: m["nodes"]["validator1"]["profile"].__setitem__("consensus.create_empty_blocks_interval", '"1s"'))):
            mm = json.load(open(manifest))
            mutate(mm)
            mp = os.path.join(base, "mutated.json")
            json.dump(mm, open(mp, "w"))
            r = sh([sys.executable, "-I", YAPNODE, "inventory", "--dir", d, "--verify", mp], check_rc=False, timeout=300)
            check(r.returncode == 1 and "DIFF" in r.stdout, f"A-2 a changed {what} is detected")
        fj = os.path.join(d, "faucet.json")
        orig = open(fj).read()
        open(fj, "w").write(orig.replace('"window_s"', '"window_s" ', 1))
        r = sh([sys.executable, "-I", YAPNODE, "inventory", "--dir", d, "--verify", manifest], check_rc=False, timeout=300)
        check(r.returncode == 1 and "files" in r.stdout, "A-2 a changed deployment file is detected")
        open(fj, "w").write(orig)
        # dirty images are refused unless explicitly allowed
        sh(["docker", "build", "-q", "-t", "yapm29-dirty:local", "--label",
            "org.opencontainers.image.revision=" + inv["source_commit"] + "-dirty", "-"], input=f"FROM {SERVICES}\n")
        try:
            yapnode.inventory(d, images={"services": "yapm29-dirty:local"})
            check(False, "A-1 dirty images refused")
        except yapnode.OpsError as e:
            check("dirty" in str(e), "A-1 dirty images refused")
        sh(["docker", "image", "rm", "yapm29-dirty:local"], check_rc=False)

        # ---- A-6 rolling restart, persistence, clean shutdown
        def height():
            return int(json.loads(gcli("query", "chain", "--json").stdout)["height"])
        h0 = height()
        sh(dc + ["stop", "validator1"])
        time.sleep(8)
        h1 = height()
        check(h1 > h0, f"A-6 the chain commits with one validator stopped ({h0} -> {h1})")
        sh(dc + ["start", "validator1"])
        time.sleep(8)
        r = sh(dc + ["stop", "--timeout", "60"], check_rc=False, timeout=300)
        codes = {s: json.loads(sh(["docker", "inspect", c]).stdout)[0]["State"]["ExitCode"] for s, c in cids.items()}
        check(r.returncode == 0 and all(v == 0 for k, v in codes.items() if k.endswith("-yapd")),
              f"A-6 clean shutdown (yapd exit 0): {codes}")
        r = sh(dc + ["up", "-d", "--wait", "--wait-timeout", "600"], check_rc=False, timeout=900)
        check(r.returncode == 0, "A-6 restart after shutdown")
        h2 = height()
        check(h2 >= h1, f"A-6 data persisted across stop/start ({h1} -> {h2})")
        st = fapi("GET", f"/v1/requests/{req.get('id')}", token=invite)[1]
        check(st.get("status") == "EXECUTED", "A-6 the faucet journal persisted")
    except Exception as e:  # noqa: BLE001
        FAILS.append(f"exception: {type(e).__name__}: {e}")
        print(f"FAIL: {e}", file=sys.stderr)
    finally:
        if up and not a.keep:
            subprocess.run(dc + ["down", "--timeout", "60"], capture_output=True)
        if not a.keep and not FAILS:
            subprocess.run(["docker", "run", "--rm", "-v", f"{base}:/b", "--entrypoint", "/bin/rm", SERVICES, "-rf",
                            "/b/net"], capture_output=True) if os.geteuid() != 0 else None
            shutil.rmtree(base, ignore_errors=True)
    print(json.dumps({"passed": len(DONE), "failed": FAILS}, indent=2))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
