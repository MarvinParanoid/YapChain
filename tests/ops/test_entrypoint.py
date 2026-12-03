#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The CometBFT container entrypoint (docker/cometbft-entrypoint.sh) runs only an allow-list of commands
(M2.8.5 re-audit OPS-3): `start` with every check, `init` on a fresh home, and read-only commands. CometBFT's
aliases of `start` (`node`, `run`) and the commands that zero or rewind the signing state or delete the RETIRED
marker (`unsafe-reset-all`, `reset ...`, `rollback`) are refused, and so is a --home other than CMTHOME.
CometBFT is replaced by a stub that records its arguments; nothing else of the image is needed."""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ENTRY = os.path.normpath(os.path.join(HERE, "..", "..", "docker", "cometbft-entrypoint.sh"))
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def main():
    with tempfile.TemporaryDirectory(prefix="yap-entry-") as tmp:
        home = os.path.join(tmp, "cmt")
        os.makedirs(os.path.join(home, "config"))
        os.makedirs(os.path.join(home, "data"))
        stub = os.path.join(tmp, "cometbft")
        log = os.path.join(tmp, "ran")
        with open(stub, "w") as f:
            f.write(f'#!/bin/sh\necho "$@" >> {log}\n')
        os.chmod(stub, 0o755)
        script = os.path.join(tmp, "entry.sh")
        with open(ENTRY) as f:
            text = f.read().replace("/usr/local/bin/cometbft ", stub + " ")
        with open(script, "w") as f:
            f.write(text)

        def run(*args):
            if os.path.exists(log):
                os.remove(log)
            r = subprocess.run(["sh", script, *args], capture_output=True, text=True,
                               env={"PATH": "/usr/bin:/bin", "CMTHOME": home})
            ran = open(log).read() if os.path.exists(log) else ""
            return r.returncode, ran, r.stderr

        # read-only commands pass through
        for cmd in (["version"], ["show-node-id", "--home", home], ["show-validator"], ["inspect", "--home", home]):
            rc, ran, err = run(*cmd)
            check(rc == 0 and ran.split() == cmd, f"{cmd[0]} passes through: {rc} {ran!r} {err[-120:]}")
        # init only on a fresh home
        rc, ran, err = run("init", "--home", home)
        check(rc == 0 and ran.startswith("init"), f"init on a fresh home: {rc} {err[-120:]}")
        open(os.path.join(home, "config", "priv_validator_key.json"), "w").write("{}")
        rc, ran, err = run("init", "--home", home)
        check(rc != 0 and not ran and "never re-initialised" in err, f"init with an existing key refused: {err[-120:]}")
        os.remove(os.path.join(home, "config", "priv_validator_key.json"))
        open(os.path.join(home, "data", "priv_validator_state.json"), "w").write("{}")
        rc, ran, err = run("init")
        check(rc != 0 and not ran, f"init with an existing signing state refused: {err[-120:]}")
        # everything else is refused before cometbft runs
        for cmd in (["node"], ["run"], ["unsafe-reset-all"], ["unsafe_reset_all"], ["reset", "unsafe-signer"],
                    ["rollback"], ["replay"], ["gen-validator"], ["--home", home, "start"]):
            rc, ran, err = run(*cmd)
            check(rc != 0 and not ran and "refused" in err, f"{' '.join(cmd)} refused: {rc} {ran!r} {err[-100:]}")
        # a foreign --home is refused for every command
        for cmd in (["version", "--home", "/elsewhere"], ["show-node-id", "--home=/elsewhere"]):
            rc, ran, err = run(*cmd)
            check(rc != 0 and not ran and "differs from CMTHOME" in err, f"{cmd} with a foreign home refused")
        # start keeps its checks: an uninitialised home is refused (never reaches cometbft)
        rc, ran, err = run("start")
        check(rc != 0 and not ran and "not initialised" in err, f"start on an incomplete home refused: {err[-100:]}")
        open(os.path.join(home, "data", "RETIRED"), "w").write("handover")
        for f in ("config.toml", "genesis.json", "node_key.json", "priv_validator_key.json"):
            open(os.path.join(home, "config", f), "w").write("{}")
        rc, ran, err = run()
        check(rc != 0 and not ran and "RETIRED" in err, f"default start of a retired node refused: {err[-100:]}")

        # M2.9.1: only the supported configuration starts (gRPC listener, libp2p, remote signer, CMT_* overrides)
        os.remove(os.path.join(home, "data", "RETIRED"))
        open(os.path.join(home, "data", "priv_validator_state.json"), "w").write("{}")
        open(os.path.join(home, "config", "genesis.json"), "w").write('{"app_state": {"params": {"max_tx_bytes": 1024}}}')
        base = {"": {"proxy_app": '"unix:///run/yap/abci/yapd.sock"', "abci": '"socket"', "priv_validator_laddr": '""'},
                "rpc": {"laddr": '"tcp://0.0.0.0:26657"', "grpc_laddr": '""'},
                "p2p.libp2p": {"enabled": "false"},
                "mempool": {"recheck": "true", "type": '"flood"', "max_tx_bytes": "1048576", "max_txs_bytes": "67108864"},
                "consensus": {"create_empty_blocks_interval": '"5m0s"'}}

        def write_config(over=None):
            cfg = {k: dict(v) for k, v in base.items()}
            for (sec, key), val in (over or {}).items():
                cfg[sec][key] = val
            text = "".join(f"{k} = {v}\n" for k, v in cfg[""].items())
            for sec, kv in cfg.items():
                if sec:
                    text += f"\n[{sec}]\n" + "".join(f"{k} = {v}\n" for k, v in kv.items())
            open(os.path.join(home, "config", "config.toml"), "w").write(text)
        probe_ok = script + ".probe"
        with open(script) as f:
            t2 = f.read().replace("/usr/local/bin/yap-abci-probe", "/bin/true")
        with open(probe_ok, "w") as f:
            f.write(t2)

        def start(env_extra=None):
            if os.path.exists(log):
                os.remove(log)
            env = {"PATH": "/usr/bin:/bin", "CMTHOME": home}
            env.update(env_extra or {})
            r = subprocess.run(["sh", probe_ok], capture_output=True, text=True, env=env)
            return r.returncode, open(log).read() if os.path.exists(log) else "", r.stderr
        write_config()
        rc, ran, err = start()
        check(rc == 0 and ran.startswith("start"), f"the supported configuration starts: {rc} {ran!r} {err[-200:]}")
        for over, word in (({("rpc", "grpc_laddr"): '"tcp://0.0.0.0:9090"'}, "grpc_laddr"),
                           ({("p2p.libp2p", "enabled"): "true"}, "libp2p"),
                           ({("", "priv_validator_laddr"): '"tcp://0.0.0.0:26659"'}, "priv_validator_laddr"),
                           ({("", "abci"): '"grpc"'}, "gRPC ABCI client")):
            write_config(over)
            rc, ran, err = start()
            check(rc != 0 and not ran and word in err, f"M2.9.1 {word} refused: {rc} {err[-160:]}")
        write_config()
        rc, ran, err = start({"CMT_RPC_GRPC_LADDR": "tcp://0.0.0.0:9090"})
        check(rc != 0 and not ran and "CMT_RPC_GRPC_LADDR" in err, f"M2.9.1 CMT_* environment override refused: {err[-160:]}")

    if FAILS:
        print(f"{len(FAILS)} failure(s)", file=sys.stderr)
        return 1
    print("cometbft entrypoint: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
