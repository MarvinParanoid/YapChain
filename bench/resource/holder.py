#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs inside a resource-limited systemd user scope and owns every process of one benchmark network, so all of
them (including restarts) stay under the scope's CPU and memory limits.

    holder.py <net dir> <control dir> <node,...>

Control: the runner writes <control dir>/<n>.json = {"cmd": "start"|"stop"|"restart"|"quit", "node": i};
the holder executes commands in name order and writes <n>.done. Never deletes anything.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import benchnet  # noqa: E402


def main():
    net = benchnet.BenchNet(sys.argv[1])
    ctl = sys.argv[2]
    for i in [int(x) for x in sys.argv[3].split(",") if x]:
        net.start(i)
    done = set()
    while True:
        for name in sorted(os.listdir(ctl)):
            if not name.endswith(".json") or name in done:
                continue
            done.add(name)
            with open(os.path.join(ctl, name)) as f:
                c = json.load(f)
            try:
                if c["cmd"] == "quit":
                    net.stop()
                    open(os.path.join(ctl, name[:-5] + ".done"), "w").write("ok\n")
                    return 0
                if c["cmd"] in ("stop", "restart"):
                    net.stop(c["node"])
                if c["cmd"] == "restart":
                    time.sleep(c.get("down_s", 0))
                if c["cmd"] in ("start", "restart"):
                    net.start(c["node"])
                res = "ok"
            except Exception as e:  # noqa: BLE001
                res = f"error: {e}"
            open(os.path.join(ctl, name[:-5] + ".done"), "w").write(res + "\n")
        time.sleep(0.2)


if __name__ == "__main__":
    sys.exit(main())
