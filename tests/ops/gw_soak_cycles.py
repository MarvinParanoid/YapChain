#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Repeated adversarial-load and recovery cycles of the public gateway inside the real Compose limits (128 MiB, shipped
pids_limit), to tell allocator retention from a leak: after every recovery it records RSS, cgroup memory (current, peak,
anon, file), threads, file descriptors, and the number of live Python objects AFTER a full gc.collect() (SIGUSR1 stats).
A leak shows as growing object/thread/fd counts; retention as a plateauing RSS with objects back at baseline.

    gw_soak_cycles.py OUT.json [cycles=10] [attack-seconds=25] [malloc-arena-max (default: the shipped compose value)]
Needs Docker and $YAP_TEST_PY_IMAGE (python3 image, entrypoint `python3 -I`); exit 77 when unavailable."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_public_gateway_compose as C  # noqa: E402


def main():
    out = sys.argv[1]
    cycles = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    secs = int(sys.argv[3]) if len(sys.argv) > 3 else 25
    arena = int(sys.argv[4]) if len(sys.argv) > 4 else None
    if shutil.which("docker") is None or C.sh("docker", "image", "inspect", C.BASE).returncode:
        print(f"SKIP: no docker or image {C.BASE}")
        return 77
    rows = []
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        tag = C.build_image(d, C.BASE)
        rig = C.Rig(tempfile.mkdtemp(prefix="gw", dir=d), tag, None, arena)
        try:
            rig.up()
            ins = rig.inspect()
            started = ins["State"]["StartedAt"]
            edge = f"{rig.proj}-edge"
            base = rig.stats_line()
            rows.append({"cycle": 0, "stats": base, "memory_current": rig.mem("memory.current"), "label": "baseline"})
            print("baseline", base, flush=True)
            for k in range(1, cycles + 1):
                legit = C.Legit(rig.port, secs)
                legit.start()
                time.sleep(1)
                cmds = [["docker", "run", "--rm", "--network", edge, "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{HERE}:/ops:ro",
                         "--entrypoint", "/usr/bin/python3", tag, "-I", "/ops/gw_attack.py", "public-gateway", "8443", str(secs - 4), m]
                        for m in ["full"] + ["hold"] * 24]
                procs = [subprocess.Popen(c, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for c in cmds]
                peak_mem = 0
                while any(p.poll() is None for p in procs):
                    peak_mem = max(peak_mem, rig.mem("memory.current"))
                    time.sleep(0.5)
                for p in procs:
                    p.communicate()
                legit.join(secs + 30)
                t0 = time.monotonic()
                st = rig.stats_line()
                while st and st["connections"] != 0 and time.monotonic() - t0 < 40:
                    time.sleep(2)
                    st = rig.stats_line()
                time.sleep(3)
                st = rig.stats_line()
                ok = sum(1 for s, _ in legit.q if s == 200)
                ms = open(os.path.join(rig.cgroup, "memory.stat")).read()
                grab = lambda n: int(re.search(rf"^{n} (\d+)", ms, re.M).group(1))  # noqa: E731
                row = {"cycle": k, "stats": st, "memory_current": rig.mem("memory.current"), "memory_peak_cumulative": rig.mem("memory.peak"),
                       "memory_peak_this_cycle_sampled": peak_mem, "anon": grab("anon"), "file": grab("file"),
                       "legit_ok": f"{ok}/{len(legit.q)}",
                       "legit_status": {str(k): sum(1 for s_, _ in legit.q if s_ == k) for k in sorted({s_ for s_, _ in legit.q})}, "oom_kill": rig.oom_kills(),
                       "recovery_s": round(time.monotonic() - t0, 1)}
                rows.append(row)
                print(json.dumps(row), flush=True)
                json.dump({"arena": arena if arena is not None else "unset (glibc default)", "attack_seconds": secs, "rows": rows,
                           "started_at": started}, open(out, "w"), indent=1)
            ins2 = rig.inspect()
            print("restarts", ins2["RestartCount"], "same process", ins2["State"]["StartedAt"] == started, flush=True)
            rows.append({"cycle": "end", "restart_count": ins2["RestartCount"], "same_process": ins2["State"]["StartedAt"] == started,
                         "oom_killed": ins2["State"]["OOMKilled"]})
            json.dump({"arena": arena if arena is not None else "unset (glibc default)", "attack_seconds": secs, "rows": rows,
                       "started_at": started}, open(out, "w"), indent=1)
        finally:
            rig.down()
            C.sh("docker", "rmi", "-f", tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
