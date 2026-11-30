#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""yapd storage configuration (ADR-0032), against the real binary (no CometBFT needed).

    test_yapd_storage.py <yapd>

1. Map size and thresholds outside their bounds, or not decimal, are command-line errors (exit 1), from the
   flag and from the environment.
2. Default capacity 16 GiB; YAPD_MAP_SIZE_MIB sets it; the flag overrides the environment.
3. At start-up yapd logs the storage state and writes <home>/storage-status.json (format, capacity, level,
   thresholds, pid); the data file stays small (the map is address space, not disk).
4. A map the process cannot reserve (address-space limit) is a clean start-up failure (exit 3), not a crash.
"""
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time


def fail(msg):
    print(f"FAILED: {msg}", file=sys.stderr)
    sys.exit(1)


def env_with(**kw):
    e = {k: v for k, v in os.environ.items() if not k.startswith("YAPD_")}
    e.update({k: str(v) for k, v in kw.items()})
    return e


def run_quick(yapd, args, env, preexec=None):
    return subprocess.run([yapd, *args], capture_output=True, text=True, env=env, timeout=30, preexec_fn=preexec)


def start(yapd, home, args=(), env=None):
    log = open(os.path.join(home, "yapd.log"), "w")
    p = subprocess.Popen([yapd, "--home", home, *args], stdout=log, stderr=subprocess.STDOUT, env=env)
    sock = os.path.join(home, "yapd.sock")
    deadline = time.time() + 20
    while not os.path.exists(sock):
        if p.poll() is not None:
            fail(f"yapd exited {p.returncode}: {open(log.name).read()}")
        if time.time() > deadline:
            p.kill()
            fail("yapd did not create its socket")
        time.sleep(0.05)
    return p, log.name


def stop(p):
    p.send_signal(signal.SIGTERM)
    rc = p.wait(timeout=30)
    if rc != 0:
        fail(f"yapd exit {rc} after SIGTERM")


def status(home):
    with open(os.path.join(home, "storage-status.json")) as f:
        return json.load(f)


def main(yapd):
    base = tempfile.mkdtemp(prefix="yapd-storage-", dir="/tmp")
    try:
        home = os.path.join(base, "h")
        os.makedirs(home)
        # 1. bounds
        for args, env in [(["--map-size-mib", "15"], {}), (["--map-size-mib", "1048577"], {}),
                          (["--map-size-mib", "abc"], {}), (["--map-size-mib", "-5"], {}),
                          ([], {"YAPD_MAP_SIZE_MIB": "8"}), ([], {"YAPD_MAP_SIZE_MIB": "16GiB"}),
                          (["--storage-warn-percent", "90", "--storage-critical-percent", "90"], {}),
                          (["--storage-warn-percent", "0"], {}), (["--storage-critical-percent", "101"], {}),
                          ([], {"YAPD_STORAGE_WARN_PERCENT": "95"}),  # above the default critical 90
                          ([], {"YAPD_STORAGE_CRITICAL_PERCENT": "x"})]:
            r = run_quick(yapd, ["--home", home, *args], env_with(**env))
            if r.returncode != 1:
                fail(f"{args} {env}: exit {r.returncode}, expected 1: {r.stdout}{r.stderr}")
        if os.path.exists(os.path.join(home, "data")):
            fail("a rejected command line created the database")

        # 2-3. default, environment, flag over environment
        for args, env, want in [([], {}, 16 << 30),
                                ([], {"YAPD_MAP_SIZE_MIB": "64"}, 64 << 20),
                                (["--map-size-mib", "32"], {"YAPD_MAP_SIZE_MIB": "64"}, 32 << 20)]:
            h = tempfile.mkdtemp(dir=base)
            p, log = start(yapd, h, args, env_with(**env))
            stop(p)
            st = status(h)
            if st["format"] != "yap-storage-status/1" or st["capacity_bytes"] != want:
                fail(f"{args} {env}: status {st}")
            if st["warn_percent"] != 80 or st["critical_percent"] != 90 or st["height"] != 0:
                fail(f"status thresholds/height: {st}")
            if not isinstance(st["pid"], int) or st["level"] not in ("ok", "warning", "critical"):
                fail(f"status pid/level: {st}")
            if st["file_logical_bytes"] > 1 << 20:
                fail(f"data file is {st['file_logical_bytes']} bytes for a {want}-byte map")
            text = open(log).read()
            if "storage " + st["level"] + ": map" not in text:
                fail(f"no start-up storage line in the log: {text}")
        h = tempfile.mkdtemp(dir=base)
        p, _ = start(yapd, h, ["--storage-warn-percent", "50", "--storage-critical-percent", "60"])
        stop(p)
        st = status(h)
        if (st["warn_percent"], st["critical_percent"]) != (50, 60):
            fail(f"thresholds from flags: {st}")

        # 4. a 1 TiB map under a 1 GiB address-space limit
        def limit():
            resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
        h = tempfile.mkdtemp(dir=base)
        if run_quick(yapd, ["--version"], env_with(), preexec=limit).returncode != 0:
            # Sanitizer runtimes (ASan/TSan) reserve terabytes of shadow memory and cannot start under this limit.
            print("check 4 SKIPPED: this yapd cannot run under a 1 GiB address-space limit at all (sanitizer build)")
        else:
            r = run_quick(yapd, ["--home", h, "--map-size-mib", "1048576"], env_with(), preexec=limit)
            if r.returncode != 3 or "cannot start" not in r.stdout + r.stderr:
                fail(f"unreservable map: exit {r.returncode}: {r.stdout}{r.stderr}")
        print("yapd storage configuration: OK")
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])
