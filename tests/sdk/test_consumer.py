#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""External consumer of the SDK (M2.11a): tests/sdk/consumer configured and built with each given compiler.

    test_consumer.py <source dir> <work dir> <deps dir or ""> <cc:cxx> [<cc:cxx> ...]

K1 configures as a subproject (YAP_SDK_ONLY defaults ON) and builds with -Werror off in the consumer
K2 the consumer runs and prints a tx_id
K3 node-only dependencies are neither fetched nor built: no LMDB, CLI11, protobuf, Catch2; no storage/state/chain/
   CLI/node targets
"""
import os
import shutil
import subprocess
import sys

FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def main(src, work, deps, *compilers):
    for spec in compilers:
        cc, cxx = spec.split(":")
        b = os.path.join(work, f"consumer-{cc}")
        shutil.rmtree(b, ignore_errors=True)
        cfg = ["cmake", "-S", os.path.join(src, "tests", "sdk", "consumer"), "-B", b, "-G", "Ninja",
               f"-DYAPCHAIN_SOURCE_DIR={src}", f"-DCMAKE_C_COMPILER={cc}", f"-DCMAKE_CXX_COMPILER={cxx}"]
        if deps:
            cfg.append(f"-DYAP_DEPS_DIR={deps}")
        r = subprocess.run(cfg, capture_output=True, text=True)
        check(r.returncode == 0, f"K1 {cc}: configure ({r.stdout[-400:]}{r.stderr[-800:]})")
        if r.returncode != 0:
            continue
        r = subprocess.run(["cmake", "--build", b, "-j8"], capture_output=True, text=True)
        check(r.returncode == 0, f"K1 {cc}: build ({r.stdout[-1500:]})")
        if r.returncode != 0:
            continue
        r = subprocess.run([os.path.join(b, "consumer")], capture_output=True, text=True)
        check(r.returncode == 0 and "tx_id " in r.stdout and "address tyap1" in r.stdout, f"K2 {cc}: runs: {r.stdout!r}")
        fetched = sorted(os.listdir(os.path.join(b, "_deps")))
        bad = [d for d in fetched if any(x in d.lower() for x in ("lmdb", "cli11", "protobuf", "abseil", "catch2"))]
        check(not bad, f"K3 {cc}: no node-only dependency fetched ({fetched})")
        targets = subprocess.run(["ninja", "-C", b, "-t", "targets", "all"], capture_output=True, text=True).stdout
        built = [t for t in ("yap_storage", "yap_state", "yap_chain", "yap_merkle", "yapd", "yap_abci", "yap_dev")
                 if f"lib{t}.a" in targets or f"/{t}:" in targets]
        check(not built, f"K3 {cc}: no node-side target ({built})")
    print(f"{len(FAILS)} failure(s)" if FAILS else "consumer: OK")
    return 1 if FAILS else 0


if __name__ == "__main__":
    if len(sys.argv) < 5:
        print(__doc__)
        sys.exit(64)
    sys.exit(main(*sys.argv[1:]))
