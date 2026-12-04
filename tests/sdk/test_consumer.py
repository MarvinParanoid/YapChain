#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""External consumer of the SDK (M2.11a): tests/sdk/consumer configured and built with each given compiler.

    test_consumer.py <source dir> <work dir> <deps dir or ""> <cc:cxx> [<cc:cxx> ...]

K1 configures as a subproject (YAP_SDK_ONLY defaults ON) and builds with -Werror off in the consumer
K2 the consumer runs and prints a tx_id
K3 node-only dependencies are neither fetched nor built: no LMDB, CLI11, protobuf, Catch2; no storage/state/chain/
   CLI/node targets
K4 a top-level SDK-only build installs a package (cmake --install) containing no node-side library
K5 the installed prefix is relocatable: moved elsewhere, tests/sdk/package_consumer finds it with
   find_package(YapChainSDK 0.1) and builds with each compiler (core + journal + RPC client)
K6 the package consumer runs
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


def package(src, work, deps, compilers):
    b, staged, moved = (os.path.join(work, x) for x in ("pkg-build", "pkg-prefix", "pkg-moved"))
    for d in (b, staged, moved):
        shutil.rmtree(d, ignore_errors=True)
    cc, cxx = compilers[0].split(":")
    cfg = ["cmake", "-S", src, "-B", b, "-G", "Ninja", "-DYAP_SDK_ONLY=ON", "-DYAP_BUILD_TESTS=OFF",
           "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={staged}", f"-DCMAKE_C_COMPILER={cc}",
           f"-DCMAKE_CXX_COMPILER={cxx}"] + ([f"-DYAP_DEPS_DIR={deps}"] if deps else [])
    for cmd, what in ((cfg, "configure"), (["cmake", "--build", b, "-j8"], "build"), (["cmake", "--install", b], "install")):
        r = subprocess.run(cmd, capture_output=True, text=True)
        check(r.returncode == 0, f"K4 package {what} ({r.stdout[-600:]}{r.stderr[-600:]})")
        if r.returncode != 0:
            return
    libs = sorted(os.listdir(os.path.join(staged, "lib")))
    node_side = [x for x in libs if x.endswith(".a") and any(t in x for t in ("storage", "state", "chain", "merkle", "abci", "lmdb", "dev"))]
    check(not node_side and "libyap_sdk.a" in libs, f"K4 installed libraries: {libs}")
    shutil.move(staged, moved)
    for spec in compilers:
        cc, cxx = spec.split(":")
        pb = os.path.join(work, f"pkg-consumer-{cc}")
        shutil.rmtree(pb, ignore_errors=True)
        r = subprocess.run(["cmake", "-S", os.path.join(src, "tests", "sdk", "package_consumer"), "-B", pb, "-G", "Ninja",
                            f"-DCMAKE_PREFIX_PATH={moved}", f"-DCMAKE_C_COMPILER={cc}", f"-DCMAKE_CXX_COMPILER={cxx}"],
                           capture_output=True, text=True)
        check(r.returncode == 0, f"K5 {cc}: find_package in a relocated prefix ({r.stderr[-800:]})")
        if r.returncode != 0:
            continue
        r = subprocess.run(["cmake", "--build", pb], capture_output=True, text=True)
        check(r.returncode == 0, f"K5 {cc}: package consumer builds ({r.stdout[-1200:]})")
        if r.returncode != 0:
            continue
        r = subprocess.run([os.path.join(pb, "consumer")], capture_output=True, text=True)
        check(r.returncode == 0 and "tx_id " in r.stdout, f"K6 {cc}: package consumer runs (rc {r.returncode}): {r.stdout!r}")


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
    package(src, work, deps, compilers)
    print(f"{len(FAILS)} failure(s)" if FAILS else "consumer: OK")
    return 1 if FAILS else 0


if __name__ == "__main__":
    if len(sys.argv) < 5:
        print(__doc__)
        sys.exit(64)
    sys.exit(main(*sys.argv[1:]))
