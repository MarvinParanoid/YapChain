#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Builds the SDK WebAssembly module in the pinned Emscripten image and tests it under Node (reference vectors,
# keystore round trip, u64 limits, CSPRNG source). Output: <out>/dist/{yap_sdk.mjs,yap_sdk.wasm,SHA256SUMS,BUILDINFO}.
#
#   tools/wasm/build.sh <out-dir> [<deps-dir>]     deps-dir: offline archives as for YAP_DEPS_DIR (optional)
set -euo pipefail
OUT=$(realpath -m "$1"); DEPS=${2:+$(realpath "$2")}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC=$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)
git -C "$ROOT" diff --quiet HEAD 2>/dev/null || SRC="$SRC-dirty"
IMG=yapchain-wasm-build:emsdk4.0.10-cmake3.31.6
docker image inspect "$IMG" >/dev/null 2>&1 || docker build -t "$IMG" "$ROOT/tools/wasm"
mkdir -p "$OUT/home" "$OUT/emcache"
mounts=(-v "$ROOT:$ROOT:ro" -v "$OUT:$OUT")
deps_flag=""
if [ -n "$DEPS" ]; then mounts+=(-v "$DEPS:$DEPS:ro"); deps_flag="-DYAP_DEPS_DIR=$DEPS"; fi
docker run --rm -u "$(id -u):$(id -g)" -e HOME="$OUT/home" -e EM_CACHE="$OUT/emcache" "${mounts[@]}" -w "$OUT" "$IMG" \
  bash -euo pipefail -c "
    emcmake cmake -S '$ROOT' -B '$OUT/build' -G Ninja -DCMAKE_BUILD_TYPE=Release -DYAP_SDK_ONLY=ON \
      -DYAP_WITH_NETWORK=OFF -DYAP_BUILD_TESTS=OFF $deps_flag
    cmake --build '$OUT/build' --target yap_sdk_wasm
    mkdir -p '$OUT/dist'
    cp '$OUT/build/src/sdk/yap_sdk_wasm.js' '$OUT/dist/yap_sdk.mjs'
    cp '$OUT/build/src/sdk/yap_sdk_wasm.wasm' '$OUT/dist/yap_sdk.wasm'
    sed -i 's/yap_sdk_wasm\.wasm/yap_sdk.wasm/g' '$OUT/dist/yap_sdk.mjs'
    node '$ROOT/tools/wasm/test_wasm.mjs' '$OUT/dist/yap_sdk.mjs' '$ROOT/test-vectors'
    { echo \"emsdk: emscripten/emsdk@sha256:90b757eb11fa9a0e3ce4d2d9f76d932a56018e4accc37b5a28b2783751e60eb7\"
      emcc --version | head -1
      echo 'source: $SRC'; } > '$OUT/dist/BUILDINFO'
    cd '$OUT/dist' && sha256sum yap_sdk.mjs yap_sdk.wasm > SHA256SUMS"
cat "$OUT/dist/SHA256SUMS"
