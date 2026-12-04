#!/bin/bash
# Experiment build: libsodium 1.0.22 -> wasm32, then the SDK + embind module, all inside the pinned emsdk image.
# Usage: scripts/build.sh <deps-dir with libsodium-1.0.22.tar.gz and json-3.12.0.tar.xz> <scratch-dir>
set -euo pipefail
DEPS=$(realpath "$1"); OUT=$(realpath "$2"); HERE=$(cd "$(dirname "$0")/.." && pwd); ROOT=$(cd "$HERE/../.." && pwd)
IMG=yapwasm-emsdk:4.0.10-cmake3.31.6   # docker/Dockerfile: emscripten/emsdk@sha256:90b757eb...0eb7 + cmake 3.31.6
[ -n "$(docker images -q $IMG)" ] || docker build -t $IMG "$HERE/docker"
mkdir -p "$OUT"
echo "adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349  $DEPS/libsodium-1.0.22.tar.gz" | sha256sum -c -
echo "42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa  $DEPS/json-3.12.0.tar.xz" | sha256sum -c -
run() { docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp/home -e EM_CACHE=/tmp/emcache \
  -v "$DEPS:$DEPS:ro" -v "$OUT:$OUT" -v "$ROOT:$ROOT:ro" -w "$OUT" $IMG bash -c "$1"; }
if [ ! -f "$OUT/sodium/lib/libsodium.a" ]; then
  run "mkdir -p src bld/sodium && tar xzf $DEPS/libsodium-1.0.22.tar.gz -C src && cd bld/sodium &&
   emconfigure ../../src/libsodium-1.0.22/configure --host=wasm32-unknown-emscripten --prefix=$OUT/sodium \
     --disable-shared --enable-static --disable-asm --disable-ssp --without-pthreads --disable-dependency-tracking CFLAGS='-O2' &&
   emmake make -j16 && emmake make install"
fi
run "emcmake cmake -S $HERE -B bld/poc -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS='-fexceptions' \
   -DYAP_SODIUM_PREFIX=$OUT/sodium -DYAP_JSON_ARCHIVE=$DEPS/json-3.12.0.tar.xz &&
   cmake --build bld/poc -j16 &&
   mkdir -p $OUT/dist && cp bld/poc/yap_wasm.js bld/poc/yap_wasm.wasm $OUT/dist/"
ls -la "$OUT/dist"
