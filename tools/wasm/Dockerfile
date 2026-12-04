# SPDX-License-Identifier: Apache-2.0
# Build image of the SDK WebAssembly module (M2.11a, docs/sdk-wasm.md): the pinned Emscripten 4.0.10 image (digest)
# plus CMake 3.31.6 and Ninja, pinned by wheel hash (the image ships CMake 3.22; YapChain needs >= 3.25).
FROM emscripten/emsdk@sha256:90b757eb11fa9a0e3ce4d2d9f76d932a56018e4accc37b5a28b2783751e60eb7
COPY requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir --no-deps --only-binary=:all: --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
