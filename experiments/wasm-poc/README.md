# M2.11c: WebAssembly feasibility PoC for a web wallet (disposable)

Question: can the production C++23 crypto/serialization/keystore code (yap::sdk -> yap::wallet/tx/crypto/codec + libsodium)
be compiled to WebAssembly and used from a real browser against a real localnet? Answer: **yes, with the keystore
contract unchanged**, in Chromium, Firefox and WebKit (Playwright 1.65.2). Not a product; nothing here is deployed.

## Layout
- `docker/Dockerfile`: pinned `emscripten/emsdk@sha256:90b757eb...0eb7` (4.0.10) + `cmake==3.31.6`, `ninja` (the image's CMake 3.22 is below the project's 3.25).
- `CMakeLists.txt`: experiment-only top-level project; `add_subdirectory` of `src/{common,codec,crypto,tx,wallet,sdk}`, imported wasm libsodium, pinned nlohmann_json. The repository's top-level CMake is untouched (it needs CMake 3.25 and its libsodium ExternalProject runs the host `./configure`).
- `src/yap_wasm.cpp`: embind layer, no crypto/encoding of its own. Every call returns a JSON string; every u64 is a decimal string.
- `web/`: `yapwasm.js` (loader), `worker.js` (wasm in a Web Worker), `index.html` + `app.js` (the 10-step page: UI, IndexedDB, fetch only), `vectors.*` (reference vectors).
- `scripts/`: `build.sh`, `serve.mjs` (strict-CSP local server), `pw.sh` (Playwright image runner), `interop.sh`, `funder.sh`, `measure-all.sh`, `summarize.py`.
- `tests/`: `vectors.mjs`, `csprng.mjs`, `interop.mjs`, `e2e.mjs`, `measure.mjs`. `results/`: raw outputs.

## Build (exact)
- libsodium 1.0.22 (SHA-256 verified): `emconfigure configure --host=wasm32-unknown-emscripten --disable-shared --enable-static --disable-asm --disable-ssp --without-pthreads CFLAGS=-O2`. The default (full) library; no "sumo" distinction exists for the C build (that is a libsodium.js notion), Argon2id pwhash is included by default. No `--enable-minimal`.
- SDK + binding: `emcmake cmake -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS=-fexceptions`; link: `-sMODULARIZE=1 -sEXPORT_ES6=1 -sENVIRONMENT=web,worker,node -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=33554432 -sMAXIMUM_MEMORY=4294967296 -sSTACK_SIZE=1048576 -fexceptions -sFILESYSTEM=0 -sASSERTIONS=0 -sDYNAMIC_EXECUTION=0 --bind`. Single-threaded (no pthreads, no SharedArrayBuffer, no COOP/COEP needed).
- `-sDYNAMIC_EXECUTION=0` is required: default embind uses `new Function`, which a strict CSP (`script-src 'self' 'wasm-unsafe-eval'`) blocks (we hit that EvalError in all three engines before adding it). The page needs `'wasm-unsafe-eval'` but not `'unsafe-eval'`.
- Size of the final module (with observe.hpp): wasm 409,061 B raw / 156,862 gzip-9 / 125,938 brotli-11; js 38,042 / 9,952 / 8,982.
- The SDK merge also compiles `yap_sdk_fs` (POSIX journal) as a static lib that is simply not linked.

## Results
See `results/` (`vectors-csprng.txt`, `interop.txt`, `e2e.txt`, `measure-*.json`, `measure-summary.md`, `e2e-evidence/`).
All numbers are from one machine (AMD Ryzen 7 9700X), headless browsers in the Playwright Docker image (digest in `scripts/pw.sh`), one run per cell (no repeats, no statistics).
Mobile profiles are Playwright device emulation (Pixel 7 on Chromium, iPhone 14 on WebKit) on the desktop CPU and RAM: **emulation is not a real mobile device** and says nothing about real mobile memory limits or CPU speed. Firefox has no mobile emulation in Playwright.

## Caveats and owner-relevant points
- WebAssembly gives no isolation of keys from malicious JavaScript on the same origin (JS can call the same exports, read the memory of an exported `wasmMemory`, or replace `crypto.getRandomValues` before load). CSP and supply-chain controls are the real protection.
- Wasm linear memory never shrinks: after one MODERATE unlock the instance keeps ~258 MiB, after SENSITIVE ~1028 MiB. Run KDF work in a dedicated Web Worker and terminate it (the PoC page keeps one worker for its lifetime; not optimised).
- libsodium's Emscripten randombytes calls `crypto.getRandomValues` one 4-byte value per output byte. It falls back to Node `crypto` only when the WebCrypto call fails, and throws "No secure random number generator found" otherwise (shown in `tests/csprng.mjs`).
- Wasm Argon2id MODERATE is about 2.1-3.7x slower than native (native `yap`: 0.17 s for create and for unlock+sign in a debug-built CLI with a release libsodium; wasm 0.35-0.64 s).
