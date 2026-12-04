#!/bin/bash
# Run a script of tests/ inside the pinned Playwright image (host network so it reaches the local server and RPC).
# usage: scripts/pw.sh tests/x.mjs [args...]   (extra docker args via DOCKER_ARGS)
HERE=$(cd "$(dirname "$0")/.." && pwd)
IMG=mcr.microsoft.com/playwright@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5 # v1.65.2-noble
exec docker run --rm --network host --ipc=host --init -u "$(id -u):$(id -g)" -e HOME=/tmp/h -e ORIGIN -e RPC -e INTEROP_DIR -e BOB -e GENESIS -e HB \
  -v "$HERE:/w" -v "${INTEROP_DIR:-/tmp/yapwasm-interop}:${INTEROP_DIR:-/tmp/yapwasm-interop}" $DOCKER_ARGS -w /w $IMG node "$@"
