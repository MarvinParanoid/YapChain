#!/bin/bash
cd "$(dirname "$0")/.."
for c in "chromium desktop" "firefox desktop" "webkit desktop" "chromium pixel7" "webkit iphone14"; do
  scripts/pw.sh tests/measure.mjs $c
done
