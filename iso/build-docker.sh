#!/bin/bash
# Gera a ISO dentro de um contêiner Debian (precisa de --privileged).
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -t rea-iso-builder -f iso/Dockerfile .
docker run --rm --privileged -v "$PWD":/src -w /src \
  -e REA_GHIDRA_URL -e REA_GHIDRA_SHA256 -e REA_VERSION rea-iso-builder iso/build.sh
