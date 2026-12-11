#!/bin/bash
# Gera a ISO dentro de um contêiner Debian (precisa de --privileged).
set -euo pipefail
cd "$(dirname "$0")/.."
export REA_VERSION=${REA_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
docker build -t rea-iso-builder -f iso/Dockerfile .
docker run --rm --privileged -v "$PWD":/src -w /src \
  -e REA_GHIDRA_URL -e REA_GHIDRA_SHA256 -e REA_VERSION rea-iso-builder bash -c 'git config --global --add safe.directory /src; iso/build.sh'
