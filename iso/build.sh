#!/bin/bash
# Gera a ISO Live USB do REA-Laboratório OS. Rode como root em Debian/Ubuntu
# (ou use iso/build-docker.sh). Variáveis opcionais:
#   REA_DEBIAN_SUITE (padrão trixie)  REA_GHIDRA_URL / REA_GHIDRA_SHA256
#   REA_VERSION (padrão: git describe) OUT_DIR (padrão: ./out)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
SUITE=${REA_DEBIAN_SUITE:-trixie}
VERSION=${REA_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
OUT=${OUT_DIR:-$ROOT/out}
WORK=${WORK_DIR:-$ROOT/build/live}

[ "$(id -u)" = 0 ] || { echo "rode como root (live-build precisa)" >&2; exit 1; }
command -v lb >/dev/null || { apt-get update && apt-get install -y live-build debootstrap; }
command -v go >/dev/null || { echo "Go não encontrado (precisa do 1.24+)" >&2; exit 1; }

rm -rf "$WORK"; mkdir -p "$WORK" "$OUT"
mkdir -p "$WORK/config"
cp -a "$ROOT/iso/config/." "$WORK/config/"

echo ">> compilando REA Core ($VERSION), estático"
install -d "$WORK/config/includes.chroot/usr/local/bin"
CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w -X github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer.Version=$VERSION" -o "$WORK/config/includes.chroot/usr/local/bin/rea" ./cmd/rea
install -d "$WORK/config/includes.chroot/usr/share/rea"
cp -a "$ROOT/plugin" "$WORK/config/includes.chroot/usr/share/rea/plugin"

echo ">> conferindo pacotes na suíte $SUITE"
"$ROOT/iso/check-packages.sh" "$SUITE" "$WORK/config"

cd "$WORK"
lb config \
  --distribution "$SUITE" --architectures amd64 \
  --archive-areas "main contrib non-free-firmware" \
  --binary-images iso-hybrid --bootloaders "syslinux,grub-efi" \
  --debian-installer none --memtest none --win32-loader false \
  --iso-application "REA-Laboratorio OS" --iso-volume "REA_LAB" \
  --iso-publisher "REA-Laboratorio-OS" --checksums sha256 \
  --bootappend-live "boot=live components noswap quiet"

echo ">> lb build (demora; baixa pacotes do Debian)"
REA_GHIDRA_URL=${REA_GHIDRA_URL:-} REA_GHIDRA_SHA256=${REA_GHIDRA_SHA256:-} lb build

ISO=$(ls -1 ./*.iso | head -n1)
NAME="rea-laboratorio-os-$VERSION-amd64.iso"
mv "$ISO" "$OUT/$NAME"
( cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256" )
echo ">> pronto: $OUT/$NAME"
cat "$OUT/$NAME.sha256"
