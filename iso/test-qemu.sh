#!/bin/bash
# Teste de fumaça opcional: inicia a ISO no QEMU (UEFI se OVMF existir).
set -euo pipefail
ISO=${1:?uso: iso/test-qemu.sh arquivo.iso}
BIOS=()
[ -f /usr/share/OVMF/OVMF_CODE.fd ] && BIOS=(-bios /usr/share/OVMF/OVMF_CODE.fd)
exec qemu-system-x86_64 -m 2048 -enable-kvm "${BIOS[@]}" -cdrom "$ISO" -boot d -nic none
