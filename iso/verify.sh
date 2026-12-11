#!/bin/bash
# Confere a ISO gerada usando o próprio REA Core (somente leitura).
set -euo pipefail
ISO=${1:?uso: iso/verify.sh arquivo.iso}
REA=${REA:-rea}
[ -f "$ISO.sha256" ] && (cd "$(dirname "$ISO")" && sha256sum -c "$(basename "$ISO").sha256")
J=$("$REA" analyze -format json -max-strings 0 "$ISO")
echo "$J" | jq -e '.integrity_verified and .firmware.iso != null' >/dev/null || { echo "FALHA: não é ISO 9660 válida"; exit 1; }
echo "$J" | jq -e '[.firmware.iso.el_torito[]?.platform] | (index("x86 BIOS") != null and index("UEFI") != null)' >/dev/null || { echo "FALHA: sem boot BIOS+UEFI"; exit 1; }
echo "$J" | jq -e '(.firmware.partitions | length) > 0' >/dev/null || { echo "FALHA: sem tabela de partições (não é híbrida/USB)"; exit 1; }
echo "$J" | jq -r '.firmware.iso | "OK: volume \(.volume_id), \(.declared_bytes) bytes, boot BIOS+UEFI, híbrida"'
