#!/bin/bash
# Teste de fumaça SEM TELA: inicia o kernel+initrd da ISO no QEMU com console
# serial e confere que o sistema live chega ao prompt de login sem panics nem
# falhas em serviços do REA. NÃO exercita o carregador de boot (syslinux/GRUB)
# nem o Secure Boot: isso exige tela (use iso/test-qemu.sh à mão).
# Uso: iso/test-boot.sh arquivo.iso   (variáveis: TIMEOUT=900  LOG=serial.log)
set -euo pipefail
ISO=${1:?uso: iso/test-boot.sh arquivo.iso}
TIMEOUT=${TIMEOUT:-900}
LOG=${LOG:-$PWD/serial.log}
TMP=$(mktemp -d)
trap 'kill "${QPID:-0}" 2>/dev/null || true; rm -rf "$TMP"' EXIT
for c in qemu-system-x86_64 xorriso; do command -v "$c" >/dev/null || { echo "falta: $c" >&2; exit 2; }; done

first() { xorriso -indev "$ISO" -find /live -type f -name "$1" 2>/dev/null | tr -d "'" | sort | tail -n1; }
K=$(first 'vmlinuz*'); I=$(first 'initrd.img*')
[ -n "$K" ] && [ -n "$I" ] || { echo "kernel/initrd não encontrados em /live da ISO" >&2; exit 1; }
echo ">> kernel: $K  initrd: $I"
xorriso -osirrox on -indev "$ISO" -extract "$K" "$TMP/vmlinuz" -extract "$I" "$TMP/initrd" >/dev/null 2>&1
[ -s "$TMP/vmlinuz" ] && [ -s "$TMP/initrd" ] || { echo "falha ao extrair kernel/initrd" >&2; exit 1; }

ACCEL=(-cpu max)
if [ -w /dev/kvm ]; then ACCEL=(-enable-kvm -cpu host); echo ">> KVM disponível"; else echo ">> sem KVM: emulação lenta (TCG)"; fi
: > "$LOG"
qemu-system-x86_64 -m 2048 -smp 2 "${ACCEL[@]}" -display none -monitor none -nic none \
  -serial "file:$LOG" -cdrom "$ISO" -boot d -no-reboot \
  -kernel "$TMP/vmlinuz" -initrd "$TMP/initrd" \
  -append "boot=live components noswap console=ttyS0,115200 systemd.show_status=1 systemd.log_level=info" &
QPID=$!

END=$((SECONDS + TIMEOUT)); RESULT=timeout
while [ $SECONDS -lt $END ]; do
  kill -0 "$QPID" 2>/dev/null || { RESULT=qemu-exited; break; }
  if grep -aqE 'Kernel panic|not syncing|Unable to mount root|Gave up waiting for root' "$LOG"; then RESULT=panic; break; fi
  if grep -aqE ' login: ?$|^[^ ]* login: ' "$LOG"; then RESULT=ok; break; fi
  sleep 5
done
kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true

echo "---- últimas linhas do console ----"; tail -n 25 "$LOG" | cut -c1-200
echo "---- unidades com falha ----"; grep -a 'FAILED' "$LOG" | cut -c1-200 || echo "(nenhuma)"
case $RESULT in
  ok) ;;
  *) echo "FALHA: boot não chegou ao login ($RESULT) em ${TIMEOUT}s"; exit 1;;
esac
if grep -aE 'FAILED.*(rea-|nftables)' "$LOG"; then echo "FALHA: serviço do REA falhou"; exit 1; fi
echo "OK: o sistema live chegou ao prompt de login"
