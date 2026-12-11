#!/bin/bash
# Confere, ANTES do build demorado, se os pacotes das listas existem na suíte
# Debian escolhida. Obrigatórios ausentes => erro. Opcionais ausentes
# (arquivos *optional*) => removidos da lista com aviso.
# Uso: iso/check-packages.sh <suite> <dir-config>   (ex.: trixie iso/config)
# Para testes: APT_CACHE_CMD e SKIP_UPDATE=1.
set -euo pipefail
SUITE=${1:?suite}; CFG=${2:?config dir}
MIRROR=${REA_MIRROR:-http://deb.debian.org/debian}
APT_CACHE=${APT_CACHE_CMD:-apt-cache}
OPTS=()
if [ "${SKIP_UPDATE:-0}" != 1 ]; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  mkdir -p "$T/state/lists/partial" "$T/cache/archives/partial"
  # [trusted=yes]: o índice só serve para checar NOMES de pacote; nada é instalado daqui.
  echo "deb [trusted=yes] $MIRROR $SUITE main contrib non-free-firmware" > "$T/sources.list"
  : > "$T/status"
  OPTS=(-o Dir::Etc::sourcelist="$T/sources.list" -o Dir::Etc::sourceparts=/dev/null
        -o Dir::State="$T/state" -o Dir::Cache="$T/cache" -o Dir::State::status="$T/status"
        -o APT::Architecture=amd64 -o Acquire::Languages=none)
  apt-get "${OPTS[@]}" update >/dev/null
fi
rc=0
for f in "$CFG"/package-lists/*.list.chroot; do
  optional=0; case "$(basename "$f")" in *optional*) optional=1;; esac
  keep=$(mktemp)
  while IFS= read -r line; do
    pkg=${line%%#*}; pkg=$(echo "$pkg" | xargs 2>/dev/null || true)
    if [ -z "$pkg" ]; then echo "$line" >> "$keep"; continue; fi
    if $APT_CACHE "${OPTS[@]}" show --no-all-versions "$pkg" >/dev/null 2>&1; then
      echo "$line" >> "$keep"
    elif [ $optional = 1 ]; then
      echo "AVISO: pacote opcional '$pkg' não existe em $SUITE; removido" >&2
    else
      echo "ERRO: pacote obrigatório '$pkg' não existe em $SUITE ($(basename "$f"))" >&2; rc=1
      echo "$line" >> "$keep"
    fi
  done < "$f"
  cat "$keep" > "$f"; rm -f "$keep"
done
exit $rc
