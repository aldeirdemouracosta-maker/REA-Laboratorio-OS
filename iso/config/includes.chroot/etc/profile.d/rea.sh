export REA_SAMPLES_DIR=/samples
export GHIDRA_HOME=/opt/ghidra
# Login automático no tty1 abre a interface gráfica (Ctrl+Alt+F2 para console).
if [ "$(tty 2>/dev/null)" = "/dev/tty1" ] && [ -z "${WAYLAND_DISPLAY:-}" ] && [ "$(id -u)" != 0 ]; then
  rea-kiosk || true   # sem cage/firefox cai no console
fi
# Regras YARA instaladas por atualização offline assinada (rea update apply).
export REA_RULES_DIR=/var/lib/rea/updates/rules
