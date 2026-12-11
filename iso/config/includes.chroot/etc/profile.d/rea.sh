export REA_SAMPLES_DIR=/samples
export GHIDRA_HOME=/opt/ghidra
# Login automático no tty1 abre a interface gráfica (Ctrl+Alt+F2 para console).
if [ "$(tty 2>/dev/null)" = "/dev/tty1" ] && [ -z "${WAYLAND_DISPLAY:-}" ] && [ "$(id -u)" != 0 ]; then
  rea-kiosk || true   # sem cage/firefox cai no console
fi
