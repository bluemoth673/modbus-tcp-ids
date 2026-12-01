#!/usr/bin/env bash
# Launch the web control room on http://127.0.0.1:8050
# Caches the sudo password first so the GUI can start the (root) IDS later.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
[ -f "$PY" ] || PY=$(command -v python3)
if [ "$(id -u)" -ne 0 ]; then
  echo "[*] the IDS needs root to sniff packets - enter your sudo password once:"
  sudo -v || echo "[!] no sudo: the GUI will run, but the IDS button stays disabled (pcap replay still works)"
fi
( sleep 1.5; command -v xdg-open >/dev/null && xdg-open http://127.0.0.1:8050 >/dev/null 2>&1 || true ) &
exec "$PY" gui/server.py "$@"
