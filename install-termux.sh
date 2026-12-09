#!/data/data/com.termux/files/usr/bin/bash
# install-termux.sh - one-time setup for netdiag on Termux.
# Installs system packages, pip requirements from requirements.txt, and the PAC evaluator (npm).
set -euo pipefail
cd "$(dirname "$0")"

echo "== system packages =="
pkg update -y
pkg install -y python nodejs-lts dnsutils openssl curl traceroute

echo "== pip requirements =="
python3 -m pip install --upgrade pip
if grep -qvE '^[[:space:]]*(#|$)' requirements.txt; then
  python3 -m pip install -r requirements.txt
else
  echo "requirements.txt lists no packages; netdiag.py needs none."
fi

echo "== PAC route evaluator (npm) =="
PAC_HOME="$HOME/netdiag-pac"
mkdir -p "$PAC_HOME"
npm install --prefix "$PAC_HOME" --no-audit --no-fund pac-resolver@7.0.1 quickjs-emscripten@0.29.2

LINE="export NODE_PATH=\"$PAC_HOME/node_modules\""
grep -qF "$LINE" "$HOME/.bashrc" 2>/dev/null || echo "$LINE" >> "$HOME/.bashrc"

echo
echo "Done. Open a new Termux session (or run: source ~/.bashrc), then test:"
echo "  python3 netdiag.py https://example.com/"
