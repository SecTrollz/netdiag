#!/data/data/com.termux/files/usr/bin/bash
# install-termux.sh - one-time setup for netdiag on Termux.
# Each step reports its own failure and the rest still run.
set -uo pipefail
cd "$(dirname "$0")"

echo "== system packages =="
pkg update -y || echo "[warn] pkg update failed; continuing"
pkg install -y python nodejs-lts dnsutils openssl curl traceroute || echo "[warn] some packages failed"

echo "== pip requirements =="
if grep -qvE '^[[:space:]]*(#|$)' requirements.txt 2>/dev/null; then
  python3 -m pip install -r requirements.txt || echo "[warn] pip install failed"
else
  echo "requirements.txt lists no packages; netdiag.py needs none. Skipping pip."
fi

echo "== PAC route evaluator (npm) =="
PAC_HOME="$HOME/netdiag-pac"
mkdir -p "$PAC_HOME"
npm install --prefix "$PAC_HOME" --no-audit --no-fund pac-resolver@7.0.1 quickjs-emscripten@0.29.2 || echo "[warn] npm install failed"

LINE="export NODE_PATH=\"$PAC_HOME/node_modules\""
grep -qF "$LINE" "$HOME/.bashrc" 2>/dev/null || echo "$LINE" >> "$HOME/.bashrc"

if [[ -d "$PAC_HOME/node_modules/pac-resolver" ]]; then
  echo "PAC evaluator: ok"
else
  echo "PAC evaluator: NOT installed (see the npm warning above)"
fi
echo "Done. Open a new Termux session, then run: python3 netdiag.py"
