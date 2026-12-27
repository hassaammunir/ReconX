#!/usr/bin/env bash
# ReconX setup for Kali Linux. Run from the ReconX folder:  bash setup_kali.sh
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Installing system packages (needs sudo)…"
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip nmap nuclei subfinder ghidra yara python3-yara \
    libxcb-cursor0 libxkbcommon-x11-0 libegl1 fonts-dejavu-core || true
# zaproxy is optional (large):  sudo apt-get install -y zaproxy

echo "[*] Creating virtual environment…"
python3 -m venv .venv --system-site-packages      # system site-packages exposes apt's python3-yara
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo "[*] Updating Nuclei templates…"
command -v nuclei >/dev/null && nuclei -update-templates -silent || true

GHIDRA=$(ls /usr/share/ghidra/support/analyzeHeadless 2>/dev/null || true)
if [ -n "$GHIDRA" ]; then
  python - <<EOF
from app.core.configuration import get_config
get_config().set("tools.ghidra_headless", "$GHIDRA")
print("[*] Ghidra headless configured:", "$GHIDRA")
EOF
fi

echo "[*] Running tests…"
python -m pytest -q || echo "[!] some tests failed — see output above"

cat <<'MSG'

[+] Done. Start ReconX with:
      source .venv/bin/activate && python main.py
    Headless passive scan:
      python main.py scan --project Demo --targets example.com --mode passive --report html
MSG
