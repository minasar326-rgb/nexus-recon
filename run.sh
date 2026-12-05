#!/usr/bin/env bash
# One command: venv + install + doctor (+ bench). Usage: ./run.sh [serve]
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "python3 not found (need 3.10+)"; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || { echo "Python 3.10+ required"; exit 1; }
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -q --upgrade pip
pip install -q -r requirements.txt
python -m nexus doctor
python -m nexus bench
if [ "${1:-}" = "serve" ]; then
  echo "Dashboard: http://127.0.0.1:8000"
  exec python -m nexus serve --port 8000
fi
echo
echo "OK. Dashboard: ./run.sh serve"
