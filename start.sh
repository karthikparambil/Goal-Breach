#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Goal'Breach CTF Platform — Production Start Script
# Usage: ./start.sh
# ─────────────────────────────────────────────────────────────────────────────
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Load .env if it exists
if [ -f .env ]; then
    echo "[*] Loading .env"
    set -o allexport
    source .env
    set +o allexport
fi

# Activate virtualenv if present
if [ -f venv/bin/activate ]; then
    source venv/bin/activate
fi

# Ensure dependencies are installed
echo "[*] Checking dependencies..."
pip install -q -r requirements.txt

# Verify gunicorn is available
if ! command -v gunicorn &>/dev/null && ! ./venv/bin/gunicorn --version &>/dev/null 2>&1; then
    echo "[!] gunicorn not found. Run: pip install gunicorn"
    exit 1
fi

echo "[*] Starting Goal'Breach CTF (Gunicorn)..."
echo "    Workers : ${GUNICORN_WORKERS:-auto}"
echo "    Bind    : ${GUNICORN_BIND:-0.0.0.0:5000}"
echo "    DB      : ${DATABASE_URL:-sqlite (local)}"
echo "    Redis   : ${REDIS_URL:-not set (using memory)}"
echo ""

exec gunicorn -c gunicorn.conf.py app:app
