#!/bin/sh
# Verix container entrypoint.
#
# Execution order:
#   1. (Optional) Auto-generate missing cryptographic keys to KEY_STORAGE_PATH
#   2. Run Alembic migrations to bring the DB schema up to date
#   3. Start the Uvicorn server
#
# All configuration is read from environment variables — no hardcoded values.
set -e

echo "[entrypoint] Starting Verix..."

# ── Step 1: key initialisation ────────────────────────────────────────────────
# Only runs when AUTO_GENERATE_KEYS=true. In production you should mount
# secrets via a secrets manager and leave this disabled.
if [ "${AUTO_GENERATE_KEYS:-false}" = "true" ]; then
    echo "[entrypoint] AUTO_GENERATE_KEYS=true — running key initialisation..."
    python -c "
import os, sys
sys.path.insert(0, '/app')
from api.key_init import auto_generate_keys_if_needed
auto_generate_keys_if_needed(os.environ.get('KEY_STORAGE_PATH', '/data/keys'))
"
fi

# ── Step 2: database migrations ───────────────────────────────────────────────
echo "[entrypoint] Running database migrations..."
alembic upgrade head

# ── Step 3: start server ──────────────────────────────────────────────────────
WORKERS="${WORKERS:-1}"
HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-8000}"

echo "[entrypoint] Launching Uvicorn (workers=${WORKERS}, host=${HOST}, port=${PORT})..."
exec uvicorn api.main:app \
    --host "${HOST}" \
    --port "${PORT}" \
    --workers "${WORKERS}" \
    --no-access-log
