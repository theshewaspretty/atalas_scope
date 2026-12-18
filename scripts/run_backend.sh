#!/usr/bin/env bash
# Run API + built frontend. Activate conda env infra_inventory first.
#   ./scripts/run_backend.sh                 # 127.0.0.1:8000
#   ./scripts/run_backend.sh 0.0.0.0 8000
#   BIND_HOST=0.0.0.0 PORT=8443 ./scripts/run_backend.sh
set -euo pipefail
HOST="${1:-${BIND_HOST:-127.0.0.1}}"
PORT="${2:-${PORT:-8000}}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ ! -f "$ROOT/frontend/dist/index.html" ]]; then
  echo "warning: frontend/dist missing. Run: cd frontend && npm install && npm run build" >&2
fi
if [[ "$HOST" != "127.0.0.1" && "$HOST" != "localhost" ]]; then
  echo "warning: binding to $HOST — use TLS + INFRA_REQUIRE_HTTPS_FOR_AGENTS=true in production" >&2
fi
cd "$ROOT/backend"
exec python -m uvicorn app.main:app --host "$HOST" --port "$PORT"
