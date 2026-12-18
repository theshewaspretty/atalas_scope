#!/usr/bin/env bash
# Install Infra Inventory Agent on Linux (one command).
#
# The agent is read-only and opens NO inbound ports. It only connects outbound
# to your inventory server. Use --port to set the server port quickly.
#
# Examples:
#   sudo ./agent/install/install.sh --server inventory.example.com --port 8443 --token 'iit_...'
#   sudo ./agent/install/install.sh --server https://inventory.example.com:8443 --token-file ./token.txt
#   sudo ./agent/install/install.sh --server 127.0.0.1 --port 8000 --http --token 'iit_...'
set -euo pipefail

SERVER=""
PORT=""
TOKEN=""
TOKEN_FILE=""
CA_FILE=""
HTTP=0
NO_SERVICE=0
FORCE=0
PYTHON=""

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
  echo "Options: --server --port --token|--token-file [--ca-file] [--http] [--no-service] [--force] [--python PATH]"
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --token-file) TOKEN_FILE="$2"; shift 2 ;;
    --ca-file) CA_FILE="$2"; shift 2 ;;
    --http) HTTP=1; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --force) FORCE=1; shift ;;
    --python) PYTHON="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1"; usage ;;
  esac
done

[[ -n "$SERVER" ]] || { echo "--server is required"; exit 1; }
[[ -n "$TOKEN" || -n "$TOKEN_FILE" ]] || { echo "--token or --token-file is required"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$AGENT_DIR/.." && pwd)"

if [[ ! -d "$AGENT_DIR/infra_agent" ]]; then
  echo "Cannot find agent package at $AGENT_DIR/infra_agent"
  exit 1
fi

if [[ -n "$PYTHON" ]]; then
  PY="$PYTHON"
elif command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
else
  echo "python3 not found. Install Python 3.11+ or pass --python"
  exit 1
fi

# Ensure psutil
"$PY" -c "import psutil" 2>/dev/null || "$PY" -m pip install --user -q -r "$AGENT_DIR/requirements.txt"

export PYTHONPATH="$AGENT_DIR${PYTHONPATH:+:$PYTHONPATH}"
ARGS=( -m infra_agent install --server "$SERVER" )
[[ -n "$PORT" ]] && ARGS+=( --port "$PORT" )
if [[ -n "$TOKEN_FILE" ]]; then
  ARGS+=( --token-file "$TOKEN_FILE" )
else
  export INFRA_AGENT_TOKEN="$TOKEN"
fi
[[ -n "$CA_FILE" ]] && ARGS+=( --ca-file "$CA_FILE" )
[[ "$HTTP" -eq 1 ]] && ARGS+=( --http --allow-insecure-http )
[[ "$NO_SERVICE" -eq 1 ]] && ARGS+=( --no-service )
[[ "$FORCE" -eq 1 ]] && ARGS+=( --force )

echo "Installing agent (outbound-only; no inbound port on this host)..."
echo "  Server : $SERVER${PORT:+:$PORT}"
echo "  Python : $PY"
"$PY" "${ARGS[@]}"
unset INFRA_AGENT_TOKEN || true

echo
echo "Done. Useful commands:"
echo "  cd $AGENT_DIR && $PY -m infra_agent status"
echo "  systemctl status infra-agent"
echo "  $PY -m infra_agent service uninstall"
