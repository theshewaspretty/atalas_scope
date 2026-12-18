#!/usr/bin/env bash
# Install Infra Inventory Agent on Linux — NO Python required on the target.
#
# Place the prebuilt binary `infra-agent` next to this script (from GitHub Releases
# or build_linux.sh), then:
#
#   sudo bash ./install.sh --server inventory.example.com --port 8000 --token 'iit_...' --http
#   sudo bash ./install.sh --server inventory.example.com --port 443 --token 'iit_...'
#
# The agent opens NO inbound ports. Only outbound HTTPS/HTTP to the server.
set -euo pipefail

SERVER=""
PORT=""
TOKEN=""
TOKEN_FILE=""
CA_FILE=""
HTTP=0
NO_SERVICE=0
FORCE=0
INSTALL_DIR="${INFRA_AGENT_HOME:-/opt/infra-agent}"
BIN_NAME="infra-agent"
DOWNLOAD_URL="${INFRA_AGENT_DOWNLOAD_URL:-}"

usage() {
  cat <<'EOF'
Usage: sudo bash ./install.sh --server HOST --token TOKEN [options]

Options:
  --server HOST|URL   Inventory server (required)
  --port N            Server port (e.g. 8000, 443)
  --token TOKEN       Enrollment token from the web UI
  --token-file FILE   Token from file
  --ca-file FILE      Private CA PEM
  --http              Lab only (plain HTTP)
  --no-service        Enroll only, do not enable systemd
  --force             Overwrite existing registration
  --download-url URL  Fetch binary from URL if missing locally

Requires the binary `infra-agent` beside this script, or a --download-url /
INFRA_AGENT_DOWNLOAD_URL. Python is NOT required on the target host.
EOF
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
    --download-url) DOWNLOAD_URL="$2"; shift 2 ;;
    -h|--help) usage ;;
    --python) echo "Python mode removed. Use the infra-agent binary."; exit 1 ;;
    *) echo "Unknown option: $1"; usage ;;
  esac
done

[[ -n "$SERVER" ]] || { echo "--server is required"; exit 1; }
[[ -n "$TOKEN" || -n "$TOKEN_FILE" ]] || { echo "--token or --token-file is required"; exit 1; }
if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash $0 ..."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

find_local_bin() {
  local c
  for c in \
    "$SCRIPT_DIR/$BIN_NAME" \
    "$SCRIPT_DIR/InfraAgent" \
    "$SCRIPT_DIR/dist/$BIN_NAME" \
    "$(dirname "$SCRIPT_DIR")/dist/$BIN_NAME"
  do
    if [[ -f "$c" ]]; then
      echo "$c"
      return 0
    fi
  done
  return 1
}

SRC_BIN=""
if SRC_BIN="$(find_local_bin)"; then
  echo "Using local binary: $SRC_BIN"
elif [[ -n "$DOWNLOAD_URL" ]]; then
  echo "Downloading agent binary from $DOWNLOAD_URL ..."
  TMP="$(mktemp)"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$DOWNLOAD_URL" -o "$TMP"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP" "$DOWNLOAD_URL"
  else
    echo "curl or wget required to download the binary"; exit 1
  fi
  SRC_BIN="$TMP"
else
  cat <<EOF
ERROR: infra-agent binary not found next to install.sh

On a build machine (or CI):
  ./agent/install/build_linux.sh

Then copy these two files to this host:
  agent/install/infra-agent
  agent/install/install.sh

Or pass a release URL:
  sudo bash ./install.sh ... --download-url https://github.com/<org>/<repo>/releases/download/<tag>/infra-agent-linux-x64

Python is intentionally not used on target hosts.
EOF
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install -m 755 "$SRC_BIN" "$INSTALL_DIR/$BIN_NAME"
ln -sfn "$INSTALL_DIR/$BIN_NAME" "/usr/local/bin/$BIN_NAME"
# drop temp download
[[ "${SRC_BIN:-}" == /tmp/* ]] && rm -f "$SRC_BIN" || true

CFG="/etc/infra-agent/agent.json"
ARGS=( install --server "$SERVER" --config "$CFG" )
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
echo "  Binary : $INSTALL_DIR/$BIN_NAME"
echo "  Server : $SERVER${PORT:+:$PORT}"
"$INSTALL_DIR/$BIN_NAME" "${ARGS[@]}"
unset INFRA_AGENT_TOKEN || true

echo
echo "Done. Useful commands:"
echo "  infra-agent status"
echo "  systemctl status infra-agent"
echo "  infra-agent service uninstall"
echo "  infra-agent run-once"
