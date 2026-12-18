#!/usr/bin/env bash
# Build a single-file Linux binary: agent/dist/infra-agent (+ copy to agent/install/)
# Run on Linux or WSL (glibc). Does NOT need to run on the target host.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$AGENT_DIR"

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null || { echo "python3 required on the *build* machine only"; exit 1; }

"$PY" -m pip install -q -U pip pyinstaller
"$PY" -m pip install -q -r requirements.txt

rm -rf build/linux dist/infra-agent
"$PY" -m PyInstaller \
  --noconfirm --clean --onefile --name infra-agent \
  --distpath dist --workpath build/linux \
  --paths . \
  --hidden-import psutil \
  --collect-submodules infra_agent \
  "$SCRIPT_DIR/entry.py"

cp -f dist/infra-agent "$SCRIPT_DIR/infra-agent"
chmod +x dist/infra-agent "$SCRIPT_DIR/infra-agent"
echo
echo "OK: $AGENT_DIR/dist/infra-agent"
echo "Also: $SCRIPT_DIR/infra-agent"
echo "Copy install.sh + infra-agent to targets; no Python needed there."
