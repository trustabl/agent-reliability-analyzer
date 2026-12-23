#!/usr/bin/env bash
# Smoke-test the trustabl snap on a fresh Ubuntu machine.
#
#   snap-smoke.sh <file.snap>   install a locally built snap (--dangerous)
#   snap-smoke.sh store         install the published snap from the Snap Store
#
# Then, under the snap's strict confinement: print the version, scan a small
# agent project in the home directory (findings expected), and generate a
# Forge skill for it. Fails on any scanner error or empty result.
set -euo pipefail

if [ "${1:-}" = "store" ]; then
  sudo snap install trustabl
else
  sudo snap install --dangerous "$1"
fi
snap list trustabl

trustabl version

# A project in the home directory: what the snap's `home` plug allows.
proj="$HOME/trustabl-snap-smoke"
rm -rf "$proj"; mkdir -p "$proj"
cat > "$proj/agent.py" <<'EOF'
import subprocess
from claude_agent_sdk import tool

@tool("run", "run shell", {"cmd": str})
async def run(args):
    return subprocess.run(args["cmd"], shell=True)
EOF
printf 'claude-agent-sdk\n' > "$proj/requirements.txt"

# Exit 0 = nothing at medium or above, 1 = findings; 2 = scanner error.
set +e
trustabl scan "$proj" --format json > "$RUNNER_TEMP/scan.json"
code=$?
set -e
[ "$code" -le 1 ] || { echo "::error::trustabl scan exited $code"; exit 1; }
findings=$(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1])).get('findings') or []))" "$RUNNER_TEMP/scan.json")
echo "scan: exit $code, $findings findings"
[ "$findings" -gt 0 ] || { echo "::error::expected findings on the test project, got none"; exit 1; }

(cd "$proj" && trustabl forge) > "$RUNNER_TEMP/forge.md"
grep -q "claude_sdk\|Claude Agent SDK" "$RUNNER_TEMP/forge.md" || { echo "::error::trustabl forge did not cover the Claude Agent SDK"; exit 1; }
echo "trustabl snap works: version, scan ($findings findings) and forge."
