#!/usr/bin/env bash
# Release gate checks, run by .github/workflows/release.yml against a release
# that is still a pre-release, BEFORE it is promoted to "latest".
#
#   scripts/release-gate.sh <check> <tag> <fixture-dir>
#
# checks:
#   assets     download every archive from the public release URL, verify each
#              against checksums.txt, run the one that fits this machine
#   aws        trustabl-aws scan/trustabl-scan.sh (CodeBuild, CodeCatalyst)
#   bitbucket  the Bitbucket pipe's pipe/pipe.sh
#   gitlab     the GitLab component's scan job script (templates/scan.yml)
#   azure      the Azure DevOps task (Trustabl/index.ts, built from main)
#
# Every integration is fetched from its main branch and run with the tag under
# test, so this is what a user gets once they default to "latest". Every check
# needs: the binary installed, its sha256 verified, and a scan of the fixture
# that exits 1 (findings at medium or above) with JSON and SARIF holding
# findings. Exit 2 from a scan means the scan itself broke, which is a failure.
set -euo pipefail

CHECK="${1:?usage: release-gate.sh <check> <tag> <fixture-dir>}"
TAG="${2:?tag}"
FIXTURE="$(cd "${3:?fixture-dir}" && pwd)"
VNUM="${TAG#v}"
REPO_URL="https://github.com/trustabl/agent-reliability-analyzer/releases/download/${TAG}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fail() { echo "::error::release gate ($CHECK, $TAG): $*" >&2; exit 1; }
raw() { curl -fsSL --retry 3 "$1"; }

# findings in the JSON and in the SARIF from the scan of the fixture
check_results() {
  jq -e '(.findings | length) >= 1' "$1" >/dev/null || fail "$1 has no findings for the fixture"
  jq -e '(.runs[0].results | length) >= 1' "$2" >/dev/null || fail "$2 has no results for the fixture"
  echo "ok: $(jq '.findings | length' "$1") findings in $1, $(jq '.runs[0].results | length' "$2") results in $2"
}

# a log line proving the integration checked the download's sha256
check_verified() { grep -qi "checksum verified" "$1" || fail "no 'checksum verified' line: the integration did not verify the download"; }

# the binary the integration installed is the tag under test
check_version() { "$1" version | grep -qF "$VNUM" || fail "$1 is not $TAG: $("$1" version | head -1)"; }

# run an integration, keep its log, and require exit $1 (1 = the fixture's findings gate the run)
run_expect() {
  local want="$1" log="$2" rc=0
  shift 2
  "$@" > "$log" 2>&1 || rc=$?
  cat "$log"
  [ "$rc" = "$want" ] || fail "exit $rc, expected $want"
}

case "$CHECK" in
assets)
  raw "$REPO_URL/checksums.txt" > "$WORK/checksums.txt"
  for t in darwin_amd64.tar.gz darwin_arm64.tar.gz linux_amd64.tar.gz linux_arm64.tar.gz windows_amd64.zip; do
    a="trustabl_${VNUM}_${t}"
    grep -q "  ${a}\$" "$WORK/checksums.txt" || fail "$a is not listed in checksums.txt"
    raw "$REPO_URL/$a" > "$WORK/$a"
    want="$(awk -v a="$a" '$2 == a { print $1 }' "$WORK/checksums.txt")"
    if command -v sha256sum >/dev/null; then got="$(sha256sum "$WORK/$a" | cut -d' ' -f1)"; else got="$(shasum -a 256 "$WORK/$a" | cut -d' ' -f1)"; fi
    [ "$want" = "$got" ] || fail "checksum mismatch for $a"
    echo "checksum verified: $a"
  done
  case "$(uname -s)" in
    Linux)  os=linux ;;
    Darwin) os=darwin ;;
    *)      os=windows ;;
  esac
  case "$(uname -m)" in aarch64|arm64) arch=arm64 ;; *) arch=amd64 ;; esac
  if [ "$os" = windows ]; then
    exe="$WORK/bin/trustabl.exe"
    powershell -NoProfile -Command "Expand-Archive -Force -Path '$(cygpath -w "$WORK/trustabl_${VNUM}_windows_amd64.zip")' -DestinationPath '$(cygpath -w "$WORK/bin")'"
  else
    exe="$WORK/bin/trustabl"
    mkdir -p "$WORK/bin"
    tar -xzf "$WORK/trustabl_${VNUM}_${os}_${arch}.tar.gz" -C "$WORK/bin"
  fi
  check_version "$exe"
  rc=0; "$exe" scan "$FIXTURE" --format json > "$WORK/out.json" || rc=$?
  [ "$rc" = 1 ] || fail "scan exit $rc, expected 1"
  "$exe" scan "$FIXTURE" --format sarif > "$WORK/out.sarif" || true
  check_results "$WORK/out.json" "$WORK/out.sarif"
  ;;

aws)
  raw https://raw.githubusercontent.com/trustabl/trustabl-aws/main/scan/trustabl-scan.sh > "$WORK/trustabl-scan.sh"
  raw https://raw.githubusercontent.com/trustabl/trustabl-aws/main/scan/to-asff.sh > "$WORK/to-asff.sh"
  mkdir "$WORK/run"; cd "$WORK/run"
  export VERSION="$TAG" TARGET="$FIXTURE" TRUSTABL_BIN_DIR="$WORK/bin"
  run_expect 1 "$WORK/log" bash "$WORK/trustabl-scan.sh"
  check_verified "$WORK/log"; check_version "$WORK/bin/trustabl"
  check_results trustabl.json trustabl.sarif
  ;;

bitbucket)
  raw https://bitbucket.org/hoolisoftware/trustabl-pipe/raw/main/pipe/pipe.sh > "$WORK/pipe.sh"
  mkdir "$WORK/run"; cd "$WORK/run"
  export VERSION="$TAG" TARGET="$FIXTURE" CREATE_REPORT=false
  run_expect 1 "$WORK/log" bash "$WORK/pipe.sh"
  check_verified "$WORK/log"; check_version /tmp/trustabl-bin/trustabl
  check_results trustabl.json trustabl.sarif
  ;;

gitlab)
  raw https://gitlab.com/trustabl-ai/components/-/raw/main/templates/scan.yml > "$WORK/scan.yml"
  # The component's job script is a heredoc inside the YAML, and GitLab fills in
  # its $[[ inputs.* ]] when it creates the pipeline. Do the same: the spec
  # defaults, with our tag and fixture.
  python3 -c "import yaml" 2>/dev/null || python3 -m pip install --quiet --user --break-system-packages pyyaml
  python3 - "$WORK/scan.yml" "$WORK/trustabl-scan.sh" "$TAG" "$FIXTURE" <<'PY'
import re, sys, yaml
src, out, tag, target = sys.argv[1:]
spec, job = list(yaml.safe_load_all(open(src, encoding="utf-8")))
inputs = {k: v.get("default", "") for k, v in spec["spec"]["inputs"].items()}
inputs["version"], inputs["target"] = tag, target
text = lambda v: str(v).lower() if isinstance(v, bool) else str(v)
script = "\n".join(job["trustabl-scan"]["script"])
m = re.search(r"<<'TRUSTABL_EOF'\n(.*?)\nTRUSTABL_EOF", script, re.S)
assert m, "the scan script heredoc is not in templates/scan.yml any more"
body = re.sub(r"\$\[\[\s*inputs\.([\w-]+)\s*\]\]", lambda x: text(inputs[x.group(1)]), m.group(1))
open(out, "w", encoding="utf-8").write(body + "\n")
PY
  mkdir "$WORK/run"; cd "$WORK/run"
  run_expect 1 "$WORK/log" bash "$WORK/trustabl-scan.sh"
  check_verified "$WORK/log"; check_version "$WORK/run/.trustabl-bin/trustabl"
  check_results trustabl.json trustabl.sarif
  ;;

azure)
  git clone --quiet --depth 1 https://github.com/trustabl/trustabl-azure-devops.git "$WORK/azure"
  (cd "$WORK/azure/Trustabl" && npm ci --silent && npm run build --silent)
  mkdir "$WORK/run" "$WORK/tmp"; cd "$WORK/run"
  # The task library reads its inputs from INPUT_* variables. It reports a gated
  # scan as "##vso[task.complete result=Failed" with a "gated" reason, and may
  # exit 0 or 1 doing so.
  rc=0
  INPUT_TARGET="$FIXTURE" INPUT_VERSION="$TAG" INPUT_PUBLISHARTIFACT=false AGENT_TEMPDIRECTORY="$WORK/tmp" \
    node "$WORK/azure/Trustabl/index.js" > "$WORK/log" 2>&1 || rc=$?
  cat "$WORK/log"
  check_verified "$WORK/log"; check_version "$WORK/tmp/trustabl-bin/trustabl"
  grep -q "result=Failed.*trustabl gated" "$WORK/log" || fail "expected the task to report the gate on the fixture's findings (exit $rc)"
  if grep -qE "task error|scanner error|Checksum mismatch|Failed to" "$WORK/log"; then fail "the task reported an error"; fi
  check_results trustabl.json trustabl.sarif
  ;;

*) fail "unknown check '$CHECK'" ;;
esac
echo "release gate '$CHECK' passed for $TAG"
