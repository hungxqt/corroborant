#!/usr/bin/env bash
# Isolated CLI dogfood smoke check on this repository.
# Separates CLI smoke integrity (exit 0/3/4 with valid JSON) from security-gate verdict.
set -euo pipefail

BIN="${CORRO_BIN:-./target/debug/corro}"
PLUGINS_DIR="${CORRO_PLUGINS_DIR:-$PWD/target/plugins}"
TRUSTED_KEYS="${CORRO_TRUSTED_KEYS:-$PWD/target/dev-keys/trusted-keys.json}"

if [ ! -x "$BIN" ]; then
  echo "error: corro binary not executable at $BIN" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/corro.toml" <<EOF
data_dir = "$tmp/data"
[plugins]
dir = "$PLUGINS_DIR"
trusted_keys = "$TRUSTED_KEYS"
EOF

cat >"$tmp/policy.toml" <<EOF
schema = "corro.engagement/v1"
slug = "dogfood"
[window]
start = "$(date -u -d '-5 minutes' +%Y-%m-%dT%H:%M:%SZ)"
end = "$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"
[scope]
allow = [{ repository = "$PWD" }]
deny = []
[roe]
tool_families = ["sca"]
blackouts = []
[scan]
exclude = [".git", "node_modules", "target", "crates/corro-engine-sca/tests/fixtures", "crates/corro-testkit/fixtures"]
EOF

"$BIN" --config "$tmp/corro.toml" init --non-interactive --accept-aup 1
id="$("$BIN" --config "$tmp/corro.toml" engagement new --policy "$tmp/policy.toml")"
"$BIN" --config "$tmp/corro.toml" engagement activate "$id"
"$BIN" --config "$tmp/corro.toml" engagement use "$id"

set +e
"$BIN" --config "$tmp/corro.toml" gate ci "$PWD" --fail-at high --format json --out "$tmp/scan.json"
code="$?"
set -e

python3 - "$tmp/scan.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], "rb"))
assert doc.get("schema") == "corro.scan/v1", f"unexpected schema: {doc.get('schema')}"
PY

case "$code" in
  0) gate_status="clean (no findings at/above high; complete coverage)" ;;
  3) gate_status="incomplete-coverage (NOT clean — missing catalogues or coverage gaps)" ;;
  4) gate_status="findings-over-threshold (NOT clean — findings >= high detected)" ;;
  *)
    echo "error: dogfood CLI smoke failed with exit code $code" >&2
    exit "$code"
    ;;
esac

echo "dogfood smoke: PASS (exit code=$code)"
echo "dogfood security gate outcome: $gate_status"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Dogfood Report"
    echo ""
    echo "- **CLI Smoke Test:** PASS (valid \`corro.scan/v1\` JSON)"
    echo "- **Exit Code:** \`$code\`"
    echo "- **Security Gate Outcome:** $gate_status"
  } >>"$GITHUB_STEP_SUMMARY"
fi
