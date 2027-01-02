#!/usr/bin/env bash
# Nightly live advisory sync runner with bounded retry strictly on transient network failures.
set -euo pipefail

MAX_ATTEMPTS=3
attempt=1
kind="unknown"
log_file="$(mktemp)"
trap 'rm -f "$log_file"' EXIT

while [ "$attempt" -le "$MAX_ATTEMPTS" ]; do
  echo "sync-nightly: attempt $attempt/$MAX_ATTEMPTS"
  set +e
  cargo test -p corro-advisory --test sync_nightly --locked -- --ignored --nocapture 2>&1 | tee "$log_file"
  rc="${PIPESTATUS[0]}"
  set -e
  if [ "$rc" -eq 0 ]; then
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      printf '### Sync Nightly\n\n- **Result:** PASS (attempt %s/%s)\n' "$attempt" "$MAX_ATTEMPTS" >>"$GITHUB_STEP_SUMMARY"
    fi
    exit 0
  fi

  if grep -Eiq 'timed out|timeout|connection reset|temporary failure in name resolution|dns|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|eof' "$log_file"; then
    kind="transient-network-error"
    if [ "$attempt" -lt "$MAX_ATTEMPTS" ]; then
      sleep_sec=$((attempt * 15))
      echo "sync-nightly: detected $kind; retrying in ${sleep_sec}s"
      sleep "$sleep_sec"
      attempt=$((attempt + 1))
      continue
    fi
  else
    kind="test-or-parser-failure"
    break
  fi
  break
done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf "### Sync Nightly\n\n- **Result:** FAIL\n- **Classification:** \`%s\`\n- **Attempts:** %s/%s\n" "$kind" "$attempt" "$MAX_ATTEMPTS" >>"$GITHUB_STEP_SUMMARY"
fi
echo "error: sync-nightly failed ($kind after $attempt attempt(s))" >&2
exit 1
