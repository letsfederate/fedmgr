#!/usr/bin/env bash
# Run the structure guards and every workspace's node:test suite, writing a
# spec log and a JUnit XML report per workspace into <out-dir>, plus a one-line
# summary per workspace in <out-dir>/summary.txt. Same tests as `npm test`
# (expects a prior `npm run build -ws --if-present`); exits non-zero if any
# workspace fails, after running them all.
#
#   bash scripts/ci/test-report.sh test-results/node-24
set -uo pipefail
OUT="${1:-test-results}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
: >"$OUT/summary.txt"
status=0

run() { # name dir
  local name="$1" dir="$2"
  (cd "$dir" && node --test \
      --test-reporter=spec --test-reporter-destination=stdout \
      --test-reporter=junit --test-reporter-destination="$OUT/$name.junit.xml" \
      test/*.test.mjs) | tee "$OUT/$name.spec.txt"
  local rc=${PIPESTATUS[0]}
  local counts
  counts=$(grep -aE '^ℹ (tests|pass|fail|skipped) ' "$OUT/$name.spec.txt" | awk '{printf "%s=%s ", $2, $3}')
  printf '%-14s exit=%s %s\n' "$name" "$rc" "$counts" >>"$OUT/summary.txt"
  [ "$rc" -eq 0 ] || status=1
}

run structure "$ROOT"
for dir in "$ROOT"/packages/* "$ROOT"/services/* "$ROOT"/site; do
  [ -d "$dir/test" ] || continue
  run "$(basename "$dir")" "$dir"
done

echo
echo "== per-workspace summary =="
cat "$OUT/summary.txt"
exit "$status"
