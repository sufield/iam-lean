#!/usr/bin/env bash
# Run the extractor examples: raw input -> Lean extractor -> obs.v0.1 -> stave apply.
#
# Usage: examples/extractors/run.sh [example ...]   (default: all)
#
# The Lean step runs in the iam-lean Docker image; stave runs on the host.
#   docker build -f .devcontainer/lean.Dockerfile -t iam-lean:latest .
#   STAVE=/path/to/stave   (default: stave on PATH, else ../zepho/stave/stave)
#
# Each example has vulnerable and safe inputs and expected-controls.txt.
# PASS means every expected control fires on the vulnerable case and none
# fires on the safe case. A safe input the extractor finds nothing in
# (extractor exit 1) is a pass: there is no path to report.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/examples/extractors"
STAVE=${STAVE:-$(command -v stave || echo "$ROOT/../zepho/stave/stave")}
IMAGE=${IAM_LEAN_IMAGE:-iam-lean:latest}
EVAL_TIME=2026-01-02T00:00:00Z
[ -x "$STAVE" ] || { echo "stave binary not found; set STAVE=" >&2; exit 2; }

OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT
docker run --rm -v "$ROOT":/work "$IMAGE" lake build extract transform >/dev/null

extract() { # example case -> writes $OUT/$1-$2, returns the extractor's exit code
  local ex=$1 case=$2 rc=0
  if [ "$ex" = transform ]; then
    docker run --rm -v "$ROOT":/work -v "$OUT":/out "$IMAGE" \
      .lake/build/bin/transform "examples/extractors/transform/$case" "/out/$ex-$case" \
      --account-id 111111111111 >/dev/null || rc=$?
  else
    docker run --rm -v "$ROOT":/work -v "$OUT":/out "$IMAGE" \
      .lake/build/bin/extract "$ex" "examples/extractors/$ex/$case.json" "/out/$ex-$case" >/dev/null || rc=$?
  fi
  return $rc
}

fired() { # obs dir -> fired control IDs, one per line
  local rc=0
  "$STAVE" apply --observations "$1" --include-atomic --eval-time "$EVAL_TIME" \
    --format json >"$1.json" 2>"$1.err" || rc=$?
  case $rc in 0|3|5) ;; *) echo "stave apply exited $rc:" >&2; cat "$1.err" >&2; return 1;; esac
  jq -r '[.findings[]?.control_id] | unique | .[]' "$1.json"
}

fail=0
for ex in ${@:-transform supply-chain cross-env escalation exfiltration reachability}; do
  want=$(cat "$HERE/$ex/expected-controls.txt")
  extract "$ex" vulnerable || { echo "FAIL $ex: extractor found nothing in vulnerable input"; fail=1; continue; }
  got=$(fired "$OUT/$ex-vulnerable")
  missing=$(comm -23 <(sort <<<"$want") <(sort <<<"$got"))
  safe_hits=""
  if extract "$ex" safe; then
    safe_hits=$(comm -12 <(sort <<<"$want") <(fired "$OUT/$ex-safe" | sort))
  fi
  if [ -z "$missing" ] && [ -z "$safe_hits" ]; then
    echo "PASS $ex: $(tr '\n' ' ' <<<"$want")"
  else
    fail=1
    [ -n "$missing" ] && echo "FAIL $ex: did not fire on vulnerable: $(tr '\n' ' ' <<<"$missing")"
    [ -n "$safe_hits" ] && echo "FAIL $ex: fired on safe: $(tr '\n' ' ' <<<"$safe_hits")"
  fi
done
exit $fail
