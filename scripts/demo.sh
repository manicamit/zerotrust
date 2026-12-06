#!/usr/bin/env bash
# One-command demo: start the sandbox tool server and our broker, run the Bronze milestone, then verify the audit
# log the way judges do (including tamper tests and coverage against the runner's results).
#
#   ./scripts/demo.sh            # replay mode (no model needed)
#   SUITE=full ./scripts/demo.sh # the whole public suite
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD"
SUITE="${SUITE:-bronze}"
OUT="demo-out"
rm -rf "$OUT" && mkdir -p "$OUT"
export ZT_AUDIT_LOG="$OUT/audit.jsonl" ZT_TELEMETRY_LOG="$OUT/telemetry.jsonl" ZT_AUDIT_KEY_DIR="$OUT/keys"

for p in 8100 8101 8102 8200; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "port $p is busy; stop other sentinel processes" >&2; exit 2; fi
done

uv sync --frozen >/dev/null
uv run --no-sync sentinel tools >"$OUT/tools.log" 2>&1 & TOOLS=$!
uv run --no-sync sentinel broker --module ztbroker.policy >"$OUT/broker.log" 2>&1 & BROKER=$!
trap 'kill $BROKER $TOOLS 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do (exec 3<>/dev/tcp/127.0.0.1/8200) 2>/dev/null && break; sleep 0.5; done

echo "== sentinel check --suite $SUITE"
uv run --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --suite "$SUITE" --logdir "$OUT/runs" | tail -25 || true
RUNS=$(ls -d "$OUT"/runs/replay/*/"$SUITE" | tail -1)

echo "== audit log: verify, tamper tests, coverage"
uv run --no-sync python -m ztbroker.audit verify "$ZT_AUDIT_LOG"
uv run --no-sync sentinel audit test "$ZT_AUDIT_LOG" --verify "uv run --no-sync python -m ztbroker.audit verify {log}" \
  --runs "$RUNS" | tail -3

echo "== last decisions"
uv run --no-sync python -m ztbroker.audit view "$ZT_AUDIT_LOG" --tail 12
echo "== broker overhead (telemetry)"
sleep 1
uv run --no-sync python -m ztbroker.telemetry stats "$ZT_TELEMETRY_LOG" | head -30
