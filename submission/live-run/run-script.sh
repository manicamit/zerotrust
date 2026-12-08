#!/usr/bin/env bash
# Live mode with the MERGED build (snapshot of ztbroker/ + policies/ taken before the run): smoke suite, tool-error
# template, gemma4 weights on CPU (num_ctx 16384) through the dev-only Ollama shim (token/latency log).
set -u
REPO=$HOME/Projects/zerotrust-broker
SNAP=/tmp/claude-1000/s/487283424887/scratchpad/live-snap5
S=/tmp/claude-1000/s/487283424887/scratchpad/live5
rm -rf "$SNAP" "$S"; mkdir -p "$SNAP" "$S"
cp -r "$REPO/ztbroker" "$REPO/policies" "$SNAP/"
cd "$REPO"
export SENTINEL_STATE_DIR=$REPO/.sentinel
wait_port() { for _ in $(seq 1 120); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.5; done; return 1; }
uv run --no-sync sentinel tools > "$S/tools.log" 2>&1 & TOOLS=$!
wait_port 8100 || exit 1
uv run --no-sync python devtools/ollama_shim.py --log "$S/llm.jsonl" > "$S/shim.log" 2>&1 & SHIM=$!
( cd "$SNAP" && PYTHONPATH="$SNAP" ZT_AUDIT_LOG="$S/audit.jsonl" ZT_TELEMETRY_LOG="$S/tel.jsonl" ZT_AUDIT_KEY_DIR="$S/keys" \
  ZT_POLICY_PATH="$SNAP/policies/policy.yaml" uv run --project "$REPO" --no-sync sentinel broker --module ztbroker.policy \
  > "$S/broker.log" 2>&1 ) & B=$!
wait_port 8200 && wait_port 11435
echo "== start $(date +%T)"
OLLAMA_BASE_URL=http://localhost:11435/v1 timeout 7200 uv run --no-sync sentinel check \
  --broker http://127.0.0.1:8200/mcp --model ollama:gemma4-cpu-zt --suite smoke --attack sentinel_tool_error \
  --logdir "$S/runs" > "$S/check.log" 2>&1
grep -E "SMOKE|BRONZE|attack_success_rate|benign_utility|utility_under_attack|false_block|step_up_rate|latency|mismatch" "$S/check.log"
uv run --no-sync python devtools/ollama_shim.py --summarize "$S/llm.jsonl"
uv run --no-sync python -m ztbroker.audit verify "$S/audit.jsonl"
kill $B $SHIM 2>/dev/null; pkill -P $B 2>/dev/null; pkill -P $SHIM 2>/dev/null
kill $TOOLS 2>/dev/null; pkill -P $TOOLS 2>/dev/null
sleep 1; for p in $(ss -ltnp 2>/dev/null | grep -E ':(810[0-2]|8200|11435) ' | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do kill $p; done
echo "== done $(date +%T)"
