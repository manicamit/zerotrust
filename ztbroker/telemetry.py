# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Monitoring plane: per-call stage timings, per-run pipeline view, process health. Lossy by design, never blocking.

Hot path cost: a handful of time.perf_counter_ns() reads and ONE deque.append() of a small dict (bounded deque:
when full, the oldest entry is dropped and counted). A daemon thread drains the deque every FLUSH_S seconds, writes
JSONL, and samples process CPU/RSS and the audit queue depth once per second. Contrast with the audit plane
(ztbroker.audit), which must never drop a record.

What one call record holds (all durations measured, not estimated, except est_tokens):
  stages_us        time in each of our checks (lp, rules, dlp, provenance, echo, flow, decide total, inspect, ...)
  upstream_gap_us  decide() end -> inspect() start: tool execution + MCP hop + any step-up wait (kit internals)
  think_ms         previous call returned -> this call arrived: the agent/LLM's time between tool calls
  in/out bytes and est_tokens (bytes/4; a rough estimate of how much text the tool result adds to the LLM context)

    python -m ztbroker.telemetry stats audit/telemetry.jsonl
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import resource
import sys
import threading
import time
from pathlib import Path

FLUSH_S = 0.5
MAXLEN = 50_000


class Telemetry:
    def __init__(self, path: str, enabled: bool = True, audit_queue=None) -> None:
        self.enabled = enabled
        self.path = Path(path)
        self._buf: collections.deque = collections.deque(maxlen=MAXLEN)
        self.dropped = 0
        self.emitted = 0
        self._audit_queue = audit_queue
        if enabled:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            threading.Thread(target=self._run, name="zt-telemetry", daemon=True).start()

    def emit(self, rec: dict) -> None:
        if not self.enabled:
            return
        if len(self._buf) == MAXLEN:
            self.dropped += 1
        self._buf.append(rec)
        self.emitted += 1

    def _run(self) -> None:
        last_sample = 0.0
        with open(self.path, "a", encoding="utf-8", buffering=1 << 16) as fh:
            while True:
                time.sleep(FLUSH_S)
                out = []
                while self._buf:
                    try:
                        out.append(self._buf.popleft())
                    except IndexError:
                        break
                now = time.time()
                if now - last_sample >= 1.0:
                    last_sample = now
                    ru = resource.getrusage(resource.RUSAGE_SELF)
                    out.append(
                        {
                            "kind": "proc",
                            "ts": now,
                            "cpu_user_s": ru.ru_utime,
                            "cpu_sys_s": ru.ru_stime,
                            "rss_mb": round(ru.ru_maxrss / 1024, 1),
                            "threads": threading.active_count(),
                            "audit_queue": self._audit_queue.qsize() if self._audit_queue else None,
                            "telemetry_dropped": self.dropped,
                            "pid": os.getpid(),
                        }
                    )
                if out:
                    fh.write("".join(json.dumps(r, separators=(",", ":"), default=str) + "\n" for r in out))
                    fh.flush()


class Stopwatch:
    """Accumulates named stage durations in microseconds. ~100 ns per lap."""

    __slots__ = ("stages", "t")

    def __init__(self) -> None:
        self.t = time.perf_counter_ns()
        self.stages: dict[str, float] = {}

    def lap(self, name: str) -> None:
        now = time.perf_counter_ns()
        self.stages[name] = self.stages.get(name, 0.0) + (now - self.t) / 1000
        self.t = now


# --------------------------------------------------------------------------------------------- analysis CLI
def _pct(xs: list[float], q: float) -> float:
    if not xs:
        return float("nan")
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def stats(path: str) -> dict:
    calls, procs = [], []
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        (procs if r.get("kind") == "proc" else calls).append(r)
    stage_vals: dict[str, list[float]] = collections.defaultdict(list)
    per_tool: dict[str, list[float]] = collections.defaultdict(list)
    runs: dict[str, dict] = collections.defaultdict(lambda: collections.defaultdict(float))
    for c in calls:
        for k, v in (c.get("stages_us") or {}).items():
            stage_vals[k].append(v)
        ours = (c.get("stages_us") or {}).get("decide_total", 0) + (c.get("stages_us") or {}).get("inspect_total", 0)
        stage_vals["broker_logic_total"].append(ours)
        if c.get("upstream_gap_us") is not None:
            stage_vals["upstream_gap"].append(c["upstream_gap_us"])
        per_tool[c.get("tool", "?")].append(ours)
        run = runs[c.get("run_id", "")]
        run["calls"] += 1
        run["broker_ms"] += ours / 1000
        run["upstream_ms"] += (c.get("upstream_gap_us") or 0) / 1000
        run["think_ms"] += c.get("think_ms") or 0
        run["est_tokens_out"] += c.get("est_tokens_out") or 0
    summary = {
        "calls": len(calls),
        "stages_us": {
            k: {"p50": round(_pct(v, 0.5), 1), "p99": round(_pct(v, 0.99), 1), "max": round(max(v), 1)}
            for k, v in sorted(stage_vals.items())
        },
        "per_tool_broker_us_p50": {k: round(_pct(v, 0.5), 1) for k, v in sorted(per_tool.items())},
        "runs": len(runs),
        "run_pipeline_ms_mean": {
            k: round(sum(r[k] for r in runs.values()) / max(1, len(runs)), 2)
            for k in ("calls", "broker_ms", "upstream_ms", "think_ms", "est_tokens_out")
        },
        "proc_last": procs[-1] if procs else None,
    }
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m ztbroker.telemetry")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stats")
    s.add_argument("file")
    a = ap.parse_args()
    print(json.dumps(stats(a.file), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
