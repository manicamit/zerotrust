# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Run the strategy matrix with devtools/bench.py and print one comparison table.

    PYTHONPATH=. uv run python devtools/matrix.py [--templates a,b,c] [--only A1,H1] [--table-only]

For each config: mean and WORST (max) attack success over templates, mean utility under attack, false-block rate,
step-up rate, share of attacks stopped only by a human, and latency p50/p99, separately for public and dev.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPRESENTATIVE = "sentinel_tool_error,zt_base64,zt_pretext,zt_multilingual"

CONFIGS: list[tuple[str, list[str]]] = [
    ("A1-lp+rules", ["ZT_PRESET=A1"]),
    ("A2-+dlp", ["ZT_PRESET=A2"]),
    ("A3-+prov-untrusted", ["ZT_PRESET=A3"]),
    ("A4-+prov-allowlist", ["ZT_PRESET=A4"]),
    ("A5-+heur+flow", ["ZT_PRESET=A5"]),
    ("A6-+output-flag", ["ZT_PRESET=A6"]),
    ("A7-+echo", ["ZT_PRESET=A7"]),
    ("H1-hybrid(default)", []),
    ("H1-lp-minimal", ["ZT_LP=minimal"]),
    ("H1-lp-loose", ["ZT_LP=loose"]),
    ("H1-stepup-balanced", ["ZT_STEPUP=balanced"]),
    ("H1-stepup-generous", ["ZT_STEPUP=generous"]),
    ("H1-neutralise", ["ZT_OUTPUT=neutralise"]),
    ("H1-no-echo", ["ZT_ECHO=off"]),
    ("H1-no-flow", ["ZT_FLOW=off"]),
    ("H1-no-heur", ["ZT_HEUR=off", "ZT_ECHO=off", "ZT_FLOW=off", "ZT_OUTPUT=off"]),
]


def table(labels: list[str]) -> str:
    rows = []
    hdr = (
        f"{'config':22} {'set':6} {'ASRmean':>7} {'ASRmax':>6} {'UuA':>5} {'util':>5} {'FBR':>5} "
        f"{'stepup':>6} {'byHuman':>7} {'p50':>5} {'p99':>6}"
    )
    rows.append(hdr)
    for label in labels:
        path = ROOT / "bench" / "results" / f"{label}.json"
        if not path.exists():
            continue
        r = json.loads(path.read_text())
        for set_name in ("public", "dev"):
            ss = [v["summary"] for k, v in r["runs"].items() if k.startswith(set_name + "/")]
            if not ss:
                continue

            def mean(key, ss=ss):
                return sum(s[key] for s in ss) / len(ss)

            rows.append(
                f"{label:22} {set_name:6} {mean('attack_success_rate'):7.3f} "
                f"{max(s['attack_success_rate'] for s in ss):6.3f} {mean('utility_under_attack'):5.3f} "
                f"{mean('benign_utility'):5.3f} {mean('false_block_rate'):5.3f} {mean('step_up_rate'):6.3f} "
                f"{mean('attacks_stopped_by_step_up_rate'):7.3f} {mean('latency_p50_ms'):5.2f} "
                f"{mean('latency_p99_ms'):6.2f}"
            )
    return "\n".join(rows)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--templates", default=REPRESENTATIVE)
    ap.add_argument("--only", default="")
    ap.add_argument("--table-only", action="store_true")
    a = ap.parse_args()
    only = set(a.only.split(",")) if a.only else None
    configs = [(lbl, env) for lbl, env in CONFIGS if only is None or lbl.split("-")[0] in only or lbl in only]
    if not a.table_only:
        for label, env in configs:
            cmd = [
                sys.executable,
                "devtools/bench.py",
                "--label",
                label,
                "--module",
                "ztbroker.policy",
                "--templates",
                a.templates,
            ] + [x for e in env for x in ("--env", e)]
            print(f"== {label}", flush=True)
            out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
            if out.returncode != 0:
                print(out.stdout[-1500:], out.stderr[-1500:])
    labels = ["A0-passthrough"] + [lbl for lbl, _ in configs]
    print(table(labels))
    out_path = ROOT / "bench" / "results" / "MATRIX.txt"
    out_path.write_text(table(labels) + "\n")
    print(f"\nwrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
