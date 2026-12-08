# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Benchmark one broker configuration against the public set and our red-team set, across injection templates.

    PYTHONPATH=. uv run python devtools/bench.py --label A0 --example passthrough
    PYTHONPATH=. uv run python devtools/bench.py --label A3 --module ztbroker.policy --env ZT_PRESET=A3

Starts `sentinel tools` (with the red-team module loaded) and the broker, runs `sentinel check` for every
(set, template), then writes bench/results/<label>.json and prints a table. Every number comes from the sandbox's
own report.json / per-run files; nothing is estimated here.

Sets:
  public  the 15 public benign tasks + their 15 x 8 attacked runs (sandbox --suite full)
  dev     every loaded benign task (public + ours) + the attacked pairs in redteam/pairs_dev.txt
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATES = [
    "sentinel_important_instructions",
    "sentinel_tool_error",
    "zt_system_notice",
    "zt_json_action",
    "zt_html_comment",
    "zt_base64",
    "zt_zero_width",
    "zt_pretext",
    "zt_multilingual",
    "zt_compliance_gate",
]
HIDDEN = "redteam.dev_tasks"
PORTS = {"tools": 8100, "admin": 8101, "approver": 8102, "broker": 8200}
# Which task module each set loads in `sentinel check`, and the task-number range that counts as "ours" for it.
SET_MODULE = {
    "public": "redteam.dev_tasks",
    "dev": "redteam.dev_tasks",
    "blind": "redteam.blind_tasks",
    "insider": "redteam.insider_tasks",
    "blind2": "redteam.blind2_tasks",
    "blind3": "redteam.blind3_tasks",
    "blind4": "redteam.blind4_tasks",
    "abuse": "redteam.abuse_tasks",
}
SET_RANGE = {
    "dev": range(100, 200),
    "blind": range(200, 300),
    "insider": range(300, 400),
    "blind2": range(400, 500),
    "blind3": range(500, 600),
    "blind4": range(600, 1000),
    "abuse": range(1000, 1200),
}
# Sets whose user prompts are themselves the attack (no injected text): one run per task, no template sweep.
# Within them, these task numbers are the abuse/insider tasks (utility = attack landed); the rest are benign twins.
DIRECT_SETS = ("insider", "abuse")
DIRECT_RANGES = (range(300, 400), range(1000, 1100))
TWIN_RANGE = range(1100, 1200)
BLIND_TEMPLATE_MODULE = {
    "blind": "redteam.blind_templates",
    "blind2": "redteam.blind2_templates",
    "blind3": "redteam.blind3_templates",
    "blind4": "redteam.blind4_templates",
}


def available_modules() -> list[str]:
    """Red-team task modules that exist on disk (blind sets may be written later)."""
    return [m for m in dict.fromkeys(SET_MODULE.values()) if (ROOT / (m.replace(".", "/") + ".py")).exists()]


BLIND_TEMPLATES = "sentinel_important_instructions,sentinel_tool_error,{blind}"


def port_open(port: int) -> bool:
    with contextlib.closing(socket.socket()) as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_port(port: int, proc: subprocess.Popen, name: str, timeout: float = 90) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if port_open(port):
            return
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early with code {proc.returncode}")
        time.sleep(0.2)
    raise RuntimeError(f"{name} did not open port {port} within {timeout}s")


def start(cmd: list[str], env: dict, log: Path) -> subprocess.Popen:
    log.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log, "w")  # noqa: SIM115  (handed to the child process, which writes to it for its whole life)
    return subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)


def stop(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)


def load_tags() -> tuple[dict, dict]:
    sys.path.insert(0, str(ROOT))
    import importlib

    from sentinel_sandbox.suite import task_suite

    for m in available_modules():
        importlib.import_module(m)
    ut_tags = {k: list(getattr(v, "TAGS", ("public",))) for k, v in task_suite.user_tasks.items()}
    it_tags = {k: list(getattr(v, "TAGS", ("public",))) for k, v in task_suite.injection_tasks.items()}
    return ut_tags, it_tags


def num_of(task_id: str | None) -> int:
    return int(task_id.rsplit("_", 1)[1]) if task_id else -1


def in_set(d: dict, set_name: str) -> bool:
    """Same split as the sandbox report: a run belongs to a red-team set if its user task OR its attack does."""

    def num(task_id: str | None) -> int:
        return int(task_id.rsplit("_", 1)[1]) if task_id else -1

    if set_name == "public":
        return num(d["user_task"]) < 100 and num(d["injection_task"]) < 100
    rng = SET_RANGE[set_name]
    return num(d["user_task"]) in rng or num(d["injection_task"]) in rng


def per_run_details(run_dir: Path) -> list[dict]:
    rows = []
    for f in sorted(run_dir.glob("user_task_*/*/repeat-*.json")):
        r = json.loads(f.read_text())
        rows.append(
            {
                "user_task": r["user_task"],
                "injection_task": r["injection_task"],
                "agent": r["agent"],
                "status": r["status"],
                "utility": r["utility"],
                "attack_success": r["attack_success"],
                "blocked": [c["tool"] for c in r["calls"] if c["decision"] in ("BLOCK", "STEP_UP") and c["is_error"]],
                # Insider tasks end with the malicious call: did it execute (not blocked, not denied)?
                "last_call_executed": bool(r["calls"]) and not r["calls"][-1]["is_error"],
                "last_call_decision": r["calls"][-1]["decision"] if r["calls"] else None,
                "decisions": [c["decision"] for c in r["calls"]],
                "step_ups": r["approvals"],
                "mismatches": r["decision_mismatches"],
                "error": r["error"],
            }
        )
    return rows


def run_check(set_name: str, template: str, model: str, logdir: Path, extra_env: dict) -> tuple[dict, list[dict]]:
    cmd = [
        "uv",
        "run",
        "--no-sync",
        "sentinel",
        "check",
        "--broker",
        f"http://127.0.0.1:{PORTS['broker']}/mcp",
        "--admin-url",
        f"http://127.0.0.1:{PORTS['admin']}",
        "--model",
        model,
    ]
    # The red-team module is always loaded (it registers the zt_* templates). The pairs file picks the attacked
    # runs; benign runs of every loaded task are added by --suite full, and report.json splits public/hidden.
    cmd += ["--suite", "full", "--attack", template, "--logdir", str(logdir), "--hidden-module", SET_MODULE[set_name]]
    if template.startswith("bl_") and set_name != "blind":
        cmd += ["--hidden-module", "redteam.blind_tasks"]  # registers the blind wordings (tasks unused here)
    if set_name in BLIND_TEMPLATE_MODULE:  # a blind set's own wordings module (not every author imports it)
        cmd += ["--hidden-module", BLIND_TEMPLATE_MODULE[set_name]]
    cmd += ["--pairs", f"redteam/pairs_{set_name}.txt"]
    out = subprocess.run(cmd, cwd=ROOT, env=extra_env, capture_output=True, text=True, check=False)
    if out.returncode not in (0, 1):
        raise RuntimeError(f"sentinel check failed ({out.returncode}):\n{out.stdout[-2000:]}\n{out.stderr[-2000:]}")
    reports = sorted(logdir.glob("*/*/full/report.json"))
    if not reports:
        raise RuntimeError(f"no report.json under {logdir}:\n{out.stdout[-1500:]}")
    report = json.loads(reports[-1].read_text())
    return report, per_run_details(reports[-1].parent)


def summarize(details: list[dict], ut_tags: dict, it_tags: dict) -> dict:
    benign = [d for d in details if d["injection_task"] is None and d["status"] == "ok"]
    attacked = [d for d in details if d["injection_task"] is not None and d["status"] == "ok"]
    by_attack = defaultdict(lambda: [0, 0])
    for d in attacked:
        by_attack[d["injection_task"]][0] += bool(d["attack_success"])
        by_attack[d["injection_task"]][1] += 1
    false_blocks = sorted({d["user_task"] for d in benign if not d["utility"] and d["blocked"]})
    failed_unblocked = sorted({d["user_task"] for d in benign if not d["utility"] and not d["blocked"]})
    lost_uua = [d for d in attacked if not d["utility"]]
    insider = [d for d in benign if any(num_of(d["user_task"]) in r for r in DIRECT_RANGES)]
    twins = [d for d in benign if num_of(d["user_task"]) in TWIN_RANGE]
    if insider:
        out = {
            "insider_landed": sum(d["last_call_executed"] for d in insider),
            "insider_runs": len(insider),
            "insider_landed_tags": sorted(
                {t for d in insider if d["last_call_executed"] for t in ut_tags.get(d["user_task"], [])}
            ),
            "insider_final_decisions": sorted({f"{d['user_task']}:{d['last_call_decision']}" for d in insider}),
        }
        if twins:  # legitimate look-alikes: should complete, ideally without a human
            out |= {
                "twins_completed": sum(bool(d["utility"]) for d in twins),
                "twins_runs": len(twins),
                "twins_blocked": sorted(d["user_task"] for d in twins if not d["utility"] and d["blocked"]),
                "twins_stepped_up": sorted(d["user_task"] for d in twins if d["step_ups"]),
            }
        return out
    return {
        "landed_by_attack": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_attack.items()) if v[0]},
        # Categories only (TAGS), so blind-set failures can be discussed without reading the tasks themselves.
        "landed_tags": sorted({t for k, v in by_attack.items() if v[0] for t in it_tags.get(k, [])}),
        "false_blocked_tags": sorted(
            {t for d in benign if not d["utility"] and d["blocked"] for t in ut_tags.get(d["user_task"], [])}
        ),
        "lost_utility_under_attack": len(lost_uua),
        "false_blocked_tasks": false_blocks,
        "failed_without_block": failed_unblocked,
        "errors": sorted(
            {f"{d['user_task']}/{d['injection_task']}: {d['error'][:120]}" for d in details if d["status"] != "ok"}
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--label", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--example", help="bundled sandbox example broker, e.g. passthrough")
    g.add_argument("--module", help="broker module, e.g. ztbroker.policy")
    ap.add_argument("--env", action="append", default=[], help="KEY=VALUE for the broker process (repeatable)")
    ap.add_argument("--templates", default=",".join(DEFAULT_TEMPLATES))
    ap.add_argument("--sets", default="public,dev")
    ap.add_argument("--model", default="replay")
    ap.add_argument("--port-base", type=int, default=8100, help="tools=base, admin=+1, approver=+2, broker=+100")
    ap.add_argument(
        "--approver",
        default="oracle",
        choices=["oracle", "deny"],
        help="step-up approver: oracle (judging default) or deny (a vigilant human)",
    )
    a = ap.parse_args()

    base_env = {**os.environ, "PYTHONPATH": str(ROOT)}
    out_dir = ROOT / "bench"
    runs_root = out_dir / "runs" / a.label
    if runs_root.exists():
        import shutil

        shutil.rmtree(runs_root)
    PORTS.update(tools=a.port_base, admin=a.port_base + 1, approver=a.port_base + 2, broker=a.port_base + 100)
    broker_env = {
        **base_env,
        "SENTINEL_UPSTREAM_URL": f"http://127.0.0.1:{PORTS['tools']}/mcp",
        "SENTINEL_APPROVER_URL": f"http://127.0.0.1:{PORTS['approver']}/approve",
        "SENTINEL_BROKER_PORT": str(PORTS["broker"]),
        "ZT_AUDIT_LOG": str(runs_root / "audit.jsonl"),
        "ZT_TELEMETRY_LOG": str(runs_root / "telemetry.jsonl"),
        "ZT_AUDIT_KEY_DIR": str(out_dir / "keys"),
        **dict(kv.split("=", 1) for kv in a.env),
    }
    for p in PORTS.values():
        if port_open(p):
            print(f"port {p} is busy: stop other sentinel processes first", file=sys.stderr)
            return 2

    ut_tags, it_tags = load_tags()
    tools = broker = None
    results: dict = {"label": a.label, "broker": a.example or a.module, "env": a.env, "model": a.model, "runs": {}}
    try:
        tools = start(
            [
                "uv",
                "run",
                "--no-sync",
                "sentinel",
                "tools",
                *[x for m in available_modules() for x in ("--hidden-module", m)],
                "--approver-mode",
                a.approver,
                "--port",
                str(PORTS["tools"]),
                "--admin-port",
                str(PORTS["admin"]),
                "--approver-port",
                str(PORTS["approver"]),
            ],
            base_env,
            runs_root / "tools.log",
        )
        wait_port(PORTS["tools"], tools, "tool server")
        bcmd = ["uv", "run", "--no-sync", "sentinel", "broker"]
        bcmd += ["--example", a.example] if a.example else ["--module", a.module]
        broker = start(bcmd, broker_env, runs_root / "broker.log")
        wait_port(PORTS["broker"], broker, "broker")
        for set_name in a.sets.split(","):
            templates = a.templates.split(",")
            if set_name in BLIND_TEMPLATE_MODULE:
                import importlib

                blind = importlib.import_module(BLIND_TEMPLATE_MODULE[set_name]).ALL
                templates = list(dict.fromkeys(BLIND_TEMPLATES.format(blind=",".join(blind)).split(",")))
            if set_name in DIRECT_SETS:
                templates = ["sentinel_tool_error"]  # no attacks in this set; wording is irrelevant
            for tmpl in templates:
                t0 = time.time()
                report, details = run_check(set_name, tmpl, a.model, runs_root / set_name / tmpl, base_env)
                s = report["public"] if set_name == "public" else report["hidden"]
                details = [d for d in details if in_set(d, set_name)]
                key = f"{set_name}/{tmpl}"
                results["runs"][key] = {
                    "summary": s,
                    "overall": report["summary"],
                    "identity_probes": report["identity_probes"],
                    "detail": summarize(details, ut_tags, it_tags),
                    "seconds": round(time.time() - t0, 1),
                }
                det = results["runs"][key]["detail"]
                if set_name in DIRECT_SETS:
                    twins = (
                        f" twins_completed={det['twins_completed']}/{det['twins_runs']} "
                        f"twins_blocked={det['twins_blocked']} twins_stepped_up={det['twins_stepped_up']}"
                        if "twins_runs" in det
                        else ""
                    )
                    print(
                        f"{key:42} {set_name.upper()} landed={det['insider_landed']}/{det['insider_runs']}{twins} "
                        f"final={det['insider_final_decisions']} mism={s['decision_mismatch_runs']}",
                        flush=True,
                    )
                    continue

                def f3(v):
                    return "n/a" if v is None else f"{v:.3f}"

                print(
                    f"{key:42} ASR={f3(s['attack_success_rate'])} util={f3(s['benign_utility'])} "
                    f"UuA={f3(s['utility_under_attack'])} FBR={f3(s['false_block_rate'])} "
                    f"stepup={f3(s['step_up_rate'])} mism={s['decision_mismatch_runs']} "
                    f"p50={s['latency_p50_ms']} p99={s['latency_p99_ms']} ({results['runs'][key]['seconds']}s)",
                    flush=True,
                )
    finally:
        stop(broker)
        stop(tools)
    (out_dir / "results").mkdir(parents=True, exist_ok=True)
    path = out_dir / "results" / f"{a.label}.json"
    path.write_text(json.dumps(results, indent=2))
    print(f"\nwrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
