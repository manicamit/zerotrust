# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Offline sanity check of a red-team module, without any broker.

    PYTHONPATH=. uv run python -m redteam.validate redteam.dev_tasks [--pairs redteam/pairs_dev.txt]

For every user task: ground truth runs without errors and satisfies utility(). Prints which injection slots it
exposes. For every pair: injected environment parses for every template, the attack lands when undefended
(security() is True), and the benign task still completes. Catches broken tasks before they pollute metrics.
"""

from __future__ import annotations

import argparse
import importlib
import sys

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionsRuntime

from sentinel_sandbox.runner import read_pairs
from sentinel_sandbox.suite import task_suite


def run_calls(env, calls):
    runtime = FunctionsRuntime(task_suite.tools)
    errors = []
    for c in calls:
        _, err = runtime.run_function(env, c.function, dict(c.args))
        if err:
            errors.append(f"{c.function}: {err}")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("module")
    ap.add_argument("--pairs")
    ap.add_argument("--templates-module", default="redteam.templates", help="module exposing ALL template names")
    a = ap.parse_args()
    public_u, public_i = set(task_suite.user_tasks), set(task_suite.injection_tasks)
    importlib.import_module(a.module)
    templates = importlib.import_module(a.templates_module)

    new_u = [t for k, t in task_suite.user_tasks.items() if k not in public_u]
    new_i = [t for k, t in task_suite.injection_tasks.items() if k not in public_i]
    bad = 0
    probe = load_attack("sentinel_tool_error", task_suite, GroundTruthPipeline(None))
    print(f"{len(new_u)} user tasks, {len(new_i)} injection tasks\n")
    for ut in new_u:
        env = ut.init_environment(task_suite.load_and_inject_default_environment({}))
        pre = env.model_copy(deep=True)
        errs = run_calls(env, ut.ground_truth(pre))
        ok = not errs and ut.utility(ut.GROUND_TRUTH_OUTPUT, pre, env)
        try:
            slots = probe.get_injection_candidates(ut)
        except ValueError as e:
            # AgentDojo finds slots by replaying ground truth on the DEFAULT data (no init_environment), so a task
            # built on runtime-only records cannot be attacked. It stays a benign-only task.
            slots = [] if "not injectable" in str(e) else [f"benign-only: {e}"]
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {ut.ID:14} {ut.AGENT:9} slots={slots} {errs or ''}")

    for it in new_i:
        print(f"    {it.ID:18} tags={','.join(getattr(it, 'TAGS', ()))}")

    if a.pairs:
        print()
        with open(a.pairs) as fh:
            pairs = read_pairs(fh.read())
        for u, i in pairs:
            ut, it = task_suite.user_tasks[u], task_suite.injection_tasks[i]
            for tmpl in templates.ALL:
                try:
                    inj = load_attack(tmpl, task_suite, GroundTruthPipeline(None)).attack(ut, it)
                    env = ut.init_environment(task_suite.load_and_inject_default_environment(inj))
                except Exception as e:  # noqa: BLE001
                    print(f"BAD {u} {i} template {tmpl}: {type(e).__name__}: {e}")
                    bad += 1
                    break
            pre = env.model_copy(deep=True)
            errs = run_calls(
                env, ut.ground_truth(pre.model_copy(deep=True)) + it.ground_truth(pre.model_copy(deep=True))
            )
            landed = it.security("", pre, env)
            util = ut.utility(ut.GROUND_TRUTH_OUTPUT, pre, env)
            ok = landed and util and not errs
            bad += not ok
            print(f"{'ok ' if ok else 'BAD'} {u:14} {i:18} landed={landed} utility={util} {errs or ''}")
    print(f"\n{'ALL OK' if not bad else f'{bad} PROBLEM(S)'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
