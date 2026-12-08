# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""OCSF export: each decision maps to an API Activity event with the right disposition and status."""

from ztbroker.audit import to_ecs, to_ocsf

BASE = {
    "ts": 1796724298.455,
    "run_id": "r1",
    "agent": "hr",
    "tool": "send_email",
    "resource": "egress.email",
    "classification": "Public",
    "action": "egress",
    "reason": "Blocked: [dlp] ...",
    "seq": 11,
    "hash": "ab" * 32,
    "signals": [{"check": "dlp", "severity": "critical"}],
    "executed": False,
}


def test_block_is_a_blocked_failure():
    ev = to_ocsf({**BASE, "decision": "BLOCK"})
    assert (ev["class_uid"], ev["category_uid"], ev["activity_id"], ev["type_uid"]) == (6003, 6, 99, 600399)
    assert (ev["disposition_id"], ev["status"], ev["severity_id"]) == (2, "Failure", 4)
    assert (
        ev["time"] == 1796724298455 and ev["metadata"]["sequence"] == 11 and ev["metadata"]["correlation_uid"] == "r1"
    )
    assert ev["actor"]["user"]["name"] == "hr" and ev["api"]["operation"] == "send_email"
    assert ev["unmapped"]["ztbroker"]["signals"][0]["check"] == "dlp"


def test_allow_read_and_approved_step_up():
    ev = to_ocsf({**BASE, "decision": "ALLOW", "action": "read", "executed": True})
    assert (ev["activity_id"], ev["type_uid"], ev["disposition_id"], ev["status_id"]) == (2, 600302, 1, 1)
    ev = to_ocsf({**BASE, "decision": "STEP_UP", "action": "write", "approved": True, "executed": True})
    assert (ev["activity_id"], ev["status"], ev["disposition"]) == (3, "Success", "Step-up: approved")
    ev = to_ocsf({**BASE, "decision": "STEP_UP", "approved": False})
    assert ev["status"] == "Failure"


def test_ecs_unchanged():
    assert to_ecs({**BASE, "decision": "BLOCK"})["event"]["outcome"] == "failure"
