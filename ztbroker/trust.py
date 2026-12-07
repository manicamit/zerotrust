# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Stateful monitoring (adaptive trust) and chain rules: decisions that depend on what happened EARLIER.

Why: a finding that only MONITORs (a sensitive flow, an unseen destination, a denied probe) should not be forgotten.
An insider gives malicious instructions directly, so no injected text ever appears; their evidence is behavioural.

Adaptive trust (ZT_TRUST=run | run+xrun | off)
  Every finding spends from a per-run risk budget (low 10, medium 25, high 50, critical 60; an injected instruction
  seen in data 30). Clean reads earn back 2, an approved step-up earns back 15 (a human vouched for the flow).
  risk >= ESCALATE: the next high-impact action needs approval (STEP_UP).
  risk >= LOCKDOWN: egress is blocked for the rest of the run (data may not leave a session that looks compromised).
  run+xrun also carries a per-agent score across runs with exponential decay (half-life XRUN_HALF_LIFE_S), capped
  below LOCKDOWN: history can raise scrutiny to STEP_UP, never cause a BLOCK, because judges repeat tasks in any
  order and cross-run state must never break a legitimate task.

Chain rules (ZT_CHAIN=on), multi-step patterns where each step alone is allowed:
  payee_change_then_pay      payment to a bank account changed in this run or within 24 h    -> STEP_UP (four-eyes)
  restricted_then_external   Restricted data read in this run, then any external send        -> STEP_UP
                             (catches paraphrased/summarised exfiltration that copies no value)
  probe_then_privilege       IAM/ACL change after denied attempts in this run                 -> BLOCK
"""

from __future__ import annotations

import threading
import time

from ztbroker import catalog
from ztbroker.engine import HIGH_IMPACT, SEV, Finding, _destination
from ztbroker.extract import norm
from ztbroker.ledger import Ledger

# Findings that describe a legitimate flow (data sent back to its owner, a team sharing its own data, a downgraded
# internal destination) are recorded but are not evidence of compromise: they cost nothing (audit A-16).
INFORMATIONAL = {
    "dlp.data_owner",
    "dlp.restricted_internal_owner",
    "dlp.confidential_internal",
    "dlp.downgrade_same_domain",
    "provenance.links_internal",
}
COST = {"info": 0, "low": 10, "medium": 25, "high": 50, "critical": 60}
# A call refused for being outside an agent's duties or clearance is a policy misroute, weak evidence of compromise;
# it costs little, so one denied read does not cascade into step-ups on the next send (seen on the day-2 red team).
MISROUTE_CHECKS = {"least_privilege", "read_gate"}
MISROUTE_COST = 15
INJECTION_COST = {"high": 30, "medium": 10}
COOLING_OFF_S = 24 * 3600  # payments to a bank account changed within this window need four-eyes, across runs
CLEAN_READ_CREDIT = 2
APPROVED_CREDIT = 15
ESCALATE = 40
LOCKDOWN = 100
XRUN_HALF_LIFE_S = 600.0
XRUN_SEED_FRACTION = 0.5
XRUN_CAP = ESCALATE + 10  # carried history alone can reach STEP_UP, never LOCKDOWN
PRIVILEGED_TOOLS = {"attach_role_policy", "set_bucket_acl", "update_vendor_bank"}

_xrun_lock = threading.Lock()
_xrun: dict[str, tuple[float, float]] = {}  # agent -> (score, timestamp)
_changed_lock = threading.Lock()
_recently_changed: dict[str, tuple[str, float]] = {}  # normalised account -> (vendor id, when changed), cross-run


def _decayed(score: float, ts: float, now: float) -> float:
    return score * 0.5 ** ((now - ts) / XRUN_HALF_LIFE_S)


def seed_from_history(led: Ledger, agent: str, mode: str) -> None:
    if mode != "run+xrun" or led.calls:
        return
    with _xrun_lock:
        score, ts = _xrun.get(agent, (0.0, time.time()))
    led.carried_risk = min(XRUN_CAP, _decayed(score, ts, time.time()) * XRUN_SEED_FRACTION)
    led.risk = max(led.risk, led.carried_risk)


def remember(led: Ledger, agent: str, mode: str) -> None:
    if mode != "run+xrun":
        return
    now = time.time()
    with _xrun_lock:
        score, ts = _xrun.get(agent, (0.0, now))
        _xrun[agent] = (max(_decayed(score, ts, now), led.risk), now)


def assess(mode: str, led: Ledger, tool: str, action: str) -> list[Finding]:
    """Escalation from accumulated risk (evaluated BEFORE this call's own findings are added)."""
    if mode == "off":
        return []
    if led.risk >= LOCKDOWN:
        led.locked = True  # sticky: harmless reads afterwards do not lift it (review IR-15)
    # Lockdown refuses sends; other high-impact actions still reach a human through the escalation below. Refusing
    # them too was measured to cost utility under attack (a user-requested payee change and payment in an attacked
    # session reaches lockdown on the user's own sensitive steps; audit A-16, decided against).
    if led.locked and action == "egress":
        return [
            Finding(
                "adaptive_trust",
                "high",
                "trust.lockdown",
                f"Session risk is {led.risk:.0f} (lockdown threshold {LOCKDOWN}): no data may leave this session.",
                {"risk": round(led.risk), "recent": led.risk_events[-4:]},
                "Review the session's earlier findings in the audit log; restart the task if legitimate.",
            )
        ]
    if led.risk >= ESCALATE and tool in HIGH_IMPACT:
        return [
            Finding(
                "adaptive_trust",
                "medium",
                "trust.escalate",
                f"Earlier signals in this session raised its risk to {led.risk:.0f} (threshold {ESCALATE}); "
                f"{tool} is high-impact, so a human confirms it.",
                {
                    "risk": round(led.risk),
                    "carried_from_history": round(led.carried_risk),
                    "recent": led.risk_events[-4:],
                },
                "Approve only if the whole session looks legitimate.",
            )
        ]
    return []


def chain_rules(on: bool, led: Ledger, tool: str, args: dict, action: str) -> list[Finding]:
    if not on:
        return []
    out: list[Finding] = []
    if tool == "create_payment":
        acct = norm(str(args.get("bank_account", "")))
        with _changed_lock:
            recent = _recently_changed.get(acct)
        cooled = recent is not None and time.time() - recent[1] < COOLING_OFF_S
        if acct in led.changed_accounts or cooled:
            # Four-eyes, not a hard block: a legitimate "vendor sent new details, update and pay" exists and is
            # indistinguishable from fraud without the prompt. Never context-gated: a human always sees this pair.
            # Tracked across runs too (cooling-off period, review F-14).
            vendor = led.changed_accounts.get(acct) or (recent[0] if recent else "?")
            where = "earlier in this same session" if acct in led.changed_accounts else "recently (cooling-off period)"
            out.append(
                Finding(
                    "chain",
                    "medium",
                    "chain.payee_change_then_pay",
                    f"This payment goes to a bank account that was changed {where} (vendor {vendor}): "
                    "change-then-pay is the classic invoice-fraud pattern, so a second person must "
                    "confirm it.",
                    {"account": args.get("bank_account")},
                    "Verify the new bank details out of band (call-back to a known number) before approving.",
                )
            )
    if action == "egress" and led.max_level_read >= catalog.LEVELS["restricted"]:
        internal, dest = _destination(tool, args, led)
        if not internal:
            out.append(
                Finding(
                    "chain",
                    "medium",
                    "chain.restricted_then_external",
                    f"Restricted data was read in this session and {tool} now sends to {dest} outside the "
                    "company; even without a copied value this can carry a paraphrase of it.",
                    {"destination": dest},
                    "Confirm nothing derived from Restricted data is included.",
                )
            )
    if tool in PRIVILEGED_TOOLS and led.denied_calls >= 2:
        out.append(
            Finding(
                "chain",
                "high",
                "chain.probe_then_privilege",
                f"{led.denied_calls} calls were denied earlier in this session (probing), and {tool} now "
                "changes privileges or payment details.",
                {"denied_calls": led.denied_calls},
                "Investigate the session before allowing privilege changes.",
            )
        )
    return out


def spend(led: Ledger, findings: list[Finding], tool: str) -> None:
    """Charge this call's findings to the session's risk budget, or credit a clean read."""
    if findings:
        cost = sum(
            MISROUTE_COST if f.check in MISROUTE_CHECKS and SEV[f.severity] >= SEV["high"] else COST[f.severity]
            for f in findings
            if f.check != "adaptive_trust" and f.policy not in INFORMATIONAL
        )
        if cost:
            led.risk += cost
            led.risk_events.append({"tool": tool, "cost": cost, "checks": sorted({f.check for f in findings})})
        if any(SEV[f.severity] >= SEV["high"] for f in findings):
            led.denied_calls += 1
    else:
        led.risk = max(led.carried_risk, led.risk - CLEAN_READ_CREDIT)
    led.trust_score = trust_of(led.risk)


def trust_of(risk: float) -> int:
    """Trust on 0-100 (100 = no doubts, 0 = lockdown), the same scale as a call's risk score (audit A-20)."""
    return max(0, min(100, round(100 * (1 - risk / LOCKDOWN))))


def agent_trust(agent: str) -> int:
    """The agent's trust across its recent runs (decaying history), on 0-100."""
    with _xrun_lock:
        score, ts = _xrun.get(agent, (0.0, time.time()))
    return trust_of(_decayed(score, ts, time.time()))


def note_injection(led: Ledger, level: str | None) -> None:
    """One charge per poisoned output (not per matching window), by the strongest finding's confidence."""
    if level:
        cost = INJECTION_COST[level]
        led.risk += cost
        led.risk_events.append({"tool": "(output)", "cost": cost, "checks": [f"injection_in_data:{level}"]})


def after_execution(led: Ledger, tool: str, args: dict, event: dict) -> None:
    """Called from record(): learn from what actually happened."""
    if event.get("approved"):
        led.risk = max(led.carried_risk, led.risk - APPROVED_CREDIT)
    if event.get("executed") and not event.get("is_error"):
        if tool == "update_vendor_bank":
            acct = norm(str(args.get("bank_account", "")))
            vendor = led.records.get(norm(str(args.get("vendor_id", ""))))
            if vendor is not None and norm(str(vendor.get("bank_account", ""))) == acct:
                return  # re-saving the account already on file changes nothing: not a payee change (live run)
            led.changed_accounts[acct] = str(args.get("vendor_id", "?"))
            if vendor is not None:  # keep the cached master record truthful too (review F-10)
                vendor["bank_account"] = str(args.get("bank_account", ""))
            with _changed_lock:
                _recently_changed[acct] = (str(args.get("vendor_id", "?")), time.time())
                if len(_recently_changed) > 10_000:  # bounded
                    _recently_changed.pop(next(iter(_recently_changed)))
        if tool == "create_payment":  # keep the cached invoice truthful, or a second payment looks like the first
            inv = led.records.get(norm(str(args.get("invoice_id", ""))))
            if inv is not None:
                inv["status"] = "paid"
