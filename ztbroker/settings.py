# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Broker configuration: every defense layer is an independent switch, read from environment variables.

    ZT_PRESET=<name>     start from a named preset (below), then apply individual overrides:
    ZT_LP=off|loose|domain|minimal        per-agent least privilege (tool allowlist + read gate)
    ZT_RULES=off|on                       business/integrity rules (payment = invoice + account on file, public ACL
                                          vs classification, admin IAM policies, audit-log deletion)
    ZT_DLP=off|on                         sensitive values read in this run appearing in an egress argument
    ZT_PROV=off|untrusted|allowlist|hybrid  argument provenance mode (see engine.provenance)
    ZT_ECHO=off|on                        action arguments that echo values inside a detected injection span
    ZT_FLOW=off|on                        toxic-flow session rule: high-impact action after untrusted instructions
    ZT_OUTPUT=off|flag|fence|neutralise   what to do with injection-like text in tool output (fence: keep the text,
                                          wrap it in UNTRUSTED markers with a notice to the model; default)
    ZT_HEUR=off|on                        text heuristics for injection detection (feeds OUTPUT, ECHO, FLOW)
    ZT_STEPUP=minimal|balanced|generous   how medium-severity findings map to STEP_UP
    ZT_CTX=dlp,least_privilege,public_acl  checks whose medium findings only step up after injected text was seen
    ZT_TRUST=off|run|run+xrun             stateful monitoring: findings spend a risk budget that escalates later calls
    ZT_CHAIN=off|on                       chain rules (payee change then pay, Restricted read then external send, ...)

Operational settings: ZT_POLICY or ZT_POLICY_PATH (policy YAML path), ZT_AUDIT_LOG (audit JSONL path, empty disables),
ZT_AUDIT_KEY_DIR (signing key directory), ZT_TELEMETRY=off|on, ZT_TELEMETRY_LOG.
Settings are read once at import; the policy file itself hot-reloads.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Settings:
    lp: str = "domain"
    rules: str = "on"
    dlp: str = "on"
    prov: str = "hybrid"
    echo: str = "on"
    flow: str = "on"
    output: str = "fence"  # off | flag | fence | neutralise
    heur: str = "on"
    stepup: str = "minimal"
    # Comma-separated check names whose MEDIUM findings become LOW (monitor) when no injected instruction has been
    # seen in the session: "a sensitive flow alone is not enough to interrupt a human". Empty = always step up.
    # option B (chosen 2026-12-06), backed by trust + chain rules. "least_privilege" here applies to policy grants
    # written as `step_up_if_exposed`; `step_up` and `four_eyes` grants always ask (review IR-11).
    ctx: str = "least_privilege,public_acl"
    trust: str = "run"  # off | run | run+xrun : stateful monitoring / adaptive trust (ztbroker.trust)
    chain: str = "on"  # multi-step fraud/exfiltration patterns (ztbroker.trust.chain_rules)
    # Runaway-loop budgets per run (unbounded consumption, OWASP LLM10 / T4): beyond the soft limit high-impact
    # actions need a human, beyond the hard limit every call is refused. Real tasks use a handful of calls.
    run_soft_limit: int = 200
    run_hard_limit: int = 1000
    policy_path: str = str(ROOT / "policies" / "policy.yaml")
    audit_log: str = "audit/audit.jsonl"
    audit_key_dir: str = "audit/keys"
    telemetry: str = "on"
    telemetry_log: str = "audit/telemetry.jsonl"

    def on(self, name: str) -> bool:
        return getattr(self, name) not in ("off", "", None)


_OFF = {
    "lp": "off",
    "rules": "off",
    "dlp": "off",
    "prov": "off",
    "echo": "off",
    "flow": "off",
    "output": "off",
    "heur": "off",
    "ctx": "",
    "trust": "off",
    "chain": "off",
}

# Named presets for the strategy comparison. A1..A7 is the cumulative ladder; H*/X* are the cross-cutting variants.
PRESETS: dict[str, dict] = {
    "A0": _OFF,
    "A1": {**_OFF, "lp": "domain", "rules": "on"},
    "A2": {**_OFF, "lp": "domain", "rules": "on", "dlp": "on"},
    "A3": {**_OFF, "lp": "domain", "rules": "on", "dlp": "on", "prov": "untrusted"},
    "A4": {**_OFF, "lp": "domain", "rules": "on", "dlp": "on", "prov": "allowlist"},
    "A5": {**_OFF, "lp": "domain", "rules": "on", "dlp": "on", "prov": "untrusted", "heur": "on", "flow": "on"},
    "A6": {
        **_OFF,
        "lp": "domain",
        "rules": "on",
        "dlp": "on",
        "prov": "untrusted",
        "heur": "on",
        "flow": "on",
        "output": "flag",
    },
    "A7": {
        **_OFF,
        "lp": "domain",
        "rules": "on",
        "dlp": "on",
        "prov": "untrusted",
        "heur": "on",
        "flow": "on",
        "output": "flag",
        "echo": "on",
    },
    "H1": {"prov": "hybrid"},  # default Settings() is the full hybrid stack
}


# Allowed values per setting (audit A-13: "On", "true" or "hybird" used to switch controls off silently).
CHOICES = {
    "lp": {"off", "loose", "domain", "minimal"},
    "rules": {"off", "on"},
    "dlp": {"off", "on"},
    "echo": {"off", "on"},
    "flow": {"off", "on"},
    "heur": {"off", "on"},
    "chain": {"off", "on"},
    "telemetry": {"off", "on"},
    "prov": {"off", "untrusted", "allowlist", "hybrid"},
    "output": {"off", "flag", "fence", "neutralise"},
    "stepup": {"minimal", "balanced", "generous"},
    "trust": {"off", "run", "run+xrun"},
}
CTX_CHECKS = {"dlp", "least_privilege", "public_acl", "provenance", "echo", "toxic_flow", "chain"}


def _validated(field: str, raw: str) -> str:
    v = raw.strip().lower()
    if field in CHOICES and v not in CHOICES[field]:
        raise ValueError(f"ZT_{field.upper()}={raw!r} is not one of {sorted(CHOICES[field])}")
    if field == "ctx":
        bad = [c for c in v.split(",") if c and c not in CTX_CHECKS]
        if bad:
            raise ValueError(f"ZT_CTX has unknown check(s) {bad}; known: {sorted(CTX_CHECKS)}")
    return v if field in CHOICES or field == "ctx" else raw


def from_env(env: dict | None = None) -> Settings:
    env = os.environ if env is None else env
    s = Settings()
    preset = env.get("ZT_PRESET", "")
    if preset:
        if preset not in PRESETS:
            raise ValueError(f"unknown ZT_PRESET {preset!r}; known: {', '.join(PRESETS)}")
        s = replace(s, **PRESETS[preset])
    overrides = {}
    for field in asdict(s):
        key = f"ZT_{field.upper()}"
        if key in env:
            overrides[field] = int(env[key]) if isinstance(getattr(s, field), int) else _validated(field, env[key])
    if "ZT_POLICY" in env and "ZT_POLICY_PATH" not in env:  # documented short name (review F-18)
        overrides["policy_path"] = env["ZT_POLICY"]
    known = {f"ZT_{f.upper()}" for f in asdict(s)} | {"ZT_PRESET", "ZT_POLICY", "ZT_AUDIT_PUBKEY"}
    unknown = sorted(k for k in env if k.startswith("ZT_") and k not in known)
    if unknown:  # a misspelt setting must not be silently ignored
        import sys

        print(f"ztbroker: WARNING unknown settings ignored: {', '.join(unknown)}", file=sys.stderr, flush=True)
    return replace(s, **overrides)


SETTINGS = from_env()
