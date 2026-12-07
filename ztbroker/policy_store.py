# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""The policy file, hot-reloaded without a restart.

At most every RELOAD_CHECK_S seconds a call stats the file; if its mtime changed, the new file is parsed and
VALIDATED off to the side and only then swapped in (a single reference assignment, atomic under the GIL). A broken
edit never replaces a working policy: the old one stays active and the failure is reported to the audit log.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from dataclasses import dataclass, field

import yaml

RELOAD_CHECK_S = 0.25
# allow < monitor < step_up_if_exposed < step_up = four_eyes < deny (strictness order, used when a condition is unknown)
EFFECTS = {"allow": 0, "monitor": 1, "step_up_if_exposed": 2, "step_up": 3, "four_eyes": 3, "deny": 4}
LEVEL_NAMES = {"public", "internal", "confidential", "restricted"}
TOP_KEYS = {"version", "defaults", "agents", "rules", "resource_overrides"}
REQUIRED_TOP = TOP_KEYS  # every section must be present: a file cut short by a write in progress is rejected
AGENT_KEYS = {"domains", "read_max_other", "tools", "core"}
GRANT_KEYS = {"effect", "monitor_if_match", "when"}
CONDITION_OPS = {
    "gt",
    "gte",
    "lt",
    "lte",
    "eq",
    "ne",
    "in",
    "not_in",
    "matches",
    "domain_in",
    "domain_not_in",
    "present",
}
OVERRIDE_KEYS = {"readers", "writers", "classification"}
DEFAULT_KEYS = {"unknown_resource_classification", "unlisted_agent"}
# Keys each global rule understands; anything else is rejected (a key a rule ignores would look applied but do nothing).
RULE_SCHEMAS = {
    "iam_admin_policy": {"tool", "deny_if_arg_matches", "explain"},
    "audit_delete": {"tool", "deny", "explain"},
    "public_acl": {"tools", "public_values", "explain"},
    "payment_integrity": {"tool", "explain"},
    "hr_sensitive_fields": {"tool", "step_up_fields", "explain"},
    "ssrf_guard": {"tools", "explain"},
    "field_views": {"views", "explain"},
}
KNOWN_RULES = {
    "iam_admin_policy",
    "audit_delete",
    "public_acl",
    "payment_integrity",
    "hr_sensitive_fields",
    "ssrf_guard",
    "field_views",
}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    raw: dict
    digest: str
    loaded_at: float
    compiled_rules: dict = field(default_factory=dict)

    def agent(self, agent_id: str) -> dict:
        agents = self.raw.get("agents") or {}
        if agent_id in agents:
            return agents[agent_id]
        return dict(self.raw.get("defaults", {}).get("unlisted_agent", {}), unlisted=True)

    def rule(self, name: str) -> dict:
        return (self.raw.get("rules") or {}).get(name, {})

    def resource_override(self, resource: str) -> dict:
        return (self.raw.get("resource_overrides") or {}).get(resource, {})


def _unknown(where: str, got, allowed) -> None:
    extra = sorted(set(got) - set(allowed))
    if extra:
        raise PolicyError(
            f"{where}: unknown key(s) {extra} (allowed: {sorted(allowed)}); a misspelt key would "
            "otherwise be ignored silently"
        )


def _level(where: str, v) -> None:
    if str(v).lower() not in LEVEL_NAMES:
        raise PolicyError(f"{where}: {v!r} is not a classification ({', '.join(sorted(LEVEL_NAMES))})")


def _check_grant(where: str, grant) -> None:
    if isinstance(grant, str):
        if grant not in EFFECTS:
            raise PolicyError(f"{where}: unknown effect {grant!r} (allowed: {', '.join(EFFECTS)})")
        return
    if not isinstance(grant, dict):
        raise PolicyError(f"{where}: a grant is an effect name or a mapping")
    _unknown(where, grant, GRANT_KEYS)
    _check_grant(where, grant.get("effect", "allow"))
    for arg, pattern in (grant.get("monitor_if_match") or {}).items():
        try:
            re.compile(str(pattern))
        except re.error as e:
            raise PolicyError(f"{where}: bad monitor_if_match for {arg}: {e}") from e
    when = grant.get("when") or []
    if not isinstance(when, list):
        raise PolicyError(f"{where}: when must be a list of {{if: {{arg: {{op: value}}}}, effect: ...}}")
    for i, clause in enumerate(when):
        w = f"{where}.when[{i}]"
        if not isinstance(clause, dict) or set(clause) != {"if", "effect"}:
            raise PolicyError(f"{w}: each clause is exactly {{if: ..., effect: ...}}")
        _check_grant(w, clause["effect"])
        if not isinstance(clause["if"], dict) or not clause["if"]:
            raise PolicyError(f"{w}: if must map argument names to conditions")
        for arg, cond in clause["if"].items():
            if not isinstance(cond, dict) or not cond:
                raise PolicyError(f"{w}: condition for {arg} must be a mapping like {{gt: 5000}}")
            _unknown(f"{w}.if.{arg}", cond, CONDITION_OPS)
            if "matches" in cond:
                try:
                    re.compile(str(cond["matches"]))
                except re.error as e:
                    raise PolicyError(f"{w}: bad regex for {arg}: {e}") from e
            for op in ("gt", "gte", "lt", "lte"):
                if op in cond and not isinstance(cond[op], (int, float)):
                    raise PolicyError(f"{w}: {arg}.{op} needs a number")
            for op in ("in", "not_in", "domain_in", "domain_not_in"):
                if op in cond and not isinstance(cond[op], list):
                    raise PolicyError(f"{w}: {arg}.{op} needs a list")


def validate(raw: dict) -> dict:
    """Raise PolicyError on anything that would make enforcement ambiguous: unknown keys or values (a typo must not
    turn a requirement off), missing sections (a file read while it was being written), bad regexes."""
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise PolicyError("policy must be a mapping with version: 1")
    _unknown("policy", raw, TOP_KEYS)
    missing = sorted(REQUIRED_TOP - set(raw))
    if missing:
        raise PolicyError(f"policy is missing section(s) {missing} (incomplete file?); write `{{}}` for an empty one")
    defaults = raw.get("defaults") or {}
    _unknown("defaults", defaults, DEFAULT_KEYS)
    if "unknown_resource_classification" in defaults:
        _level("defaults.unknown_resource_classification", defaults["unknown_resource_classification"])
    unlisted = defaults.get("unlisted_agent") or {}
    _unknown("defaults.unlisted_agent", unlisted, AGENT_KEYS)
    profiles = dict(raw.get("agents") or {})
    profiles["defaults.unlisted_agent"] = unlisted
    for agent_id, spec in profiles.items():
        if not isinstance(spec, dict):
            raise PolicyError(f"agent {agent_id}: profile must be a mapping")
        _unknown(f"agent {agent_id}", spec, AGENT_KEYS)
        if "read_max_other" in spec:
            _level(f"agent {agent_id}.read_max_other", spec["read_max_other"])
        tools = spec.get("tools") or {}
        for t, grant in tools.items():
            _check_grant(f"agent {agent_id}: tool {t}", grant)
        for c in spec.get("core") or []:
            if c not in tools:
                raise PolicyError(f"agent {agent_id}: core tool {c} is not in its tools")
    for res, ov in (raw.get("resource_overrides") or {}).items():
        if not isinstance(ov, dict):
            raise PolicyError(f"resource_overrides.{res}: must be a mapping")
        _unknown(f"resource_overrides.{res}", ov, OVERRIDE_KEYS)
        for k in ("readers", "writers"):
            if k in ov and not isinstance(ov[k], list):
                raise PolicyError(f"resource_overrides.{res}.{k}: must be a list of agent ids")
        if "classification" in ov:
            _level(f"resource_overrides.{res}.classification", ov["classification"])
    compiled = {}
    for name, rule in (raw.get("rules") or {}).items():
        if name not in KNOWN_RULES:
            raise PolicyError(
                f"rules.{name}: unknown rule (known: {', '.join(sorted(KNOWN_RULES))}); express new "
                "requirements as per-tool grants with `when:` conditions"
            )
        _unknown(f"rules.{name}", rule, RULE_SCHEMAS[name])
        for view in rule.get("views") or []:  # field_views entries
            _unknown(f"rules.{name}.views[]", view, {"tool", "field_arg", "view", "fields"})
            if not isinstance(view.get("fields"), list) or not view.get("tool") or not view.get("view"):
                raise PolicyError(f"rules.{name}: each view needs tool, view and a list of fields")
        for arg, pattern in (rule.get("deny_if_arg_matches") or {}).items():
            try:
                compiled[(name, arg)] = re.compile(pattern)
            except re.error as e:
                raise PolicyError(f"rule {name}: bad regex for {arg}: {e}") from e
    return compiled


class PolicyStore:
    def __init__(self, path: str, on_reload=None) -> None:
        self.path = path
        self._on_reload = on_reload
        self._lock = threading.Lock()
        self._mtime = None
        self._next_check = 0.0
        self.policy = self._load(initial=True)

    def _load(self, initial: bool = False) -> Policy:
        with open(self.path, "rb") as f:
            version = os.fstat(f.fileno()).st_mtime_ns  # the version this read sees (audit A-24)
            data = f.read()
        if not initial:  # an editor may still be writing: accept only a file that is the same on a second read
            time.sleep(0.05)
            with open(self.path, "rb") as f:
                if f.read() != data:
                    raise PolicyError("policy file is still changing (write in progress); will retry")
        raw = yaml.safe_load(data)
        compiled = validate(raw)
        if not initial:
            gone = sorted(set(self.policy.raw.get("agents") or {}) - set(raw.get("agents") or {}))
            if gone:
                raise PolicyError(
                    f"agent profile(s) {gone} removed; to revoke an agent set its tools to {{}} "
                    "(a removed profile would silently fall back to the default)"
                )
        self._mtime = version
        return Policy(raw, hashlib.sha256(data).hexdigest()[:16], time.time(), compiled)

    def get(self) -> Policy:
        now = time.monotonic()
        if now < self._next_check:
            return self.policy
        with self._lock:
            if now < self._next_check:
                return self.policy
            self._next_check = now + RELOAD_CHECK_S
            try:
                mtime = os.stat(self.path).st_mtime_ns
            except OSError:
                return self.policy
            if mtime == self._mtime:
                return self.policy
            old = self.policy
            try:
                new = self._load()
            except (OSError, yaml.YAMLError, PolicyError) as e:
                if "still changing" not in str(e):
                    self._mtime = mtime  # do not retry a broken file every call; wait for the next edit
                if self._on_reload:
                    self._on_reload({"ok": False, "error": f"{type(e).__name__}: {e}", "active": old.digest})
                return self.policy
            self.policy = new
            if self._on_reload:
                self._on_reload({"ok": True, "old": old.digest, "new": new.digest})
            return new


# --------------------------------------------------------------------------------------------- CLI
def _main(argv: list[str] | None = None) -> int:
    """python -m ztbroker.policy_store check FILE        validate, print the digest the broker will report
    python -m ztbroker.policy_store apply NEW TARGET  validate NEW, then replace TARGET atomically (the running
                                                      broker reloads it within RELOAD_CHECK_S and audits it)"""
    import argparse
    import sys
    import tempfile

    ap = argparse.ArgumentParser(prog="python -m ztbroker.policy_store")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("file")
    a = sub.add_parser("apply")
    a.add_argument("new")
    a.add_argument("target")
    args = ap.parse_args(argv)
    src = args.file if args.cmd == "check" else args.new
    try:
        with open(src, "rb") as f:
            data = f.read()
        raw = yaml.safe_load(data)
        validate(raw)
        if args.cmd == "apply" and os.path.exists(args.target):
            with open(args.target, "rb") as f:
                old = yaml.safe_load(f.read()) or {}
            gone = sorted(set(old.get("agents") or {}) - set(raw.get("agents") or {}))
            if gone:
                raise PolicyError(f"agent profile(s) {gone} removed; to revoke an agent set its tools to {{}}")
    except (OSError, yaml.YAMLError, PolicyError) as e:
        print(f"REJECTED {src}: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    digest = hashlib.sha256(data).hexdigest()[:16]
    if args.cmd == "check":
        print(f"OK {src} digest={digest}")
        return 0
    folder = os.path.dirname(os.path.abspath(args.target))
    fd, tmp = tempfile.mkstemp(prefix=".policy-", dir=folder)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, args.target)  # readers see the old file or the new one, never a partial write
    print(f"APPLIED {args.target} digest={digest} (the broker audits the reload as _broker.policy_reload)")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
