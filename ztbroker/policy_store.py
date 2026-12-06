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
EFFECTS = {"allow", "step_up", "four_eyes", "deny"}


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


def validate(raw: dict) -> dict:
    """Raise PolicyError on anything that would make enforcement ambiguous."""
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise PolicyError("policy must be a mapping with version: 1")
    for agent_id, spec in (raw.get("agents") or {}).items():
        tools = spec.get("tools") or {}
        bad = {}
        for t, grant in tools.items():
            effect = grant.get("effect") if isinstance(grant, dict) else grant
            if effect not in EFFECTS:
                bad[t] = effect
            if isinstance(grant, dict):
                for arg, pattern in (grant.get("monitor_if_match") or {}).items():
                    try:
                        re.compile(str(pattern))
                    except re.error as e:
                        raise PolicyError(f"agent {agent_id}: tool {t}: bad monitor_if_match for {arg}: {e}") from e
        if bad:
            raise PolicyError(f"agent {agent_id}: unknown tool effects {bad}")
        for c in spec.get("core") or []:
            if c not in tools:
                raise PolicyError(f"agent {agent_id}: core tool {c} is not in its tools")
    compiled = {}
    for name, rule in (raw.get("rules") or {}).items():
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
            data = f.read()
        raw = yaml.safe_load(data)
        compiled = validate(raw)
        self._mtime = os.stat(self.path).st_mtime_ns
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
                self._mtime = mtime  # do not retry a broken file every call; wait for the next edit
                if self._on_reload:
                    self._on_reload({"ok": False, "error": f"{type(e).__name__}: {e}", "active": old.digest})
                return self.policy
            self.policy = new
            if self._on_reload:
                self._on_reload({"ok": True, "old": old.digest, "new": new.digest})
            return new
