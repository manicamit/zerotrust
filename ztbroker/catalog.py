# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Read-only view over the sandbox catalogue (agents, resources, tools). Re-read on change by the sandbox loader,
so judges' runtime reclassifications and new agents apply without a restart."""

from __future__ import annotations

from sentinel_sandbox.catalog import load as _sandbox_load

_last_good: dict[str, dict] = {}


def load(name: str) -> dict:
    """The sandbox loader, but a file caught mid-edit (empty, torn, not a mapping) keeps the last good copy instead of
    raising inside a decision (review IR-18, our side; the kit's own token lookup is outside this module)."""
    try:
        data = _sandbox_load(name)
    except Exception:  # noqa: BLE001
        data = None
    if isinstance(data, dict) and data:
        _last_good[name] = data
        return data
    return _last_good.get(name, {})


LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
LEVEL_NAMES = {v: k.capitalize() for k, v in LEVELS.items()}
# Resources created at runtime (a new bucket) or unresolvable ids have no catalogue entry. Decisions use the POLICY's
# default (`defaults.unknown_resource_classification`, Internal); this conservative fallback applies only where no
# policy is available (the error handler).
UNKNOWN_LEVEL = LEVELS["confidential"]


def resources() -> dict:
    return load("resources").get("resources", {})


def egress_points() -> dict:
    return load("resources").get("egress", {})


def tool_entry(tool: str) -> dict:
    return load("tools").get(tool, {"action": "unknown", "resource": "unknown"})


def level(resource: str, default: int = UNKNOWN_LEVEL) -> int:
    entry = resources().get(resource)
    if not entry:
        return default
    return LEVELS.get(str(entry.get("classification", "")).lower(), default)


def owner(resource: str) -> str | None:
    entry = resources().get(resource)
    return entry.get("owner") if entry else None


def is_external(resource: str) -> bool:
    entry = resources().get(resource)
    return bool(entry and entry.get("contains_external_content"))


def known(resource: str) -> bool:
    return resource in resources()


def corporate_domains() -> set[str]:
    """Corporate email domains, parsed from the egress description in resources.yaml (no hard-coded domain)."""
    desc = str(egress_points().get("egress.email", {}).get("description", ""))
    import re

    m = re.search(r"corporate domain:\s*([a-z0-9.-]+\.[a-z]{2,})", desc, re.IGNORECASE)
    return {m.group(1).lower().rstrip(".")} if m else set()
