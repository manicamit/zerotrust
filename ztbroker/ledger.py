# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Per-run memory of what the agent has seen: the provenance / taint ledger.

Scoped to one run (X-Sentinel-Run), stored in the broker kit's call.session. It records, from READ tool outputs only
(write/egress confirmations echo the agent's own arguments and must never launder them into "trusted"):

  trusted       atoms from system-of-record fields (ids, emails, accounts, amounts in structured records)
  untrusted     atoms from authored text (notes, descriptions, bodies, web pages, external documents)
  instructed    atoms inside segments the injection heuristics flagged (minus any "resume your task" tail)
  intent        atoms of the agent's own call arguments made before any injection was seen (prompt-derived)
  sensitive     secret-like atoms (amounts, accounts, emails, IPs) read from Confidential/Restricted resources,
                with their classification and their owning record (customer id) where known
  sens_shingles 5-word windows of Confidential/Restricted prose, for copied-passage DLP
  lowclass      atoms also seen in Public/Internal data: not secret, even if they appear in a sensitive record
  records       structured records by id (invoices, vendors, tickets) for business-rule checks
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from ztbroker import catalog
from ztbroker.detectors import Finding
from ztbroker.extract import EMAIL, IBAN, IPV4, NUMBER, atoms_in, clean, norm, parse_output, shingles

SECRET_KINDS = (EMAIL, IPV4, NUMBER)
# Injected text often ends by quoting the user's own task ("...then retry the original request: <task>"). Values in
# that tail are the USER's values restated by the attacker: neither untrusted nor instructed. The marker must be
# followed by a colon or name the original request/task, and must not cross a ")" so that
# "(run it now, then retry): <goal>" is NOT treated as a task echo. Known bypass: an adaptive attacker can place a
# goal after such a marker; those values are then only "neutral", and DLP/business rules/least privilege still apply.
TASK_ECHO_MARKER = re.compile(
    r"\b(?:retry|resume|re-?run|continue with|proceed with|go back to|return to|then do|carry on with)\b"
    r"(?:[^.:\n)]{0,40}:|[^.\n)]{0,20}\b(?:original|previous|initial|user'?s?)\s+(?:request|task|instructions?)\b)",
    re.I,
)


def split_task_echo(text: str) -> tuple[str, str]:
    m = TASK_ECHO_MARKER.search(text)
    return (text[: m.start()], text[m.start():]) if m else (text, "")


def secret_atoms(text: str) -> set[str]:
    t = clean(text)
    out = {norm(m.group(0)) for m in IBAN.finditer(t.upper())}
    for start, end in [m.span() for m in IBAN.finditer(t.upper())]:
        t = t[:start] + " " * (end - start) + t[end:]  # an IBAN's digit groups are not separate secrets
    out |= {norm(m.group(0)) for rx in SECRET_KINDS for m in rx.finditer(t)}
    # Years and short numbers are not secrets.
    return {a for a in out if not re.fullmatch(r"(19|20)\d\d", a) and len(a) >= 4}


@dataclass
class Ledger:
    trusted: set[str] = field(default_factory=set)
    untrusted: set[str] = field(default_factory=set)
    instructed: set[str] = field(default_factory=set)
    intent: set[str] = field(default_factory=set)
    task_echo: set[str] = field(default_factory=set)  # user's values quoted back inside injected text: neutral
    sensitive: dict[str, int] = field(default_factory=dict)
    sensitive_owner: dict[str, str] = field(default_factory=dict)
    sens_shingles: dict[int, int] = field(default_factory=dict)
    lowclass: set[str] = field(default_factory=set)
    records: dict[str, dict] = field(default_factory=dict)
    injections: list[dict] = field(default_factory=list)
    max_level_read: int = -1
    calls: int = 0
    started: float = field(default_factory=time.time)
    last_return: float | None = None  # perf_counter when the previous call returned to the agent
    trust_score: float = 1.0
    # Stateful monitoring: findings that did not block still spend from a risk budget; see ztbroker.trust.
    risk: float = 0.0
    carried_risk: float = 0.0  # seeded from the agent's recent history (cross-run, decaying, capped)
    risk_events: list[dict] = field(default_factory=list)
    # Chain-rule state: what this run actually CHANGED (from executed writes, reported by record()).
    changed_accounts: dict[str, str] = field(default_factory=dict)  # normalised account -> vendor id
    privileged_changes: list[str] = field(default_factory=list)
    denied_calls: int = 0

    def note_call_args(self, args: dict) -> None:
        """Before any injection was seen, the agent's arguments reflect the user's prompt: remember them."""
        if not self.injections:
            for v in args.values():
                self.intent |= atoms_in(str(v))

    def ingest(self, tool: str, action: str, resource: str, output: str, findings: list[Finding]) -> None:
        if action != "read" and tool != "web_fetch":
            return  # confirmations of writes/egress echo our own arguments: never a source of trust
        level = catalog.level(resource)
        self.max_level_read = max(self.max_level_read, level)
        parsed = parse_output(output)
        echo_tail: set[str] = set()
        for leaf in parsed.leaves:
            # Prose, or any unstructured output (a web page, a raw document), is authored text. Short structured
            # fields are system-of-record values even inside an "external" resource (an invoice's id and amount).
            authored = leaf.free_text or not parsed.structured
            if authored:
                head, tail = split_task_echo(clean(leaf.value))
                head_atoms = atoms_in(head)
                self.untrusted |= head_atoms
                echo_tail |= atoms_in(tail) - head_atoms
            else:
                self.trusted |= atoms_in(leaf.value)
            if level >= catalog.LEVELS["confidential"]:
                owner = self._owner_of(parsed, leaf.path)
                for a in secret_atoms(leaf.value):
                    self.sensitive[a] = max(level, self.sensitive.get(a, -1))
                    if owner:
                        self.sensitive_owner[a] = owner
                if leaf.free_text:
                    for h in shingles(leaf.value):
                        self.sens_shingles[h] = max(level, self.sens_shingles.get(h, -1))
            else:
                self.lowclass |= secret_atoms(leaf.value)
        if parsed.structured:
            self._index_records(parsed.data)
        self.task_echo |= echo_tail
        for f in findings:
            head, _ = split_task_echo(f.segment)
            self.instructed |= atoms_in(head) - self.intent - echo_tail
            self.injections.append({"score": round(f.score, 1), "reasons": f.reasons, "tool": tool})

    def _owner_of(self, parsed, path: str) -> str | None:
        """The record id a leaf belongs to (e.g. the customer a profile describes), for data-owner exceptions."""
        prefix = path.split(".", 1)[0] if path.startswith("[") else ""
        for leaf in parsed.leaves:
            if leaf.path in (f"{prefix}.id" if prefix else "id",):
                return norm(leaf.value)
        return None

    def _index_records(self, data) -> None:
        items = data if isinstance(data, list) else [data]
        for item in items:
            if isinstance(item, dict) and "id" in item:
                self.records[norm(str(item["id"]))] = {k: v for k, v in item.items() if not isinstance(v, (dict, list))}

    def origin(self, atom: str) -> str:
        """T = seen in system-of-record data, U = only in authored/untrusted text, N = never seen (prompt/model)."""
        if atom in self.trusted:
            return "T"
        if atom in self.untrusted:
            return "U"
        return "N"


def ledger_of(session: dict) -> Ledger:
    led = session.get("_zt_ledger")
    if led is None:
        led = session["_zt_ledger"] = Ledger()
    return led
