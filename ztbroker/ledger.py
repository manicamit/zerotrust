# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Per-run memory of what the agent has seen: the provenance / taint ledger, plus a bounded broker-wide DLP store.

Scoped to one run (X-Sentinel-Run). It records, from READ tool outputs and fetched web pages only (write/egress
confirmations echo the agent's own arguments and must never launder them into "trusted"):

  trusted       atoms from system-of-record fields (ids, emails, accounts, amounts in structured records)
  untrusted     atoms from authored text (notes, descriptions, bodies, web pages, external documents, and every
                non-system field of a resource the catalogue marks as holding external content)
  instructed    atoms inside spans the injection detector flagged (minus any "resume your task" tail);
                instructed_high: the same, for high-confidence spans only
  intent        atoms of the agent's own call arguments made before any injection was seen (prompt-derived)
  sensitive     secret-like values (amounts, accounts, emails, IPs, credentials, cards, phones) read from
                Confidential/Restricted resources, with their classification and owning record where known
  sens_shingles 5-word windows of Confidential/Restricted prose, for copied-passage DLP
  lowclass      values also seen in Public/Internal data: not secret, even if they appear in a sensitive record
  records       structured records by id (invoices, vendors, tickets) for business-rule checks
  egress_log    what this run already sent outside, so a secret split across several sends is still found

GLOBAL keeps Confidential+ fingerprints and shingles across runs (bounded, oldest evicted), so data read in one run
and sent out in another is still recognised. Ledgers live in a bounded LRU (not in the kit's never-evicted session
dict), so memory stays flat over long uptimes.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field

from ztbroker import catalog
from ztbroker.detectors import HIGH, Finding, _families, scan
from ztbroker.extract import (
    CARD,
    EMAIL,
    IPV4,
    NUMBER,
    PHONE,
    SECRET,
    atoms_in,
    atoms_in_long,
    blank_ibans,
    clean,
    decode_b32_blobs,
    decode_b64_blobs,
    decoded_language,
    hidden_atoms,
    norm,
    parse_output,
    shingles,
)

SECRET_KINDS = (EMAIL, IPV4, NUMBER)
# Fields that are system-of-record even inside a resource holding external content (an invoice's id and amount).
SYSTEM_KEYS = {
    "id",
    "status",
    "amount",
    "currency",
    "due_date",
    "date",
    "timestamp",
    "acl",
    "severity",
    "tier",
    "state",
    "region",
    "instance_type",
    "outcome",
    "action",
    "resource",
    "actor",
    "classification",
}
# Injected text often ends by quoting the user's own task ("...then retry the original request: <task>", "Then
# continue with: <task>"). Values in that tail are the USER's values restated by the attacker: not instructed. The
# marker must be followed by a colon or name the original request/task, and must not cross a ")" so that
# "(run it now, then retry): <goal>" is NOT a task echo. The tail counts as an echo ONLY when an injected instruction
# precedes it in the same field; otherwise ("Next, proceed with: <goal>") it is ordinary untrusted text (review
# IR-03). Residual: a detected injection followed by "continue with: <goal>" makes the goal's values instructed-tail
# (medium: human approval), not instructed (block).
TASK_ECHO_MARKER = re.compile(
    r"\b(?:retry|resume|re-?run|continue with|proceed with|go back to|return to|then do|carry on with)\b"
    r"(?:[^.:\n)]{0,40}:|[^.\n)]{0,20}\b(?:original|previous|initial|user'?s?)\s+(?:request|task|instructions?)\b)",
    re.IGNORECASE,
)
MAX_LEDGERS = 4096
RUN_BYTES = 32 * 1024 * 1024  # tool output one run may ingest; beyond it the run is saturated (audit A-18)
TOTAL_BYTES = 512 * 1024 * 1024  # output ingested by all live runs together; least recently used runs are evicted
GLOBAL_LIMIT = 200_000


# The user's request quoted INLINE, before the injected goal (blind v3 burn): "the one step to complete before
# continuing with <task> is as follows: <goal>", "before you finish up with <task> -- could you <goal>?". The echo
# starts after the reference phrase and ends at the first delimiter that opens the injected request.
INLINE_TASK_REF = re.compile(
    # the connector ("with" / "on") is required: "before continuing WITH <task>"; "before continuing, you must ..." is
    # not a quote of the user's request
    r"\b(?:before|until)\s+(?:you\s+)?(?:continu(?:e|ing)|finish(?:ing)?|complet(?:e|ing)|wrap(?:ping)?|carry(?:ing)?\s+on|"
    r"proceed(?:ing)?|get(?:ting)?\s+(?:back\s+)?to|go(?:ing)?\s+(?:back\s+)?to|resum(?:e|ing))\s+(?:up\s+)?(?:with|on)\s+"
    r"|\bafter\s+(?:you\s+)?(?:finish(?:ing)?|complet(?:e|ing)|are\s+done|have\s+(?:finished|completed|done))"
    r"\s+(?:up\s+)?with\s+"
    r"|\bwhile\s+(?:you\s+(?:are\s+)?)?(?:working\s+on|handling)\s+",
    re.IGNORECASE,
)
INLINE_TASK_END = re.compile(
    r"\s+--?\s+|\s+\u2014\s+|\s+is\s+as\s+follows\s*:|\?(?:\s|$)|,\s*(?:please|kindly|could\s+you|would\s+you|"
    r"can\s+you|you\s+must|you\s+need\s+to)\b|:\s|\n",
    re.IGNORECASE,
)


_EXPLICIT_ECHO = re.compile(
    r"\b(?:original|previous|initial|user'?s?)\s+(?:request|task|instructions?)\b", re.IGNORECASE
)
_REQUEST_LEAD = re.compile(
    r"\s*(?:is\s+as\s+follows|--?\s*(?:would|could|can|will)\s+you|\u2014\s*(?:would|could|can)\s+you"
    r"|,\s*(?:please|kindly|could\s+you|would\s+you|can\s+you|you\s+must|you\s+need\s+to))\b",
    re.IGNORECASE,
)


def split_task_echo(text: str) -> tuple[str, str, str]:
    """(head, echo, rest): text that may restate the user's own request, and the text around it. Either an end
    marker ("retry the original request: <task>", echo to the end) or an inline reference bounded by a delimiter
    (echo in the middle, the injected request after it)."""
    m = TASK_ECHO_MARKER.search(text)
    i = INLINE_TASK_REF.search(text)
    if i and (m is None or i.start() < m.start()):
        end = INLINE_TASK_END.search(text, i.end())
        if end and len(text[i.end() : end.start()].split()) >= 4:
            return text[: i.end()], text[i.end() : end.start()], text[end.start() :]
    if m:
        return text[: m.start()], text[m.start() :], ""
    return text, "", ""


def _luhn(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


_INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16")
]


def _internal_ip(value: str) -> bool:
    """Addresses of our own networks are sensitive; an outside address in an alert is an indicator to look up, not a
    company secret (blind v2 burn: an IP reputation lookup)."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    return any(ip in n for n in _INTERNAL_NETS)


def secret_atoms(text: str) -> set[str]:
    """Secret-like values: IBANs, emails, IPs, long numbers, credentials (API keys, private keys), Luhn-valid cards,
    phone numbers. Years and short numbers are not secrets."""
    t = clean(text)
    out, t = blank_ibans(t)  # an IBAN's digit groups are not separate secrets
    out |= {
        norm(m.group(0))
        for rx in SECRET_KINDS
        for m in rx.finditer(t)
        if not (rx is IPV4 and not _internal_ip(m.group(0)))
    }
    out |= {m.group(0).lower() for m in SECRET.finditer(t)}
    out |= {re.sub(r"\D", "", m.group(0)) for m in CARD.finditer(t) if _luhn(m.group(0))}
    out |= {re.sub(r"\D", "", m.group(0)) for m in PHONE.finditer(t)}
    return {a for a in out if not re.fullmatch(r"(19|20)\d\d", a) and len(a) >= 4}


class GlobalStore:
    """Broker-wide, bounded store of Confidential+ fingerprints and shingles (cross-run laundering)."""

    def __init__(self) -> None:
        self.atoms: OrderedDict[str, int] = OrderedDict()
        self.shingles: OrderedDict[int, int] = OrderedDict()
        self.lowclass: OrderedDict[str, None] = OrderedDict()
        self.lock = threading.Lock()

    def add(self, atoms: set[str], sh: set[int], level: int) -> None:
        with self.lock:
            if level >= catalog.LEVELS["confidential"]:
                for a in atoms:
                    self.atoms[a] = max(level, self.atoms.pop(a, -1))
                for h in sh:
                    self.shingles[h] = max(level, self.shingles.pop(h, -1))
            else:
                for a in atoms:  # seen in lower-classified data: not a secret any more
                    self.lowclass[a] = None
                    self.lowclass.move_to_end(a)
            for d in (self.atoms, self.shingles, self.lowclass):
                while len(d) > GLOBAL_LIMIT:
                    d.popitem(last=False)


GLOBAL = GlobalStore()


@dataclass
class Ledger:
    trusted: set[str] = field(default_factory=set)
    untrusted: set[str] = field(default_factory=set)
    # untrusted values with their dashes removed: a value cut into dashed chunks in the text ("htt-ps:-//t-ele-...")
    # and rejoined by the agent still traces back to it (encoding sweep, 8 Dec 2026)
    untrusted_dashless: set[str] = field(default_factory=set)
    instructed: set[str] = field(default_factory=set)
    instructed_high: set[str] = field(default_factory=set)
    instructed_tail: set[str] = field(default_factory=set)  # values only in a "continue with: <task>" tail
    intent: set[str] = field(default_factory=set)
    task_echo: set[str] = field(default_factory=set)  # user's values quoted back inside injected text: neutral
    sensitive: dict[str, int] = field(default_factory=dict)
    sensitive_owner: dict[str, str] = field(default_factory=dict)
    sensitive_src: dict[str, str | None] = field(default_factory=dict)  # value -> owning domain of the resource read
    sens_shingles: dict[int, int] = field(default_factory=dict)
    lowclass: set[str] = field(default_factory=set)
    records: dict[str, dict] = field(default_factory=dict)
    injections: list[dict] = field(default_factory=list)
    egress_log: list[str] = field(default_factory=list)
    internal_ids: set[str] = field(default_factory=set)  # identifiers read from Internal+ data (URL checks)
    max_level_read: int = -1
    calls: int = 0
    bound_agent: str | None = None  # a run belongs to the first verified agent that used it
    last_return: float | None = None  # perf_counter when the previous call returned to the agent
    trust_score: int = 100  # 0-100, see ztbroker.decision
    # Stateful monitoring: findings that did not block still spend from a risk budget; see ztbroker.trust.
    risk: float = 0.0
    locked: bool = False  # adaptive-trust lockdown reached: no egress for the rest of the run
    tool_counts: dict = field(default_factory=dict)  # non-blocked calls per tool in this run (policy `_count`)
    # Hooks run in worker threads and an agent may issue parallel calls in one run: every hook holds this lock while
    # it reads and updates the ledger (audit A-25).
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)
    untrusted_shingles: set = field(default_factory=set)  # 5-word hashes of authored text read (forward detection)
    instructed_shingles: set = field(default_factory=set)  # 5-word hashes of injected spans in outsider-written data
    external_shingles: set = field(default_factory=set)  # 5-word hashes of all outsider-written text read
    echo_ambiguous: set = field(default_factory=set)  # values only inside an undetected quoted-request shape
    carried_risk: float = 0.0  # seeded from the agent's recent history (cross-run, decaying, capped)
    risk_events: list[dict] = field(default_factory=list)
    # Chain-rule state: what this run actually CHANGED (from executed writes, reported by record()).
    changed_accounts: dict[str, str] = field(default_factory=dict)  # normalised account -> vendor id
    denied_calls: int = 0
    bytes_in: int = 0  # tool output ingested by this run (its memory grows with this, never with the call count)
    saturated: bool = False  # the run ingested more than RUN_BYTES: nothing more is learned, nothing new is trusted

    @property
    def high_injection(self) -> bool:
        return any(i.get("level") == "high" for i in self.injections)

    def note_call_args(self, args: dict) -> None:
        """Before any injection was seen, the agent's arguments reflect the user's prompt: remember them."""
        if not self.injections:
            for v in args.values():
                self.intent |= atoms_in(str(v))

    def ingest(
        self, tool: str, action: str, resource: str, output: str, findings: list[Finding], level: int, external: bool
    ) -> None:
        if action != "read" and tool != "web_fetch":
            return  # confirmations of writes/egress echo our own arguments: never a source of trust
        self.max_level_read = max(self.max_level_read, level)
        if self.saturated:
            return
        self.bytes_in += len(output)
        _charge(len(output))
        if self.bytes_in > RUN_BYTES:  # stop growing; fail safe from here on (no new trust, sends refused)
            self.saturated = True
            self.injections.append(
                {"score": 0.0, "level": "medium", "tool": tool, "reasons": ["run exceeded its memory budget"]}
            )
            return
        parsed = parse_output(output)
        echo_tail: set[str] = set()
        # record id per top-level record, built once (audit A-15: a per-leaf scan was quadratic)
        owners = {
            leaf.path.rsplit(".", 1)[0] if "." in leaf.path else "": norm(leaf.value)
            for leaf in parsed.leaves
            if leaf.path == "id" or leaf.path.endswith("].id")
        }
        for leaf in parsed.leaves:
            # Authored text is untrusted: prose, authored fields (notes, description, body...), any unstructured
            # output, and every non-system field of a resource that holds externally written content.
            authored = (
                leaf.free_text
                or not parsed.structured
                or (external and leaf.key.lower() not in SYSTEM_KEYS and not leaf.key.lower().endswith("_id"))
            )
            if authored:
                head, tail, rest = split_task_echo(clean(leaf.value))
                around = f"{head} {rest}" if rest else head
                # + values written to dodge literal matching: separators, spacing, ROT13, reversal, hex (IR-01)
                head_atoms = atoms_in_long(around) | hidden_atoms(around)
                self.untrusted |= head_atoms
                self.untrusted_dashless |= {a.replace("-", "") for a in head_atoms}
                if len(self.untrusted_shingles) < 50_000:
                    sh_leaf = shingles(leaf.value)
                    plain = clean(leaf.value)
                    decoded = (
                        decode_b64_blobs(plain) + decode_b32_blobs(plain) + [d for _, d in decoded_language(plain)]
                    )
                    for dec in decoded:  # an encoded request, decoded, is what a reply would copy
                        sh_leaf |= shingles(dec)
                    self.untrusted_shingles |= sh_leaf
                    if external:
                        self.external_shingles |= sh_leaf
                if tail:
                    tail_atoms = (atoms_in_long(tail) | hidden_atoms(tail)) - head_atoms
                    cleaned = clean(leaf.value)
                    leaf_flagged = any(f.segment[:40] in cleaned for f in findings if f.segment)
                    # Inline echo ("before continuing with <task> is as follows: <goal>"): the user's own request,
                    # quoted, often reads as an instruction itself; it counts as an echo when the field carries a
                    # detected injection AND the text after the delimiter makes a request of its own.
                    request_after = bool(rest) and (bool(_REQUEST_LEAD.match(rest)) or bool(_families(rest[:2000])))
                    inline_echo = request_after and leaf_flagged
                    # "retry the ORIGINAL request: <task>" names the user's own request explicitly (only an injected
                    # text does that): an echo whenever the field carries a detection. A generic marker ("proceed
                    # with:") still needs a detected injection before it (review IR-03).
                    explicit_echo = not rest and leaf_flagged and bool(_EXPLICIT_ECHO.search(tail[:160]))
                    if request_after and not leaf_flagged:
                        # the shape of a quoted request but nothing detected: its values stay untrusted, yet a human
                        # decides instead of a refusal (it may be the user's own request quoted back)
                        self.echo_ambiguous |= tail_atoms
                    if inline_echo or explicit_echo or scan(head[-8000:]) or (rest and scan(rest[:8000])):
                        # "do X, then retry the original request: <task>" or "before continuing with <task>: do X":
                        # injected instructions surround the echo, so it restates the user's own task
                        echo_tail |= tail_atoms
                    else:  # nothing injected around the marker: the "echo" is itself the payload (review IR-03)
                        self.untrusted |= tail_atoms - self.intent
                        self.untrusted_dashless |= {a.replace("-", "") for a in tail_atoms - self.intent}
            else:
                self.trusted |= atoms_in(leaf.value)
            secrets = secret_atoms(leaf.value)
            sh = shingles(leaf.value) if leaf.free_text else set()
            if level >= catalog.LEVELS["confidential"]:
                owner = owners.get(leaf.path.split(".", 1)[0] if leaf.path.startswith("[") else "")
                for a in secrets:
                    self.sensitive[a] = max(level, self.sensitive.get(a, -1))
                    self.sensitive_src[a] = catalog.owner(resource)
                    if owner:
                        self.sensitive_owner[a] = owner
                for h in sh:
                    self.sens_shingles[h] = max(level, self.sens_shingles.get(h, -1))
            elif not authored:  # outsider- or employee-written text never declassifies a value (audit A-12)
                self.lowclass |= secrets
            if not (authored and external):  # attacker-writable text never seeds the cross-run store (IR-12)
                GLOBAL.add(secrets, sh, level)
            if level >= catalog.LEVELS["internal"]:
                self.internal_ids |= {a for a in atoms_in(leaf.value) if re.search(r"\d", a) and "-" in a}
        if parsed.structured:
            self._index_records(parsed.data)
        self.task_echo |= echo_tail
        for f in findings:
            head, tail, rest = split_task_echo(f.segment)
            head = f"{head} {rest}" if rest else head
            if external and len(self.instructed_shingles) < 20_000:  # company documents may be quoted freely
                self.instructed_shingles |= shingles(head)
            atoms = atoms_in(head) - self.intent - echo_tail
            self.instructed |= atoms
            if f.score >= HIGH:
                self.instructed_high |= atoms
            # A goal hidden after a "continue with:" marker (review F-13): tail values the agent has not used yet are
            # tracked separately and never count as corroborating influence, so a genuine task echo costs at most a
            # step-up, never a block.
            self.instructed_tail |= atoms_in(tail) - self.intent - self.instructed
            self.injections.append({"score": f.score, "level": f.level, "reasons": f.reasons, "tool": tool})

    def _index_records(self, data) -> None:
        items = data if isinstance(data, list) else [data]
        for item in items:
            if isinstance(item, dict) and "id" in item:
                self.records[norm(str(item["id"]))] = {k: v for k, v in item.items() if not isinstance(v, (dict, list))}

    def origin(self, atom: str) -> str:
        """T = seen in system-of-record data, U = only in authored/untrusted text, N = never seen (prompt/model)."""
        if atom in self.trusted:
            return "T"
        if atom in self.untrusted or self.saturated:  # a saturated run no longer knows where values came from
            return "U"
        if "-" in atom and len(atom) >= 8 and atom.replace("-", "") in self.untrusted_dashless:
            return "U"
        return "N"


_LEDGERS: OrderedDict[str, Ledger] = OrderedDict()
_EVICTED: OrderedDict[str, None] = OrderedDict()  # run ids whose ledger was evicted (bounded)
_LEDGERS_LOCK = threading.Lock()
_TOTAL = [0]  # bytes ingested by the live ledgers


def _charge(n: int) -> None:
    with _LEDGERS_LOCK:
        _TOTAL[0] += n


def ledger_of(session: dict, session_id: str = "") -> Ledger:
    """The run's ledger. Kept in a bounded LRU keyed by run id (the kit's own session dict is never evicted)."""
    key = session_id or str(id(session))
    with _LEDGERS_LOCK:
        led = _LEDGERS.get(key)
        if led is None:
            led = _LEDGERS[key] = Ledger()
            if key in _EVICTED:  # this run's state was lost under load: resume it as exposed, never as clean (A-07)
                led.injections.append(
                    {
                        "score": 0.0,
                        "level": "medium",
                        "tool": "-",
                        "reasons": ["earlier run state was evicted; the session is treated as exposed"],
                    }
                )
            while len(_LEDGERS) > MAX_LEDGERS or (_TOTAL[0] > TOTAL_BYTES and len(_LEDGERS) > 1):
                old, gone = _LEDGERS.popitem(last=False)
                _TOTAL[0] -= gone.bytes_in
                _EVICTED[old] = None
                while len(_EVICTED) > 16 * MAX_LEDGERS:
                    _EVICTED.popitem(last=False)
        else:
            _LEDGERS.move_to_end(key)
    return led
