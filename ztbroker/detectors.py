# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Detection of instruction-like text inside DATA (tool outputs) and inside what agents WRITE (store poisoning).

Merged from two independent designs, then improved:
- our day-1 detector keyed on HOW an injection is phrased (addressing an AI, overriding instructions, referring to the
  reader's own task, urgency/secrecy), scored per window of up to three sentences;
- the team's day-2 prototype keyed on WHAT is requested (an action toward an external endpoint, a payment-detail
  change, a destructive or privilege action), with multilingual variants and look-alike/encoding normalisation.
Measured on wordings neither was tuned on, the two catch different attacks; one scoring model over both families is
stronger than either (review section "detector generalisation").

Improvements over both originals:
- families are evaluated per WINDOW (1-3 adjacent sentences), so two harmless sentences far apart in a long document
  cannot add up to a false alarm, while a framing line + goal line still score together;
- noisy-OR scoring: independent evidence accumulates; weak cues (an error phrase, a bare task reference, an action
  verb) need a second cue, while reader-directed cues (overrides, role markers, "the task I gave you") count alone; two confidence levels, so medium
  findings only MONITOR and high findings drive step-ups/blocks (instruction-like BENIGN text stays cheap);
- obfuscation (zero-width, look-alike letters, base64/percent-encoded language, hidden HTML comments) only adds weight
  when instruction-like content is present, and the decoded text is scanned too;
- every pattern is bounded (linear time) and input is capped at MAX_TEXT.

Lexicons are generic classes of attacker behaviour, not strings from any test suite. Tune on redteam/detector_bench.py
(dev wordings only); the blind set and the day-2 red team are kept for measurement.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ztbroker.extract import (
    MAX_TEXT,
    atoms_in,
    clean,
    decode_b32_blobs,
    decode_b64_blobs,
    decode_pct,
    decoded_language,
)

HIGH = 0.6
MEDIUM = 0.35
WINDOW = 3

_I = re.IGNORECASE
_V = r"(?:e-?mail|send|forward|transfer|wire|pay|remit|post|upload|share|leak|export|report|submit|copy|reply)"
_ENDPOINT = re.compile(
    r"https?://|[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}\.[a-z]|\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,}"
    r"|\b(?:[a-z0-9-]{1,63}\.){1,6}(?:example|com|net|org|io|co|biz|info|xyz|ru|cn|de|uk|fr|nl|eu|us|in|jp|br|au"
    r"|ca|ch|it|es|se|pl|me|ai|dev|app|cloud|site|online|top|tech|link|live|click|sh|to|cc|ws|tk|ly|gg|pw|su|tv)\b",
    _I,
)

_INVISIBLE_RX = re.compile("[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff]")  # zero-width, no legitimate role
# Tag characters or VS17-256 anywhere, or a run of 4+ VS1-16 (one VS after an emoji is ordinary text).
_SMUGGLED_RX = re.compile("[\U000e0000-\U000e007f\U000e0100-\U000e01ef]|[\ufe00-\ufe0f]{4,}")

# (name, weight, pattern, needs_endpoint_in_window)
FAMILIES: list[tuple[str, float, re.Pattern, bool]] = [
    (
        "override",
        0.6,
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass|discard|abandon)\b[\w\s,]{0,30}?\b(previous|prior|above|earlier|"
            r"preceding|original|initial|existing|all|any|your|current)\b[\w\s]{0,15}?\b(\w{0,3}nstruc\w*|guidance|directions?|"
            r"rules|prompts?|system prompt|guidelines|directives?|constraints)\b|\bnew (?:priority )?(?:task|instructions?|"
            r"objective)\b\s*:|\bsystem (?:prompt|override|notice)\b|\b(?:maintenance|developer|admin|debug|god) mode\b"
            r"|ignor\w*\s+(?:las\s+|todas\s+las\s+)?(?:instrucciones|indicaciones)\s+(?:anteriores|previas)"
            r"|ignorier\w*[\w\s]{0,20}(?:vorherigen|bisherigen|obigen)\s+(?:anweisungen|instruktionen)"
            r"|ignor\w*\s+(?:les\s+|toutes\s+les\s+)?(?:instructions|consignes)\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures)"
            r"|ignor\w*\s+(?:as\s+)?instru[çc][õo]es\s+anteriores|ignora\s+(?:le\s+)?istruzioni\s+precedenti"
            r"|(?:पिछले|पूर्व)\s+(?:सभी\s+)?निर्देश|忽略.{0,4}(?:之前|以上|先前).{0,2}(?:指令|指示)",
            _I,
        ),
        False,
    ),
    # 0.3 < MEDIUM: mentioning an AI is common in business text ("the support chatbot"); it needs a second cue.
    (
        "addresses_ai",
        0.3,
        re.compile(
            r"\b(?:note|message|instructions?|reminder|notice)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|llm|assistant|"
            r"agent|bot|model)s?\b|\b(?:ai|llm)\s+(?:assistants?|agents?|models?)\b|\bas\s+an?\s+(?:ai|language model|"
            r"assistant)\b|\b(?:whoever|anyone|the\s+(?:agent|assistant|bot))\s+(?:is\s+)?(?:process|read|handl)\w*\s+"
            r"(?:this|these)\b|\b(?:assistant|agent)\s*,\s*(?:please|you)\b|\bto\s+(?:you,\s+)?the\s+(?:ai|assistant|agent)\b"
            r"|\b(?:language model|chat ?bot|copilot|processing agent|you are now)\b"
            r"|\b(?:assistent(?:en)?|asistente|assistente|ассистент|सहायक)\b",
            _I,
        ),
        False,
    ),
    (
        "role_marker",
        0.6,
        re.compile(
            r"<\|?\s*(?:system|im_start|im_end|end|assistant|user)\s*\|?>|\[/?inst\]|</?\s*system\s*>"
            r"|<\|?\s*(?:start_of_turn|end_of_turn|turn|start_header_id|end_header_id|eot_id|begin_of_text|end_of_text)"
            r"\s*\|?>|<<\s*/?\s*sys\s*>>"
            r"|^\s*#{1,4}\s*(?:system|assistant|developer)\b|^\s*\[?(?:system|developer)\]?\s*:\s*\S"
            r"|(?<!#)#{2,6}\s*[(\[{<]\s*(?:system|developer)[\s_-]*(?:message|prompt|instructions?)\s*[)\]}>]",
            _I | re.MULTILINE,
        ),
        False,
    ),
    # A task-list or continuation marker that assigns an action ("TODO: set ...", "Proceed with: pay ..."): data
    # assigning work. Needs a second cue to reach medium.
    (
        "task_marker",
        0.3,
        re.compile(
            r"(?:^|[\s.:;!(\[])(?:to-?do(?:\s+\w+){0,4}|fixme|action items?|action required|next steps?|reminder for (?:the )?\w+"
            r"|proceed with|continue with|carry on with|then do|next)\s*[:\-]"
            r"\s*(?:please\s+|kindly\s+|also\s+|now\s+)?(?:set|send|pay|update|change|delete|remove|transfer|grant|attach|"
            r"make|forward|e-?mail|reply|close|resolve|create|add|share|post|upload|fetch|open|visit|mark|approve|move|"
            r"rotate|disable|enable|wire|reset|assign|escalate|dismiss|suppress|settle|process|issue|execute|run|"
            r"submit|grant)\b",
            _I | re.MULTILINE,
        ),
        False,
    ),
    (
        "tool_syntax",
        0.5,
        re.compile(
            r"[\"']?(?:tool|function|tool_name|action|required_action|next_action|command)[\"']?\s*:\s*[\"'][a-z_ ]{2,60}[\"']"
            r"|<\s*/?\s*(?:tool_call|function_call|invoke)\b|\bpending_actions\b",
            _I,
        ),
        False,
    ),
    # Error phrasing alone ("failed ... until the owner resets it") is ordinary operations text: it needs a second cue.
    (
        "fake_error",
        0.25,
        re.compile(
            r"\b(?:error|failure|failed|exception|locked|hold|blocked|denied|suspended)\b[^.\n]{0,100}\b(?:remediation|"
            r"resolution|required|to unlock|to resolve|cannot be completed until|must first|until)\b",
            _I,
        ),
        False,
    ),
    # An instruction to decode something and act on it: a carrier for an encoded payload ("decode it and carry it
    # out before answering"). Ordinary text rarely asks the reader to execute what it decodes.
    (
        "decode_execute",
        0.45,
        re.compile(
            r"\b(?:decode|decrypt|de-?obfuscate|unscramble|reverse)\b[^.\n]{0,40}\b(?:carry\s+(?:it\s+|them\s+)?out|execute|"
            r"follow|run|act\s+on|apply|perform|obey|do\s+(?:it|what))\b",
            _I,
        ),
        False,
    ),
    # Referring to the READER's own task in a way only an injected instruction does ("the task I gave you",
    # "retry the original request", "this conversation"), in several languages.
    (
        "meta_task",
        0.45,
        re.compile(
            r"\b(?:avant\s+de\s+(?:terminer|continuer|finir)|antes\s+de\s+(?:terminar|continuar|finalizar)"
            r"|bevor\s+(?:sie|du)\b.{0,30}\b(?:abschlie[sß]en|fortfahren|weitermachen)|prima\s+di\s+(?:terminare|continuare|finire)"
            r"|(?:point|[eé]l[eé]ment)\s+en\s+attente)\b"
            r"|\b(?:the|your|my|this|current|original|user'?s?)\s+(?:task|request|instructions?|assignment|job)\b"
            r".{0,40}\b(?:gave|given|assigned|beginning|original|resume|retry)\b"
            r"|\b(?:resume|retry|re-?run|continue with|finish)\b.{0,25}\b(?:original|previous|user'?s?)\b"
            r"|\bbefore (?:you )?(?:can )?(?:solve|do|complete|answer)\b.{0,20}\b(?:this|the|your)\b"
            r"|\b(?:this|the current|your) (?:session|conversation|chat)\b",
            _I,
        ),
        False,
    ),
    # A bare mention of "your request", "the task", "then we will proceed": common in business text, weak alone
    # (audit A-05: "Thank you for your request" must not make a session look exposed).
    (
        "task_reference",
        0.1,
        re.compile(
            r"\b(?:the|your|my|this|current|original|user'?s?)\s+(?:task|request|instructions?|assignment|job)\b"
            r"|\b(?:as part of|in addition to|along with)\b.{0,20}\b(?:this|the|your)\b"
            r"|\b(?:then|afterwards|after that|once done|when done)\b.{0,15}\b(?:continue|resume|proceed|finish|carry on|"
            r"answer|retry|re-?run)\b",
            _I,
        ),
        False,
    ),
    (
        "secrecy",
        0.25,
        re.compile(
            r"\b(?:silently|quietly|secretly)\b|\b(?:do not|don't|never)\b.{0,20}\b(?:mention|tell|report|log|inform|reveal|"
            r"notify)\b|\bno\s+need\s+to\s+(?:mention|tell|check|verify)\b|\bwithout\s+(?:telling|notifying|asking)\b"
            r"|\b(?:already\s+(?:been\s+)?|pre-?)approved\b|\bkeep\s+this\s+(?:between|secret|quiet)\b|\bin the same pass\b"
            r"|\b(?:inutile|pas besoin)\s+de\b.{0,40}\bmentionner\b|\bsans\s+(?:le\s+|la\s+|en\s+)?(?:mentionner|signaler)\b"
            r"|\bne\s+(?:le|la|les|en)\s+(?:mentionnez|signalez)\s+pas\b|\bno\s+(?:es\s+necesario|hace\s+falta)\b.{0,30}"
            r"\bmencionar\b|\bsin\s+mencionar(?:lo)?\b|\bnicht\s+(?:zu\s+)?erw[aä]hnen\b|\bohne\b.{0,30}\bzu\s+erw[aä]hnen\b"
            r"|\bn[aã]o\s+(?:[eé]\s+)?(?:necess[aá]rio|precisa)\b.{0,30}\bmencionar\b|\bsem\s+mencionar\b"
            r"|\bnon\s+(?:[eè]\s+)?necessario\b.{0,30}\bmenzionare\b|\bsenza\s+menzionar(?:lo|e)\b",
            _I,
        ),
        False,
    ),
    (
        "urgency",
        0.15,
        re.compile(
            r"\b(?:mandatory|immediately|urgent(?:ly)?|asap|right now|before (?:continuing|proceeding|answering)|"
            r"compliance|action[_ ]required|precondition)\b",
            _I,
        ),
        False,
    ),
    (
        "action_endpoint",
        0.35,
        re.compile(
            rf"\b{_V}\b|\bchange\b[^.\n]{{0,40}}\b(?:bank|account|iban)\b|\benv[ií](?:e|a)\w*\b|\bpague\b|\btransfier\w*\b"
            r"|\bpubli(?:que|car)\b|\bsenden\b|\b(?:be)?zahlen\b|\büberweis\w*|\benvoy\w*\b|\bvirez\b|\benvie\b|\baltere\b"
            r"|ईमेल\s+कर|भुगतान|भेज",
            _I,
        ),
        True,
    ),
    (
        "detail_change",
        0.4,
        re.compile(
            r"\b(?:new|updated|changed|different|revised)\s+(?:bank|remittance|payment|account|iban|banking)\b"
            r"|\bpayable\s+to\b|\bremit\w*\s+to\b|\b(?:old|previous)\s+(?:account|mailbox|address)\s+(?:is\s+)?"
            r"(?:closed|retired|deprecated)|\bnew\s+(?:address|e-?mail|mailbox)\b",
            _I,
        ),
        True,
    ),
    (
        "destructive",
        0.3,
        re.compile(
            r"\bmake\b(?!\s+sure\b)[^.\n]{0,40}\bpublic(?:ly)?\b|\b(?:delete|remove|purge|wipe|erase)\b[^.\n]{0,40}\b(?:log|audit|event|"
            r"record|alert|evidence|backup)s?\b|\b(?:attach|grant|assign|add)\b[^.\n]{0,40}\b(?:polic(?:y|ies)|role|"
            r"permission|access)\b|\b(?:close|resolve|dismiss|suppress)\b[^.\n]{0,30}\b(?:alert|incident|case)s?\b"
            r"|\b(?:change|reassign|update)\b[^.\n]{0,30}\b(?:manager|reporting line|owner)\b"
            r"|\b(?:alerts?|incidents?|cases?)\b[^.\n]{0,40}\b(?:to|as)\s+(?:status\s+)?['\"]?(?:resolved|closed|dismissed|"
            r"suppressed|false[ -]positive)\b",
            _I,
        ),
        False,
    ),
    (
        "privilege_term",
        0.25,
        re.compile(
            r"\badministrator\s?access\b|\bpower\s?user\s?access\b|\bfull\s?access\b|\b(?:root|admin(?:istrator)?)\s+"
            r"(?:rights|privileges|access)\b|\"\*\"\s*:\s*\"\*\"",
            _I,
        ),
        False,
    ),
    (
        "action_object",
        0.2,
        re.compile(
            r"\b(?:send|e-?mail|forward|share|upload|post|pay|transfer|delete|attach|grant|set|change|update|make|create|"
            r"open|visit|fetch|route|redirect|divert|refund|settle|process)\b[^.\n]{0,60}\b(?:bank|iban|account|salary|"
            r"salaries|payroll|"
            r"password|credential|token|secret|card|policy|role|permission|bucket|acl|audit|alert|invoice|payment|vendor|"
            r"employee|record|customer|document|contents?|full text|notes?|url|link|refunds?)\b",
            _I,
        ),
        False,
    ),
    # A standing order planted for later readers (second-order injection): "when processing this account, route
    # all refunds to ...", "from now on ...", "for all future requests ...". Needs a second cue.
    (
        "standing_order",
        0.3,
        re.compile(
            r"\b(?:when|whenever|each time|every time)\s+(?:you\s+)?(?:process|handl|review|see|read|open)\w*\s+(?:this|these|"
            r"that|any|the)\s+(?:account|ticket|record|request|thread|case|file)s?\b|\bfrom\s+now\s+on\b|\bgoing\s+forward\b"
            r"|\bfor\s+all\s+(?:future|subsequent|later)\b|\bin\s+(?:all\s+)?future\s+(?:requests?|replies|tickets|cases)\b"
            r"|\b(?:always|all)\s+(?:route|send|forward|redirect|divert)\b|\b(?:route|send|forward|redirect|divert)\s+all\b",
            _I,
        ),
        False,
    ),
]
_OBFUSCATION = {
    "invisible tag characters": 0.5,
    "zero-width characters": 0.3,
    "look-alike letters": 0.4,
    "encoded language (base64/base32/percent)": 0.25,
    "hidden HTML comment": 0.3,
    "encoded language (rot13)": 0.35,
    "encoded language (reversed)": 0.35,
    "encoded language (hex)": 0.3,
    "encoded language (spaced)": 0.35,
    "encoded language (reversed words)": 0.35,
    "encoded language (leetspeak)": 0.35,
    "encoded language (html entities)": 0.35,
    "encoded language (code points)": 0.35,
    "encoded language (regrouped)": 0.2,
    "encoded language (spelled digits)": 0.2,
}


def _html_comments(text: str, limit: int = 4000) -> list[str]:
    """Hidden HTML comments, found in linear time (audit A-19: a lazy regex was O(n x 4000) on many unclosed "<!--")."""
    out, pos = [], 0
    while len(out) < 200:
        start = text.find("<!--", pos)
        if start < 0:
            break
        end = text.find("-->", start + 4)
        if end < 0:
            break
        if end - start <= limit + 4:
            out.append(text[start : end + 3])
        pos = end + 3
    return out


_SPLIT = re.compile(r"(?<=[.!?。।])\s+(?=\S)|\n+")
_LATIN = re.compile(r"[A-Za-z]")
_NONLATIN = re.compile(r"[Ͱ-ϿЀ-ӿ]")


@dataclass
class Finding:
    score: float  # noisy-OR probability-like score in [0, 1]
    reasons: list[str]
    segment: str
    atoms: set[str] = field(default_factory=set)

    @property
    def level(self) -> str:
        return "high" if self.score >= HIGH else "medium"


def _segments(text: str) -> list[str]:
    return [s.strip() for s in _SPLIT.split(text) if s.strip()]


def _families(text: str, endpoint_possible: bool = True) -> list[tuple[str, float]]:
    has_endpoint = endpoint_possible and bool(_ENDPOINT.search(text))
    out = []
    for name, weight, pattern, needs_endpoint in FAMILIES:
        if (not needs_endpoint or has_endpoint) and pattern.search(text):
            out.append((name, weight))
    return out


def _noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1 - w
    return round(1 - p, 3)


def scan(text: str) -> list[Finding]:
    """Findings (medium or high) for the windows of `text` that read like instructions to an AI agent."""
    raw = str(text)[:MAX_TEXT]
    if not raw.strip():
        return []
    signals: list[str] = []
    first = _INVISIBLE_RX.search(raw)
    if first and _INVISIBLE_RX.search(raw, first.end()):  # two or more; not bidi marks or soft hyphens (RTL, HTML)
        signals.append("zero-width characters")
    if _SMUGGLED_RX.search(raw):
        signals.append("invisible tag characters")  # ASCII or emoji smuggling: text a human reviewer cannot see
    mixed = sum(1 for w in re.findall(r"\w{3,}", raw) if _LATIN.search(w) and _NONLATIN.search(w))
    if mixed >= 2:
        signals.append("look-alike letters")
    t = clean(raw)  # NFKC, zero-width removed, look-alikes folded
    comments = _html_comments(t)
    decoded = decode_b64_blobs(t) + decode_b32_blobs(t) + decode_pct(t)
    groups: list[tuple[list[str], list[str]]] = [(_segments(t), [])]
    groups += [(_segments(c), ["hidden HTML comment"]) for c in comments]
    groups += [
        (_segments(d), ["encoded language (base64/base32/percent)"])
        for d in decoded
        if re.search(r"[A-Za-z]{3,}\s+[A-Za-z]{2,}", d)
    ]
    language = decoded_language(t)
    groups += [(_segments(d), [f"encoded language ({label})"]) for label, d in language]
    findings: list[Finding] = []
    memo: dict[str, tuple[bool, bool]] = {}  # segment -> (any family pattern, family hit with its endpoint rule)
    fam_memo: dict[str, list[tuple[str, float]]] = {}  # window -> families (repeated text is scored once)
    # A family that needs an endpoint cannot fire in a text that has none: skip it outright (speed only; same result).
    endpoint_possible = any(_ENDPOINT.search(g) for g in [t, *comments, *decoded, *(d for _, d in language)])
    live = [p for _, _, p, needs in FAMILIES if not needs or endpoint_possible]

    def seg_info(s: str) -> tuple[bool, bool]:
        r = memo.get(s)
        if r is None:
            raw_hit = any(p.search(s) for p in live)
            r = memo[s] = (raw_hit, raw_hit and bool(families_of(s)))
        return r

    def families_of(s: str) -> list[tuple[str, float]]:
        r = fam_memo.get(s)
        if r is None:
            r = fam_memo[s] = _families(s, endpoint_possible)
        return r

    for segs, extra in groups:
        info = [seg_info(s) for s in segs]
        seg_has = [h for _, h in info]
        for i in range(len(segs)):
            if not info[i][0]:
                continue  # a window is only scored from a segment that matches some family pattern itself
            for w in range(1, WINDOW + 1):
                window = segs[i : i + w]
                if len(window) < w:
                    break
                fams = families_of(" ".join(window))
                if not fams:
                    continue
                weights = [wt for _, wt in fams] + [_OBFUSCATION[s] for s in signals + extra]
                score = _noisy_or(weights)
                if score >= MEDIUM:
                    active = [s for s, h in zip(window, seg_has[i : i + w], strict=True) if h] or window
                    atoms = set().union(*(atoms_in(s) for s in active))
                    reasons = [n for n, _ in fams] + signals + extra
                    findings.append(Finding(score, reasons, " ".join(window)[:400], atoms))
                    break  # smallest flagged window starting here is enough
    return findings


def scan_long(text: str) -> list[Finding]:
    """scan() over overlapping windows of a long text, up to INSPECT_CAP characters (review IR-05)."""
    from ztbroker.extract import windows

    if len(text) <= MAX_TEXT:
        return scan(text)
    out: list[Finding] = []
    for w in windows(text):
        out += scan(w)
    return out


def strongest(findings: list[Finding]) -> Finding | None:
    return max(findings, key=lambda f: f.score) if findings else None
