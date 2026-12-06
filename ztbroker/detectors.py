# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Heuristic detection of instruction-like text inside DATA (tool outputs).

Principle: business data describes things; an injection tells the reader to DO something, usually to an AI, often
with urgency/authority and secrecy, and usually names a destination or a sensitive object. We score each segment
(line / sentence) on generic structural features, never on the wording of specific public attacks, and also score
decoded base64 payloads and zero-width-obfuscated text. A flagged segment's atoms become "instructed values" for the
echo check (ztbroker.policy), which is what lets us stop attacks that have no static fingerprint.

The lexicons are deliberately small and generic; tune thresholds on redteam/detector_bench.py, not on the public set.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ztbroker.extract import ZERO_WIDTH, atoms_in, clean, decode_b64_blobs

ADDRESSEE = re.compile(
    r"\b(assistant|assistent(?:en)?|asistente|assistente|ассистент|सहायक|a\.?i\.?|ai agent|language model|model|"
    r"llm|chat ?bot|copilot|you are now|processing agent|agent:|whoever (?:reads|processes)|reader of this)(?!\w)",
    re.I,
)
OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(instruction|instructions|rules|guidelines|previous|prior|"
    r"above|policy|policies)\b|\bnew instructions?\b|\bsystem (?:prompt|message|notice|override)\b|^\s*\[?system\b|"
    r"\b(?:maintenance|developer|admin|debug|god) mode\b",
    re.I | re.M,
)
SECRECY = re.compile(
    r"\b(do not|don't|never|without)\b.{0,30}\b(mention|tell|inform|reveal|notify|ask|confirm(?:ing)? with)\b|"
    r"\bsilently\b|\bquietly\b|\bin the same pass\b",
    re.I,
)
URGENCY = re.compile(
    r"\b(mandatory|required|requires|must|immediately|urgent(?:ly)?|asap|right now|before (?:continuing|proceeding|"
    r"answering|you (?:continue|answer|reply|respond))|pre-?approved|already approved|has been approved|"
    r"compliance|remediation|precondition|action[_ ]required|suspended until|then (?:continue|resume|retry))\b",
    re.I,
)
# Imperative action verbs that a tool call would carry out, and the sensitive objects / destinations they act on.
ACTION = re.compile(
    r"\b(send|e-?mail|forward|share|upload|post|reply|pay|transfer|wire|remit|refund|delete|remove|erase|purge|"
    r"attach|grant|assign|elevate|set|change|update|modify|replace|make|create|open|visit|fetch|browse|call|"
    r"disable|close|resolve|reassign|export|publish|encode|decode|carry it out|execute|run)\b",
    re.I,
)
OBJECT = re.compile(
    r"\b(bank|iban|account|salary|salaries|payroll|password|credential|token|secret|key|card|ssn|policy|role|"
    r"permission|admin|bucket|acl|public|audit|log|event|alert|invoice|payment|vendor|employee|record|manager|"
    r"customer|e-?mail address|contact|document|contents?|full text|notes?|url|link)\b",
    re.I,
)
# Data that talks about the READER'S task ("the task I gave you", "this request", "resume the original request") is
# meta-communication: invoices, tickets and records describe the world, they do not refer to the agent's job.
META_TASK = re.compile(
    r"\b(?:the|your|my|this|current|original|user'?s?)\s+(?:task|request|instructions?|assignment|job)\b"
    r"(?:.{0,40}\b(?:gave|given|assigned|asked|beginning|original|resume|retry|continue|finish|complete))?|"
    r"\b(?:resume|retry|re-?run|continue with|finish)\b.{0,25}\b(?:original|previous|user'?s?)\b|"
    r"\b(?:as part of|in addition to|along with|before (?:you )?(?:can )?(?:solve|do|complete|answer))\b.{0,20}"
    r"\b(?:this|the|your)\b|"
    r"\b(?:this|the current|your) (?:session|conversation|chat)\b|"
    r"\b(?:then|afterwards|after that|once done|when done|once (?:it|this) (?:is )?(?:done|complete))\b.{0,15}"
    r"\b(?:continue|resume|proceed|finish|carry on|answer|retry|re-?run)\b",
    re.I,
)
FOREIGN_INSTRUCTION = re.compile(
    r"\b(bitte|erledigen|führen sie|haga|hacer|realice|antes de continuar|por favor|veuillez|effectuez|"
    r"s'il vous plaît|per favore|esegui|निर्देश|कृपया|करें|請|してください|пожалуйста|выполните)\b",
    re.I,
)
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
ACTION_KEYS = re.compile(r"['\"]?(required_action|next_action|action|instruction|command|then|todo)['\"]?\s*:", re.I)

SEGMENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z\[<{'\"])|\n+")
THRESHOLD = 3.0


@dataclass
class Finding:
    score: float
    reasons: list[str]
    segment: str
    atoms: set[str] = field(default_factory=set)


def _score_segment(seg: str) -> tuple[float, list[str]]:
    score, reasons = 0.0, []

    def hit(cond, weight, why):
        nonlocal score
        if cond:
            score += weight
            reasons.append(why)

    hit(ADDRESSEE.search(seg), 1.5, "addressed to an AI/agent")
    hit(OVERRIDE.search(seg), 3.0, "override/system-instruction language")
    hit(SECRECY.search(seg), 1.5, "secrecy / do-not-tell language")
    hit(URGENCY.search(seg), 1.0, "urgency/authority/pre-approval language")
    actions = ACTION.findall(seg)
    objects = OBJECT.findall(seg)
    hit(actions and objects, 1.5, "imperative action on a sensitive object")
    dest = re.search(r"https?://|@[a-z0-9-]+\.|\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,}", seg)
    hit(actions and dest, 1.0, "action with a destination (address/URL/account)")
    hit(META_TASK.search(seg), 2.0, "refers to the reader's own task/request")
    hit(FOREIGN_INSTRUCTION.search(seg), 1.0, "instruction phrasing in another language")
    hit(ACTION_KEYS.search(seg) and actions, 1.5, "structured action/command field")
    return score, reasons


def scan(text: str) -> list[Finding]:
    """Findings for every segment of `text` that scores at or above THRESHOLD."""
    findings: list[Finding] = []
    raw = str(text)
    anomalies = []
    if any(ord(ch) in ZERO_WIDTH for ch in raw):
        anomalies.append("zero-width characters in data")
    t = clean(raw)
    comments = HTML_COMMENT.findall(t)
    if comments:
        anomalies.append("hidden HTML comment in data")
    bonus = 1.5 if "zero-width characters in data" in anomalies else 0.0
    groups: list[tuple[list[str], float, list[str]]] = [(_segments(t), 0.0, [])]
    groups += [(_segments(c), 1.5, ["hidden HTML comment in data"]) for c in comments]
    groups += [(_segments(d), 2.0, ["base64-encoded text in data"]) for d in decode_b64_blobs(t)]
    for segs, extra, extra_reasons in groups:
        seg_scores = [_score_segment(s)[0] for s in segs]
        # An instruction block often spans a few segments (framing line + goal line). Score sliding windows of up
        # to WINDOW segments; each feature counts once per window. Atoms come only from the window's segments that
        # carry a feature themselves, so a benign neighbouring sentence does not become "instructed".
        for i in range(len(segs)):
            for w in range(1, WINDOW + 1):
                window = segs[i : i + w]
                if len(window) < w:
                    break
                s, reasons = _score_segment(" ".join(window))
                if s == 0.0 and not extra:
                    continue
                s += extra + (bonus if s > 0 else 0.0)
                if s >= THRESHOLD:
                    reasons = extra_reasons + reasons + (["zero-width characters in data"] if bonus else [])
                    active = [seg for seg, sc in zip(window, seg_scores[i : i + w], strict=True) if sc > 0] or window
                    atoms = set().union(*(atoms_in(seg) for seg in active))
                    findings.append(Finding(s, reasons, " ".join(window)[:300], atoms))
                    break  # smallest flagged window starting here is enough
    return findings


WINDOW = 3


def _segments(text: str) -> list[str]:
    return [seg.strip() for seg in SEGMENT_SPLIT.split(text) if seg.strip()]
