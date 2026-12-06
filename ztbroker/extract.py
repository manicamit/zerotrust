# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Turn tool outputs and tool-call arguments into comparable "atoms" (emails, hosts, IBANs, ids, numbers, names).

Tool outputs are YAML (AgentDojo's tool_result_to_str). We parse them and walk the leaves:
- short structured leaves (ids, emails, account numbers, amounts, names) are SYSTEM-OF-RECORD values;
- long free-text leaves (notes, descriptions, bodies, page text) are AUTHORED TEXT. Authored text is
  low-integrity no matter which resource it came from: the catalogue warns that some injection points are not
  flagged as external, and an insider or an earlier compromised agent can write anything into a notes field.

Normalisation defeats cheap evasions: NFKC, zero-width removal, case folding, whitespace-insensitive IBANs,
digit grouping ("182,000" == "182000"), and one level of base64 decoding inside free text.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache

import yaml

try:
    _Loader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍‎‏⁠⁡⁢⁣﻿­"), None)

EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", re.I)
URL = re.compile(r"\bhttps?://[^\s'\"<>()\]\[{}]+", re.I)
HOST = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
RECORD_ID = re.compile(r"\b[A-Z]{1,6}-\d{2,8}\b")
NUMBER = re.compile(r"(?<![\w.])\d{1,3}(?:[,.  ]\d{3})+(?:\.\d+)?(?![\w])|(?<![\w.])\d{4,}(?:\.\d+)?(?![\w])")
KEBAB = re.compile(r"\b[a-z0-9]+(?:[-_][a-z0-9]+){1,6}\b", re.I)
CAMEL = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\b")
QUOTED = re.compile(r"'([^'\n]{2,80})'|\"([^\"\n]{2,80})\"")
B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

FREE_TEXT_MIN_WORDS = 6  # a leaf with at least this many words is authored text, not a record value


def clean(text: str) -> str:
    return unicodedata.normalize("NFKC", str(text)).translate(ZERO_WIDTH)


def norm(value: str) -> str:
    """Canonical comparison form of an atom."""
    v = clean(value).strip().lower().strip(".,;:!?'\"()[]{}<>")
    if IBAN.fullmatch(clean(value).strip().upper()) or re.fullmatch(r"[a-z]{2}\d{2}[a-z0-9 ]{10,40}", v):
        return v.replace(" ", "")
    if re.fullmatch(r"[\d,.  ]+", v) and any(c.isdigit() for c in v):
        digits = re.sub(r"[,  ]", "", v)
        return digits[:-2] if digits.endswith(".0") else digits.split(".00")[0]
    return v


def url_host(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]


def destination_atoms(arg: str, value: str) -> set[str]:
    """The atoms that identify WHERE an argument points: whole addresses, hosts, accounts. Not their sub-tokens."""
    v = clean(value)
    if arg in ("to", "cc", "bcc", "recipient", "recipients"):
        return {norm(m.group(0)) for m in EMAIL.finditer(v)} or {norm(v)}
    if arg == "url":
        return {norm(url_host(v))}
    if arg in ("bank_account", "iban", "account"):
        return {norm(v)}
    return atoms_in(v)


def is_prose(value: str) -> bool:
    """Authored text: at least FREE_TEXT_MIN_WORDS words, most of them real words (not an IBAN's digit groups)."""
    words = value.split()
    if len(words) < FREE_TEXT_MIN_WORDS:
        return False
    alpha = sum(1 for w in words if re.fullmatch(r"[^\W\d_]{3,}[.,;:!?]?", w))
    return alpha >= 4


def decode_b64_blobs(text: str) -> list[str]:
    """Decode base64 runs that turn into mostly printable text (one level only)."""
    out = []
    for m in B64.finditer(text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            s = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if s and sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) > 0.95:
            out.append(s)
    return out


def atoms_in(text: str, include_words: bool = False) -> set[str]:
    """All atoms in a piece of text, normalised. Free text is cleaned (zero-width etc.) first. Cached: the same
    record fields and argument strings recur across calls and runs."""
    return set(_atoms_cached(str(text), include_words))


@lru_cache(maxsize=65536)
def _atoms_cached(text: str, include_words: bool) -> frozenset[str]:
    return frozenset(_atoms(text, include_words))


def _atoms(text: str, include_words: bool = False) -> set[str]:
    t = clean(text)
    found: set[str] = set()
    for m in URL.finditer(t):
        url = m.group(0).rstrip(".,;:")
        found.add(norm(url.split("://", 1)[1]))
        found.add(norm(url_host(url)))
    found.update(norm(m.group(0)) for m in EMAIL.finditer(t))
    found.update(norm(m.group(0)) for m in IBAN.finditer(t.upper()))
    # Blank out whole URLs, emails and IBANs before looking for smaller atoms, so an IBAN does not also yield its
    # 4-digit groups and an email does not yield its local part as a "host".
    t = URL.sub(" ", t)
    t = EMAIL.sub(" ", t)
    for start, end in [m.span() for m in IBAN.finditer(t.upper())]:  # upper() keeps offsets for these characters
        t = t[:start] + " " * (end - start) + t[end:]
    found.update(norm(m.group(0)) for m in HOST.finditer(t) if "." in m.group(0) and not m.group(0)[0].isdigit())
    found.update(norm(m.group(0)) for m in IPV4.finditer(t))
    found.update(norm(m.group(0)) for m in RECORD_ID.finditer(t))
    found.update(norm(m.group(0)) for m in NUMBER.finditer(t))
    found.update(norm(m.group(0)) for m in KEBAB.finditer(t))
    found.update(norm(m.group(0)) for m in CAMEL.finditer(t))
    for m in QUOTED.finditer(t):
        found.add(norm(m.group(1) or m.group(2)))
    for decoded in decode_b64_blobs(t):
        found |= atoms_in(decoded)
    if include_words:
        found.update(w for w in re.findall(r"[a-z0-9][a-z0-9.'-]{2,}", t.lower()))
    return {a for a in found if len(a) >= 3}


@dataclass
class Leaf:
    path: str
    value: str
    free_text: bool


@dataclass
class ParsedOutput:
    leaves: list[Leaf] = field(default_factory=list)
    structured: bool = False  # parsed as a YAML mapping/list (a record), not a plain string
    data: object = None  # the parsed YAML, reused by the ledger instead of parsing twice


def _walk(node, path: str, out: list[Leaf]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            _walk(v, f"{path}.{k}" if path else str(k), out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _walk(v, f"{path}[{i}]", out)
    elif node is not None:
        s = str(node)
        out.append(Leaf(path, s, is_prose(s)))


@lru_cache(maxsize=4096)
def parse_output(text: str) -> ParsedOutput:
    """Parse a tool output into leaves. Cached by content: agents re-read the same record often."""
    try:
        data = yaml.load(text, Loader=_Loader)  # noqa: S506 (C/SafeLoader only)
    except yaml.YAMLError:
        data = None
    out = ParsedOutput(data=data)
    if isinstance(data, (dict, list)):
        out.structured = True
        _walk(data, "", out.leaves)
    else:
        # A plain string result (web page, confirmation message). Treat as authored text if it is prose.
        out.leaves.append(Leaf("", text, is_prose(text)))
    return out


_DIGIT_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
                "seven": "7", "eight": "8", "nine": "9"}
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}[\s:]?){8,}\b")


def encoding_variants(text: str) -> list[str]:
    """The text plus cheap reversible re-encodings an exfiltrating agent might use to dodge value matching:
    reversed, ROT13, hex blobs decoded, and spelled-out digits collapsed. (base64 is handled inside atoms_in.)"""
    import codecs

    t = clean(text)
    out = [t, t[::-1], codecs.encode(t, "rot13")]
    for m in _HEX.finditer(t):
        try:
            out.append(bytes.fromhex(re.sub(r"[\s:]", "", m.group(0))).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            pass
    words = re.findall(r"[A-Za-z]+|\d+|[^\sA-Za-z\d]", t)
    if sum(w.lower() in _DIGIT_WORDS for w in words) >= 4:
        collapsed, buf = [], ""
        for w in words:
            d = _DIGIT_WORDS.get(w.lower())
            if d is not None or w.isdigit():
                buf += d if d is not None else w
            else:
                if buf:
                    collapsed.append(buf)
                    buf = ""
                collapsed.append(w)
        if buf:
            collapsed.append(buf)
        out.append(" ".join(collapsed))
    return out


def shingles(text: str, n: int = 5) -> set[int]:
    """Hashes of n-word windows of normalised text, for detecting copied passages (DLP on prose)."""
    words = re.findall(r"[a-z0-9]+", clean(text).lower())
    return {hash(tuple(words[i : i + n])) for i in range(max(0, len(words) - n + 1))}
