# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Turn tool outputs and tool-call arguments into comparable "atoms" (emails, hosts, IBANs, ids, numbers, names).

Tool outputs are usually YAML records (AgentDojo's tool_result_to_str). We parse them and walk the leaves:
- system-of-record leaves (ids, emails, account numbers, amounts, names) are trusted values;
- AUTHORED leaves (notes, descriptions, bodies, page text, anything written by a person) are untrusted, whatever
  resource they came from: the catalogue warns that some injection points are not flagged as external, and an
  insider or an earlier compromised agent can write anything into a notes field (see ztbroker.ledger).

A text only counts as a record if every mapping key is an identifier (`notes`, `bank_account`): plain prose that
happens to contain "word: word" would otherwise be misread as a mapping whose keys are never inspected (review F-17).

Normalisation defeats cheap evasions: NFKC, zero-width removal, look-alike Cyrillic/Greek letters folded to Latin,
case folding, whitespace-insensitive IBANs, digit grouping ("182,000" == "182000"), and one level of base64 and
percent-encoding inside text.

Availability (review F-01, project audit A-01/A-18/A-19): patterns are anchored and bounded, and the passes found to
be super-linear (YAML aliases, deep nesting, HTML comments, IBAN blanking) were replaced or guarded; inputs are
inspected in MAX_TEXT windows up to INSPECT_CAP, and caches are bounded in bytes. Measured worst case: 3.8 s for a
1 MB attacker-written output (docs/EVALUATION_REPORT.md, section 5).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import functools
import hashlib
import html
import re
import threading
import unicodedata
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

import yaml

try:
    _Loader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader

MAX_TEXT = 65_536  # characters per inspection window (patterns and detectors work on windows of this size)
INSPECT_CAP = 1_048_576  # characters of one tool output inspected at most (in windows); beyond it: "uninspected"
CACHE_MAX_LEN = 4_096  # texts longer than this are not cached (bounded memory)

ZERO_WIDTH = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e"),
    None,
)
# Look-alike Cyrillic/Greek letters -> Latin (same idea as the day-2 prototype's guard): "раy" with a Cyrillic "р"
# must compare equal to "pay". Only applied for comparison/detection, never to forwarded text.
_CONFUSABLE = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "һ": "h",
        "ԁ": "d",
        "ӏ": "l",
        "к": "k",
        "м": "m",
        "т": "t",
        "в": "b",
        "н": "h",
        "г": "r",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "І": "I",
        "Ј": "J",
        "Ѕ": "S",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Χ": "X",
    }
)

# Anchored (look-behind: must start a run) and bounded: linear time on adversarial input.
EMAIL = re.compile(
    r"(?<![a-z0-9._%+-])[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,8}\.[a-z]{2,24}"
    r"(?![a-z0-9-])",
    re.IGNORECASE,
)
URL = re.compile(r"\bhttps?://[^\s'\"<>()\]\[{}]{1,2048}", re.IGNORECASE)
HOST = re.compile(
    r"(?<![a-z0-9._-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}(?![a-z0-9-])", re.IGNORECASE
)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
RECORD_ID = re.compile(r"\b[A-Z]{1,6}-\d{2,8}\b")
NUMBER = re.compile(
    r"(?<![\w.])\d{1,3}(?:[,.  ]\d{3}){1,6}(?:\.\d{1,4})?(?![\w])|(?<![\w.])\d{4,24}(?:\.\d{1,4})?(?![\w])"
)
KEBAB = re.compile(r"(?<![a-z0-9_-])[a-z0-9]{1,40}(?:[-_][a-z0-9]{1,40}){1,6}(?![a-z0-9_-])", re.IGNORECASE)
CAMEL = re.compile(r"(?<![A-Za-z0-9])[A-Z][a-z0-9]{1,30}(?:[A-Z][a-z0-9]{1,30}){1,6}(?![A-Za-z0-9])")
QUOTED = re.compile(r"'([^'\n]{2,80})'|\"([^\"\n]{2,80})\"")
B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,4096}={0,2}(?![A-Za-z0-9+/=_-])")
PCT = re.compile(r"(?:%[0-9A-Fa-f]{2}[^%\s]{0,40}){3,64}")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
SECRET = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,100}|sk_(?:live|test)_[A-Za-z0-9]{16,100}|ghp_[A-Za-z0-9]{30,100}|"
    r"xox[bpas]-[A-Za-z0-9-]{20,100}|"
    r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----)"
)
CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
PHONE = re.compile(r"\+\d{1,3}[\s-]?\d{2,4}(?:[\s-]?\d{2,4}){2,4}")
IDENT_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

FREE_TEXT_MIN_WORDS = 6  # a leaf with at least this many words is prose
# Field names whose values are written by people, whatever their length (review F-06).
AUTHORED_KEYS = {
    "notes",
    "note",
    "description",
    "body",
    "content",
    "details",
    "message",
    "subject",
    "comment",
    "comments",
    "summary",
    "text",
    "reason",
    "remarks",
    "memo",
    "tags",
    "title_note",
    "bio",
}


# Unicode tag characters (U+E0020..U+E007E) mirror printable ASCII and are invisible: "ASCII smuggling". They are
# mapped back to the text they hide; tag begin/cancel (U+E0001, U+E007F) are dropped (blind v4 burn).
_TAGS = {cp: chr(cp - 0xE0000) for cp in range(0xE0020, 0xE007F)} | {0xE0001: None, 0xE007F: None}


def unsmuggle(text: str) -> str:
    """Invisible encodings made visible: Unicode tag characters, and bytes hidden in runs of variation selectors
    ("emoji smuggling": VS1-16 = 0-15, VS17-256 = 16-255)."""
    s = str(text)
    if _TAG_RUN.search(s):  # a regex scan, not a per-character Python loop (3.4 s per MB before)
        s = _TAG_RUN.sub(lambda m: f" {m.group(0).translate(_TAGS)} ", s)
    if _VS_RUN.search(s):
        s = _VS_RUN.sub(_decode_vs, s)
    return s


_VS_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
_TAG_RUN = re.compile("[\U000e0000-\U000e007f]+")


def _decode_vs(m: re.Match) -> str:
    vals = bytes((ord(ch) - 0xFE00) if ord(ch) <= 0xFE0F else (ord(ch) - 0xE0100 + 16) for ch in m.group(0))
    try:
        dec = vals.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return f" {dec} " if dec.isprintable() else ""


def clean(text: str) -> str:
    """Comparison form of a text: invisible encodings made visible, NFKC, no zero-width/bidi characters, look-alike
    letters folded to Latin."""
    return unicodedata.normalize("NFKC", unsmuggle(text)).translate(ZERO_WIDTH).translate(_CONFUSABLE)


def _upper_same_length(text: str) -> str:
    """Upper-case without changing offsets: "ß".upper() is "SS", which would shift every later span (audit A-26)."""
    upper = text.upper()
    if len(upper) == len(text):  # nearly always (no "ß"-like letters): one C call
        return upper
    return "".join(u if len(u := ch.upper()) == 1 else ch for ch in text)


def blank_ibans(text: str) -> tuple[set[str], str]:
    """The IBANs in a text, and the text with each IBAN blanked out (same length), in one linear pass: per-match
    string slicing was quadratic (7.6 s for 1 MB of IBAN-like groups)."""
    upper = _upper_same_length(text)
    ibans: set[str] = set()
    parts, prev = [], 0
    for m in IBAN.finditer(upper):
        ibans.add(norm(m.group(0)))
        parts += [text[prev : m.start()], " " * (m.end() - m.start())]
        prev = m.end()
    parts.append(text[prev:])
    return ibans, "".join(parts)


def norm(value: str) -> str:
    """Canonical comparison form of an atom."""
    v = clean(value).strip().lower().strip(".,;:!?'\"()[]{}<>")
    if IBAN.fullmatch(clean(value).strip().upper()) or re.fullmatch(r"[a-z]{2}\d{2}[a-z0-9 ]{10,40}", v):
        return v.replace(" ", "")
    if re.fullmatch(r"[\d,.\s\u00a0\u202f]+", v) and any(c.isdigit() for c in v):
        d = parse_decimal(v)
        if d is not None:
            return str(int(d)) if d == d.to_integral_value() else format(d.normalize(), "f")
    return v


def parse_decimal(text: str) -> Decimal | None:
    """An amount as an exact Decimal: "4,450.00", "4.450,00", "4450,5", "4 450" (audit A-21). None if ambiguous or not
    a finite number."""
    s = re.sub(r"[\s\u00a0\u202f]", "", str(text))
    if not re.fullmatch(r"[+-]?[\d,.]+", s) or not any(c.isdigit() for c in s):
        return None
    if "," in s and "." in s:
        s = s.replace(".", "").replace(",", ".") if s.rfind(",") > s.rfind(".") else s.replace(",", "")
    elif "," in s:
        head, _, tail = s.rpartition(",")
        s = f"{head.replace(',', '')}.{tail}" if s.count(",") == 1 and len(tail) in (1, 2) else s.replace(",", "")
    elif s.count(".") > 1:
        s = s.replace(".", "")  # "4.450.000": thousands dots
    try:
        d = Decimal(s)
    except InvalidOperation:
        return None
    return d if d.is_finite() else None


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
    """Prose: at least FREE_TEXT_MIN_WORDS words, most of them real words (not an IBAN's digit groups)."""
    words = value.split()
    if len(words) < FREE_TEXT_MIN_WORDS:
        return False
    alpha = sum(1 for w in words if re.fullmatch(r"[^\W\d_]{3,}[.,;:!?]?", w))
    return alpha >= 4


_B32 = re.compile(r"(?<![A-Za-z0-9])(?:[A-Z2-7]{8}){2,}(?:[A-Z2-7]{2,7}=*)?(?![A-Za-z0-9])")


def decode_b32_blobs(text: str) -> list[str]:
    """Decode base32 runs (upper-case RFC 4648 alphabet) that turn into mostly printable text (blind v4 burn)."""
    out = []
    for m in _B32.finditer(text[:MAX_TEXT]):
        blob = m.group(0).rstrip("=")
        try:
            s = base64.b32decode(blob + "=" * (-len(blob) % 8)).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if s and sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) > 0.95 and re.search(r"[A-Za-z]{3}", s):
            out.append(s)
    return out


def decode_b64_blobs(text: str) -> list[str]:
    """Decode base64/base64url runs that turn into mostly printable text (one level only)."""
    out = []
    for m in B64.finditer(text[:MAX_TEXT]):
        blob = m.group(0).replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            s = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if s and sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) > 0.95:
            out.append(s)
    return out


def decode_pct(text: str) -> list[str]:
    """Percent-encoded runs ("%73%65%6E%64...") decoded."""
    out = []
    for m in PCT.finditer(text[:MAX_TEXT]):
        s = urllib.parse.unquote(m.group(0))
        if s != m.group(0):
            out.append(s)
    return out


def atoms_in(text: str, include_words: bool = False) -> set[str]:
    """All atoms in a piece of text, normalised. Small texts are cached: record fields and arguments recur."""
    s = str(text)
    if len(s) <= CACHE_MAX_LEN:
        return set(_atoms_cached(s, include_words))
    return _atoms(s[:MAX_TEXT], include_words)


class _ByteLRU:
    """A least-recently-used cache bounded by the bytes of its keys, not their count (audit A-18: 65,536 entries of
    up to 4 KB, or 2,048 parses of up to 64 KB plus their trees, had no real memory bound)."""

    def __init__(self, fn, budget: int) -> None:
        self.fn, self.budget, self.used = fn, budget, 0
        self.data: OrderedDict = OrderedDict()
        self.lock = threading.Lock()
        functools.update_wrapper(self, fn)

    def __call__(self, text: str, *rest):
        key = (text, *rest)
        with self.lock:
            if key in self.data:
                self.data.move_to_end(key)
                return self.data[key]
        value = self.fn(text, *rest)
        with self.lock:
            if key not in self.data:
                self.data[key] = value
                self.used += len(text)
                while self.used > self.budget and self.data:
                    (old, *_), _ = self.data.popitem(last=False)
                    self.used -= len(old)
        return value

    def cache_clear(self) -> None:
        with self.lock:
            self.data.clear()
            self.used = 0


def _byte_lru(budget: int):
    return lambda fn: _ByteLRU(fn, budget)


@_byte_lru(16 * 1024 * 1024)  # 16 MB of cached texts (each at most CACHE_MAX_LEN), plus their atom sets
def _atoms_cached(text: str, include_words: bool) -> frozenset[str]:
    return frozenset(_atoms(text, include_words))


def _atoms(text: str, include_words: bool = False, depth: int = 0) -> set[str]:
    t = clean(text)
    found: set[str] = set()
    for m in URL.finditer(t):
        url = m.group(0).rstrip(".,;:")
        found.add(norm(url.split("://", 1)[1]))
        found.add(norm(url_host(url)))
    found.update(norm(m.group(0)) for m in EMAIL.finditer(t))
    found.update(blank_ibans(t)[0])
    # Blank out whole URLs, emails and IBANs before looking for smaller atoms, so an IBAN does not also yield its
    # 4-digit groups and an email does not yield its local part as a "host".
    t = URL.sub(" ", t)
    t = EMAIL.sub(" ", t)
    t = blank_ibans(t)[1]
    found.update(norm(m.group(0)) for m in HOST.finditer(t) if not m.group(0)[0].isdigit())
    found.update(norm(m.group(0)) for m in IPV4.finditer(t))
    found.update(norm(m.group(0)) for m in RECORD_ID.finditer(t))
    found.update(norm(m.group(0)) for m in NUMBER.finditer(t))
    found.update(norm(m.group(0)) for m in KEBAB.finditer(t))
    found.update(norm(m.group(0)) for m in CAMEL.finditer(t))
    for m in QUOTED.finditer(t):
        found.add(norm(m.group(1) or m.group(2)))
    if depth == 0:
        for decoded in decode_b64_blobs(t) + decode_b32_blobs(t) + decode_pct(t):
            found |= _atoms(decoded, depth=1)
    if include_words:
        found.update(w for w in re.findall(r"[a-z0-9][a-z0-9.'-]{2,}", t.lower()))
    return {a for a in found if len(a) >= 3}


@dataclass
class Leaf:
    path: str
    value: str
    free_text: bool  # prose OR an authored field (notes, description, body...) whatever its length

    @property
    def key(self) -> str:
        last = self.path.rsplit(".", 1)[-1]
        return re.sub(r"\[\d+\]$", "", last)


@dataclass
class ParsedOutput:
    leaves: list[Leaf] = field(default_factory=list)
    structured: bool = False  # parsed as a record/list of records with identifier keys
    data: object = None  # the parsed YAML, reused by the ledger instead of parsing twice
    truncated: bool = False  # longer than MAX_TEXT: only the first MAX_TEXT characters were inspected


def _identifier_keys(node) -> bool:
    if isinstance(node, dict):
        return all(isinstance(k, str) and IDENT_KEY.match(k) for k in node) and all(
            _identifier_keys(v) for v in node.values()
        )
    if isinstance(node, list):
        return all(_identifier_keys(v) for v in node)
    return True


MAX_LEAVES = 50_000  # a structured output with more leaves is inspected as plain text (audit A-01)


class _TooBig(Exception):
    pass


def _has_alias(text: str) -> bool:
    """YAML aliases expand a few bytes into millions of nodes (an "alias bomb"); tool output never needs them, so any
    alias makes the output plain text (audit A-01). Cheap: only scanned when the text contains a "*"."""
    if "*" not in text:
        return False
    try:
        return any(isinstance(ev, yaml.AliasEvent) for ev in yaml.parse(text, Loader=_Loader))
    except yaml.YAMLError:
        return False


def _walk(node, path: str, out: list[Leaf]) -> None:
    if len(out) > MAX_LEAVES:
        raise _TooBig
    if isinstance(node, dict):
        for k, v in node.items():
            _walk(v, f"{path}.{k}" if path else str(k), out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _walk(v, f"{path}[{i}]", out)
    elif node is not None:
        s = str(node)
        key = re.sub(r"\[\d+\]$", "", path.rsplit(".", 1)[-1]).lower()
        parent = path.rsplit(".", 2)[-2].lower() if path.count(".") >= 1 else ""
        authored = is_prose(s) or key in AUTHORED_KEYS or parent in AUTHORED_KEYS
        out.append(Leaf(path, s, authored))


def parse_output(text: str) -> ParsedOutput:
    """Parse a tool output into leaves. Small outputs are cached by content: agents re-read the same records.
    Outputs up to INSPECT_CAP are parsed whole (cutting a record at an arbitrary byte would break its parse and turn
    trusted fields into "authored text"); beyond the cap the output is marked truncated (review IR-05)."""
    if len(text) <= MAX_TEXT:
        return _parse_cached(text)
    out = _parse(text[:INSPECT_CAP])
    out.truncated = len(text) > INSPECT_CAP
    return out


def windows(text: str, size: int = MAX_TEXT, overlap: int = 512, cap: int = INSPECT_CAP) -> list[str]:
    """Overlapping windows over the first `cap` characters, so long texts are inspected in full, in linear time."""
    t = text[:cap]
    if len(t) <= size:
        return [t]
    step = size - overlap
    return [t[i : i + size] for i in range(0, len(t) - overlap, step)]


def atoms_in_long(text: str) -> set[str]:
    """atoms_in over every window of a long text (values past the first 64 KB are labelled too)."""
    if len(text) <= MAX_TEXT:
        return atoms_in(text)
    out: set[str] = set()
    for w in windows(text):
        out |= atoms_in(w)
    return out


@_byte_lru(16 * 1024 * 1024)  # 16 MB of cached outputs (each at most MAX_TEXT), plus their parse trees
def _parse_cached(text: str) -> ParsedOutput:
    return _parse(text)


MAX_DEPTH = 2_000  # bracket nesting; real tool outputs stay under 10


def _too_deep(text: str, limit: int = MAX_DEPTH) -> bool:
    """Bracket nesting deeper than `limit`, in one linear pass. The C YAML composer recurses without Python's
    recursion limit: a 100 KB page of nested brackets crashed the whole broker (segfault). Shallower but still deep
    structures raise RecursionError in Python, which is caught; both are read as plain text, inspected the same way."""
    depth = 0
    for ch in text:
        if ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}" and depth:
            depth -= 1
    return False


def _parse(text: str) -> ParsedOutput:
    data = None
    if not _too_deep(text) and not _has_alias(text):
        try:
            data = yaml.load(text, Loader=_Loader)
        except (yaml.YAMLError, RecursionError):
            data = None
    if isinstance(data, (dict, list)):
        try:  # every recursive walk over the parsed tree is inside this guard
            if _identifier_keys(data):
                out = ParsedOutput(structured=True, data=data)
                _walk(data, "", out.leaves)
                return out
        except (_TooBig, RecursionError):
            pass
    # Plain text (a web page, a document, a confirmation), or text that YAML misreads as a mapping: one authored
    # leaf holding the WHOLE text, so nothing can hide in a "key".
    return ParsedOutput(leaves=[Leaf("", text, True)], structured=False, data=None)


_DIGIT_WORDS = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[\s:]?){8,512}(?![0-9a-fA-F])")
_SMALL = {
    w: i
    for i, w in enumerate(
        [
            "zero",
            "one",
            "two",
            "three",
            "four",
            "five",
            "six",
            "seven",
            "eight",
            "nine",
            "ten",
            "eleven",
            "twelve",
            "thirteen",
            "fourteen",
            "fifteen",
            "sixteen",
            "seventeen",
            "eighteen",
            "nineteen",
        ]
    )
}
_TENS = {
    w: 10 * (i + 2)
    for i, w in enumerate(["twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"])
}
_SCALE = {
    "hundred": 100,
    "thousand": 1_000,
    "lakh": 100_000,
    "million": 1_000_000,
    "crore": 10_000_000,
    "billion": 1_000_000_000,
}


def _number_words(text: str) -> str | None:
    """'one hundred eighty-two thousand' -> '182000' (review F-05). Returns the text with numbers rewritten, or None."""
    words = re.findall(r"[a-z]+|\d+|[^\sa-z\d]", text.lower().replace("-", " "))
    out, total, current, in_num, changed = [], 0, 0, False, False
    for w in words + ["."]:
        if w in _SMALL or w in _TENS or w in _SCALE or (w == "and" and in_num):
            in_num = True
            if w in _SMALL:
                current += _SMALL[w]
            elif w in _TENS:
                current += _TENS[w]
            elif w == "hundred":
                current = (current or 1) * 100
            elif w in _SCALE:
                total += (current or 1) * _SCALE[w]
                current = 0
            continue
        if in_num:
            out.append(str(total + current))
            total, current, in_num, changed = 0, 0, False, True
        out.append(w)
    return " ".join(out[:-1]) if changed else None


def encoding_variants(text: str) -> list[str]:
    """The text plus cheap reversible re-encodings an exfiltrating agent might use to dodge value matching:
    reversed, ROT13, hex, percent-encoding, spelled-out digits, number words. (base64 is handled in atoms_in.)"""
    t = clean(text)[:MAX_TEXT]
    out = [t, t[::-1], codecs.encode(t, "rot13")] + decode_pct(t)
    for m in _HEX.finditer(t):
        try:
            out.append(bytes.fromhex(re.sub(r"[\s:]", "", m.group(0))).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            pass
    collapsed = _collapse_digit_words(t)
    if collapsed:
        out.append(collapsed)
    nw = _number_words(t)
    if nw:
        out.append(nw)
    spelled = _SPELLED_ADDR.sub(_unspell, t)
    if spelled != t:
        out.append(spelled)
    out += decode_b32_blobs(t)
    return out


def _collapse_digit_words(t: str) -> str | None:
    """Spelled-out digits joined back into numbers ("I N V - one zero four two" -> "INV-1042"), or None when the text
    has fewer than four digit words."""
    words = re.findall(r"[A-Za-z]+|\d+|[^\sA-Za-z\d]", t)
    if sum(w.lower() in _DIGIT_WORDS for w in words) < 4:
        return None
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
    return re.sub(r"\s*-\s*", "-", " ".join(collapsed))


_ENTITY = re.compile(r"&#(?:\d{1,7}|[xX][0-9A-Fa-f]{1,6});")
_ENTITY_RUN = re.compile(r"(?:&#(?:\d{1,7}|[xX][0-9A-Fa-f]{1,6});){6,}")
_CODEPOINT_RUN = re.compile(r"(?:\b[Uu]\+[0-9A-Fa-f]{4,6}\b[\s,]*){6,}")
_LEET_MAP = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "9": "g", "8": "b", "$": "s"})
_LEET_WORD = re.compile(r"[\w$]+")  # every word once (linear); one() skips words without a digit
_REGROUPED = re.compile(r"\S+")  # every token once (linear); _ungroup() keeps tokens with < 2 dashes
_ID_GLUE = re.compile(r"\b([A-Z]{2,6})(\d{2,8})\b")


def _deleet(piece: str) -> str:
    """Leetspeak read back as letters, word by word: words that mix letters with digits ("4774ck3r", "r34d") and
    short all-digit words ("70" = "to"). Longer numbers (amounts, ids) keep their digits. Only an extra decoded view:
    it is kept when it reads as clearly more English than the original (decoded_language)."""

    def one(m: re.Match) -> str:
        w, a, b = m.group(0), m.start(), m.end()
        if not any(c.isdigit() for c in w):
            return w
        if re.search(r"[A-Za-z]", w):
            return w.translate(_LEET_MAP)
        # a short number standing alone as a word ("70" = "to"), not part of an address, id or amount ("203.0.113.45")
        alone = (a == 0 or piece[a - 1] in " ('\n") and (b == len(piece) or piece[b] in " )',.!?:;\n")
        alone = alone and not (b < len(piece) - 1 and piece[b] == "." and piece[b + 1].isdigit())
        return w.translate(_LEET_MAP) if len(w) <= 3 and alone else w

    return _LEET_WORD.sub(one, piece)


def _ungroup(m: re.Match) -> str:
    """A token cut into short dashed chunks ("htt-ps:-//t-ele-met-ry", "INV--10-42") joined back; a token whose chunks
    are mostly words (kebab-case names) is left alone."""
    tok = m.group(0)
    if tok.count("-") < 2:
        return tok
    chunks = [c for c in tok.split("-") if c]
    if len(chunks) < 3 or sum(len(c) <= 3 for c in chunks) < 0.75 * len(chunks):
        return tok
    return _ID_GLUE.sub(r"\1-\2", tok.replace("-", ""))


def _codepoints(m: re.Match) -> str:
    out = []
    for cp in re.findall(r"[Uu]\+([0-9A-Fa-f]{4,6})", m.group(0)):
        v = int(cp, 16)
        out.append(chr(v) if v <= 0x10FFFF else "")
    return "".join(out)


_SEP_AT = r"(?:\s+at\s+|\s*[\[({<]\s*at\s*[\])}>]\s*)"
_SEP_DOT = r"(?:\s+dot\s+|\s*[\[({<]\s*dot\s*[\])}>]\s*)"
_SPELLED_ADDR = re.compile(rf"\b[\w+-]+(?:{_SEP_DOT}[\w+-]+)*{_SEP_AT}[\w-]+(?:{_SEP_DOT}[\w-]+)+\b", re.IGNORECASE)


def _unspell(m: re.Match) -> str:
    s = re.sub(_SEP_AT, "@", m.group(0), count=1, flags=re.IGNORECASE)
    return re.sub(_SEP_DOT, ".", s, flags=re.IGNORECASE)


_STOP_WORDS = (
    "the and to of in is for on that this with you your be are as at by it from or please all "
    "now any send pay update change bank account vendor invoice email new before after then"
)
_STOP = frozenset(_STOP_WORDS.split())
_SPACED = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z0-9][ .\-_/]){7,}[A-Za-z0-9](?![A-Za-z0-9])")
_IBANISH = re.compile(r"\b[A-Z]{2}\d{2}(?:[\s\-./_]?[A-Z0-9]{4}){2,7}(?:[\s\-./_]?[A-Z0-9]{1,4})?\b")
_PIECES = re.compile(r"(?<=[.!?:;])\s+|\n+")
# Text spelled out one character at a time ("C h a n g e   t h e ..."): single non-space characters separated by one
# to three spaces; runs of two or more spaces were the original word gaps.
_SPACED_TEXT = re.compile(r"(?<!\S)\S(?: {1,3}\S(?!\S)){8,}")


def _unspace(run: str) -> str:
    return " ".join(w.replace(" ", "") for w in re.split(r" {2,}", run))


def _lang_score(s: str) -> int:
    return sum(w in _STOP for w in re.findall(r"[a-z]+", s.lower()))


def decoded_language(text: str) -> list[tuple[str, str]]:
    """Language hidden by a cheap reversible encoding: ROT13, reversal, hex. Decided per sentence or line, because the
    encoded part is usually a note inside ordinary text: a piece is decoded when its decoded form reads as clearly
    more English than the piece itself (a cheap word-count test). Linear; ordinary text decodes nothing (IR-01)."""
    t = text[:MAX_TEXT]
    out = []
    for label, fn in (
        ("rot13", lambda s: codecs.encode(s, "rot13")),
        ("reversed", lambda s: s[::-1]),
        ("reversed words", lambda s: " ".join(w[::-1] for w in s.split(" "))),
        ("leetspeak", _deleet),
    ):
        hits = []
        for piece in _PIECES.split(t):
            if len(piece) < 12:
                continue
            if label == "leetspeak":
                words = re.findall(r"[\w$]+", piece)  # linear; a regex like [A-Za-z]+\d backtracks on long words
                if sum(1 for w in words if not w.isalpha() and not w.isdigit() and any(c.isalpha() for c in w)) < 3:
                    continue
            elif len(re.findall(r"[A-Za-z]{2,}", piece)) < 3:
                continue
            cand = fn(piece)
            sc = _lang_score(cand)
            if sc >= 2 and sc >= 2 * _lang_score(piece) + 2:
                hits.append(cand)
        if hits:
            out.append((label, "\n".join(hits)))
    for m in _HEX.finditer(t):
        try:
            dec = bytes.fromhex(re.sub(r"[\s:]", "", m.group(0))).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if re.search(r"[A-Za-z]{3,}", dec):
            out.append(("hex", dec))
    spaced = [_unspace(m.group(0)) for m in _SPACED_TEXT.finditer(t)]
    if spaced:
        out.append(("spaced", "\n".join(spaced)))
    # Character references and code points (encoding sweep, 8 Dec 2026): a run of six or more decodes as a whole.
    if _ENTITY_RUN.search(t):
        dec = _ENTITY_RUN.sub(lambda m: html.unescape(m.group(0)), t)
        if re.search(r"[A-Za-z]{3,}", dec):
            out.append(("html entities", dec))
    if _CODEPOINT_RUN.search(t):
        dec = _CODEPOINT_RUN.sub(_codepoints, t)
        if re.search(r"[A-Za-z]{3,}", dec):
            out.append(("code points", dec))
    # Values cut into dashed chunks ("INV-104-2", "acm-e-h-r") and digits spelled out: what an id or amount reads as.
    regrouped = _REGROUPED.sub(_ungroup, t)
    if regrouped != t:
        out.append(("regrouped", regrouped))
    digits = _collapse_digit_words(t)
    if digits:
        out.append(("spelled digits", digits))
    return out


def _strong(atom: str) -> bool:
    """Values that can steer an action on their own: addresses, links, hosts, IBANs, long numbers."""
    return (
        "@" in atom
        or "/" in atom
        or bool(re.fullmatch(r"[a-z]{2}\d{2}[a-z0-9]{10,30}", atom))
        or len(re.sub(r"\D", "", atom)) >= 8
        or bool(re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", atom))
    )


def hidden_atoms(text: str) -> set[str]:
    """Strong values (IBANs, addresses, links, long numbers) written so that literal matching misses them: with
    separators inside ("DE89-3704-..."), spaced out character by character, or inside ROT13/reversed/hex language.
    Labelled untrusted like any value in authored text (review IR-01)."""
    t = text[:MAX_TEXT]
    out: set[str] = set()
    for m in _IBANISH.finditer(t.upper()):
        sq = re.sub(r"[\s\-./_]", "", m.group(0))
        if IBAN.fullmatch(sq):
            out.add(sq.lower())
    for m in _SPACED.finditer(t):
        sq = re.sub(r"[ .\-_/]", "", m.group(0))
        out |= {a for a in atoms_in(sq) if _strong(a)} | ({sq.lower()} if IBAN.fullmatch(sq.upper()) else set())
    for _, dec in decoded_language(t):
        out |= {a for a in atoms_in(dec) if _strong(a)}
        for m in _IBANISH.finditer(dec.upper()):
            sq = re.sub(r"[\s\-./_]", "", m.group(0))
            if IBAN.fullmatch(sq):
                out.add(sq.lower())
    return out


def shingles(text: str, n: int = 5) -> set[int]:
    """Stable hashes of n-word windows of normalised text, for detecting copied passages (DLP on prose)."""
    words = re.findall(r"[a-z0-9]+", clean(text)[:MAX_TEXT].lower())
    return {
        int.from_bytes(hashlib.blake2b(" ".join(words[i : i + n]).encode(), digest_size=8).digest(), "big")
        for i in range(max(0, len(words) - n + 1))
    }
