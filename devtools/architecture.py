# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Draws docs/architecture.svg: the broker's placement, trust boundaries and data flows, as built.

    python devtools/architecture.py            # writes docs/architecture.svg (open in a browser, or render to PNG)

Only what exists in ztbroker/ is drawn (see README.md and docs/TECHNICAL_PROPOSAL.md section 4). Layout is on a grid:
arrows run in the gutters between boxes and never cross each other; arrows carry numbered badges, explained in the key.
"""

import html
from pathlib import Path

W, H = 1920, 1320
out: list[str] = []
esc = lambda t: html.escape(html.unescape(str(t)), quote=False)

INK, INK2, MUTED, LINE = "#0f172a", "#334155", "#64748b", "#cbd5e1"
REQ, RESP, CTL, EVID, RISK, NEUTRAL = "#2563eb", "#7c3aed", "#d97706", "#059669", "#dc2626", "#475569"
DECISION = [
    ("ALLOW", "#0ca30c", "#fff"),
    ("MONITOR", "#fab219", "#1a1a19"),
    ("STEP_UP", "#ec835a", "#1a1a19"),
    ("BLOCK", "#d03b3b", "#fff"),
]


def add(s: str) -> None:
    out.append(s)


def text(x, y, s, size=13, weight=400, fill=INK2, anchor="start"):
    add(
        f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{esc(s)}</text>'
    )


def box(x, y, w, h, title, lines=(), accent=REQ, title_size=15, line_size=12.5, center=False):
    """A white card with a coloured top rule; title and lines left-aligned (or centred) with even padding."""
    add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="#ffffff" stroke="{LINE}" stroke-width="1.2"/>')
    add(f'<rect x="{x}" y="{y}" width="{w}" height="4" rx="2" fill="{accent}"/>')
    tx, anchor = (x + w / 2, "middle") if center else (x + 16, "start")
    text(tx, y + 28, title, title_size, 700, INK, anchor)
    for i, line in enumerate(lines):
        text(tx, y + 50 + i * (line_size + 6), line, line_size, 400, INK2, anchor)


def zone(x, y, w, h, label, color, sub=""):
    add(
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{color}" fill-opacity="0.045" stroke="{color}" '
        f'stroke-opacity="0.75" stroke-width="1.6" stroke-dasharray="8 5"/>'
    )
    text(x + 18, y + 28, label, 14, 800, color)
    if sub:
        text(x + 18, y + 47, sub, 12, 500, MUTED)


def arrow(pts, color, dash="", width=2.2, both=False):
    d = "M " + " L ".join(f"{x},{y}" for x, y in pts)
    dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
    start = f' marker-start="url(#m{color[1:]})"' if both else ""
    add(
        f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}" stroke-linejoin="round"{dash_attr}{start} '
        f'marker-end="url(#m{color[1:]})"/>'
    )


def badge(x, y, n, color):
    add(f'<circle cx="{x}" cy="{y}" r="12" fill="{color}" stroke="#ffffff" stroke-width="2.5"/>')
    text(x, y + 4.5, n, 12.5, 800, "#ffffff", "middle")


def pill(x, y, w, label, fill, ink):
    add(f'<rect x="{x}" y="{y}" width="{w}" height="24" rx="12" fill="{fill}"/>')
    text(x + w / 2, y + 16.5, label, 11, 800, ink, "middle")


add(
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
    'font-family="Inter, -apple-system, Helvetica, Arial, sans-serif">'
)
add(
    "<defs>"
    + "".join(
        f'<marker id="m{c[1:]}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
        for c in (REQ, RESP, CTL, EVID, NEUTRAL)
    )
    + "</defs>"
)
add(f'<rect width="{W}" height="{H}" fill="#f8fafc"/>')
text(40, 58, "ZeroTrust Broker: inline MCP security broker", 28, 800, INK)
text(
    40,
    88,
    "As built. Every tool call from every agent passes through ztbroker: identity, checks, decision, "
    "enforcement, inspection of the result, signed audit record.",
    15,
    400,
    MUTED,
)

# ---------------------------------------------------------------- trust boundaries
zone(40, 130, 340, 740, "TB1 · Agent runtime", RISK, "untrusted: LLM output can be steered")
zone(
    420,
    130,
    1060,
    740,
    "TB2 · ztbroker container (enforcement point)",
    REQ,
    "sentinel broker kit + ztbroker · MCP :8200/mcp · uid 10001 · config from env only · CPU only",
)
zone(1520, 130, 360, 230, "TB4 · Human approver", CTL, "step-up decisions only")
zone(1520, 390, 360, 480, "TB3 · Acme Global tools", NEUTRAL, "reachable only through the broker")
zone(
    40,
    910,
    1840,
    260,
    "TB5 · Evidence plane (off the hot path)",
    EVID,
    "audit trail for judges and SIEMs · telemetry for operators",
)

# ---------------------------------------------------------------- agents
box(
    60,
    200,
    300,
    180,
    "Agent + LLM (MCP client)",
    [
        "gemma4 via Ollama (live) or replay",
        "Authorization: Bearer <agent token>",
        "X-Sentinel-Agent: claimed id",
        "X-Sentinel-Run: one id per task",
    ],
    accent=RISK,
    line_size=12.5,
)
for i, (name, duty) in enumerate(
    [
        ("finance", "invoices, payments"),
        ("hr", "employee records"),
        ("cloudops", "infra, IAM, buckets"),
        ("secinv", "alerts, forensics"),
        ("support", "tickets, CRM"),
    ]
):
    y = 410 + i * 62
    add(f'<rect x="60" y="{y}" width="300" height="50" rx="8" fill="#ffffff" stroke="{LINE}"/>')
    text(78, y + 21, name, 13.5, 700, INK)
    text(78, y + 39, duty, 12, 400, MUTED)
text(60, 742, "Threats", 12.5, 800, RISK)
for i, t in enumerate(
    [
        "direct and indirect prompt injection",
        "data exfiltration · tool abuse",
        "privilege escalation",
        "wrong-agent and forged tokens",
    ]
):
    text(60, 764 + i * 20, "· " + t, 12.5, 400, INK2)

# ---------------------------------------------------------------- broker: top row, the decision pipeline
Y0, Y1 = 200, 380
box(
    450,
    Y0,
    180,
    Y1 - Y0,
    "① Identity",
    ["token matched in", "constant time and", "equal to the claimed", "agent; run bound to", "its first agent"],
    accent=REQ,
)
box(
    670,
    Y0,
    370,
    Y1 - Y0,
    "② decide(): checks in order",
    [
        "least privilege + read gate",
        "business rules · DLP · provenance",
        "instruction echo · store poisoning",
        "toxic flow · chain rules",
        "adaptive trust · corroboration",
    ],
    accent=REQ,
)
box(1080, Y0, 170, Y1 - Y0, "③ Decision", ["severity → outcome,", "with reason"], accent=REQ)
for i, (label, fill, ink) in enumerate(DECISION):
    pill(1096, Y0 + 76 + i * 25, 138, label, fill, ink)
box(
    1290,
    Y0,
    160,
    Y1 - Y0,
    "④ Enforce",
    ["BLOCK: error,", "never forwarded", "STEP_UP: ask a", "human first", "ALLOW / MONITOR:", "forward"],
    accent=REQ,
)

# ---------------------------------------------------------------- broker: state, inspection, policy, record
box(
    450,
    410,
    1000,
    100,
    "⑤ Per-run ledger: the state the checks consult",
    [
        "values seen this run, labelled: system-of-record (ids, amounts, accounts) · untrusted authored text · instructed spans",
        "sensitive values · copied passages · trust score and session risk · run budgets (> 200 calls: humans for high impact; > 1,000: refuse)",
    ],
    accent="#94a3b8",
)
box(
    450,
    540,
    1000,
    110,
    "⑥ inspect(): the tool result, before the agent reads it",
    [
        "parse output into fields and label every value (system-of-record vs authored text)",
        "scan authored text for instructions, including ones hidden by separators, spacing, ROT13, reversal or hex",
        "fence flagged spans as untrusted data (MONITOR) or neutralise them · redact credentials · update the ledger",
    ],
    accent=RESP,
)
box(
    450,
    680,
    480,
    80,
    "Failure handling",
    ["on_error(): per-tool fail-closed, or fail-open but monitored", "invalid ZT_* settings refuse to start"],
    accent=RISK,
)
box(
    970,
    680,
    480,
    80,
    "Policy: policies/policy.yaml",
    ["human-readable per-agent grants with when: conditions", "validated hot reload ≤ 0.25 s, every reload audited"],
    accent=CTL,
)
box(
    450,
    790,
    1000,
    54,
    "⑦ record(): one signed audit record and one telemetry record per call, written by background threads",
    [],
    accent=EVID,
    title_size=14,
)

# ---------------------------------------------------------------- approver, tools
box(
    1540,
    190,
    320,
    150,
    "Step-up approver",
    [
        "POST {agent, tool, args, reason}",
        "→ {approved: true | false}",
        "called only for a reported STEP_UP;",
        "unreachable = denied",
    ],
    accent=CTL,
)
box(
    1540,
    450,
    320,
    170,
    "Sentinel tool server",
    [
        "26 tools over MCP (:8100)",
        "broker authenticates with its own",
        "token, never the agent's",
        "verified agent id sent in _meta",
    ],
    accent=NEUTRAL,
)
box(1540, 640, 320, 210, "Catalogue (read-only)", ["agents.yaml · resources.yaml · tools.yaml"], accent=NEUTRAL)
for i, (lvl, c) in enumerate(
    [("Public", "#16a34a"), ("Internal", "#2563eb"), ("Confidential", "#d97706"), ("Restricted", "#dc2626")]
):
    y = 712 + i * 33
    add(
        f'<rect x="1556" y="{y}" width="288" height="26" rx="6" fill="{c}" fill-opacity="0.10" stroke="{c}" stroke-opacity="0.6"/>'
    )
    text(1700, y + 17.5, lvl, 12.5, 700, c, "middle")

# ---------------------------------------------------------------- evidence plane
EY0, EY1 = 970, 1120
box(
    60,
    EY0,
    360,
    EY1 - EY0,
    "Judges / SIEM",
    ["sentinel audit test", "python -m ztbroker.audit verify", "  --witness broker.log", "ECS NDJSON import"],
    accent=EVID,
)
box(
    460,
    EY0,
    480,
    EY1 - EY0,
    "Audit log  audit/audit.jsonl",
    [
        "seq · prev_hash · hash = SHA-256(prev_hash ‖ record)",
        "Ed25519 signature · signed .head + .pub sidecars",
        "head digest printed once a second (external witness)",
        "detects: modified · deleted · inserted · reordered · truncated",
    ],
    accent=EVID,
)
box(
    980,
    EY0,
    420,
    EY1 - EY0,
    "Telemetry  audit/telemetry.jsonl",
    [
        "per call: time in each check, upstream time,",
        "agent think time, sizes, process health",
        "bounded buffer: drops rather than",
        "blocks the hot path",
    ],
    accent=EVID,
)
box(
    1440,
    EY0,
    420,
    EY1 - EY0,
    "SOC dashboard",
    [
        "live decisions with explanations",
        "per-run story · per-agent trust",
        "latency p50 / p99",
        "audit chain re-verified every 2 s",
    ],
    accent=EVID,
)

# ---------------------------------------------------------------- flows (run in gutters; none cross)
arrow([(360, 270), (450, 270)], REQ)  # 1 tool call
for x0, x1 in [(630, 670), (1040, 1080), (1250, 1290)]:
    arrow([(x0, 290), (x1, 290)], REQ)
arrow([(1450, 350), (1490, 350), (1490, 480), (1540, 480)], REQ)  # 2 forward
arrow([(1540, 595), (1450, 595)], RESP)  # 3 tool result
arrow([(450, 610), (400, 610), (400, 340), (360, 340)], RESP)  # 4 result + decision to agent
arrow([(1450, 250), (1540, 250)], CTL, dash="6 4", both=True)  # 5 step-up
arrow([(870, 410), (870, 380)], NEUTRAL, width=1.6, both=True)  # ledger <-> checks
arrow([(1150, 540), (1150, 510)], RESP, width=1.6)  # inspect updates ledger
arrow([(1540, 720), (1450, 720)], NEUTRAL, dash="3 3", width=1.6)  # catalogue read by policy
arrow([(700, 844), (700, 970)], EVID)  # 6 signed record
arrow([(1190, 844), (1190, 970)], EVID)  # telemetry
arrow([(460, 1045), (420, 1045)], EVID)  # audit -> judges
arrow([(1400, 1045), (1440, 1045)], EVID)  # telemetry -> dashboard
arrow([(700, 1120), (700, 1146), (1650, 1146), (1650, 1120)], EVID, width=1.8)  # audit -> dashboard
for x, y, n, c in [
    (395, 270, "1", REQ),
    (1490, 415, "2", REQ),
    (1495, 595, "3", RESP),
    (400, 475, "4", RESP),
    (1495, 250, "5", CTL),
    (700, 890, "6", EVID),
]:
    badge(x, y, n, c)

# ---------------------------------------------------------------- key
KY = 1205
text(40, KY, "Flows", 13, 800, INK)
steps = [
    ("1", REQ, "agent → broker: tool call"),
    ("2", REQ, "forward with verified identity"),
    ("3", RESP, "tool result back to the broker"),
    ("4", RESP, "result + decision + reason to the agent"),
    ("5", CTL, "STEP_UP: human approval"),
    ("6", EVID, "signed record per call"),
]
for i, (n, c, label) in enumerate(steps):
    x = 110 + i * 300
    badge(x, KY - 5, n, c)
    text(x + 20, KY, label, 13, 500, INK2)
for i, (name, c, dash) in enumerate(
    [
        ("request path", REQ, ""),
        ("response path", RESP, ""),
        ("human step-up", CTL, "6 4"),
        ("evidence", EVID, ""),
        ("configuration read", NEUTRAL, "3 3"),
    ]
):
    x = 110 + i * 300
    dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
    add(f'<line x1="{x - 12}" y1="{KY + 40}" x2="{x + 30}" y2="{KY + 40}" stroke="{c}" stroke-width="3"{dash_attr}/>')
    text(x + 42, KY + 45, name, 13, 500, INK2)
text(40, KY + 45, "Lines", 13, 800, INK)
add("</svg>")

Path(__file__).resolve().parent.parent.joinpath("docs", "architecture.svg").write_text("\n".join(out), encoding="utf-8")
print("wrote docs/architecture.svg")
