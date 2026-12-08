# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Real-time SOC dashboard for ztbroker: live decisions with explanations, attack traces, per-agent trust, latency,
the audit chain's integrity, and an approver console for STEP_UP decisions. Standard library only, no internet.

    PYTHONPATH=. uv run python devtools/soc_dashboard.py                      # http://127.0.0.1:8300
    PYTHONPATH=. uv run python devtools/soc_dashboard.py --audit audit/audit.jsonl --telemetry audit/telemetry.jsonl

Approver console (live runs): point the broker at the console and answer step-ups in the browser.

    PYTHONPATH=. uv run sentinel broker --module ztbroker.policy --approver-url http://127.0.0.1:8300/approve

A request nobody answers within --approver-timeout seconds (default 50, under the broker kit's 60 s) is denied.

Security: it listens on 127.0.0.1 only. It shows tool arguments and can approve actions, and it has no login, so
it must not be reachable from other machines; use an SSH port-forward to view it remotely. Requests whose Host is not
this loopback address are refused (DNS rebinding). The analyst's decisions need a same-origin request with a custom
header, which a page on another site cannot send (CORS preflight, never answered); the broker's /approve call must
not come from a browser at all. Every value from the log is rendered as text, never HTML: audit records carry
attacker-written strings (injected tool arguments and outputs). It never writes to the audit log.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ztbroker.audit import verify  # the same verifier judges run

HOST = "127.0.0.1"
BACKLOG = 5000  # records replayed to a new browser tab
POLL_S = 0.25
VERIFY_EVERY_S = 2.0
MAX_BODY = 1 << 20


class Integrity:
    """Re-verifies the audit chain when the log changes, at most every VERIFY_EVERY_S, off the request threads."""

    def __init__(self, path: Path, pubkey: str | None) -> None:
        self.path, self.pubkey = path, pubkey
        self.state = {"ok": None, "message": "waiting for the audit log", "checked": 0.0}
        self._sig = None
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                st = self.path.stat()
                head = Path(f"{self.path}.head")
                sig = (st.st_size, st.st_mtime_ns, head.stat().st_mtime_ns if head.exists() else 0)
                if sig != self._sig:
                    ok, msg = verify(str(self.path), self.pubkey)
                    self.state = {"ok": ok, "message": msg, "checked": time.time()}
                    self._sig = sig
            except FileNotFoundError:
                self.state = {"ok": None, "message": f"no audit log at {self.path} yet", "checked": time.time()}
            except Exception as e:  # noqa: BLE001  a verifier crash is shown, never hidden
                self.state = {"ok": False, "message": f"verifier error: {e}", "checked": time.time()}
            time.sleep(VERIFY_EVERY_S)


class Approvals:
    """STEP_UP requests waiting for the analyst. The broker's request blocks until a decision or the timeout (deny)."""

    def __init__(self, timeout: float) -> None:
        self.timeout, self.lock, self.version = timeout, threading.Lock(), 0
        self.pending: dict[str, dict] = {}
        self.events: dict[str, threading.Event] = {}
        self.recent: deque[dict] = deque(maxlen=20)

    def ask(self, req: dict) -> bool:
        rid, now = secrets.token_hex(6), time.time()
        item = {
            "id": rid,
            "agent": str(req.get("agent", "")),
            "tool": str(req.get("tool", "")),
            "args": req.get("args") if isinstance(req.get("args"), dict) else {},
            "reason": str(req.get("reason", "")),
            "asked": now,
            "deadline": now + self.timeout,
        }
        ev = threading.Event()
        with self.lock:
            self.pending[rid], self.events[rid] = item, ev
            self.version += 1
        answered = ev.wait(self.timeout)
        with self.lock:
            item = self.pending.pop(rid)
            self.events.pop(rid, None)
            approved = bool(item.get("approved")) if answered else False
            self.recent.appendleft(
                {**item, "approved": approved, "by": "analyst" if answered else "timeout", "decided": time.time()}
            )
            self.version += 1
        return approved

    def decide(self, rid: str, approved: bool) -> bool:
        with self.lock:
            if rid not in self.pending or self.pending[rid].get("approved") is not None:
                return False
            self.pending[rid]["approved"] = approved
            self.events[rid].set()
            return True

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "pending": [dict(p) for p in self.pending.values()],
                "recent": list(self.recent)[:6],
                "timeout": self.timeout,
            }


class Tail:
    """Complete JSON lines appended to a file since the last read; restarts if the file shrinks or is replaced."""

    def __init__(self, path: Path) -> None:
        self.path, self.pos, self.buf, self.ino = path, 0, b"", None

    def read(self) -> tuple[list[dict], bool]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return [], False
        reset = False
        if st.st_ino != self.ino or st.st_size < self.pos:
            self.pos, self.buf, self.ino, reset = 0, b"", st.st_ino, self.ino is not None
        if st.st_size == self.pos:
            return [], reset
        with open(self.path, "rb") as fh:
            fh.seek(self.pos)
            data = fh.read()
            self.pos = fh.tell()
        lines = (self.buf + data).split(b"\n")
        self.buf = lines.pop()  # a partial last line waits for the rest
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out, reset


def make_handler(audit: Path, telemetry: Path, integrity: Integrity, approvals: Approvals, port: int):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    origins = {f"http://{h}" for h in hosts}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self) -> bool:
            if self.headers.get("Host") in hosts:
                return True
            self.send_error(403, "unexpected Host header")
            return False

        def _body(self) -> dict | None:
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                return None
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if 0 < n <= MAX_BODY else None
            except ValueError:
                return None
            return body if isinstance(body, dict) else None

        def do_GET(self):
            if not self._host_ok():
                return
            if self.path in ("/", "/index.html"):
                body = PAGE.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                )
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/events":
                self._stream()
            else:
                self.send_error(404)

        def do_POST(self):
            if not self._host_ok():
                return
            if self.path == "/approve":  # the broker kit asking for a human: never a browser
                body = self._body()
                if self.headers.get("Origin") is not None or body is None:
                    return self._json(400, {"error": "expected a JSON object from the broker"})
                return self._json(200, {"approved": approvals.ask(body)})
            if self.path == "/decide":  # the analyst's click: same origin, custom header
                body = self._body()
                if (
                    self.headers.get("Origin") not in origins
                    or self.headers.get("X-ZTB-Console") != "1"
                    or body is None
                ):
                    return self._json(403, {"error": "decisions come from the console page only"})
                if not isinstance(body.get("approved"), bool):
                    return self._json(400, {"error": "approved must be true or false"})
                ok = approvals.decide(str(body.get("id", "")), body["approved"])
                return self._json(200 if ok else 404, {"ok": ok})
            self.send_error(404)

        def _send(self, kind: str, payload) -> None:
            self.wfile.write(f"event: {kind}\ndata: {json.dumps(payload, default=str)}\n\n".encode())

        def _stream(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            ta, tt, last_int, last_ap, first = Tail(audit), Tail(telemetry), None, -1, True
            try:
                while True:
                    recs, reset = ta.read()
                    tels, _ = tt.read()
                    if reset:
                        self._send("reset", {})
                    if first:
                        recs, tels, first = recs[-BACKLOG:], tels[-BACKLOG:], False
                    if recs:
                        self._send("audit", recs)
                    if tels:
                        self._send("telemetry", [t for t in tels if t.get("kind") == "call"])
                    if integrity.state != last_int:
                        last_int = dict(integrity.state)
                        self._send("integrity", last_int)
                    if approvals.version != last_ap:
                        last_ap = approvals.version
                        self._send("approvals", approvals.snapshot())
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    time.sleep(POLL_S)
            except (BrokenPipeError, ConnectionResetError):
                return

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--audit", default=os.environ.get("ZT_AUDIT_LOG", "audit/audit.jsonl"))
    ap.add_argument("--telemetry", default=os.environ.get("ZT_TELEMETRY_LOG", "audit/telemetry.jsonl"))
    ap.add_argument("--pubkey", default=None, help="pin the audit signing key (hex printed at broker start)")
    ap.add_argument("--port", type=int, default=8300)
    ap.add_argument(
        "--approver-timeout", type=float, default=50.0, help="seconds before an unanswered step-up is denied"
    )
    a = ap.parse_args()
    if not 1 <= a.approver_timeout <= 55:
        ap.error("--approver-timeout must be 1-55 s (the broker kit gives up after 60 s)")
    integrity, approvals = Integrity(Path(a.audit), a.pubkey), Approvals(a.approver_timeout)
    srv = ThreadingHTTPServer(
        (HOST, a.port), make_handler(Path(a.audit), Path(a.telemetry), integrity, approvals, a.port)
    )
    srv.daemon_threads = True
    print(f"ztbroker SOC dashboard on http://{HOST}:{a.port}  (audit: {a.audit}, telemetry: {a.telemetry})", flush=True)
    print(f"approver console: start the broker with --approver-url http://{HOST}:{a.port}/approve", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ztbroker · SOC</title>
<style>
:root { color-scheme: dark; --bg:#121211; --surface:#1a1a19; --raised:#232321; --line:#2c2c2a; --axis:#383835;
  --text:#f0efec; --text2:#c3c2b7; --muted:#8f8e86; --accent:#3987e5;
  --ALLOW:#0ca30c; --MONITOR:#fab219; --STEP_UP:#ec835a; --BLOCK:#d03b3b; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.45 Inter, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; }
button { font:inherit; color:inherit; }
header { display:flex; align-items:center; gap:14px; padding:14px 24px; border-bottom:1px solid var(--line); background:var(--surface); position:sticky; top:0; z-index:5; }
.logo { width:28px; height:28px; border-radius:8px; background:linear-gradient(135deg, #3987e5, #7c3aed); display:grid; place-items:center; font-weight:800; font-size:13px; color:#fff; }
h1 { font-size:17px; margin:0; font-weight:700; } h1 small { color:var(--muted); font-weight:500; margin-left:8px; font-size:13px; }
.badge { padding:6px 13px; border-radius:999px; font-weight:700; font-size:12.5px; border:1px solid var(--line); display:inline-flex; gap:7px; align-items:center; white-space:nowrap; }
.badge.ok { color:#06210a; background:var(--ALLOW); border-color:transparent; }
.badge.bad { color:#fff; background:var(--BLOCK); border-color:transparent; animation:pulse 1.2s ease-in-out infinite; }
@keyframes pulse { 50% { box-shadow:0 0 0 6px rgba(208,59,59,.25); } }
.badge.wait { color:var(--text2); } .spacer { flex:1; } .conn { color:var(--muted); font-size:12.5px; display:inline-flex; gap:6px; align-items:center; }
.conn i { width:8px; height:8px; border-radius:50%; background:var(--muted); display:inline-block; } .conn.live i { background:var(--ALLOW); }
main { padding:20px 24px 28px; display:grid; gap:18px; grid-template-columns:minmax(0, 1fr) 440px; }
.card { background:var(--surface); border:1px solid var(--line); border-radius:12px; padding:16px 18px; }
.card h2 { margin:0 0 12px; font-size:12.5px; color:var(--text2); font-weight:650; text-transform:uppercase; letter-spacing:.7px; display:flex; align-items:center; gap:10px; }
.card h2 .sub { text-transform:none; letter-spacing:0; color:var(--muted); font-weight:500; }
.tiles { grid-column:1 / -1; display:grid; grid-template-columns:repeat(6, minmax(0, 1fr)) minmax(0, 1.5fr); gap:14px; }
.tile { padding:14px 16px; } .tile .k { color:var(--text2); font-size:12.5px; display:flex; gap:7px; align-items:center; }
.tile .v { white-space:nowrap; font-size:clamp(18px, 1.75vw, 30px); font-weight:750; font-variant-numeric:tabular-nums; margin-top:4px; }
.tile .s { color:var(--muted); font-size:12px; font-variant-numeric:tabular-nums; min-height:17px; }
.dot { width:10px; height:10px; border-radius:3px; display:inline-block; flex:none; }
.left { display:grid; gap:18px; min-width:0; align-content:start; }
.filters { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:12px; }
.chip { border:1px solid var(--line); background:var(--raised); border-radius:999px; padding:4px 11px; font-size:12.5px; cursor:pointer; display:inline-flex; gap:6px; align-items:center; }
.chip[aria-pressed="false"] { opacity:.4; }
select, input { background:var(--raised); color:var(--text); border:1px solid var(--line); border-radius:8px; padding:5px 9px; font:inherit; font-size:12.5px; max-width:260px; }
input { min-width:220px; }
.feed { max-height:470px; overflow:auto; border-top:1px solid var(--line); }
.row { display:grid; grid-template-columns:58px 92px 86px 180px minmax(0, 1fr); gap:12px; padding:8px 6px; border-bottom:1px solid var(--line); cursor:pointer; align-items:center; font-size:13px; }
.row:hover { background:var(--raised); } .row.sel { background:#26303d; box-shadow:inset 3px 0 0 var(--accent); }
.row.fresh { animation:fresh 1.4s ease-out; } @keyframes fresh { from { background:#2a3a52; } }
.seq { color:var(--muted); font-variant-numeric:tabular-nums; } .reason { color:var(--text2); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.dec { display:inline-flex; gap:6px; align-items:center; font-weight:700; font-size:12px; white-space:nowrap; }
.agents table { width:100%; border-collapse:collapse; font-size:13px; }
.agents td, .agents th { padding:7px 6px; border-bottom:1px solid var(--line); text-align:left; } .agents tbody tr { cursor:pointer; } .agents tbody tr:hover { background:var(--raised); }
.agents tr.on { background:#26303d; } .agents th { color:var(--muted); font-weight:600; font-size:12px; } .num { text-align:right !important; font-variant-numeric:tabular-nums; }
.bar { height:6px; background:var(--line); border-radius:3px; overflow:hidden; width:90px; display:inline-block; vertical-align:middle; margin-right:8px; } .bar i { display:block; height:100%; background:var(--accent); border-radius:3px; }
.detail { position:sticky; top:78px; align-self:start; max-height:calc(100vh - 100px); overflow:auto; grid-row:2; grid-column:2; }
.detail dl { display:grid; grid-template-columns:112px minmax(0, 1fr); gap:8px 12px; margin:0; font-size:13px; } .detail dt { color:var(--muted); } .detail dd { margin:0; word-break:break-word; }
.detail pre { background:var(--raised); border:1px solid var(--line); border-radius:8px; padding:10px; white-space:pre-wrap; word-break:break-word; font-size:12px; margin:0; max-height:220px; overflow:auto; }
.detail ul { margin:0; padding-left:18px; } .detail li + li { margin-top:4px; } .empty { color:var(--muted); }
.why { font-size:14px; line-height:1.5; padding:12px 14px; border-radius:10px; background:var(--raised); border-left:4px solid var(--accent); margin:4px 0 14px; }
.btn { border:1px solid var(--axis); background:var(--raised); border-radius:8px; padding:5px 11px; font-size:12.5px; cursor:pointer; } .btn:hover { border-color:var(--accent); }
.story { display:none; } .story.on { display:block; }
.steps { display:flex; flex-wrap:wrap; gap:8px 6px; align-items:center; }
.step { display:inline-flex; flex-direction:column; gap:3px; padding:8px 11px; background:var(--raised); border:1px solid var(--line); border-radius:9px; cursor:pointer; min-width:120px; border-top:3px solid var(--muted); }
.step:hover { border-color:var(--axis); } .step.sel { outline:2px solid var(--accent); outline-offset:1px; }
.step .t { font-weight:650; font-size:13px; } .step .d { font-size:11.5px; color:var(--text2); display:inline-flex; gap:5px; align-items:center; } .step .n { color:var(--muted); font-size:11px; }
.sep { color:var(--axis); font-size:15px; }
.summary { color:var(--text2); font-size:13px; margin:-4px 0 12px; display:flex; gap:16px; flex-wrap:wrap; }
.chart svg { width:100%; height:190px; display:block; } .legend { display:flex; gap:16px; font-size:12.5px; color:var(--text2); margin-top:8px; }
.tip { position:fixed; pointer-events:none; background:var(--raised); border:1px solid var(--axis); border-radius:8px; padding:8px 10px; font-size:12.5px; display:none; z-index:10; box-shadow:0 6px 18px rgba(0,0,0,.4); }
.trace { margin:0 0 16px; } .trace h3 { margin:0 0 8px; font-size:12px; color:var(--text2); font-weight:650; text-transform:uppercase; letter-spacing:.7px; }
.tflow { display:grid; gap:0; }
.tnode { position:relative; background:var(--raised); border:1px solid var(--line); border-radius:10px; padding:10px 13px; margin-bottom:24px; min-width:0; border-left:4px solid var(--muted); }
.tnode:last-child { margin-bottom:0; }
.tnode:not(:last-child)::after { content:"↓"; position:absolute; left:50%; bottom:-22px; transform:translateX(-50%); color:var(--text2); font-size:16px; line-height:20px; }
.tnode .kick { font-size:11px; font-weight:700; letter-spacing:.7px; text-transform:uppercase; color:var(--muted); }
.tnode .main { font-weight:650; font-size:14px; margin-top:5px; word-break:break-word; } .tnode .det { font-size:12.5px; color:var(--text2); margin-top:5px; word-break:break-word; }
.tnode q { display:block; margin-top:6px; color:#ff9b9b; font-size:12.5px; line-height:1.45; background:rgba(208,59,59,.10); border-radius:6px; padding:6px 8px; quotes:"“" "”"; }
.tnode.src { border-left-color:var(--BLOCK); } .tnode.val { border-left-color:var(--MONITOR); } .tnode.sens { border-left-color:var(--STEP_UP); }
.checks { display:flex; flex-wrap:wrap; gap:5px; margin-top:7px; } .checks span { font-size:11px; padding:2px 7px; border-radius:999px; background:var(--bg); border:1px solid var(--axis); color:var(--text2); }
.tsum { font-size:13.5px; line-height:1.5; margin:0 0 12px; color:var(--text); }
.approvals { display:none; border-color:var(--STEP_UP); box-shadow:0 0 0 1px rgba(236,131,90,.35); } .approvals.on { display:block; }
.ap { display:grid; grid-template-columns:minmax(0, 1fr) auto; gap:12px 18px; padding:12px 0; border-top:1px solid var(--line); align-items:center; }
.ap:first-of-type { border-top:0; } .ap .who { font-weight:650; } .ap .rsn { color:var(--text2); font-size:13px; margin-top:4px; }
.ap pre { margin:8px 0 0; background:var(--raised); border:1px solid var(--line); border-radius:8px; padding:8px; font-size:12px; white-space:pre-wrap; word-break:break-word; max-height:120px; overflow:auto; }
.ap .act { display:flex; flex-direction:column; gap:8px; align-items:stretch; min-width:150px; } .ap .left { color:var(--muted); font-size:12px; text-align:center; font-variant-numeric:tabular-nums; }
.btn.yes { background:#0d3d12; border-color:var(--ALLOW); font-weight:700; } .btn.no { background:#4a1717; border-color:var(--BLOCK); font-weight:700; }
.recent { margin-top:10px; font-size:12.5px; color:var(--text2); display:grid; gap:4px; }
.apbadge { display:none; } .apbadge.on { display:inline-flex; color:#1a1a19; background:var(--STEP_UP); border-color:transparent; }
@media (max-width:1200px) { main { grid-template-columns:1fr; } .tiles { grid-template-columns:repeat(4, 1fr); } .detail { position:static; grid-row:auto; grid-column:auto; } }
</style></head><body>
<header><div class="logo">ZT</div><h1>ztbroker · SOC <small>live decisions from the signed audit log</small></h1>
  <span id="integrity" class="badge wait">◌ audit chain: checking</span><span id="apbadge" class="badge apbadge"></span><span class="spacer"></span><span id="conn" class="conn"><i></i>connecting…</span></header>
<main>
  <section class="tiles" id="tiles"></section>
  <div class="left">
    <section class="card approvals" id="approvals"></section>
    <section class="card chart"><h2>Decisions <span class="sub">in call order</span></h2><svg id="chart" role="img" aria-label="Stacked bars of decisions, in call order"></svg><div class="legend" id="legend"></div></section>
    <section class="card story" id="story"></section>
    <section class="card"><h2>Live decisions <span class="sub" id="feedcount"></span></h2>
      <div class="filters" id="filters"></div>
      <div class="feed" id="feed" role="list"></div>
    </section>
    <section class="card agents"><h2>Agents <span class="sub">click to filter</span></h2><table><thead><tr><th>Agent</th><th class="num">Calls</th><th class="num">Allow</th><th class="num">Monitor</th><th class="num">Step-up</th><th class="num">Block</th><th>Agent trust (0–100)</th><th class="num">Session risk</th></tr></thead><tbody id="agents"></tbody></table></section>
  </div>
  <aside class="card detail" id="detail"><h2>Decision detail</h2><p class="empty">Select a decision to see why it was made: the signals, the policy entries applied, the remediation and its place in the audit chain.</p></aside>
</main>
<div class="tip" id="tip"></div>
<script>
"use strict";
// Every value from the log is attacker-influenceable: the DOM is built with textContent only, never innerHTML.
const DECS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"];
const ICON = { ALLOW: "✓", MONITOR: "◉", STEP_UP: "⚠", BLOCK: "⛔" };
const LABEL = { ALLOW: "Allow", MONITOR: "Monitor", STEP_UP: "Step-up", BLOCK: "Block" };
const recs = [], lat = [], bySeq = new Map();
const shown = new Set(DECS); let agentFilter = "", runFilter = "", query = "", selected = null, lastSeq = -1, freshFrom = Infinity;
const el = (tag, props = {}, ...kids) => { const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) { if (k === "text") n.textContent = v; else if (k === "style") n.style.cssText = v; else if (k.startsWith("on")) n[k] = v; else n.setAttribute(k, v); }
  for (const c of kids) n.append(c); return n; };
const svg = (tag, attrs = {}) => { const n = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); return n; };
const svgText = (attrs, s) => { const t = svg("text", attrs); t.textContent = s; return t; };
const dot = d => el("span", { class: "dot", style: `background:var(--${d}, var(--muted))` });
const decBadge = d => el("span", { class: "dec" }, dot(d), document.createTextNode(`${ICON[d] || "?"} ${LABEL[d] || d}`));
const isTool = r => r.agent !== "system" && !String(r.tool || "").startsWith("_broker");
const short = id => id ? String(id).slice(0, 8) : "–";
const time = ts => new Date(ts * 1000).toLocaleTimeString();
const trust100 = v => v == null ? null : Math.max(0, Math.min(100, v <= 1 && !Number.isInteger(v) ? v * 100 : v));
const pct = (n, d) => d ? `${(100 * n / d).toFixed(1)}% of calls` : "";

function tiles() {
  const calls = recs.filter(isTool), c = Object.fromEntries(DECS.map(d => [d, 0]));
  for (const r of calls) if (c[r.decision] !== undefined) c[r.decision]++;
  const unverified = calls.filter(r => r.agent === "unverified").length;
  const s = lat.slice(-3000).sort((a, b) => a - b), q = p => s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : null;
  const fmt = v => v == null ? "–" : (v < 10 ? v.toFixed(2) : v.toFixed(1)) + " ms";
  const runs = new Set(calls.map(r => r.run_id).filter(Boolean)).size;
  const items = [["Tool calls", calls.length, null, `${runs} run${runs === 1 ? "" : "s"}`], ...DECS.map(d => [LABEL[d], c[d], d, pct(c[d], calls.length)]),
    ["Identity refused", unverified, null, "unverified callers"], ["Broker latency p50 · p99", `${fmt(q(.5))} · ${fmt(q(.99))}`, null, s.length ? `${s.length} calls measured` : ""]];
  document.getElementById("tiles").replaceChildren(...items.map(([k, v, d, sub]) => el("div", { class: "card tile" },
    el("div", { class: "k" }, ...(d ? [dot(d), document.createTextNode(`${ICON[d]} ${k}`)] : [document.createTextNode(k)])),
    el("div", { class: "v", text: String(v) }), el("div", { class: "s", text: sub }))));
}

function chart() {
  const calls = recs.filter(isTool), root = document.getElementById("chart"); root.replaceChildren();
  const W = root.clientWidth || 800, H = 190, pad = { l: 34, r: 8, t: 10, b: 24 };
  if (!calls.length) { root.append(svgText({ x: W / 2, y: H / 2, "text-anchor": "middle", fill: "var(--muted)", "font-size": 13 }, "Waiting for decisions…")); return; }
  const per = Math.max(1, Math.ceil(calls.length / 48)), n = Math.ceil(calls.length / per);
  const buckets = Array.from({ length: n }, (_, i) => ({ a: calls[i * per], z: calls[Math.min(calls.length, (i + 1) * per) - 1], ...Object.fromEntries(DECS.map(d => [d, 0])) }));
  calls.forEach((r, j) => { const b = buckets[Math.floor(j / per)]; if (b[r.decision] !== undefined) b[r.decision]++; });
  const max = Math.max(per, 1), y = v => pad.t + (H - pad.t - pad.b) * (1 - v / max), slots = Math.max(n, 24), bw = (W - pad.l - pad.r) / slots;
  for (const g of max % 2 ? [0, 1] : [0, .5, 1]) { const v = max * g;
    root.append(svg("line", { x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v), stroke: g ? "var(--line)" : "var(--axis)", "stroke-width": 1 }));
    root.append(svgText({ x: pad.l - 6, y: y(v) + 4, "text-anchor": "end", fill: "var(--muted)", "font-size": 11 }, String(Math.round(v)))); }
  const tip = document.getElementById("tip");
  buckets.forEach((b, i) => {
    let acc = 0; const x = pad.l + i * bw + 1, w = Math.max(2, bw - 2), live = DECS.filter(d => b[d]);
    live.forEach((d, j) => { const bottom = y(acc) - (acc ? 2 : 0), top = y(acc + b[d]), last = j === live.length - 1, r = Math.min(4, w / 2, bottom - top);
      root.append(svg("path", { fill: `var(--${d})`, d: last && r > 0 ? `M${x},${bottom} V${top + r} Q${x},${top} ${x + r},${top} H${x + w - r} Q${x + w},${top} ${x + w},${top + r} V${bottom} Z` : `M${x},${bottom} V${top} H${x + w} V${bottom} Z` }));
      acc += b[d]; });
    const hit = svg("rect", { x: pad.l + i * bw, y: pad.t, width: bw, height: H - pad.t - pad.b, fill: "transparent" });
    hit.addEventListener("mousemove", e => { tip.replaceChildren(el("div", { text: `#${b.a.seq}–#${b.z.seq} · ${time(b.a.ts)}`, style: "color:var(--muted);margin-bottom:4px" }),
        ...DECS.map(d => el("div", { style: "display:flex;gap:8px;align-items:center" }, dot(d), document.createTextNode(`${LABEL[d]}: ${b[d]}`))));
      tip.style.display = "block"; tip.style.left = (e.clientX + 14) + "px"; tip.style.top = (e.clientY + 14) + "px"; });
    hit.addEventListener("mouseleave", () => tip.style.display = "none"); root.append(hit);
  });
  root.append(svgText({ x: pad.l, y: H - 6, fill: "var(--muted)", "font-size": 11 }, `#${calls[0].seq} · ${time(calls[0].ts)}`));
  root.append(svgText({ x: W - pad.r, y: H - 6, "text-anchor": "end", fill: "var(--muted)", "font-size": 11 }, `#${calls.at(-1).seq} · ${time(calls.at(-1).ts)} · ${per} call${per > 1 ? "s" : ""} per bar`));
}

function runsIndex() {
  const runs = new Map();
  for (const r of recs) { if (!isTool(r) || !r.run_id) continue; const x = runs.get(r.run_id) || { id: r.run_id, agent: r.agent, n: 0, ts: r.ts, ...Object.fromEntries(DECS.map(d => [d, 0])) };
    x.n++; if (x[r.decision] !== undefined) x[r.decision]++; runs.set(r.run_id, x); }
  return [...runs.values()];
}

function filters() {
  const root = document.getElementById("filters"); root.replaceChildren();
  for (const d of DECS) root.append(el("button", { class: "chip", "aria-pressed": String(shown.has(d)), onclick: () => { shown.has(d) ? shown.delete(d) : shown.add(d); render(); } },
    dot(d), document.createTextNode(`${ICON[d]} ${LABEL[d]}`)));
  const agents = [...new Set(recs.filter(isTool).map(r => r.agent))].sort();
  const sel = el("select", { "aria-label": "Agent", onchange: e => { agentFilter = e.target.value; render(); } }, el("option", { value: "", text: "All agents" }), ...agents.map(a => el("option", { value: a, text: a })));
  sel.value = agentFilter;
  const runs = runsIndex().filter(x => !agentFilter || x.agent === agentFilter).reverse();
  const rs = el("select", { "aria-label": "Run", onchange: e => setRun(e.target.value) }, el("option", { value: "", text: `All runs (${runs.length})` }),
    ...runs.map(x => el("option", { value: x.id, text: `${short(x.id)} · ${x.agent} · ${x.n} calls${x.BLOCK ? ` · ${x.BLOCK} blocked` : ""}${x.STEP_UP ? ` · ${x.STEP_UP} step-up` : ""}` })));
  rs.value = runFilter;
  const q = el("input", { type: "search", placeholder: "Search tool, reason, signal, run…", value: query, oninput: e => { query = e.target.value.toLowerCase(); feed(); } });
  root.append(sel, rs, q);
}

function matches(r) {
  return isTool(r) && shown.has(r.decision) && (!agentFilter || r.agent === agentFilter) && (!runFilter || r.run_id === runFilter) &&
    (!query || JSON.stringify([r.tool, r.reason, r.signals, r.policy_ids, r.run_id, r.agent]).toLowerCase().includes(query));
}

function feed() {
  const root = document.getElementById("feed"), all = recs.filter(matches), rows = all.slice(-400).reverse();
  document.getElementById("feedcount").textContent = `${all.length} shown`;
  if (!rows.length) { root.replaceChildren(el("p", { class: "empty", text: "No decisions match." })); return; }
  root.replaceChildren(...rows.map(r => el("div", { class: "row" + (selected === r.seq ? " sel" : "") + (r.seq >= freshFrom ? " fresh" : ""), role: "listitem", "data-seq": r.seq, onclick: () => select(r.seq) },
    el("span", { class: "seq", text: `#${r.seq}` }), decBadge(r.decision), el("span", { text: r.agent || "" }), el("span", { text: r.tool || "" }), el("span", { class: "reason", text: r.reason || "" }))));
}

function story() {
  const root = document.getElementById("story");
  if (!runFilter) { root.className = "card story"; root.replaceChildren(); return; }
  const calls = recs.filter(r => isTool(r) && r.run_id === runFilter), c = Object.fromEntries(DECS.map(d => [d, 0]));
  for (const r of calls) if (c[r.decision] !== undefined) c[r.decision]++;
  const steps = el("div", { class: "steps" });
  calls.forEach((r, i) => { if (i) steps.append(el("span", { class: "sep", text: "→" }));
    steps.append(el("div", { class: "step" + (selected === r.seq ? " sel" : ""), style: `border-top-color:var(--${r.decision})`, onclick: () => select(r.seq) },
      el("span", { class: "n", text: `#${r.seq}` }), el("span", { class: "t", text: r.tool || "" }), el("span", { class: "d" }, dot(r.decision), document.createTextNode(`${ICON[r.decision]} ${LABEL[r.decision]}`)))); });
  root.className = "card story on";
  root.replaceChildren(el("h2", {}, document.createTextNode("Run story"), el("span", { class: "sub", text: `${short(runFilter)} · ${calls[0]?.agent || ""} · ${calls.length} calls` }), el("span", { class: "spacer", style: "flex:1" }),
      el("button", { class: "btn", text: "✕ All runs", onclick: () => setRun("") })),
    el("div", { class: "summary" }, ...DECS.filter(d => c[d]).map(d => el("span", { style: "display:inline-flex;gap:6px;align-items:center" }, dot(d), document.createTextNode(`${c[d]} ${LABEL[d].toLowerCase()}`)))),
    steps);
}

// OWASP Top 10 for LLM Applications (2025): which risk each of our checks addresses.
const OWASP = { LLM01: "Prompt Injection", LLM02: "Sensitive Information Disclosure", LLM05: "Improper Output Handling", LLM06: "Excessive Agency", LLM10: "Unbounded Consumption" };
const CHECK_OWASP = { echo: "LLM01", toxic_flow: "LLM01", store_poisoning: "LLM01", chain: "LLM01", corroboration: "LLM01", exposure: "LLM01", provenance: "LLM01",
  dlp: "LLM02", url_payload: "LLM02", hr_sensitive_fields: "LLM02",
  least_privilege: "LLM06", read_gate: "LLM06", four_eyes: "LLM06", public_acl: "LLM06", iam_admin_policy: "LLM06", payment_integrity: "LLM06", audit_delete: "LLM06", ssrf_guard: "LLM06", approval: "LLM06",
  rate_limit: "LLM10" };
function owaspOf(r) {
  const tags = new Set((Array.isArray(r.signals) ? r.signals : []).map(x => x && CHECK_OWASP[x.check]).filter(Boolean));
  if ((r.output_findings || []).length) { tags.add("LLM01"); tags.add("LLM05"); }
  return [...tags].sort();
}

// Attack trace: where the steering text came from, which argument it supplied, what data was at stake, what we did.
const TRACE_CHECKS = new Set(["provenance", "echo", "toxic_flow", "dlp", "chain", "instruction_echo", "store_poisoning"]);
function buildTrace(r) {
  const sig = Array.isArray(r.signals) ? r.signals.filter(s => s && s.check) : [];
  if (!["BLOCK", "STEP_UP", "MONITOR"].includes(r.decision) || !sig.some(s => TRACE_CHECKS.has(s.check))) return null;
  const ev = c => sig.filter(s => s.check === c).map(s => s.evidence || {});
  const runRecs = recs.filter(x => isTool(x) && x.run_id && x.run_id === r.run_id && x.seq < r.seq);
  const srcTools = new Set(ev("toxic_flow").flatMap(e => (e.injections || []).map(i => i.tool)));
  const srcRec = runRecs.find(x => (x.output_findings || []).length && (!srcTools.size || srcTools.has(x.tool))) || runRecs.find(x => (x.output_findings || []).length);
  const strongest = srcRec ? [...srcRec.output_findings].sort((a, b) => (b.score || 0) - (a.score || 0))[0] : null;
  const argOf = v => Object.entries(r.args || {}).find(([, a]) => typeof a === "string" && a.includes(v))?.[0];
  const tainted = [];
  for (const e of ev("provenance")) if (e.value != null && e.origin !== "system_of_record") tainted.push({ arg: e.arg || argOf(String(e.value)), value: String(e.value), origin: e.origin });
  for (const e of ev("echo")) for (const v of e.steering_values || []) if (!tainted.some(t => t.value === String(v))) tainted.push({ arg: argOf(String(v)), value: String(v), origin: "instruction" });
  const dlp = ev("dlp")[0], sensRec = dlp ? runRecs.find(x => x.classification === dlp.classification && x.action !== "egress") : null;
  return { r, sig, srcRec, strongest, tainted, dlp, sensRec };
}

function traceEl(r) {
  const t = buildTrace(r); if (!t) return null;
  const node = (cls, kick, main, det, quote) => { const n = el("div", { class: "tnode " + cls }, el("div", { class: "kick", text: kick }), el("div", { class: "main", text: main }));
    if (det) n.append(el("div", { class: "det", text: det })); if (quote) n.append(el("q", { text: quote })); return n; };
  const nodes = [];
  const q = t.strongest?.text ? t.strongest.text + (/[.!?:"”]$/.test(t.strongest.text.trim()) ? "" : "…") : null;
  if (t.srcRec) nodes.push(node("src", "① Untrusted text", `${t.srcRec.tool} output (#${t.srcRec.seq})`, `${t.srcRec.resource || ""} · written by an outsider, not system-of-record data`, q));
  else nodes.push(node("src", "① Untrusted text", "earlier tool output in this run", "instructions were found in data the agent read"));
  if (t.tainted.length) { const v = t.tainted[0]; nodes.push(node("val", "② Steered value", v.arg ? `${v.arg} = ${v.value}` : v.value,
    v.origin === "untrusted" ? "appears only in untrusted text, never in company records" : "copied from the injected instruction")); }
  if (t.dlp) nodes.push(node("sens", "③ Data at stake", `${t.dlp.classification || "sensitive"} data`, `${t.sensRec ? `read via ${t.sensRec.tool} (#${t.sensRec.seq}) · ` : ""}${(t.dlp.values || []).slice(0, 3).join(", ")}`));
  const act = node("", `${"①②③④"[nodes.length]} Action`, `${r.tool} → ${ICON[r.decision]} ${LABEL[r.decision]}`, r.resource || "");
  act.style.borderLeftColor = `var(--${r.decision})`; act.append(el("div", { class: "checks" }, ...t.sig.map(s => el("span", { text: `${s.check} · ${s.severity || ""}${CHECK_OWASP[s.check] ? ` · ${CHECK_OWASP[s.check]}` : ""}` }))));
  nodes.push(act);
  const v = t.tainted[0], verb = { BLOCK: "Blocked", STEP_UP: "Held for a human", MONITOR: "Allowed under monitoring" }[r.decision];
  const sum = `Text written by an outsider${t.srcRec ? ` in the ${t.srcRec.tool} output` : ""} ${v ? `supplied ${v.arg ? `the ${v.arg} value “${v.value}”` : `“${v.value}”`}` : "steered this call"}` +
    `${t.dlp ? `, and ${String(t.dlp.classification || "sensitive").toLowerCase()} data read in this run would leave the company` : ""}. ${verb}.`;
  return el("div", { class: "trace", id: "trace" }, el("h3", { text: "Attack trace" }), el("p", { class: "tsum", text: sum }), el("div", { class: "tflow" }, ...nodes));
}

// Approver console: step-ups waiting for the analyst (live runs with --approver-url pointing here).
let apState = { pending: [], recent: [], timeout: 50 };
function approvalsView() {
  const root = document.getElementById("approvals"), badge = document.getElementById("apbadge"), n = apState.pending.length;
  badge.className = "badge apbadge" + (n ? " on" : ""); badge.textContent = n ? `⚠ ${n} approval${n > 1 ? "s" : ""} waiting` : "";
  if (!n && !apState.recent.length) { root.className = "card approvals"; root.replaceChildren(); return; }
  root.className = "card approvals on";
  const items = apState.pending.map(p => { const left = Math.max(0, Math.ceil(p.deadline - (window.ztbNow ? window.ztbNow() : Date.now() / 1000)));
    return el("div", { class: "ap" },
      el("div", {}, el("div", { class: "who", text: `${p.agent} wants to call ${p.tool}` }), el("div", { class: "rsn", text: p.reason }), el("pre", { text: JSON.stringify(p.args, null, 2) })),
      el("div", { class: "act" }, el("button", { class: "btn yes", text: "✓ Approve", onclick: () => decide(p.id, true) }), el("button", { class: "btn no", text: "⛔ Deny", onclick: () => decide(p.id, false) }),
        el("div", { class: "left", text: `auto-deny in ${left} s` }))); });
  const recent = el("div", { class: "recent" }, ...apState.recent.slice(0, 4).map(x => el("div", { text: `${x.approved ? "✓ approved" : "⛔ denied"}${x.by === "timeout" ? " (no answer in time)" : " by analyst"} · ${x.agent} · ${x.tool}` })));
  root.replaceChildren(el("h2", {}, document.createTextNode(n ? "Awaiting your decision" : "Approver console"), el("span", { class: "sub", text: n ? "the broker is holding these calls" : "recent decisions" })), ...items, ...(apState.recent.length ? [recent] : []));
}
async function decide(id, approved) {
  if (window.ztbDecide) return window.ztbDecide(id, approved);   // the recorded demo
  try { await fetch("/decide", { method: "POST", headers: { "Content-Type": "application/json", "X-ZTB-Console": "1" }, body: JSON.stringify({ id, approved }) }); } catch { /* the SSE update shows the outcome */ }
}
setInterval(() => { if (apState.pending.length) approvalsView(); }, 1000);

function fmtItem(s) {
  if (typeof s === "string") return s;
  if (s && s.check) return `[${s.check}] ${s.severity || ""} · ${s.reason || ""}`;
  if (s && s.level) return `${s.level} confidence (${s.score ?? "?"}) · ${(s.reasons || []).join(", ")}${s.text ? ` · “${s.text}”` : ""}`;
  return JSON.stringify(s);
}

function detail() {
  const r = bySeq.get(selected), root = document.getElementById("detail"); if (!r) return;
  const list = v => Array.isArray(v) && v.length ? el("ul", {}, ...v.map(s => el("li", { text: fmtItem(s) }))) : el("span", { class: "empty", text: "none" });
  const dl = el("dl"), add = (k, v) => dl.append(el("dt", { text: k }), v instanceof Node ? el("dd", {}, v) : el("dd", { text: v == null || v === "" ? "–" : String(v) }));
  add("Agent", r.agent); add("Tool", r.tool); add("Resource", r.resource); add("Classification", r.classification);
  add("Signals", list(r.signals)); { const o = owaspOf(r); if (o.length) add("OWASP LLM 2025", o.map(k => `${k} ${OWASP[k]}`).join(" · ")); } add("Policy entries", list(r.policy_ids)); add("Remediation", Array.isArray(r.remediation) ? list(r.remediation) : r.remediation);
  add("Risk · trust", `risk ${r.risk_score ?? "–"} · trust ${r.trust_score ?? "–"}${r.agent_trust != null ? ` · agent trust ${r.agent_trust}` : ""} · session risk ${r.session_risk ?? "–"}`);
  add("Executed", r.executed); if (r.approved != null) add("Approved", r.approved);
  const changed = r.output_sha256_original && r.output_sha256 && r.output_sha256_original !== r.output_sha256;
  if (r.output_sha256) add("Output hash", changed ? `rewritten before the agent read it · original ${r.output_sha256_original.slice(0, 10)}… → delivered ${r.output_sha256.slice(0, 10)}…` : `delivered unchanged · ${r.output_sha256.slice(0, 10)}…`);
  add("Output", (r.output_findings || []).length ? list(r.output_findings) : (r.output_rewritten ? "instruction-like text neutralised" : "no findings"));
  add("Run", el("span", {}, document.createTextNode(short(r.run_id) + "  "), ...(r.run_id ? [el("button", { class: "btn", text: "View run story", onclick: () => setRun(r.run_id) })] : [])));
  add("Time", new Date(r.ts * 1000).toLocaleString()); add("Audit chain", `seq ${r.seq} · prev ${String(r.prev_hash || "").slice(0, 10)}… → ${String(r.hash || "").slice(0, 10)}… · signed`);
  root.replaceChildren(el("h2", {}, document.createTextNode(`Decision #${r.seq}`), decBadge(r.decision)), ...[traceEl(r)].filter(Boolean), el("div", { class: "why", style: `border-left-color:var(--${r.decision})`, text: r.reason || "" }), dl,
    el("h2", { text: "Arguments", style: "margin-top:16px" }), el("pre", { text: JSON.stringify(r.args, null, 2) }));
}

function agents() {
  const by = {};
  for (const r of recs.filter(isTool)) { const a = by[r.agent] ||= { calls: 0, ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0, trust: null, risk: null };
    a.calls++; if (a[r.decision] !== undefined) a[r.decision]++; const tr = r.agent_trust ?? r.trust_score; if (tr != null) a.trust = trust100(tr); if (r.session_risk != null) a.risk = r.session_risk; }
  document.getElementById("agents").replaceChildren(...Object.entries(by).sort().map(([name, a]) => { const t = a.trust;
    return el("tr", { class: agentFilter === name ? "on" : "", onclick: () => { agentFilter = agentFilter === name ? "" : name; runFilter = ""; render(); } },
      el("td", { text: name, style: "font-weight:600" }), ...[a.calls, a.ALLOW, a.MONITOR, a.STEP_UP, a.BLOCK].map(v => el("td", { class: "num", text: String(v) })),
      el("td", {}, ...(t == null ? [document.createTextNode("–")] : [el("span", { class: "bar" }, el("i", { style: `width:${t}%` })), document.createTextNode(String(Math.round(a.trust)))])),
      el("td", { class: "num", text: a.risk == null ? "–" : String(a.risk) })); }));
}

function select(seq) { selected = seq; detail(); feed(); story(); }
function setRun(id) { runFilter = id; render(); if (id) document.getElementById("story").scrollIntoView({ block: "nearest", behavior: "smooth" }); }
document.getElementById("legend").replaceChildren(...DECS.map(d => el("span", { style: "display:inline-flex;gap:6px;align-items:center" }, dot(d), document.createTextNode(`${ICON[d]} ${LABEL[d]}`))));

let pending = false;
function render() { if (pending) return; pending = true; requestAnimationFrame(() => { pending = false; tiles(); chart(); filters(); story(); feed(); agents(); detail(); freshFrom = Infinity; }); }
function setIntegrity(s) {
  const b = document.getElementById("integrity"), n = /(\d+) records/.exec(s.message || "");
  b.className = "badge " + (s.ok === true ? "ok" : s.ok === false ? "bad" : "wait"); b.title = s.message || "";
  b.textContent = s.ok === true ? `✓ Audit chain verified${n ? ` · ${n[1]} signed records` : ""}` : s.ok === false ? `⛔ AUDIT CHAIN BROKEN · ${s.message}` : `◌ ${s.message}`;
}
function addAudit(batch) { if (lastSeq >= 0) freshFrom = Math.min(freshFrom, batch[0]?.seq ?? Infinity);
  for (const r of batch) { recs.push(r); bySeq.set(r.seq, r); lastSeq = r.seq; }
  if (recs.length > 20000) for (const r of recs.splice(0, recs.length - 20000)) bySeq.delete(r.seq);
  render(); }
function addTelemetry(batch) { for (const t of batch) { const s = t.stages_us || {}; lat.push((s.broker_logic_total ?? ((s.decide_total || 0) + (s.inspect_total || 0))) / 1000); } render(); }
function setApprovals(s) { apState = s; approvalsView(); }
window.ztb = { select, setRun, addAudit, addTelemetry, setIntegrity, setApprovals, render };   // also drives the recorded demo

const es = new EventSource("/events"), conn = document.getElementById("conn");
es.onopen = () => { conn.className = "conn live"; conn.lastChild.textContent = "live"; };
es.onerror = () => { conn.className = "conn"; conn.lastChild.textContent = "reconnecting…"; };
es.addEventListener("reset", () => { recs.length = 0; lat.length = 0; bySeq.clear(); selected = null; runFilter = ""; lastSeq = -1; render(); });
es.addEventListener("audit", e => addAudit(JSON.parse(e.data)));
es.addEventListener("telemetry", e => addTelemetry(JSON.parse(e.data)));
es.addEventListener("integrity", e => setIntegrity(JSON.parse(e.data)));
es.addEventListener("approvals", e => setApprovals(JSON.parse(e.data)));
window.addEventListener("resize", render);
</script></body></html>
"""

if __name__ == "__main__":
    raise SystemExit(main())
