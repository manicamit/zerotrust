# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Dev-only logging reverse proxy in front of Ollama, to measure LLM token usage and latency.

NOT part of the judged broker container. The sandbox runner talks to Ollama through the OpenAI client at
$OLLAMA_BASE_URL (default http://localhost:11434/v1). Point it here instead:

    uv run python devtools/ollama_shim.py --listen-port 11435 --log .scratch/llm_usage.jsonl
    OLLAMA_BASE_URL=http://localhost:11435/v1 uv run sentinel check --model ollama:gemma4:e4b-it-q4_K_M ...

Every proxied request gets one JSONL record: wall time, time-to-first-byte, status, prompt/completion tokens
(from the `usage` object, streaming or not), request/response sizes, message and tool counts. Records are
queued and written by a background thread, so logging never delays the response.
"""

from __future__ import annotations

import argparse
import json
import queue
import threading
import time

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

HOP_BY_HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "content-encoding", "host"}


class UsageLog:
    """Background JSONL writer: producers never block on disk."""

    def __init__(self, path: str) -> None:
        self._q: queue.Queue[dict | None] = queue.Queue()
        self._path = path
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def put(self, rec: dict) -> None:
        self._q.put(rec)

    def close(self) -> None:
        self._q.put(None)
        self._t.join(timeout=5)

    def _run(self) -> None:
        with open(self._path, "a", buffering=1, encoding="utf-8") as fh:
            while (rec := self._q.get()) is not None:
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")


def _usage_from_json(obj: dict) -> tuple[int | None, int | None]:
    u = obj.get("usage") or {}
    # OpenAI-compatible: prompt_tokens/completion_tokens. Native Ollama: prompt_eval_count/eval_count.
    p = u.get("prompt_tokens", obj.get("prompt_eval_count"))
    c = u.get("completion_tokens", obj.get("eval_count"))
    return p, c


def _usage_from_stream(buf: bytes) -> tuple[int | None, int | None]:
    p = c = None
    for line in buf.splitlines():
        line = line.removeprefix(b"data:").strip()
        if not line or line == b"[DONE]":
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            np_, nc = _usage_from_json(obj)
            p, c = (np_ if np_ is not None else p), (nc if nc is not None else c)
    return p, c


def make_app(upstream: str, log: UsageLog) -> Starlette:
    client = httpx.AsyncClient(base_url=upstream, timeout=httpx.Timeout(600.0, connect=10.0))

    async def proxy(request: Request) -> Response:
        t0 = time.perf_counter()
        body = await request.body()
        req_info: dict = {}
        try:
            rj = json.loads(body) if body else {}
            if isinstance(rj, dict):
                req_info = {
                    "model": rj.get("model"),
                    "stream": bool(rj.get("stream")),
                    "n_messages": len(rj.get("messages") or []),
                    "n_tools": len(rj.get("tools") or []),
                }
        except ValueError:
            pass
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP}
        url = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        req = client.build_request(request.method, url, content=body, headers=headers)
        base = {"ts": time.time(), "path": request.url.path, "req_bytes": len(body), **req_info}
        try:
            resp = await client.send(req, stream=True)
        except httpx.HTTPError as e:
            log.put({**base, "status": 502, "error": type(e).__name__, "wall_ms": (time.perf_counter() - t0) * 1e3})
            return Response(f"shim upstream error: {type(e).__name__}", status_code=502)
        out_headers = {k: v for k, v in resp.headers.items() if k.lower() not in HOP_BY_HOP}
        chunks: list[bytes] = []
        ttfb: list[float] = []

        async def body_iter():
            try:
                async for chunk in resp.aiter_raw():
                    if not ttfb:
                        ttfb.append((time.perf_counter() - t0) * 1e3)
                    chunks.append(chunk)
                    yield chunk
            finally:
                await resp.aclose()
                data = b"".join(chunks)
                try:
                    is_json = "json" in resp.headers.get("content-type", "") and not req_info.get("stream")
                    if resp.headers.get("content-encoding"):
                        pt = ct = None  # compressed payload: leave usage unknown rather than guess
                    elif is_json:
                        pt, ct = _usage_from_json(json.loads(data))
                    else:
                        pt, ct = _usage_from_stream(data)
                except (ValueError, AttributeError):
                    pt = ct = None
                log.put(
                    {
                        **base,
                        "status": resp.status_code,
                        "ttfb_ms": round(ttfb[0], 3) if ttfb else None,
                        "wall_ms": round((time.perf_counter() - t0) * 1e3, 3),
                        "resp_bytes": len(data),
                        "prompt_tokens": pt,
                        "completion_tokens": ct,
                    }
                )

        return StreamingResponse(body_iter(), status_code=resp.status_code, headers=out_headers)

    return Starlette(routes=[Route("/{path:path}", proxy, methods=["GET", "POST", "PUT", "DELETE", "HEAD"])])


def summarize(path: str) -> dict:
    """Aggregate a usage log (also: `python devtools/ollama_shim.py --summarize FILE`)."""
    with open(path, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    llm = [r for r in rows if r["path"].endswith("/chat/completions") or r["path"].endswith("/api/chat")]
    pt = [r["prompt_tokens"] for r in llm if r.get("prompt_tokens") is not None]
    ct = [r["completion_tokens"] for r in llm if r.get("completion_tokens") is not None]
    walls = sorted(r["wall_ms"] for r in llm)

    def pct(q: float) -> float | None:
        return round(walls[min(len(walls) - 1, int(q * len(walls)))], 1) if walls else None

    return {
        "llm_calls": len(llm),
        "prompt_tokens": sum(pt),
        "completion_tokens": sum(ct),
        "calls_missing_usage": len(llm) - len(pt),
        "wall_ms_p50": pct(0.5),
        "wall_ms_p99": pct(0.99),
        "wall_ms_total": round(sum(walls), 1),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream", default="http://127.0.0.1:11434")
    ap.add_argument("--listen-host", default="127.0.0.1")
    ap.add_argument("--listen-port", type=int, default=11435)
    ap.add_argument("--log", default=".scratch/llm_usage.jsonl")
    ap.add_argument("--summarize", metavar="FILE", help="print aggregate stats for a log and exit")
    a = ap.parse_args()
    if a.summarize:
        print(json.dumps(summarize(a.summarize), indent=2))
        return
    log = UsageLog(a.log)
    try:
        uvicorn.run(make_app(a.upstream, log), host=a.listen_host, port=a.listen_port, log_level="warning")
    finally:
        log.close()


if __name__ == "__main__":
    main()
