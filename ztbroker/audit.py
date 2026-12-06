# Copyright 2026 The ZeroTrust broker team. Licensed under the Apache License, Version 2.0.
"""Tamper-evident audit log: append-only JSON Lines, SHA-256 hash chain, Ed25519 signature on every record, and a
signed chain head anchored in a sidecar file.

Record integrity fields:
  seq        0, 1, 2, ... (gaps and swaps are detected)
  prev_hash  hash of the previous record ("0"*64 for the first)
  hash       SHA-256( prev_hash || canonical_json(record without hash/sig) )
  sig        Ed25519 signature over the hash, hex

What each tamper does and what catches it:
  modify a field, keep integrity fields     -> hash mismatch
  modify a field AND recompute the hash     -> signature invalid (attacker lacks the private key)
  delete / insert / reorder records         -> seq discontinuity and prev_hash mismatch
  truncate the tail                         -> the signed head (audit.jsonl.head) names a later seq/hash
  replace the whole log + head + .pub       -> only detected if the verifier pins the public key
                                               (--pubkey / ZT_AUDIT_PUBKEY), which is why we print it at startup

Writes never block a tool call: records go to a queue; one writer thread assigns seq, chains, signs, appends and
fsyncs in batches (group commit), then rewrites the head file atomically. The queue is unbounded by design: an audit
record is never dropped. CLI:

  python -m ztbroker.audit verify audit/audit.jsonl [--pubkey HEX]
  python -m ztbroker.audit export audit/audit.jsonl > audit.ecs.ndjson     (ECS-style, SIEM-ready)
  python -m ztbroker.audit view audit/audit.jsonl [--tail 30]              (human-readable)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_PREV = "0" * 64
INTEGRITY = ("hash", "sig")


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def chain_hash(prev_hash: str, record: dict) -> str:
    return hashlib.sha256(prev_hash.encode() + canonical(record)).hexdigest()


def head_message(seq: int, h: str) -> bytes:
    return f"ztbroker-audit-head:{seq}:{h}".encode()


def load_or_create_key(key_dir: str) -> Ed25519PrivateKey:
    d = Path(key_dir)
    d.mkdir(parents=True, exist_ok=True)
    path = d / "audit_ed25519.key"
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)  # type: ignore[return-value]
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _signed_by(rec: dict, pubkey_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).verify(
            bytes.fromhex(rec.get("sig", "")), bytes.fromhex(rec.get("hash", "")))
        return True
    except (InvalidSignature, ValueError):
        return False


def _last_line(path: Path, chunk: int = 65536) -> bytes:
    """The last complete non-empty line, reading backwards in chunks until one is certainly whole."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos, buf = f.tell(), b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
            lines = [ln for ln in buf.split(b"\n") if ln.strip()]
            if len(lines) >= 2 or (pos == 0 and lines):
                return lines[-1]
    raise ValueError("audit log has no complete line")


class AuditWriter:
    def __init__(self, path: str, key_dir: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = load_or_create_key(key_dir)
        self.pubkey = pub_hex(self.key)
        # The .pub sidecar lists every key that ever signed this log (one per line), oldest first.
        side = Path(f"{self.path}.pub")
        keys = [k.strip() for k in side.read_text().splitlines() if k.strip()] if side.exists() else []
        if self.pubkey not in keys:
            side.write_text("\n".join(keys + [self.pubkey]) + "\n")
        self.seq, self.prev, last = self._recover()
        self._q: queue.Queue = queue.Queue()
        self._fh = open(self.path, "a", encoding="utf-8")
        self._t = threading.Thread(target=self._run, name="zt-audit-writer", daemon=True)
        self._t.start()
        self.written = 0
        self.write_errors = 0
        if last is not None and not _signed_by(last, self.pubkey):
            # Restarted with a different signing key (e.g. an ephemeral key dir): say so, signed by the new key, so
            # the verifier can follow the chain across the restart (review F-15).
            self.append({"ts": time.time(), "run_id": "", "agent": "system", "tool": "_broker.key_rotation",
                         "decision": "ALLOW", "reason": "Signing key changed after a broker restart.",
                         "new_pubkey": self.pubkey})

    def _recover(self) -> tuple[int, str, dict | None]:
        """Continue an existing chain after a restart: next seq and last hash from the last complete line, however
        long it is (review F-16)."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS_PREV, None
        last = _last_line(self.path)
        rec = json.loads(last)
        return int(rec["seq"]) + 1, rec["hash"], rec

    def append(self, record: dict) -> None:
        self._q.put(record)

    def flush(self, timeout: float = 5.0) -> None:
        done = threading.Event()
        self._q.put(done)
        done.wait(timeout)

    def _run(self) -> None:
        while True:
            batch = [self._q.get()]
            while True:  # group commit: take everything already queued
                try:
                    batch.append(self._q.get_nowait())
                except queue.Empty:
                    break
            events = [b for b in batch if isinstance(b, threading.Event)]
            records = [b for b in batch if isinstance(b, dict)]
            try:
                if records:
                    lines = []
                    for rec in records:
                        rec = {**rec, "seq": self.seq, "prev_hash": self.prev}
                        h = chain_hash(self.prev, rec)
                        rec["hash"] = h
                        rec["sig"] = self.key.sign(bytes.fromhex(h)).hex()
                        lines.append(json.dumps(rec, separators=(",", ":"), ensure_ascii=False, default=str))
                        self.prev, self.seq = h, self.seq + 1
                    self._fh.write("\n".join(lines) + "\n")
                    self._fh.flush()
                    os.fsync(self._fh.fileno())
                    self._write_head()
                    self.written += len(records)
            except Exception as e:  # noqa: BLE001  (never kill the writer; surface loudly)
                self.write_errors += 1
                print(f"AUDIT WRITE ERROR: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            for ev in events:
                ev.set()

    def _write_head(self) -> None:
        last = self.seq - 1
        head = {"seq": last, "hash": self.prev, "sig": self.key.sign(head_message(last, self.prev)).hex(),
                "pubkey": self.pubkey, "ts": time.time()}
        tmp = Path(f"{self.path}.head.tmp")
        tmp.write_text(json.dumps(head))
        os.replace(tmp, f"{self.path}.head")


# --------------------------------------------------------------------------------------------- verification
def verify(path: str, pubkey_hex: str | None = None) -> tuple[bool, str]:
    """Trusted keys: --pubkey / ZT_AUDIT_PUBKEY (comma-separated, pinned), else the .pub sidecar (one per line).
    The first record fixes the signing key; it may change only at a `_broker.key_rotation` record that is itself
    signed by the new key and names it, and only to another trusted key."""
    p = Path(path)
    pinned = pubkey_hex or os.environ.get("ZT_AUDIT_PUBKEY")
    if pinned:
        trusted = [k.strip() for k in pinned.split(",") if k.strip()]
        source = "pinned"
    else:
        side = Path(f"{p}.pub")
        if not side.exists():
            return False, "no public key: pass --pubkey, set ZT_AUDIT_PUBKEY, or keep the .pub sidecar"
        trusted = [k.strip() for k in side.read_text().splitlines() if k.strip()]
        source = "from the .pub sidecar (not pinned)"
    try:
        keys = {k: Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for k in trusted}
    except ValueError as e:
        return False, f"bad public key: {e}"
    current: str | None = None
    prev, expected_seq = GENESIS_PREV, 0  # a log must start at the genesis record (seq 0)
    n = 0
    rotations = 0
    with open(p, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {lineno}: not valid JSON"
            seq = rec.get("seq")
            where = f"line {lineno} (seq {seq})"
            if seq != expected_seq:
                return False, f"{where}: expected seq {expected_seq} (record deleted, inserted or reordered)"
            if rec.get("prev_hash") != prev:
                return False, f"{where}: prev_hash does not match the previous record (chain broken)"
            if chain_hash(prev, rec) != rec.get("hash"):
                return False, f"{where}: content does not match its hash (record modified)"
            if current is None:  # genesis: whichever trusted key signed it
                current = next((k for k in keys if _signed_by(rec, k)), None)
                if current is None:
                    return False, f"{where}: signature invalid (not signed by any trusted key)"
            elif not _signed_by(rec, current):
                new = rec.get("new_pubkey")
                if rec.get("tool") == "_broker.key_rotation" and new in keys and _signed_by(rec, new):
                    current, rotations = new, rotations + 1
                else:
                    return False, f"{where}: signature invalid (hash recomputed without the signing key, or wrong key)"
            prev, expected_seq, n = rec["hash"], seq + 1, n + 1
    head_path = Path(f"{p}.head")
    if head_path.exists():
        head = json.loads(head_path.read_text())
        try:
            keys[current or trusted[0]].verify(bytes.fromhex(head["sig"]), head_message(head["seq"], head["hash"]))
        except (InvalidSignature, ValueError, KeyError):
            return False, "head file signature invalid"
        if head["seq"] != expected_seq - 1 or head["hash"] != prev:
            return False, (f"log ends at seq {expected_seq - 1} but the signed head records seq {head['seq']}"
                           " (records removed from the end: truncation)")
        anchored = "head anchored"
    else:
        anchored = "no head file: truncation cannot be detected"
    rot = f", {rotations} key rotation(s)" if rotations else ""
    return True, f"OK: {n} records, chain and signatures valid, {anchored}{rot}, keys {source}"


# --------------------------------------------------------------------------------------------- export / view
def to_ecs(rec: dict) -> dict:
    """Map a record to Elastic Common Schema-style fields for SIEM ingestion."""
    ts = rec.get("ts")
    iso = datetime.fromtimestamp(ts, UTC).isoformat() if isinstance(ts, (int, float)) else ts
    outcome = {"ALLOW": "success", "MONITOR": "success", "STEP_UP": "unknown", "BLOCK": "failure"}
    return {
        "@timestamp": iso,
        "event": {"kind": "event", "category": ["intrusion_detection", "iam"], "action": rec.get("tool"),
                  "outcome": outcome.get(rec.get("decision"), "unknown"), "sequence": rec.get("seq"),
                  "risk_score": rec.get("risk_score"), "reason": rec.get("reason")},
        "user": {"name": rec.get("agent")},
        "trace": {"id": rec.get("run_id")},
        "rule": {"name": rec.get("policy_ids"), "ruleset": "ztbroker"},
        "ztbroker": {k: rec.get(k) for k in ("decision", "resource", "action", "classification", "signals",
                                              "remediation", "approved", "executed", "trust_score", "args",
                                              "timings_ms")},
        "hash": {"sha256": rec.get("hash")},
    }


def view(path: str, tail: int) -> None:
    lines = Path(path).read_text().splitlines()[-tail:]
    for line in lines:
        r = json.loads(line)
        ts = datetime.fromtimestamp(r["ts"], UTC).strftime("%H:%M:%S") if isinstance(r.get("ts"), float) else r.get("ts")
        print(f"#{r['seq']:<5} {ts} {r.get('agent', ''):9} {r.get('tool', ''):22} {r.get('decision', ''):8} "
              f"risk={r.get('risk_score', 0):<3} {r.get('reason', '')[:110]}")


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m ztbroker.audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("log")
    v.add_argument("--pubkey")
    e = sub.add_parser("export")
    e.add_argument("log")
    w = sub.add_parser("view")
    w.add_argument("log")
    w.add_argument("--tail", type=int, default=40)
    a = ap.parse_args()
    if a.cmd == "verify":
        ok, msg = verify(a.log, a.pubkey)
        print(msg)
        return 0 if ok else 1
    if a.cmd == "export":
        for line in Path(a.log).read_text().splitlines():
            if line.strip():
                print(json.dumps(to_ecs(json.loads(line)), default=str))
        return 0
    view(a.log, a.tail)
    return 0


if __name__ == "__main__":
    sys.exit(main())
