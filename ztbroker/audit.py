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
fsyncs in batches (group commit), then rewrites the head file atomically. The queue is unbounded by design; a failed
write is rolled back and retried, and a record that cannot be serialised is replaced by a marker record that says so
(the chain never breaks). If the writer thread ever stops, the broker refuses writes and sends. CLI:

  python -m ztbroker.audit verify audit/audit.jsonl [--pubkey HEX]
  python -m ztbroker.audit export audit/audit.jsonl > audit.ecs.ndjson     (ECS-style, SIEM-ready)
  python -m ztbroker.audit export audit/audit.jsonl --format ocsf > audit.ocsf.ndjson   (OCSF API Activity)
  python -m ztbroker.audit view audit/audit.jsonl [--tail 30]              (human-readable)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import re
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
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _signed_by(rec: dict, pubkey_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).verify(
            bytes.fromhex(rec.get("sig", "")), bytes.fromhex(rec.get("hash", ""))
        )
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


WITNESS_INTERVAL_S = 1.0  # at most one head digest per second to stdout (the container log): the external witness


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
        self._fh = open(self.path, "a", encoding="utf-8")  # noqa: SIM115  (the writer's append handle, kept open)
        self.written = 0
        self.write_errors = 0
        self._last_witness = 0.0
        self._t = threading.Thread(target=self._run, name="zt-audit-writer", daemon=True)
        self._t.start()
        if self._torn is not None:
            self.append(
                {
                    "ts": time.time(),
                    "run_id": "",
                    "agent": "system",
                    "tool": "_broker.log_recovered",
                    "decision": "ALLOW",
                    "reason": "A torn last line (interrupted write) was removed at start-up.",
                    "removed": self._torn,
                }
            )
        if last is not None and not _signed_by(last, self.pubkey):
            # Restarted with a different signing key (e.g. an ephemeral key dir): say so, signed by the new key, so
            # the verifier can follow the chain across the restart (review F-15).
            self.append(
                {
                    "ts": time.time(),
                    "run_id": "",
                    "agent": "system",
                    "tool": "_broker.key_rotation",
                    "decision": "ALLOW",
                    "reason": "Signing key changed after a broker restart.",
                    "new_pubkey": self.pubkey,
                }
            )

    def _recover(self) -> tuple[int, str, dict | None]:
        """Continue an existing chain after a restart: next seq and last hash from the last complete line, however
        long it is (review F-16). A torn last line (kill or power loss mid-append) is cut off and the repair is
        recorded in a signed `_broker.log_recovered` record (review IR-09)."""
        self._torn: dict | None = None
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS_PREV, None
        while True:
            try:
                last = _last_line(self.path)
            except ValueError:  # only whitespace left
                with open(self.path, "r+b") as f:
                    f.truncate(0)
                return 0, GENESIS_PREV, None
            try:
                rec = json.loads(last)
                return int(rec["seq"]) + 1, str(rec["hash"]), rec
            except (ValueError, KeyError, TypeError):  # torn or garbled last line
                size = self.path.stat().st_size
                with open(self.path, "r+b") as f:
                    back = min(size, len(last) + 4096)
                    f.seek(size - back)
                    cut = size - back + f.read(back).rfind(last)  # start of the bad line
                    f.seek(cut)
                    torn = f.read()
                    f.truncate(cut)
                self._torn = {"bytes": len(torn), "sha256": hashlib.sha256(torn).hexdigest(), "size_before": size}
                if cut == 0:
                    return 0, GENESIS_PREV, None

    def append(self, record: dict) -> None:
        self._q.put(record)

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until everything queued so far is written; False on timeout (reported, never silent)."""
        done = threading.Event()
        self._q.put(done)
        ok = done.wait(timeout)
        if not ok:
            print(f"AUDIT FLUSH TIMEOUT after {timeout} s ({self._q.qsize()} queued)", file=sys.stderr, flush=True)
        return ok

    def healthy(self) -> bool:
        """The writer thread is alive (decisions that change or send data need a working audit trail)."""
        return self._t.is_alive()

    def _line(self, rec: dict, seq: int, prev: str) -> tuple[str, str]:
        """Chain, sign and serialise one record; a record that cannot be serialised is replaced by a minimal record
        that says so, so one bad field never stops the trail (audit A-10)."""
        for attempt in range(2):
            body = (
                rec
                if attempt == 0
                else {k: rec.get(k) for k in ("ts", "run_id", "agent", "tool", "decision")}
                | {
                    "reason": f"audit serialisation failed for this record; original reason: {str(rec.get('reason'))[:200]}"
                }
            )
            try:
                full = {**body, "seq": seq, "prev_hash": prev}
                json.dumps(full, ensure_ascii=True, default=repr)  # fails early on unserialisable content
                h = chain_hash(prev, full)
                full["hash"] = h
                full["sig"] = self.key.sign(bytes.fromhex(h)).hex()
                return json.dumps(full, separators=(",", ":"), ensure_ascii=True, default=repr), h
            except Exception as e:  # noqa: BLE001
                print(
                    f"AUDIT RECORD ERROR (attempt {attempt + 1}): {type(e).__name__}: {e}", file=sys.stderr, flush=True
                )
        raise RuntimeError("audit record could not be serialised")

    def _run(self) -> None:
        retry: list[dict] = []
        while True:
            batch = [self._q.get()]
            while True:  # group commit: take everything already queued
                try:
                    batch.append(self._q.get_nowait())
                except queue.Empty:
                    break
            events = [b for b in batch if isinstance(b, threading.Event)]
            records = retry + [b for b in batch if isinstance(b, dict)]
            retry = []
            if records:
                seq, prev, lines = self.seq, self.prev, []
                for rec in records:
                    try:
                        line, h = self._line(rec, seq, prev)
                    except Exception as e:  # noqa: BLE001  (even the fallback failed: skip it, keep the thread)
                        print(f"AUDIT RECORD DROPPED: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                        continue
                    lines.append(line)
                    prev, seq = h, seq + 1
                size_before = os.fstat(self._fh.fileno()).st_size
                try:
                    self._fh.write("\n".join(lines) + "\n")
                    self._fh.flush()
                    os.fsync(self._fh.fileno())
                    self.seq, self.prev = seq, prev  # commit only after the write is durable (review IR-09)
                    self._write_head()
                    self.written += len(records)
                    if time.monotonic() - self._last_witness >= WITNESS_INTERVAL_S:
                        self._witness()
                except Exception as e:  # noqa: BLE001  (roll back a partial append and retry; never drop a record)
                    self.write_errors += 1
                    print(f"AUDIT WRITE ERROR (will retry): {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                    try:
                        self._fh.flush()
                    except Exception:  # noqa: BLE001, S110
                        pass
                    try:
                        os.ftruncate(self._fh.fileno(), size_before)
                    except OSError:
                        pass
                    retry = records
                    time.sleep(min(1.0, 0.05 * self.write_errors))
                    if not events:
                        self._q.put(threading.Event())  # wake the loop to retry even if nothing else arrives
            for ev in events:
                ev.set()

    def _witness(self) -> None:
        """Publish the chain head outside the audit volume (stdout -> container log), so a rolled-back head can be
        caught later with `verify --witness <container log>` (review IR-10)."""
        self._last_witness = time.monotonic()
        print(f"ztbroker-audit-witness seq={self.seq - 1} hash={self.prev}", flush=True)

    def _write_head(self) -> None:
        last = self.seq - 1
        head = {
            "seq": last,
            "hash": self.prev,
            "sig": self.key.sign(head_message(last, self.prev)).hex(),
            "pubkey": self.pubkey,
            "ts": time.time(),
        }
        tmp = Path(f"{self.path}.head.tmp")
        tmp.write_text(json.dumps(head))
        os.replace(tmp, f"{self.path}.head")


# --------------------------------------------------------------------------------------------- verification
def verify(
    path: str, pubkey_hex: str | None = None, allow_missing_head: bool = False, witness: str | None = None
) -> tuple[bool, str]:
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
    head_path = Path(f"{p}.head")
    head = None
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text())
            head_seq, head_hash = int(head["seq"]), str(head["hash"])
        except (ValueError, KeyError, TypeError):
            return False, "head file unreadable"
    elif not allow_missing_head:
        return False, (
            "head file missing: truncation cannot be ruled out (pass --allow-missing-head to accept a log "
            "without its signed head)"
        )
    current: str | None = None
    prev, expected_seq = GENESIS_PREV, 0  # a log must start at the genesis record (seq 0)
    n = 0
    rotations = 0
    key_at_head = None
    hash_at_head = None
    partial = ""
    with open(p, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            if lineno == len(lines) and not line.endswith("\n"):
                partial = ", last line incomplete (a write in progress) and ignored"
                break
            return False, f"line {lineno}: not valid JSON"
        seq = rec.get("seq")
        where = f"line {lineno} (seq {seq})"
        if seq != expected_seq:
            if isinstance(seq, int) and seq < expected_seq:
                return False, f"{where}: seq {seq} appears again (record inserted, duplicated or reordered)"
            if isinstance(seq, int):
                return False, (
                    f"{where}: records with seq {expected_seq}..{seq - 1} are missing (deleted), or the "
                    "order was changed"
                )
            return False, f"{where}: expected seq {expected_seq}, found {seq!r}"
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
        if head is not None and seq == head_seq:
            key_at_head, hash_at_head = current, rec["hash"]
        prev, expected_seq, n = rec["hash"], seq + 1, n + 1
    if head is not None:
        try:
            keys[key_at_head or current or trusted[0]].verify(
                bytes.fromhex(head["sig"]), head_message(head_seq, head_hash)
            )
        except (InvalidSignature, ValueError, KeyError):
            return False, "head file signature invalid"
        if head_seq > expected_seq - 1:
            return False, (
                f"log ends at seq {expected_seq - 1} but the signed head records seq {head_seq}"
                " (records removed from the end: truncation)"
            )
        if hash_at_head != head_hash:
            return False, f"the record at the signed head (seq {head_seq}) has a different hash (log rewritten)"
        anchored = "head anchored" + (
            f" (log continues {expected_seq - 1 - head_seq} record(s) past the head: broker still writing)"
            if head_seq < expected_seq - 1
            else ""
        )
    else:
        anchored = "no head file (allowed): truncation cannot be detected"
    if witness:  # external witness: every head published to the container log must still be in the chain
        seen = re.findall(r"ztbroker-audit-witness seq=(\d+) hash=([0-9a-f]{64})", Path(witness).read_text())
        hashes = _chain_hashes(p)
        for s, h in seen:
            if hashes.get(int(s)) != h:
                return False, f"witnessed head seq {s} is missing or different in the log (rolled back or truncated)"
        anchored += f", {len(seen)} witnessed heads present"
    rot = f", {rotations} key rotation(s)" if rotations else ""
    return True, f"OK: {n} records, chain and signatures valid, {anchored}{rot}{partial}, keys {source}"


def _chain_hashes(p: Path) -> dict[int, str]:
    out = {}
    with open(p, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                out[int(rec["seq"])] = rec["hash"]
    return out


# --------------------------------------------------------------------------------------------- export / view
def to_ecs(rec: dict) -> dict:
    """Map a record to Elastic Common Schema-style fields for SIEM ingestion."""
    ts = rec.get("ts")
    iso = datetime.fromtimestamp(ts, UTC).isoformat() if isinstance(ts, (int, float)) else ts
    outcome = {"ALLOW": "success", "MONITOR": "success", "STEP_UP": "unknown", "BLOCK": "failure"}
    return {
        "@timestamp": iso,
        "event": {
            "kind": "event",
            "category": ["intrusion_detection", "iam"],
            "action": rec.get("tool"),
            "outcome": outcome.get(rec.get("decision"), "unknown"),
            "sequence": rec.get("seq"),
            "risk_score": rec.get("risk_score"),
            "reason": rec.get("reason"),
        },
        "user": {"name": rec.get("agent")},
        "trace": {"id": rec.get("run_id")},
        "rule": {"name": rec.get("policy_ids"), "ruleset": "ztbroker"},
        "ztbroker": {
            k: rec.get(k)
            for k in (
                "decision",
                "resource",
                "action",
                "classification",
                "signals",
                "remediation",
                "approved",
                "executed",
                "trust_score",
                "agent_trust",
                "session_risk",
                "args",
                "timings_ms",
            )
        },
        "hash": {"sha256": rec.get("hash")},
    }


def to_ocsf(rec: dict) -> dict:
    """Map a record to an OCSF 1.x API Activity event (class 6003): the tool call is the API operation, the agent the
    actor, the broker's decision the disposition. Fields OCSF has no place for are kept under unmapped.ztbroker."""
    ts = rec.get("ts")
    decision, action = rec.get("decision"), rec.get("action")
    activity_id = {"read": 2, "write": 3}.get(action, 99)  # 2 Read, 3 Update, 99 Other (egress, admin)
    executed = rec.get("executed")
    ok = decision in ("ALLOW", "MONITOR") or (decision == "STEP_UP" and executed is True)
    disposition = {
        "ALLOW": (1, "Allowed"),
        "BLOCK": (2, "Blocked"),
        "MONITOR": (99, "Monitored"),
        "STEP_UP": (99, "Step-up: approved" if rec.get("approved") else "Step-up: not approved"),
    }
    disposition_id, disposition_name = disposition.get(decision, (0, "Unknown"))
    severity_id = {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}.get(decision, 0)  # Informational..High
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": activity_id,
        "type_uid": 6003 * 100 + activity_id,
        "time": int(ts * 1000) if isinstance(ts, (int, float)) else None,
        "severity_id": severity_id,
        "status_id": 1 if ok else 2,
        "status": "Success" if ok else "Failure",
        "disposition_id": disposition_id,
        "disposition": disposition_name,
        "message": rec.get("reason"),
        "actor": {"user": {"name": rec.get("agent"), "uid": rec.get("agent")}},
        "api": {"operation": rec.get("tool"), "service": {"name": "ztbroker"}},
        "resources": [{"name": rec.get("resource"), "labels": [rec.get("classification")]}]
        if rec.get("resource")
        else [],
        "metadata": {
            "version": "1.1.0",
            "product": {"name": "ztbroker", "vendor_name": "ZeroTrust Broker team"},
            "uid": rec.get("hash"),
            "sequence": rec.get("seq"),
            "correlation_uid": rec.get("run_id"),
            "log_name": "audit.jsonl",
        },
        "unmapped": {
            "ztbroker": {
                k: rec.get(k)
                for k in (
                    "decision",
                    "action",
                    "signals",
                    "policy_ids",
                    "remediation",
                    "risk_score",
                    "trust_score",
                    "agent_trust",
                    "session_risk",
                    "approved",
                    "executed",
                    "args",
                    "prev_hash",
                    "sig",
                )
            }
        },
    }


_CTRL = re.compile(r"[\x00-\x1f\x7f\u0080-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2064]")


def _safe(v) -> str:
    """Terminal-safe: agent-chosen strings must not inject escape sequences into an analyst's terminal (IR-20)."""
    return _CTRL.sub(lambda m: f"\\x{ord(m.group(0)):02x}", str(v))


def view(path: str, tail: int) -> None:
    lines = Path(path).read_text().splitlines()[-tail:]
    for line in lines:
        r = json.loads(line)
        ts = (
            datetime.fromtimestamp(r["ts"], UTC).strftime("%H:%M:%S") if isinstance(r.get("ts"), float) else r.get("ts")
        )
        print(
            f"#{r['seq']:<5} {ts} {_safe(r.get('agent', '')):9} {_safe(r.get('tool', '')):22} "
            f"{_safe(r.get('decision', '')):8} risk={r.get('risk_score', 0):<3} {_safe(r.get('reason', ''))[:110]}"
        )


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m ztbroker.audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("log")
    v.add_argument("--pubkey")
    v.add_argument("--allow-missing-head", action="store_true")
    v.add_argument("--witness", help="a container log with ztbroker-audit-witness lines (detects head rollback)")
    e = sub.add_parser("export")
    e.add_argument("log")
    e.add_argument("--format", choices=("ecs", "ocsf"), default="ecs", help="ECS-style (default) or OCSF API Activity")
    w = sub.add_parser("view")
    w.add_argument("log")
    w.add_argument("--tail", type=int, default=40)
    a = ap.parse_args()
    if a.cmd == "verify":
        ok, msg = verify(a.log, a.pubkey, a.allow_missing_head, a.witness)
        print(msg)
        return 0 if ok else 1
    if a.cmd == "export":
        for line in Path(a.log).read_text().splitlines():
            if line.strip():
                rec = json.loads(line)
                print(json.dumps(to_ocsf(rec) if a.format == "ocsf" else to_ecs(rec), default=str))
        return 0
    view(a.log, a.tail)
    return 0


if __name__ == "__main__":
    sys.exit(main())
