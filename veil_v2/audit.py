"""Bounded JSONL audit records with a closed metadata schema."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
from threading import RLock

from .private_files import atomic_replace_at, open_at, pin_directory, stat_at, verify_dir_fd

AUDIT_FILE = "audit.jsonl"
EVENTS = frozenset({
    "EGRESS_ALLOW", "EGRESS_BLOCK", "UNCERTAIN_COUNTED", "SINK_DENIED", "POLICY_REVOKED",
    "WORKER_VERIFIED", "WORKER_BLOCKED", "VAULT_PURGE", "GATEWAY_START", "GATEWAY_STOP",
})
FIELDS = frozenset({
    "ts", "request_id", "event", "protocol", "recipient", "policy_epoch", "latency_ms",
    "entity_counts", "payload_sha256", "reason_code", "status_code",
})
ENTITIES = frozenset({
    "ID_CARD", "PHONE", "EMAIL", "PAYMENT_CARD", "SECRET", "PERSON", "IDENT", "ADDRESS",
    "BIRTH", "DATE", "AMOUNT", "OCCUPATION", "ORG", "TITLE",
})
# Slug syntax alone would admit arbitrary names, phone numbers and credentials.
REASONS = frozenset({
    "method_or_request_forbidden", "expect_unsupported", "endpoint_forbidden", "gateway_busy",
    "detector_busy", "detector_failed", "request_rejected", "gateway_io_failed",
    "upstream_rejected", "upstream_response_rejected", "control_forbidden", "control_request",
    "sighup", "sink_rejected", "residual_identifier", "worker_failed", "source_changed",
    "isolation_unavailable", "invalid_worker_output", "expired", "send_uncertain", "client_auth_required",
})
PROTOCOLS = frozenset({"/v1/messages", "/v1/responses"})
RECIPIENTS = frozenset({"loopback", "anthropic", "openai"})
ENUM_FIELDS = {"event": EVENTS, "protocol": PROTOCOLS, "recipient": RECIPIENTS, "reason_code": REASONS}
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\+00:00")


def validate(record):
    if not isinstance(record, dict) or set(record) - FIELDS or "event" not in record:
        raise ValueError("unknown audit field")
    for key, value in record.items():
        if key in ENUM_FIELDS:
            valid = type(value) is str and value in ENUM_FIELDS[key]
        elif key in {"request_id", "payload_sha256"}:
            size = 32 if key == "request_id" else 64
            valid = type(value) is str and re.fullmatch(f"[0-9a-f]{{{size}}}", value) is not None
        elif key == "ts":
            valid = type(value) is str and TIMESTAMP.fullmatch(value) is not None
            if valid:
                datetime.fromisoformat(value)
        elif key == "entity_counts":
            valid = type(value) is dict and set(value) <= ENTITIES and all(
                type(n) is int and 0 <= n <= 2**31 - 1 for n in value.values()
            )
        elif key == "latency_ms":
            valid = type(value) in (int, float) and 0 <= value <= 2**31 - 1
        elif key == "status_code":
            valid = type(value) is int and 100 <= value <= 599
        else:
            valid = type(value) is int and 0 <= value <= 2**31 - 1
        if not valid:
            raise ValueError("invalid audit field")


class AuditLog:
    def __init__(self, path, *, max_lines=5000):
        if type(max_lines) is not int or max_lines < 1:
            raise ValueError("invalid audit line limit")
        self.path = Path(path).absolute()
        self.previous = self.path.with_name(self.path.name + ".1")
        self.lockfile = self.path.with_name(self.path.name + ".lock")
        self.max_lines = max_lines
        self.lock = RLock()
        self.directory, self.dir_fd, self.dir_identity = pin_directory(self.path.parent)
        try:
            with self._lock():
                stat_at(self.dir_fd, self.previous.name, missing_ok=True)
                os.close(open_at(self.dir_fd, self.path.name, os.O_CREAT | os.O_RDONLY))
        except BaseException:
            self.close()
            raise

    def close(self):
        with self.lock:
            if self.dir_fd is not None:
                os.close(self.dir_fd)
                self.dir_fd = None

    @contextmanager
    def _lock(self):
        with self.lock:
            if self.dir_fd is None:
                raise ValueError("audit log is closed")
            verify_dir_fd(self.dir_fd, self.directory, self.dir_identity)
            fd = open_at(self.dir_fd, self.lockfile.name, os.O_CREAT | os.O_RDWR)
            with os.fdopen(fd, "rb+") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX)
                verify_dir_fd(self.dir_fd, self.directory, self.dir_identity)
                yield

    def _read(self, path):
        try:
            fd = open_at(self.dir_fd, path.name, os.O_RDONLY)
        except FileNotFoundError:
            return []
        with os.fdopen(fd, "rb") as handle:
            return handle.readlines()

    def log(self, event, **fields):
        record = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "event": event, **fields}
        validate(record)
        line = json.dumps(record, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
        with self._lock():
            stat_at(self.dir_fd, self.previous.name, missing_ok=True)
            fd = open_at(self.dir_fd, self.path.name, os.O_RDWR | os.O_APPEND)
            with os.fdopen(fd, "rb+", buffering=0) as handle:
                existing = handle.readlines()
                if existing and not existing[-1].endswith(b"\n"):
                    # Recover an interrupted append before accepting another record.
                    existing.pop()
                    handle.truncate(sum(map(len, existing)))
                if len(existing) < self.max_lines:
                    if handle.write(line) != len(line):
                        raise OSError("short audit write")
                    os.fsync(handle.fileno())
                    return
            atomic_replace_at(self.dir_fd, self.previous.name, b"".join(existing))
            atomic_replace_at(self.dir_fd, self.path.name, line)

    def summarize(self, limit=20):
        if type(limit) is not int or not 0 <= limit <= 5000:
            raise ValueError("invalid audit summary limit")
        with self._lock():
            lines = self._read(self.previous) + self._read(self.path)
        records = []
        for line in lines:
            try:
                if not line.endswith(b"\n"):
                    continue
                record = json.loads(line)
                validate(record)
            except (ValueError, UnicodeError, RecursionError):
                continue
            records.append(record)
        events = Counter(record["event"] for record in records)
        entities = Counter()
        for record in records:
            entities.update(record.get("entity_counts", {}))
        latencies = sorted(record["latency_ms"] for record in records if "latency_ms" in record)
        return {
            "events": dict(events),
            "entity_counts": dict(entities),
            "blocked": sum(events[name] for name in ("EGRESS_BLOCK", "SINK_DENIED", "WORKER_BLOCKED")),
            "average_latency_ms": sum(latencies) / len(latencies) if latencies else 0,
            "p95_latency_ms": latencies[math.ceil(len(latencies) * .95) - 1] if latencies else 0,
            "recent": records[-limit:] if limit else [],
        }
