"""Append-only, hash-chained audit log (JSON Lines).

Every record stores the SHA-256 of the previous record, so editing or deleting
a line breaks the chain and `verify_chain` reports where. This gives
tamper-evidence in the app layer. In production, ship the same records to
write-once storage (for example S3 Object Lock) or a Snowflake table that the
agent role can only INSERT into.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev_hash: str, body: dict) -> str:
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + payload).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = json.loads(line)["hash"]
        return last

    def write(self, event: str, request_id: str, **fields) -> dict:
        with self._lock:
            body = {"ts": round(time.time(), 3), "event": event, "request_id": request_id, **fields}
            prev = self._last_hash()
            record = {**body, "prev_hash": prev, "hash": _digest(prev, body)}
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
            return record

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]


def verify_chain(path: str | Path) -> tuple[bool, int | None]:
    """Return (ok, first_bad_line_number). Line numbers start at 1."""
    prev = GENESIS
    with Path(path).open("r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            stored_hash = record.pop("hash", None)
            stored_prev = record.pop("prev_hash", None)
            if stored_prev != prev or stored_hash != _digest(prev, record):
                return False, n
            prev = stored_hash
    return True, None
