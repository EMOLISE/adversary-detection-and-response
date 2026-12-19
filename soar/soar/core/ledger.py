"""Append-only audit ledger.

Every action is written to the ledger twice: once when it is requested, before the
connector is called, and once when it completes. The reason for writing before the call
is that a playbook can fail mid-action, and a ledger that only records completions cannot
distinguish "we never tried" from "we tried and the connector never answered". The first
is safe to retry; the second is not.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class LedgerEntry:
    sequence: int
    timestamp: str
    run_id: str
    kind: str                      # request | result | decision | note
    payload: dict[str, Any] = field(default_factory=dict)
    previous_hash: str = ""
    entry_hash: str = ""

    def compute_hash(self) -> str:
        body = json.dumps(
            {
                "sequence": self.sequence,
                "timestamp": self.timestamp,
                "run_id": self.run_id,
                "kind": self.kind,
                "payload": self.payload,
                "previous_hash": self.previous_hash,
            },
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(body.encode()).hexdigest()


class AuditLedger:
    """In-memory hash-chained ledger with optional durable append.

    The hash chain is not a blockchain and does not pretend to be tamper-proof against an
    adversary with write access to the store. It exists so that accidental truncation or
    reordering of the ledger is detectable, which is the realistic failure mode.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self._entries: list[LedgerEntry] = []
        self._lock = threading.Lock()
        self._path = Path(path) if path else None
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, run_id: str, kind: str, payload: dict[str, Any]) -> LedgerEntry:
        with self._lock:
            previous = self._entries[-1].entry_hash if self._entries else ""
            entry = LedgerEntry(
                sequence=len(self._entries),
                timestamp=_utcnow(),
                run_id=run_id,
                kind=kind,
                payload=payload,
                previous_hash=previous,
            )
            entry.entry_hash = entry.compute_hash()
            self._entries.append(entry)
            if self._path:
                with self._path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(asdict(entry), default=str) + "\n")
            return entry

    def verify(self) -> bool:
        """Return True when the chain is internally consistent."""
        previous = ""
        for entry in self._entries:
            if entry.previous_hash != previous:
                return False
            if entry.entry_hash != entry.compute_hash():
                return False
            previous = entry.entry_hash
        return True

    def for_run(self, run_id: str) -> list[LedgerEntry]:
        return [e for e in self._entries if e.run_id == run_id]

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[LedgerEntry]:
        return iter(self._entries)
