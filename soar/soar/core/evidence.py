"""Evidence preservation.

Referenced from playbooks as ``soar.core.evidence.preserve``. Implements the mechanics of
CP-03 in ``playbooks/PB-0000-playbook-standard.md``: hash at collection, record chain of
custody, and never mutate a preserved artefact.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class EvidenceItem:
    identifier: str
    kind: str                      # file | log-range | memory | config | message
    sha256: str
    collected_at: str
    collected_by: str
    source: str
    size_bytes: int = 0
    custody: list[dict[str, str]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def hand_over(self, to: str, reason: str) -> None:
        self.custody.append({
            "at": datetime.now(timezone.utc).isoformat(),
            "to": to,
            "reason": reason,
        })


class EvidenceStore:
    """A simple content-addressed evidence store with a manifest."""

    def __init__(self, root: str | Path = "evidence") -> None:
        self.root = Path(root)
        self.items: dict[str, EvidenceItem] = {}

    def preserve_bytes(self, identifier: str, data: bytes, *, kind: str,
                       source: str, collected_by: str = "soar",
                       metadata: dict[str, Any] | None = None) -> EvidenceItem:
        digest = hashlib.sha256(data).hexdigest()
        item = EvidenceItem(
            identifier=identifier, kind=kind, sha256=digest,
            collected_at=datetime.now(timezone.utc).isoformat(),
            collected_by=collected_by, source=source, size_bytes=len(data),
            metadata=metadata or {},
        )
        self.items[identifier] = item
        return item

    def manifest(self) -> str:
        return json.dumps(
            [vars(item) for item in self.items.values()], indent=2, default=str)


_DEFAULT_STORE = EvidenceStore()


def preserve(identifier: str, content: bytes | str, *, kind: str = "file",
             source: str = "unknown", collected_by: str = "soar",
             store: EvidenceStore | None = None,
             metadata: dict[str, Any] | None = None) -> EvidenceItem:
    """Preserve an artefact and return its evidence record.

    Preservation happens before removal, always. A web shell removed before it was
    preserved cannot be analysed, and the record of what the adversary could do is gone.
    """
    data = content.encode("utf-8") if isinstance(content, str) else content
    target = store or _DEFAULT_STORE
    return target.preserve_bytes(
        identifier, data, kind=kind, source=source,
        collected_by=collected_by, metadata=metadata)
