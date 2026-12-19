"""Redaction and fingerprinting.

Prompt content, tool arguments and command lines routinely contain personal or confidential
data. The framework records fingerprints and redacted previews rather than raw content, so
that correlation still works while the audit ledger does not become a secondary data store
of the material it is protecting.
"""

from __future__ import annotations

import hashlib
import re

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS_KEY", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("CONNSTR", re.compile(
        r"\b(?:mongodb|postgres|postgresql|mysql|redis)://[^\s:]+:[^\s@]+@\S+")),
    ("BEARER", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}")),
    ("SECRET_ASSIGN", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd)\s*[=:]\s*\S{8,}")),
    ("EMAIL", re.compile(r"\b[\w.%-]+@[\w.-]+\.[a-zA-Z]{2,}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
]


def redact(text: str, *, keep_email: bool = True) -> str:
    """Replace sensitive substrings with typed placeholders.

    Emails are kept by default because they are frequently the principal identifier the
    analyst needs; set ``keep_email`` to False for external distribution.
    """
    result = text
    for label, pattern in _PATTERNS:
        if label == "EMAIL" and keep_email:
            continue
        result = pattern.sub(f"<{label}_REDACTED>", result)
    return result


def fingerprint(text: str, *, length: int = 16) -> str:
    """Stable short hash for correlating content without retaining it."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:length]


def shingles(text: str, *, size: int = 8) -> list[str]:
    """Word-level shingle fingerprints, used for near-duplicate detection.

    Self-replicating prompt payloads are detected by a fragment appearing in sessions where
    it was not introduced; shingling makes that detectable without storing prompt text.
    """
    words = re.findall(r"\w+", text.lower())
    if len(words) < size:
        return [fingerprint(" ".join(words))] if words else []
    return [fingerprint(" ".join(words[i:i + size]))
            for i in range(len(words) - size + 1)]
