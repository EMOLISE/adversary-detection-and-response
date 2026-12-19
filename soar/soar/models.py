"""Typed domain objects shared across the framework.

These are deliberately plain dataclasses rather than a heavier modelling layer. The
framework's value is in the engine and the policy model, and a thin domain layer keeps
connectors easy to write.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(IntEnum):
    """Incident severity. Ordered so that comparisons read naturally."""

    P4_LOW = 4
    P3_MEDIUM = 3
    P2_HIGH = 2
    P1_CRITICAL = 1

    @classmethod
    def from_label(cls, label: str) -> "Severity":
        mapping = {
            "informational": cls.P4_LOW,
            "low": cls.P4_LOW,
            "medium": cls.P3_MEDIUM,
            "high": cls.P2_HIGH,
            "critical": cls.P1_CRITICAL,
        }
        try:
            return mapping[label.strip().lower()]
        except KeyError as exc:  # pragma: no cover - defensive
            raise ValueError(f"unknown severity label: {label!r}") from exc

    def raised(self, steps: int = 1) -> "Severity":
        """Return a severity ``steps`` levels more severe, clamped at P1."""
        return Severity(max(int(Severity.P1_CRITICAL), int(self) - steps))

    def lowered(self, steps: int = 1) -> "Severity":
        return Severity(min(int(Severity.P4_LOW), int(self) + steps))


OBSERVABLE_TYPES = (
    "ipv4", "ipv6", "domain", "url", "sha256", "md5", "email",
    "hostname", "username", "process", "registry", "filepath",
    "aws_arn", "session_id", "chunk_id", "model_artifact",
)

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
_URL = re.compile(r"https?://[^\s\"'<>]+")
_EMAIL = re.compile(r"\b[\w.%-]+@[\w.-]+\.[a-zA-Z]{2,}\b")


@dataclass(frozen=True)
class Observable:
    type: str
    value: str
    source: str = "alert"

    def __post_init__(self) -> None:
        if self.type not in OBSERVABLE_TYPES:
            raise ValueError(f"unsupported observable type: {self.type!r}")

    @property
    def key(self) -> str:
        return f"{self.type}:{self.value.lower()}"


@dataclass
class Asset:
    hostname: str
    tier: str = "unknown"          # tier0 | server | workstation | container | cloud
    criticality: str = "unknown"   # critical | high | medium | low
    internet_facing: bool = False
    owner: str | None = None
    groups: list[str] = field(default_factory=list)

    @property
    def is_tier0(self) -> bool:
        return self.tier == "tier0"


@dataclass
class Identity:
    principal: str
    privileged: bool = False
    break_glass: bool = False
    service_account: bool = False
    risk_score: int = 0
    groups: list[str] = field(default_factory=list)


@dataclass
class Alert:
    """A detection firing, normalised from whatever the SIEM emitted."""

    rule_ref: str
    title: str
    severity: Severity
    timestamp: datetime = field(default_factory=utcnow)
    observables: list[Observable] = field(default_factory=list)
    asset: Asset | None = None
    identity: Identity | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    framework: str = "attack"

    @property
    def fingerprint(self) -> str:
        """Stable identifier used for idempotency and de-duplication."""
        parts = [self.rule_ref]
        parts += sorted(o.key for o in self.observables)
        if self.asset:
            parts.append(self.asset.hostname)
        if self.identity:
            parts.append(self.identity.principal)
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]

    def observables_of(self, type_: str) -> list[Observable]:
        return [o for o in self.observables if o.type == type_]

    @classmethod
    def extract_observables(cls, text: str, source: str = "text") -> list[Observable]:
        """Best-effort observable extraction from free text.

        Ordering matters: URLs are matched before domains so that a host inside a URL is
        not also emitted as a bare domain, and SHA-256 before MD5 so a 64-character hash
        is not split. Private and loopback addresses are retained deliberately - internal
        addresses are the interesting ones in lateral movement.
        """
        found: list[Observable] = []
        seen: set[str] = set()

        def add(type_: str, value: str) -> None:
            obs = Observable(type_, value, source)
            if obs.key not in seen:
                seen.add(obs.key)
                found.append(obs)

        for m in _URL.finditer(text):
            add("url", m.group(0))
        url_blob = " ".join(o.value for o in found)
        for m in _SHA256.finditer(text):
            add("sha256", m.group(0))
        for m in _MD5.finditer(text):
            if m.group(0) not in url_blob:
                add("md5", m.group(0))
        for m in _EMAIL.finditer(text):
            add("email", m.group(0))
        email_blob = " ".join(o.value for o in found if o.type == "email")
        for m in _IPV4.finditer(text):
            octets = [int(p) for p in m.group(0).split(".")]
            if all(0 <= o <= 255 for o in octets):
                add("ipv4", m.group(0))
        for m in _DOMAIN.finditer(text):
            value = m.group(0)
            if value in url_blob or value in email_blob:
                continue
            if _IPV4.fullmatch(value):
                continue
            add("domain", value)
        return found


@dataclass
class ActionRecord:
    """An action the framework took or attempted. Written to the ledger twice."""

    action: str
    target: str
    connector: str
    requested_at: datetime = field(default_factory=utcnow)
    completed_at: datetime | None = None
    status: str = "requested"      # requested|succeeded|failed|skipped|awaiting-approval
    dry_run: bool = False
    approval_ref: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def complete(self, status: str, detail: dict[str, Any] | None = None,
                 error: str | None = None) -> "ActionRecord":
        self.status = status
        self.completed_at = utcnow()
        if detail:
            self.detail.update(detail)
        self.error = error
        return self


@dataclass
class Case:
    """A container for an incident, created by the first playbook that needs one."""

    case_id: str
    title: str
    severity: Severity
    created_at: datetime = field(default_factory=utcnow)
    alerts: list[Alert] = field(default_factory=list)
    actions: list[ActionRecord] = field(default_factory=list)
    enrichment: dict[str, Any] = field(default_factory=dict)
    playbook_runs: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    status: str = "open"

    def add_note(self, note: str) -> None:
        self.notes.append(f"[{utcnow().isoformat()}] {note}")

    def raise_severity(self, to: Severity, reason: str) -> None:
        if to < self.severity:
            self.add_note(f"severity {self.severity.name} -> {to.name}: {reason}")
            self.severity = to
