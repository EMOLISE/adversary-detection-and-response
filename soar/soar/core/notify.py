"""Notification and escalation.

Referenced from playbooks as ``soar.core.notify.page_incident_structure``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from soar.models import Case, Severity

#: Who is paged at each severity, from PB-0000 section 3.
ESCALATION: dict[Severity, list[str]] = {
    Severity.P1_CRITICAL: [
        "incident-commander", "ciso", "executive-on-call", "comms-lead", "legal-lead"],
    Severity.P2_HIGH: ["incident-commander", "security-leadership"],
    Severity.P3_MEDIUM: ["soc-lead"],
    Severity.P4_LOW: [],
}

#: The full response structure required by PB-0008. Ransomware needs more roles than
#: other incidents and needs them immediately, so it has its own list.
RANSOMWARE_STRUCTURE = [
    "incident-commander", "deputy-ic", "lead-investigator", "containment-lead",
    "recovery-lead", "backup-lead", "comms-lead", "legal-lead",
    "executive-sponsor", "scribe",
]


@dataclass
class Notification:
    recipients: list[str]
    subject: str
    body: str
    channel: str = "page"
    sent_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)


def escalate(case: Case, *, connectors: dict[str, Any] | None = None,
             extra_recipients: list[str] | None = None) -> Notification:
    """Page the roles required by the case's severity."""
    recipients = list(ESCALATION.get(case.severity, []))
    recipients += extra_recipients or []
    notification = Notification(
        recipients=sorted(set(recipients)),
        subject=f"[{case.severity.name}] {case.case_id}: {case.title}",
        body=_body(case),
    )
    if connectors and "ticketing" in connectors:
        connectors["ticketing"].comment(case.case_id, notification.body)
    return notification


def page_incident_structure(case: Case, *, connectors: dict[str, Any] | None = None,
                            out_of_band: bool = True) -> Notification:
    """Page the full ransomware response structure.

    ``out_of_band`` defaults to True because PB-0008 assumes corporate email and telephony
    may be unavailable or monitored. The channel is recorded so that the incident log shows
    which path was used.
    """
    notification = Notification(
        recipients=RANSOMWARE_STRUCTURE,
        subject=f"[P1] RANSOMWARE RESPONSE ACTIVATED - {case.case_id}",
        body=(
            "Ransomware playbook PB-0008 activated.\n\n"
            f"Case: {case.case_id}\nTitle: {case.title}\n\n"
            "Join the out-of-band bridge. Do not rely on corporate email or telephony.\n"
            "First actions: protect surviving backups, protect hypervisor and storage "
            "management planes, contain the propagation mechanism.\n\n" + _body(case)
        ),
        channel="out-of-band" if out_of_band else "page",
    )
    case.add_note("full ransomware response structure paged")
    if connectors and "ticketing" in connectors:
        connectors["ticketing"].comment(case.case_id, notification.body)
    return notification


def _body(case: Case) -> str:
    lines = [f"Case {case.case_id} — severity {case.severity.name}", ""]
    for alert in case.alerts[:10]:
        host = alert.asset.hostname if alert.asset else "-"
        principal = alert.identity.principal if alert.identity else "-"
        lines.append(f"  {alert.rule_ref}  {alert.title}  host={host} principal={principal}")
    if case.actions:
        lines.append("")
        lines.append("Actions taken:")
        for action in case.actions[-10:]:
            lines.append(f"  {action.status:<18} {action.action} -> {action.target}")
    pending = [a for a in case.actions if a.status == "awaiting-approval"]
    if pending:
        lines.append("")
        lines.append("AWAITING APPROVAL:")
        for action in pending:
            lines.append(f"  {action.action} -> {action.target}"
                         f"  ({action.detail.get('reason', 'policy gate')})")
    return "\n".join(lines)
