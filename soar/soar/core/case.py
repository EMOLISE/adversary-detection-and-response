"""Case creation and management.

Referenced from detection metadata as ``soar.core.case.create``.
"""

from __future__ import annotations

import uuid
from typing import Any

from soar.models import Alert, Case, Severity
from soar.policy import apply_modifiers


def create(alert: Alert, *, connectors: dict[str, Any] | None = None,
           title: str | None = None) -> Case:
    """Create a case from an alert, applying context-based severity modifiers.

    Severity on the alert is the rule's base assessment. The modifiers in
    ``soar.policy.MODIFIERS`` are applied here rather than in the detection, so that they
    evaluate against asset and identity data as it stands now rather than as it stood when
    the rule was written.
    """
    severity, reasons = apply_modifiers(alert)
    case = Case(
        case_id=f"CASE-{uuid.uuid4().hex[:8].upper()}",
        title=title or alert.title,
        severity=severity,
        alerts=[alert],
    )
    case.add_note(f"created from {alert.rule_ref} ({alert.framework})")
    if reasons:
        case.add_note("severity modifiers applied: " + ", ".join(reasons))
    if connectors and "ticketing" in connectors:
        ref = connectors["ticketing"].create_case(
            case.case_id, title=case.title, severity=case.severity.name)
        case.enrichment["ticket"] = ref
    return case


def merge(primary: Case, secondary: Case, reason: str) -> Case:
    """Fold ``secondary`` into ``primary``.

    De-duplication of related alerts into one case is where analyst time is saved, and it
    is worth doing eagerly. The merged case takes the more severe of the two severities.
    """
    primary.alerts.extend(secondary.alerts)
    primary.actions.extend(secondary.actions)
    primary.playbook_runs.extend(secondary.playbook_runs)
    primary.enrichment.update(secondary.enrichment)
    primary.notes.extend(secondary.notes)
    if secondary.severity < primary.severity:
        primary.raise_severity(secondary.severity, f"merged from {secondary.case_id}")
    primary.add_note(f"merged {secondary.case_id}: {reason}")
    secondary.status = "merged"
    return primary


def should_merge(a: Case, b: Case, *, window_seconds: int = 3600) -> bool:
    """Heuristic: same host or same principal within the window."""
    if abs((a.created_at - b.created_at).total_seconds()) > window_seconds:
        return False
    hosts_a = {al.asset.hostname for al in a.alerts if al.asset}
    hosts_b = {al.asset.hostname for al in b.alerts if al.asset}
    if hosts_a & hosts_b:
        return True
    ids_a = {al.identity.principal for al in a.alerts if al.identity}
    ids_b = {al.identity.principal for al in b.alerts if al.identity}
    return bool(ids_a & ids_b)
