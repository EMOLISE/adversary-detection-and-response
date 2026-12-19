"""Impact response — PB-0008.

Automation here is weighted toward speed on reversible protective actions. Isolating backup
infrastructure and paging the response structure are both cheap to undo and expensive to
delay, so they run without approval; anything that causes an outage does not.
"""

from __future__ import annotations

from typing import Any

from soar.core.engine import Context, StepResult
from soar.core import notify
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_change_gate, step_custom, step_isolate_host, step_note,
    step_preserve_evidence,
)


def check_pre_impact_indicators(alert, *, connectors=None, window_hours: int = 48,
                                **kwargs) -> dict[str, Any]:
    """Estate-wide sweep for the pre-encryption sequence.

    Called from several playbooks, because the answer changes the incident class. Defence
    impairment, recovery inhibition and backup destruction appearing together within hours
    is the signature that encryption is imminent.
    """
    connectors = connectors or {}
    siem = connectors.get("siem")
    if siem is None:
        return {"available": False}
    queries = {
        "security_tooling_tamper": 'rule_ref="DE-ATK-0037"',
        "log_clearing": 'rule_ref="DE-ATK-0038"',
        "linux_audit_tampering": 'rule_ref="DE-ATK-0041"',
        "recovery_inhibition": 'rule_ref="DE-ATK-0065"',
        "backup_tampering": 'rule_ref="DE-ATK-0067"',
        "mass_encryption": 'rule_ref="DE-ATK-0066"',
    }
    results = {
        name: siem.search(f"index=alerts {query}", earliest=f"-{window_hours}h")
        .get("results", [])
        for name, query in queries.items()
    }
    hosts = {
        hit.get("host")
        for hits in results.values() for hit in hits if hit.get("host")
    }
    phases_present = [name for name, hits in results.items() if hits]
    return {
        "available": True,
        "results": results,
        "affected_hosts": sorted(h for h in hosts if h),
        "phases_present": phases_present,
        "pre_encryption_sequence": len(phases_present) >= 2,
    }


def protect_backups(alert, *, connectors=None, **kwargs) -> dict[str, Any]:
    """Isolate backup infrastructure and verify immutable copies.

    First action in PB-0008 containment. Backups are the recovery path and are an explicit
    adversary target; protecting them precedes investigating anything.
    """
    connectors = connectors or {}
    cloud = connectors.get("cloud")
    edr = connectors.get("edr")
    results: dict[str, Any] = {"isolated": [], "inventory": None}
    if cloud is not None:
        results["inventory"] = cloud.backup_inventory()
    for host in kwargs.get("backup_hosts", []):
        if edr is not None:
            edr.isolate_host(host, reason="PB-0008: protect recovery capability")
            results["isolated"].append(host)
    return results


def _pre_impact_sweep(ctx: Context) -> StepResult:
    findings = check_pre_impact_indicators(ctx.alert, connectors=ctx.connectors)
    ctx.case.enrichment["pre_impact"] = findings
    if findings.get("pre_encryption_sequence"):
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "pre-encryption sequence present across multiple phases")
        ctx.case.add_note("PB-0008 activation criteria met")
    hosts = findings.get("affected_hosts", [])
    if len(hosts) > 1:
        ctx.case.add_note(
            f"activity spans {len(hosts)} hosts; propagation is active")
    return StepResult.done(
        f"phases present: {findings.get('phases_present')}", pre_impact=findings)


def _protect_recovery_capability(ctx: Context) -> StepResult:
    cloud = ctx.connectors.get("cloud")
    inventory = cloud.backup_inventory() if cloud else {}
    immutable = [b for b in inventory.get("backups", []) if b.get("immutable")]
    ctx.case.enrichment["backup_inventory"] = inventory
    ctx.case.add_note(
        f"{len(immutable)} immutable backup copies identified; protect these before "
        "continuing the investigation")
    if not immutable:
        ctx.case.add_note(
            "no immutable copies found: recovery capability may be compromised; escalate "
            "to executive incident management")
    return StepResult.done(f"{len(immutable)} immutable copies", immutable=len(immutable))


def _activate_response_structure(ctx: Context) -> StepResult:
    notification = notify.page_incident_structure(ctx.case, connectors=ctx.connectors)
    return StepResult.done(
        f"paged {len(notification.recipients)} roles via {notification.channel}")


handle_recovery_inhibition = handler(build(
    "impact/recovery-inhibition",
    "Shadow copy deletion, backup catalog removal or recovery disablement (PB-0008).",
    ["DE-ATK-0065"],
    [
        step_change_gate(close_message="approved storage maintenance covers this activity"),
        step_custom("pre-impact-sweep", _pre_impact_sweep,
                    description="Estate-wide check for the pre-encryption sequence"),
        step_custom("protect-backups", _protect_recovery_capability,
                    description="Identify and protect surviving recovery capability"),
        step_isolate_host(reason="recovery inhibition; encryption may be imminent"),
        step_custom("activate-structure", _activate_response_structure,
                    description="Page the full ransomware response structure"),
        step_preserve_evidence(),
    ],
))

handle_mass_encryption = handler(build(
    "impact/mass-encryption",
    "Mass file modification consistent with encryption (PB-0008).",
    ["DE-ATK-0066"],
    [
        step_custom("activate-structure", _activate_response_structure,
                    description="Page the full response structure before triage"),
        step_isolate_host(reason="active encryption"),
        step_custom("pre-impact-sweep", _pre_impact_sweep,
                    description="Determine the scope of propagation"),
        step_custom("protect-backups", _protect_recovery_capability,
                    description="Protect surviving recovery capability"),
        step_note("do not power off encrypting hosts; memory may hold key material and "
                  "partial encryption is harder to recover than either extreme"),
        step_preserve_evidence(),
    ],
))

handle_backup_tampering = handler(build(
    "impact/backup-tampering",
    "Backup repository, job or retention policy deleted or modified (PB-0008).",
    ["DE-ATK-0067"],
    [
        step_change_gate(close_message="approved lifecycle or decommissioning change"),
        step_custom("protect-backups", _protect_recovery_capability,
                    description="Assess what recovery capability survives"),
        step_custom("pre-impact-sweep", _pre_impact_sweep,
                    description="Check for the wider pre-encryption sequence"),
        step_custom("activate-structure", _activate_response_structure,
                    description="Page the response structure pre-emptively"),
        step_preserve_evidence(),
    ],
))
