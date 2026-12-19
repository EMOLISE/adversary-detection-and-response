"""Defense Impairment (ATT&CK v19 TA0112) response — PB-0004, PB-0007, PB-0008.

The detections that route here are the highest-fidelity content in the repository.
Nothing legitimate stops an EDR service, clears a security log, or narrows an audit trail
outside a change window, so the automation posture is correspondingly aggressive: contain
first on the reversible actions, then investigate.
"""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_change_gate, step_custom, step_isolate_host, step_note,
    step_preserve_evidence,
)


def _agent_health(ctx: Context) -> StepResult:
    """Did the security agent actually stop, or was tamper protection effective?"""
    edr = ctx.connectors.get("edr")
    asset = ctx.alert.asset
    if edr is None or asset is None:
        return StepResult.done("EDR unavailable")
    status = edr.agent_status(asset.hostname)
    healthy = bool(status.get("healthy", True))
    if not healthy:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "security agent is not reporting; endpoint controls cannot be relied on")
        ctx.case.add_note("network-level isolation required; EDR isolation may be unavailable")
    return StepResult.done("agent healthy: %s" % healthy, agent_healthy=healthy)


def _estate_sweep(ctx: Context) -> StepResult:
    """Is the same tampering happening elsewhere?

    Defence impairment across multiple hosts within an hour is the pre-encryption
    signature, and it changes the incident from PB-0004 to PB-0008.
    """
    siem = ctx.connectors.get("siem")
    if siem is None:
        return StepResult.done("SIEM unavailable")
    hits = siem.search(
        'index=* (rule_ref="DE-ATK-0037" OR rule_ref="DE-ATK-0041" '
        'OR rule_ref="DE-ATK-0065")', earliest="-4h").get("results", [])
    hosts = {h.get("host") for h in hits if h.get("host")}
    if len(hosts) > 1:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"defence impairment observed on {len(hosts)} hosts; "
            "treat as pre-encryption and activate PB-0008")
    return StepResult.done(f"impairment on {len(hosts)} hosts", affected_hosts=sorted(hosts))


def _restore_cloud_logging(ctx: Context) -> StepResult:
    """Restore logging before other containment, so the containment is recorded."""
    trail = ctx.alert.raw.get("trailName") or ctx.alert.raw.get("trail")
    if not trail:
        return StepResult.done("no trail identified")
    record = ctx.execute("cloud.restore_trail", str(trail), reason=ctx.case.case_id)
    return StepResult.done(f"trail restoration {record.status}")


handle_security_tooling_tamper = handler(build(
    "defense-impairment/security-tooling-tamper",
    "Endpoint security service stopped, disabled, or its driver unloaded (PB-0008).",
    ["DE-ATK-0037"],
    [
        step_change_gate(close_message="approved maintenance change covers this activity"),
        step_custom("agent-health", _agent_health,
                    description="Determine whether tamper protection held"),
        step_custom("estate-sweep", _estate_sweep,
                    description="Check for the pre-encryption pattern across the estate"),
        step_isolate_host(reason="endpoint security controls disabled"),
        step_preserve_evidence(),
    ],
))

handle_log_clearing = handler(build(
    "defense-impairment/log-clearing",
    "Event log cleared or audit policy weakened (PB-0004).",
    ["DE-ATK-0038"],
    [
        step_note("the forwarded copy of the log is now the authoritative record; export "
                  "the preceding 24 hours before anything else"),
        step_preserve_evidence(),
        step_custom("estate-sweep", _estate_sweep,
                    description="Check for correlated impairment elsewhere"),
        step_isolate_host(reason="evidence destruction observed"),
    ],
))

handle_firewall_disabled = handler(build(
    "defense-impairment/firewall-disabled",
    "Host firewall disabled or rule set flushed (PB-0006).",
    ["DE-ATK-0039"],
    [
        step_change_gate(),
        step_preserve_evidence(),
        step_note("check for new listening services and inbound connections following the "
                  "disablement"),
    ],
))

handle_cloud_logging_disabled = handler(build(
    "defense-impairment/cloud-logging-disabled",
    "Cloud audit logging stopped, deleted, or narrowed (PB-0007).",
    ["DE-ATK-0040"],
    [
        step_custom("restore-logging", _restore_cloud_logging,
                    description="Restore the audit trail before other containment"),
        step_preserve_evidence(),
        step_note("treat the logging gap as concealing activity; reconstruct from flow "
                  "logs, service logs and the archive account copy"),
    ],
))

handle_linux_audit_tampering = handler(build(
    "defense-impairment/linux-audit-tampering",
    "Audit daemon stopped, rules removed, or logs truncated (PB-0004).",
    ["DE-ATK-0041"],
    [
        step_preserve_evidence(),
        step_custom("estate-sweep", _estate_sweep,
                    description="Check for correlated impairment elsewhere"),
        step_isolate_host(reason="audit subsystem tampering"),
    ],
))
