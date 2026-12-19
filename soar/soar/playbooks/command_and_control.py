"""Command and control response — PB-0004."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_block_observables, step_custom, step_isolate_host, step_note,
    step_preserve_evidence, step_sweep_observables,
)


def _prevalence_gate(ctx: Context) -> StepResult:
    """Estate prevalence flips the interpretation of a destination.

    One or two hosts contacting a destination is a strong signal. Most of the estate
    contacting it is a vendor endpoint nobody inventoried, and the correct output is an
    inventory entry rather than an incident.
    """
    siem = ctx.connectors.get("siem")
    destinations = [o for o in ctx.fact("observables", [])
                    if o.type in ("domain", "url", "ipv4")]
    if siem is None or not destinations:
        return StepResult.done("prevalence unavailable")
    data = siem.prevalence(destinations[0].type, destinations[0].value, days=30)
    hosts = int(data.get("host_count", 0))
    ctx.case.enrichment["destination_prevalence"] = data
    if hosts > 50:
        ctx.case.add_note(
            f"destination contacted by {hosts} hosts; likely an uninventoried vendor "
            "endpoint rather than adversary infrastructure")
        return StepResult.halt("high prevalence; routed to inventory review")
    if hosts <= 2:
        ctx.case.raise_severity(
            Severity.P2_HIGH, f"destination contacted by only {hosts} host(s)")
    return StepResult.done(f"prevalence: {hosts} hosts", host_prevalence=hosts)


def _initiating_process(ctx: Context) -> StepResult:
    """Which process initiated the connection?

    For web-service command and control the destination is legitimate by construction, so
    the initiating process is the whole detection.
    """
    image = str(ctx.alert.raw.get("Image", "")).lower()
    risky = any(marker in image for marker in (
        "powershell", "pwsh", "python", "cscript", "wscript", "mshta", "rundll32",
        "curl", "certutil", "bitsadmin"))
    user_writable = any(marker in image for marker in (
        "\\users\\", "\\appdata\\", "\\programdata\\", "\\temp\\"))
    if risky or user_writable:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "connection initiated by an interpreter or a binary in a user-writable path")
    return StepResult.done(f"initiating process risky={risky}",
                           risky_process=risky, user_writable=user_writable)


def _rmm_inventory_check(ctx: Context) -> StepResult:
    """Is this the approved RMM product, deployed by the management platform?"""
    siem = ctx.connectors.get("siem")
    tool = str(ctx.alert.raw.get("OriginalFileName", ""))
    if siem is None or not tool:
        return StepResult.done("inventory unavailable")
    approved = siem.search(
        f'index=inventory type=approved_tool tool="{tool}"').get("results", [])
    if approved:
        return StepResult.halt(f"{tool} is the approved RMM product")
    ctx.case.raise_severity(
        Severity.P1_CRITICAL,
        f"{tool} is remote access software outside the approved inventory")
    return StepResult.done(f"{tool} not in the approved inventory", approved=False)


handle_beaconing = handler(build(
    "command-and-control/beaconing",
    "Periodic outbound connections with low jitter (PB-0004).",
    ["DE-ATK-0059"],
    [
        step_custom("prevalence-gate", _prevalence_gate,
                    description="Distinguish adversary infrastructure from vendor endpoints"),
        step_custom("initiating-process", _initiating_process, optional=True,
                    description="Identify what initiated the connections"),
        step_block_observables(),
        step_isolate_host(reason="command and control channel identified"),
    ],
))

handle_dns_tunneling = handler(build(
    "command-and-control/dns-tunnelling",
    "High-volume, high-entropy queries to a single zone (PB-0004).",
    ["DE-ATK-0060"],
    [
        step_custom("prevalence-gate", _prevalence_gate,
                    description="Exclude reputation-lookup zones by prevalence"),
        step_custom("initiating-process", _initiating_process, optional=True,
                    description="Identify the querying process"),
        step_block_observables(types=("domain",)),
        step_isolate_host(reason="DNS tunnelling identified"),
        step_note("sum the query name lengths to estimate the volume of data carried"),
    ],
))

handle_unapproved_rmm = handler(build(
    "command-and-control/unapproved-rmm",
    "Remote monitoring and management software outside the approved inventory (PB-0004).",
    ["DE-ATK-0061"],
    [
        step_custom("rmm-inventory", _rmm_inventory_check,
                    description="Check the approved-tool inventory"),
        step_preserve_evidence(),
        step_sweep_observables(),
        step_isolate_host(reason="unapproved remote access software present"),
    ],
))

handle_web_service_c2 = handler(build(
    "command-and-control/web-service",
    "Non-browser process communicating with a collaboration or code-hosting API (PB-0004).",
    ["DE-ATK-0062"],
    [
        step_custom("initiating-process", _initiating_process,
                    description="The initiating process is the detection here"),
        step_preserve_evidence(),
        step_isolate_host(reason="command and control over a legitimate web service"),
    ],
))
