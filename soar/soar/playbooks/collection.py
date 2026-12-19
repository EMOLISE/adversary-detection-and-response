"""Collection response — PB-0003, PB-0010, PB-0011."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)


def _transfer_correlation(ctx: Context) -> StepResult:
    """Did staging convert to transfer?

    Archive creation alone is common. Archive creation followed by comparable outbound
    volume within two hours is the pattern that matters, and the correlation is what
    separates them.
    """
    proxy = ctx.connectors.get("proxy")
    asset = ctx.alert.asset
    if proxy is None or asset is None:
        return StepResult.done("egress data unavailable")
    volume = proxy.egress_volume(asset.hostname, since_hours=2)
    total = int(volume.get("bytes_out", 0))
    ctx.case.enrichment["egress_volume"] = volume
    if total > 100 * 1024 * 1024:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"{total / (1024 ** 2):.0f} MB transferred within 2 hours of staging")
    return StepResult.done(f"{total} bytes outbound in 2h", bytes_out=total)


def _governance_gate(ctx: Context) -> StepResult:
    """Insider cases stop here until HR and Legal authorise.

    This is the only gate of its kind in the framework. Investigation focused on a named
    individual without authorisation risks both the admissibility of the evidence and the
    lawfulness of the monitoring, and neither is recoverable afterwards.
    """
    ctx.case.add_note(
        "PB-0011 governance gate: HR and Legal authorisation required before any "
        "individual-focused investigation. Technical validity only until then.")
    ctx.case.status = "awaiting-authorisation"
    return StepResult.halt("halted pending HR and Legal authorisation")


def _rule_assessment(ctx: Context) -> StepResult:
    """Classify a mailbox rule: external destination, or message hiding."""
    parameters = str(ctx.alert.raw.get("Parameters", "")).lower()
    external = "forwardto" in parameters or "redirectto" in parameters
    hiding = any(marker in parameters
                 for marker in ("deletemessage", "movetofolder", "markasread"))
    keywords = any(word in parameters
                   for word in ("invoice", "payment", "bank", "password", "security"))
    if external or (hiding and keywords):
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "mailbox rule routes mail externally or hides security notifications")
    return StepResult.done(f"external={external} hiding={hiding} keywords={keywords}",
                           external=external, hiding=hiding, keywords=keywords)


handle_archive_staging = handler(build(
    "collection/archive-staging",
    "Large archive created from multiple directories (PB-0010).",
    ["DE-ATK-0056"],
    [
        step_custom("transfer-correlation", _transfer_correlation,
                    description="Test whether staging converted to transfer"),
        step_preserve_evidence(),
        step_note("preserve the archive itself where it remains on disk; its contents are "
                  "the most direct evidence of what was collected"),
    ],
))

handle_mail_forwarding_rule = handler(build(
    "collection/mail-forwarding-rule",
    "Mailbox forwarding, inbox rule or delegation configured (PB-0003).",
    ["DE-ATK-0057"],
    [
        step_custom("rule-assessment", _rule_assessment,
                    description="Classify the rule's destination and actions"),
        step_preserve_evidence(),
        step_note("preserve the rule definition before removal; it evidences what the "
                  "adversary intended to collect"),
    ],
))

handle_mass_file_access = handler(build(
    "collection/mass-file-access",
    "File access volume far exceeding the principal's role baseline (PB-0011).",
    ["DE-ATK-0058"],
    [
        step_preserve_evidence(),
        step_custom("governance-gate", _governance_gate,
                    description="Halt pending HR and Legal authorisation"),
    ],
))
