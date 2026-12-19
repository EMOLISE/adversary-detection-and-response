"""Reconnaissance response — PB-0001."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_block_observables, step_custom, step_note, step_preserve_evidence,
)


def _conversion_check(ctx: Context) -> StepResult:
    """PB-0001 step 3: did reconnaissance convert to a successful authentication?

    Three queries, because the adversary frequently enumerates from one address and
    authenticates from another. The third query is the one that catches that.
    """
    siem = ctx.connectors.get("siem")
    if siem is None:
        return StepResult.done("SIEM unavailable; conversion check skipped")

    sources = [o.value for o in ctx.fact("observables", []) if o.type == "ipv4"]
    principals = list(ctx.alert.raw.get("attempted_principals", []))
    hits: list[dict] = []

    for source in sources:
        hits += siem.search(
            f'index=auth result=success src_ip="{source}"', earliest="-24h"
        ).get("results", [])
    for principal in principals[:50]:
        hits += siem.search(
            f'index=auth result=success user="{principal}"', earliest="-24h"
        ).get("results", [])

    if hits:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            "reconnaissance converted to a successful authentication")
        ctx.case.add_note(
            "transition to PB-0003 required: successful authentication observed")
    return StepResult.done(
        f"conversion check: {len(hits)} successful authentications",
        conversion_hits=hits)


def _target_list_analysis(ctx: Context) -> StepResult:
    """PB-0001 step 4: is the attempted principal list curated or dictionary-based?"""
    principals = list(ctx.alert.raw.get("attempted_principals", []))
    if not principals:
        return StepResult.done("no principal list available")
    siem = ctx.connectors.get("siem")
    valid = 0
    if siem is not None:
        for principal in principals[:100]:
            if siem.count(f'index=identity user="{principal}"') > 0:
                valid += 1
    ratio = valid / max(len(principals[:100]), 1)
    curated = ratio > 0.5
    if curated:
        ctx.case.add_note(
            f"{ratio:.0%} of attempted principals exist; target list appears curated, "
            "which indicates prior enumeration or a breach corpus")
    return StepResult.done(f"valid-principal ratio {ratio:.0%}",
                           curated_target_list=curated, valid_ratio=ratio)


handle_external_scanning = handler(build(
    "reconnaissance/external-scanning",
    "Triage external scanning that converted to authentication attempts (PB-0001).",
    ["DE-ATK-0001"],
    [
        step_preserve_evidence(),
        step_custom("conversion-check", _conversion_check,
                    description="Test whether reconnaissance converted to access"),
        step_block_observables(types=("ipv4",)),
        step_note("PB-0001 triage complete; see conversion check for transition decision"),
    ],
))

handle_account_enumeration = handler(build(
    "reconnaissance/account-enumeration",
    "Triage account enumeration against authentication endpoints (PB-0001).",
    ["DE-ATK-0002"],
    [
        step_preserve_evidence(),
        step_custom("conversion-check", _conversion_check,
                    description="Test whether enumeration converted to access"),
        step_custom("target-list-analysis", _target_list_analysis, optional=True,
                    description="Determine whether the target list is curated"),
        step_block_observables(types=("ipv4",)),
    ],
))
