"""Exfiltration response — PB-0010, PB-0011."""

from __future__ import annotations

from typing import Any

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_block_observables, step_custom, step_note, step_preserve_evidence,
)


def classify_affected_data(repositories: list[str], *, connectors=None,
                           **kwargs) -> dict[str, Any]:
    """Classify the data in a set of repositories.

    Where precise identification of what was taken is impossible, PB-0010 proceeds on the
    outer bound - everything the identity could reach - and narrows it later. This function
    computes that bound.
    """
    connectors = connectors or {}
    siem = connectors.get("siem")
    if siem is None:
        return {"available": False, "repositories": repositories}
    classifications: dict[str, Any] = {}
    for repository in repositories:
        classifications[repository] = siem.search(
            f'index=data_classification repository="{repository}"'
        ).get("results", [])
    categories = {
        c.get("category")
        for results in classifications.values()
        for c in results if c.get("category")
    }
    return {
        "available": True,
        "repositories": repositories,
        "classifications": classifications,
        "categories": sorted(categories),
        "personal_data": any(c in categories for c in ("personal", "special-category")),
    }


def build_notification_pack(case, *, connectors=None, **kwargs) -> dict[str, Any]:
    """Assemble the pack Legal needs for the notification assessment.

    This is unusual for a SOAR framework and disproportionately useful. The notification
    clock in several regimes runs from awareness rather than from confirmation, and the
    hours spent assembling this pack manually are hours taken from the clock.
    """
    connectors = connectors or {}
    enrichment = case.enrichment
    data = enrichment.get("data_classification", {})
    pack = {
        "case_id": case.case_id,
        "severity": case.severity.name,
        "declared_at": case.created_at.isoformat(),
        "exposure_window": enrichment.get("exposure_window"),
        "affected_repositories": data.get("repositories", []),
        "data_categories": data.get("categories", []),
        "personal_data_involved": data.get("personal_data", False),
        "data_subject_estimate": enrichment.get("data_subject_estimate"),
        "jurisdictions": enrichment.get("jurisdictions", []),
        "transfer_confirmed": enrichment.get("transfer_confirmed", False),
        "volume_bytes": enrichment.get("egress_volume", {}).get("bytes_out"),
        "destinations": enrichment.get("destinations", []),
        "evidence": enrichment.get("evidence", []),
        "outstanding_questions": [
            "Can the transferred data set be narrowed below the outer bound?",
            "Are all affected data subject jurisdictions identified?",
            "Is there contractual notification exposure in addition to regulatory?",
        ],
    }
    if connectors.get("ticketing"):
        connectors["ticketing"].comment(
            case.case_id, "Notification assessment pack assembled for Legal.")
    return pack


def _volume_assessment(ctx: Context) -> StepResult:
    proxy = ctx.connectors.get("proxy")
    asset = ctx.alert.asset
    if proxy is None or asset is None:
        return StepResult.done("egress data unavailable")
    volume = proxy.egress_volume(asset.hostname, since_hours=24)
    total = int(volume.get("bytes_out", 0))
    ctx.case.enrichment["egress_volume"] = volume
    ctx.case.enrichment["transfer_confirmed"] = total > 0
    if total > 1024 ** 3:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"{total / (1024 ** 3):.1f} GB transferred")
    return StepResult.done(f"{total} bytes outbound", bytes_out=total)


def _data_scope(ctx: Context) -> StepResult:
    repositories = list(ctx.alert.raw.get("repositories", []))
    classification = classify_affected_data(repositories, connectors=ctx.connectors)
    ctx.case.enrichment["data_classification"] = classification
    if classification.get("personal_data"):
        ctx.case.raise_severity(
            Severity.P1_CRITICAL, "personal data within the affected scope")
        ctx.case.add_note(
            "engage Legal and Privacy now; several notification clocks run from awareness "
            "rather than from confirmation of scope")
    return StepResult.done(
        f"{len(repositories)} repositories, categories "
        f"{classification.get('categories')}", classification=classification)


def _assemble_pack(ctx: Context) -> StepResult:
    pack = build_notification_pack(ctx.case, connectors=ctx.connectors)
    ctx.case.enrichment["notification_pack"] = pack
    return StepResult.done("notification assessment pack assembled", pack=pack)


handle_bulk_outbound_transfer = handler(build(
    "exfiltration/bulk-outbound-transfer",
    "Bulk transfer to consumer cloud storage or via a transfer utility (PB-0010).",
    ["DE-ATK-0063"],
    [
        step_custom("volume-assessment", _volume_assessment,
                    description="Quantify what left and where it went"),
        step_custom("data-scope", _data_scope, optional=True,
                    description="Bound the affected data set"),
        step_block_observables(),
        step_custom("notification-pack", _assemble_pack, optional=True,
                    description="Assemble the pack Legal needs"),
        step_preserve_evidence(),
    ],
))

handle_bulk_export = handler(build(
    "exfiltration/bulk-export",
    "Bulk export of mailbox, collaboration or repository content (PB-0010).",
    ["DE-ATK-0064"],
    [
        step_note("compliance export capabilities extract complete data sets; unauthorised "
                  "use is a data breach path regardless of whether the export was downloaded"),
        step_custom("data-scope", _data_scope,
                    description="Bound the affected data set"),
        step_custom("notification-pack", _assemble_pack, optional=True,
                    description="Assemble the pack Legal needs"),
        step_preserve_evidence(),
    ],
))
