"""AI artefact sourcing and dataset integrity — PB-0013."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)


def _destination_asset_group(ctx: Context) -> StepResult:
    """A serving host pulling directly from a public hub is the highest-severity case."""
    siem = ctx.connectors.get("siem")
    hostname = ctx.alert.asset.hostname if ctx.alert.asset else ""
    if siem is None or not hostname:
        return StepResult.done("asset group unavailable")
    asset = siem.asset(hostname)
    group = asset.get("asset_group", "unknown")
    if group == "serving":
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "artefact pulled directly from a public hub onto a serving host")
    elif group in ("build", "training"):
        ctx.case.raise_severity(
            Severity.P2_HIGH, f"artefact pulled onto a {group} host outside the mirror")
    return StepResult.done(f"asset group {group}", asset_group=group)


def _dataset_composition(ctx: Context) -> StepResult:
    """Composition change is what makes poisoning measurable before training.

    A concentrated label shift or a large single-contributor delta is the signature, and
    both are visible only where the pipeline records per-version composition statistics.
    """
    registry = ctx.connectors.get("model_registry")
    dataset = ctx.alert.raw.get("dataset", "")
    version = ctx.alert.raw.get("version", "")
    if registry is None or not dataset:
        return StepResult.done("dataset metadata unavailable")
    detail = registry.dataset_version(dataset, version)
    lineage = registry.lineage(dataset=dataset)
    shift = float(ctx.alert.raw.get("label_distribution_shift", 0) or 0)
    ctx.case.enrichment["dataset"] = {"detail": detail, "lineage": lineage}
    dependents = lineage.get("dependent_models", [])
    if dependents:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"{len(dependents)} model versions were trained on this dataset")
    if shift > 0.15:
        ctx.case.add_note(
            f"label distribution shifted by {shift:.0%}; examine the added records "
            "directly for trigger patterns")
    return StepResult.done(f"{len(dependents)} dependent models, shift {shift:.0%}",
                           dependent_models=dependents, label_shift=shift)


def _quarantine_dataset(ctx: Context) -> StepResult:
    registry = ctx.connectors.get("model_registry")
    dataset = ctx.alert.raw.get("dataset", "")
    version = ctx.alert.raw.get("version", "")
    if registry is None or not dataset:
        return StepResult.done("registry unavailable")
    registry.quarantine_dataset_version(dataset, version=version,
                                        reason=ctx.case.case_id)
    ctx.case.add_note(f"dataset {dataset}:{version} quarantined pending review")
    return StepResult.done("dataset version quarantined")


handle_public_hub_pull = handler(build(
    "ai-resource-development/public-hub-pull",
    "Model or dataset pulled from a public hub into build or serving (PB-0013).",
    ["DE-ATL-0029"],
    [
        step_custom("destination-asset-group", _destination_asset_group,
                    description="Severity depends on where the artefact landed"),
        step_note("route the artefact through the mirror and scanning process; the mirror, "
                  "not the hub, is the approved path"),
        step_preserve_evidence(),
    ],
))

handle_dataset_anomaly = handler(build(
    "ai-resource-development/dataset-anomaly",
    "Anomalous contribution pattern to a training dataset version (PB-0013).",
    ["DE-ATL-0030"],
    [
        step_custom("dataset-composition", _dataset_composition,
                    description="Assess composition change and trace lineage forward"),
        step_custom("quarantine-dataset", _quarantine_dataset,
                    description="Block the version from training pending review"),
        step_preserve_evidence(),
        step_note("if a deployed model was trained on this version, roll back before "
                  "investigating further"),
    ],
))
