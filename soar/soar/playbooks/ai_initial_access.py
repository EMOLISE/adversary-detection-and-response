"""AI supply chain entry response — PB-0013."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_isolate_host, step_note, step_preserve_evidence,
)


def _promotion_verification(ctx: Context) -> StepResult:
    """Does the promoted artefact resolve to a known training run?

    An artefact with no lineage in a production path is a finding regardless of whether it
    is malicious, because its absence means the scope of any future incident cannot be
    established.
    """
    registry = ctx.connectors.get("model_registry")
    if registry is None:
        return StepResult.done("registry unavailable")
    model = ctx.alert.raw.get("model_name", "")
    version = ctx.alert.raw.get("model_version", "")
    detail = registry.model_version(model, version) if model and version else {}
    lineage = registry.lineage(model_name=model, version=version) if model else {}
    signed = bool(detail.get("signature_valid"))
    has_lineage = bool(lineage.get("training_run_id"))
    ctx.case.enrichment["promotion"] = {"detail": detail, "lineage": lineage}
    if not has_lineage:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "artefact promoted with no resolvable training lineage")
    elif not signed:
        ctx.case.raise_severity(
            Severity.P2_HIGH, "artefact promoted without a valid signature")
    return StepResult.done(f"signed={signed} lineage={has_lineage}",
                           signed=signed, has_lineage=has_lineage)


def _quarantine_artifact(ctx: Context) -> StepResult:
    digest = ctx.alert.raw.get("artifact_sha256", "")
    if not digest:
        return StepResult.done("no artefact hash available")
    record = ctx.execute("model_registry.quarantine_artifact", digest,
                         reason=ctx.case.case_id)
    registry = ctx.connectors.get("model_registry")
    sweep = registry.search_hash(digest) if registry else {}
    ctx.case.enrichment["artifact_sweep"] = sweep
    return StepResult.done(f"quarantine {record.status}", sweep=sweep)


def _execution_evidence(ctx: Context) -> StepResult:
    """Mode A or Mode B?

    Evidence of a child process or network activity from the loading process means code
    execution and a conventional host compromise. Its absence with an untrusted artefact
    means behavioural compromise, which is the harder case and requires retraining rather
    than rebuilding.
    """
    edr = ctx.connectors.get("edr")
    asset = ctx.alert.asset
    if edr is None or asset is None:
        return StepResult.done("host telemetry unavailable")
    connections = edr.network_connections(asset.hostname, since_minutes=5)
    mode_a = bool(connections.get("connections"))
    if mode_a:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "code execution from artefact loading (PB-0013 Mode A)")
    else:
        ctx.case.add_note(
            "no execution evidence; assess for behavioural compromise (PB-0013 Mode B) "
            "as well - the two modes require different responses")
    return StepResult.done("mode A evidence: %s" % mode_a, mode_a=mode_a)


def _package_assessment(ctx: Context) -> StepResult:
    ti = ctx.connectors.get("threat_intel")
    package = ctx.alert.raw.get("package_name", "")
    ecosystem = ctx.alert.raw.get("ecosystem", "pypi")
    if ti is None or not package:
        return StepResult.done("package metadata unavailable")
    metadata = ti.package_metadata(ecosystem, package)
    age_days = int(metadata.get("age_days", 9999) or 9999)
    downloads = int(metadata.get("downloads", 0) or 0)
    suggested = bool(ctx.alert.raw.get("assistant_suggested"))
    ctx.case.enrichment["package"] = metadata
    if suggested and age_days < 90:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "package matches a recent code assistant suggestion and was published "
            "recently: the slopsquatting pattern")
    elif age_days < 90 and downloads < 1000:
        ctx.case.raise_severity(
            Severity.P2_HIGH, "new, low-download package installed outside the mirror")
    return StepResult.done(f"age {age_days}d, downloads {downloads}",
                           age_days=age_days, downloads=downloads)


handle_unverified_model_promotion = handler(build(
    "ai-initial-access/unverified-promotion",
    "Model promoted without signature, scan or lineage (PB-0013).",
    ["DE-ATL-0013"],
    [
        step_custom("promotion-verification", _promotion_verification,
                    description="Verify signature, scan result and lineage"),
        step_custom("quarantine-artifact", _quarantine_artifact,
                    description="Quarantine and sweep for the artefact hash"),
        step_note("if the model is serving traffic, roll back to the last verified version "
                  "before investigating further"),
        step_preserve_evidence(),
    ],
))

handle_unsafe_model_load = handler(build(
    "ai-initial-access/unsafe-model-load",
    "Model loaded from a format capable of code execution (PB-0013).",
    ["DE-ATL-0014"],
    [
        step_custom("execution-evidence", _execution_evidence,
                    description="Determine whether this is Mode A, Mode B, or both"),
        step_custom("quarantine-artifact", _quarantine_artifact, optional=True,
                    description="Quarantine the artefact and sweep for its hash"),
        step_isolate_host(reason="code execution from a model artefact"),
        step_preserve_evidence(),
    ],
))

handle_suspicious_package_install = handler(build(
    "ai-initial-access/suspicious-package",
    "Package installed outside the mirror, possibly a hallucinated name (PB-0013).",
    ["DE-ATL-0015"],
    [
        step_custom("package-assessment", _package_assessment,
                    description="Age, downloads, and correlation with assistant output"),
        step_note("inspect install-time scripts; that is where package-based execution "
                  "occurs"),
        step_preserve_evidence(),
    ],
))
