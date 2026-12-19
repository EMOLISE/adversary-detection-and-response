"""AI model access response — PB-0010, PB-0012."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)


def _reconciliation_check(ctx: Context) -> StepResult:
    """Compare provider-reported usage against gateway accounting.

    A persistent positive discrepancy means model calls occurred that the gateway did not
    see, which invalidates every other AI detection for that traffic. It is a
    control-integrity finding rather than an attack detection.
    """
    gateway = ctx.connectors.get("llm_gateway")
    if gateway is None:
        return StepResult.done("gateway unavailable")
    provider = gateway.provider_usage(
        provider=ctx.alert.raw.get("provider", "default"),
        period=ctx.alert.raw.get("period", "yesterday"))
    internal = gateway.token_usage(since_hours=24)
    provider_tokens = int(provider.get("tokens", 0) or 0)
    internal_tokens = int(internal.get("tokens", 0) or 0)
    discrepancy = (provider_tokens - internal_tokens) / max(provider_tokens, 1)
    ctx.case.enrichment["reconciliation"] = {
        "provider_tokens": provider_tokens, "gateway_tokens": internal_tokens,
        "discrepancy_pct": round(discrepancy * 100, 2)}
    if discrepancy > 0.10:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"{discrepancy:.0%} of provider usage is not visible to the gateway")
        ctx.case.add_note(
            "treat the affected traffic as unmonitored; the ATLAS rule set is blind to it")
    return StepResult.done(f"discrepancy {discrepancy:.1%}", discrepancy=discrepancy)


def _registry_check(ctx: Context) -> StepResult:
    gateway = ctx.connectors.get("llm_gateway")
    app_id = ctx.alert.raw.get("app_id", "")
    if gateway is None:
        return StepResult.done("registry unavailable")
    registry = gateway.application_registry().get("applications", {})
    known = app_id in registry if isinstance(registry, dict) else False
    if not known:
        ctx.case.add_note(
            f"application {app_id!r} is not registered; this is either shadow AI "
            "development or stolen gateway credentials")
    return StepResult.done("registered: %s" % known, registered=known)


handle_gateway_bypass = handler(build(
    "ai-model-access/gateway-bypass",
    "Provider usage exceeds gateway accounting (PB-0012).",
    ["DE-ATL-0010"],
    [
        step_custom("reconciliation", _reconciliation_check,
                    description="Quantify the visibility gap"),
        step_note("identify network sources reaching provider endpoints directly, and "
                  "check whether a provider key was issued outside the gateway"),
        step_preserve_evidence(),
    ],
))

handle_unregistered_caller = handler(build(
    "ai-model-access/unregistered-caller",
    "Inference request from an unregistered application or network (PB-0012).",
    ["DE-ATL-0011"],
    [
        step_custom("registry-check", _registry_check,
                    description="Check the AI application registry"),
        step_note("internal and identifiable is a governance finding; external is "
                  "credential theft"),
    ],
))

handle_model_artifact_download = handler(build(
    "ai-model-access/model-artifact-download",
    "Model artefact downloaded by an unexpected principal (PB-0010).",
    ["DE-ATL-0012"],
    [
        step_preserve_evidence(),
        step_note("check for an outbound transfer from the downloading host; the download "
                  "alone is a finding, the transfer is an incident"),
    ],
))
