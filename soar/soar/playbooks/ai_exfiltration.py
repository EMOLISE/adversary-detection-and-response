"""AI exfiltration response — PB-0010, PB-0012."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)


def _query_distribution(ctx: Context) -> StepResult:
    """Extraction-shaped traffic has low input diversity or low length variance.

    Volume alone does not distinguish extraction from a legitimate batch workload. The
    distributional properties do, and they are the invariant: the attack requires many
    queries covering the input space, which ordinary use does not produce.
    """
    gateway = ctx.connectors.get("llm_gateway")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    if gateway is None or principal is None:
        return StepResult.done("gateway telemetry unavailable")
    usage = gateway.token_usage(principal=principal, since_hours=24)
    diversity = float(ctx.alert.raw.get("diversity", 1.0) or 1.0)
    queries = int(ctx.alert.raw.get("queries", 0) or 0)
    ctx.case.enrichment["query_usage"] = usage
    if queries >= 2000 and diversity < 0.6:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"{queries} queries at diversity {diversity:.2f}: extraction-shaped")
    return StepResult.done(f"{queries} queries, diversity {diversity:.2f}",
                           queries=queries, diversity=diversity)


def _apply_rate_limit(ctx: Context) -> StepResult:
    gateway = ctx.connectors.get("llm_gateway")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    if gateway is None or principal is None:
        return StepResult.done("no principal to limit")
    gateway.rate_limit(principal, requests_per_hour=60, reason=ctx.case.case_id)
    ctx.case.add_note(f"rate limit applied to {principal}")
    return StepResult.done("rate limit applied")


def _entitlement_recheck(ctx: Context) -> StepResult:
    """Re-evaluate entitlement now, before treating a lag as a finding."""
    siem = ctx.connectors.get("siem")
    principal = ctx.alert.raw.get("principal", "")
    source = ctx.alert.raw.get("source_uri", "")
    if siem is None or not (principal and source):
        return StepResult.done("entitlement recheck unavailable")
    result = siem.search(
        f'index=entitlements principal="{principal}" source="{source}"')
    entitled = bool(result.get("results"))
    if not entitled:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "confirmed disclosure of content the principal is not entitled to")
        ctx.case.add_note(
            "the chunk entered the context window regardless of whether it appeared in "
            "the response; treat as disclosure")
    return StepResult.done("entitled now: %s" % entitled, entitled_now=entitled)


handle_model_extraction = handler(build(
    "ai-exfiltration/model-extraction",
    "Systematic querying consistent with model extraction (PB-0012).",
    ["DE-ATL-0007"],
    [
        step_custom("query-distribution", _query_distribution,
                    description="Distinguish extraction from high-volume legitimate use"),
        step_custom("rate-limit", _apply_rate_limit, optional=True,
                    description="Apply a rate limit while the case is investigated"),
        step_preserve_evidence(),
    ],
))

handle_system_prompt_disclosure = handler(build(
    "ai-exfiltration/system-prompt-disclosure",
    "Canary marker from the system prompt observed in model output (PB-0012).",
    ["DE-ATL-0008"],
    [
        step_note("record the eliciting technique and add it to the guardrail evaluation "
                  "suite as a regression test"),
        step_preserve_evidence(),
    ],
))

handle_entitlement_bypass = handler(build(
    "ai-exfiltration/entitlement-bypass",
    "Retrieved content returned to a principal without entitlement (PB-0010).",
    ["DE-ATL-0009"],
    [
        step_custom("entitlement-recheck", _entitlement_recheck,
                    description="Distinguish an entitlement lag from a filter failure"),
        step_note("if failures span principals and sources, suspend the corpus from "
                  "retrieval until the filter is fixed"),
        step_preserve_evidence(),
    ],
))
