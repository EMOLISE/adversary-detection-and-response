"""AI availability and cost impact — PB-0012."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import build, handler, step_custom, step_note


def _cost_driver(ctx: Context) -> StepResult:
    """Is the cost driven by volume, context size, or an agent loop?

    Agent loops are the highest-cost failure mode and are frequently injection-induced, so
    they route to a different response than ordinary volume abuse.
    """
    iterations = int(ctx.alert.raw.get("iteration_count", 0) or 0)
    requests = int(ctx.alert.raw.get("requests", 0) or 0)
    input_tokens = int(ctx.alert.raw.get("in_tokens", 0) or 0)
    per_request = input_tokens / max(requests, 1)
    driver = ("agent-loop" if iterations >= 20
              else "context-size" if per_request > 20000
              else "volume")
    if driver == "agent-loop":
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"{iterations} agent loop iterations; investigate for injection-induced looping")
    ctx.case.enrichment["cost_driver"] = driver
    return StepResult.done(f"cost driver: {driver}", cost_driver=driver,
                           tokens_per_request=per_request)


def _apply_limit(ctx: Context) -> StepResult:
    gateway = ctx.connectors.get("llm_gateway")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    if gateway is None or principal is None:
        return StepResult.done("no principal to limit")
    gateway.rate_limit(principal, requests_per_hour=30, reason=ctx.case.case_id)
    return StepResult.done("rate limit applied")


def _degradation_cause(ctx: Context) -> StepResult:
    """Separate an input-driven attack from ordinary demand growth.

    Latency rising with unchanged request characteristics and source distribution is a
    capacity problem and belongs to platform engineering. Latency rising alongside a change
    in request characteristics is an attack.
    """
    size_ratio = float(ctx.alert.raw.get("size_ratio", 1.0) or 1.0)
    top_source_share = float(ctx.alert.raw.get("top_source_share", 0) or 0)
    input_driven = size_ratio > 1.5 or top_source_share > 0.4
    if input_driven:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            "degradation coincides with a change in request characteristics")
    else:
        ctx.case.add_note(
            "request characteristics unchanged; route to platform engineering as a "
            "capacity or infrastructure issue")
    return StepResult.done("input driven: %s" % input_driven, input_driven=input_driven)


handle_cost_harvesting = handler(build(
    "ai-impact/cost-harvesting",
    "Inference cost far exceeding baseline (PB-0012).",
    ["DE-ATL-0026"],
    [
        step_custom("cost-driver", _cost_driver,
                    description="Attribute the cost to volume, context size, or looping"),
        step_custom("apply-limit", _apply_limit, optional=True,
                    description="Apply a rate limit"),
        step_note("if the pattern persists after limiting, treat it as deliberate and "
                  "suspend the principal's access"),
    ],
))

handle_service_degradation = handler(build(
    "ai-impact/service-degradation",
    "Serving degradation with changed request characteristics (PB-0012).",
    ["DE-ATL-0027"],
    [
        step_custom("degradation-cause", _degradation_cause,
                    description="Separate an attack from demand growth"),
        step_note("apply per-source rate and context-size limits before escalating"),
    ],
))
