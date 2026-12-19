"""AI attack staging — PB-0012."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import build, handler, step_custom, step_note, step_preserve_evidence


def _campaign_shape(ctx: Context) -> StepResult:
    """Proxy model training is sustained and broad, not bursty.

    A 24-hour window cannot see this pattern, which is why the retention requirement in
    docs/04 section 6 exists. The distinguishing features are breadth of input coverage and
    persistence across days at a rate deliberately below the rate limit.
    """
    queries = int(ctx.alert.raw.get("query_count", 0) or 0)
    diversity = float(ctx.alert.raw.get("input_diversity", 0) or 0)
    days = int(ctx.alert.raw.get("days_active", 0) or 0)
    sustained = queries >= 5000 and diversity > 0.9 and days >= 4
    if sustained:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"{queries} queries across {days} days at diversity {diversity:.2f}: "
            "consistent with proxy model training")
    return StepResult.done(f"{queries} queries over {days} days",
                           sustained=sustained, queries=queries, days=days)


def _rate_evasion_check(ctx: Context) -> StepResult:
    """A rate deliberately just below the limit indicates awareness of the control."""
    gateway = ctx.connectors.get("llm_gateway")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    if gateway is None or principal is None:
        return StepResult.done("rate data unavailable")
    usage = gateway.token_usage(principal=principal, since_hours=168)
    limit = int(usage.get("rate_limit_per_hour", 0) or 0)
    observed = int(usage.get("peak_requests_per_hour", 0) or 0)
    evasive = bool(limit) and 0.8 * limit <= observed < limit
    if evasive:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"sustained rate {observed}/h sits just below the {limit}/h limit")
    return StepResult.done(f"observed {observed}/h against limit {limit}/h",
                           rate_evasion=evasive)


handle_proxy_training = handler(build(
    "ai-staging/proxy-model-training",
    "Query and response harvesting consistent with proxy model training (PB-0012).",
    ["DE-ATL-0025"],
    [
        step_custom("campaign-shape", _campaign_shape,
                    description="Assess breadth, diversity and persistence"),
        step_custom("rate-evasion", _rate_evasion_check, optional=True,
                    description="Check for deliberate rate-limit evasion"),
        step_preserve_evidence(),
        step_note("registered research and evaluation programmes are excluded by "
                  "registration, not by inference"),
    ],
))
