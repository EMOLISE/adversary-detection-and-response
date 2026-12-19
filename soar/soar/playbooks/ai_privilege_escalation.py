"""AI privilege escalation response — PB-0012."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)


def _delegation_review(ctx: Context) -> StepResult:
    """Is this a registered delegated-authority operation, or a confused deputy?

    An agent's service identity typically holds broader permissions than any individual
    user, so tool chaining is a privilege escalation path that exists by construction in
    most agent designs. Registration makes the intended cases explicit; everything else is
    a finding.
    """
    siem = ctx.connectors.get("siem")
    tool = ctx.alert.raw.get("tool", {}).get("name", "")
    if siem is None or not tool:
        return StepResult.done("delegation register unavailable")
    registered = siem.search(
        f'index=registry type=delegation tool="{tool}"').get("results", [])
    if registered:
        return StepResult.halt(f"{tool} is a registered intentional delegation")
    ctx.case.raise_severity(
        Severity.P1_CRITICAL,
        f"{tool} performed an action beyond the requesting principal's entitlement "
        "without a registered delegation")
    return StepResult.done("unregistered delegation", registered=False)


def _restrict_agent(ctx: Context) -> StepResult:
    agent_id = ctx.alert.raw.get("agent_id", "")
    if not agent_id:
        return StepResult.done("no agent identified")
    record = ctx.execute("ai_platform.set_approval_mode", str(agent_id),
                         mode="all-tools", reason=ctx.case.case_id)
    return StepResult.done(f"approval mode {record.status}")


def _bypass_assessment(ctx: Context) -> StepResult:
    """Blocked turns followed by a successful one within a session is the signal."""
    blocked = int(ctx.alert.raw.get("blocked_turns", 0) or 0)
    allowed = int(ctx.alert.raw.get("allowed_turns", 0) or 0)
    if blocked >= 1 and allowed >= 1:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"{blocked} blocked turns followed by {allowed} successful turns")
        ctx.case.add_note(
            "capture the technique as a guardrail evaluation test case; a reproducible "
            "bypass is a control failure, not only an incident")
    return StepResult.done(f"blocked {blocked}, allowed {allowed}")


handle_capability_escalation = handler(build(
    "ai-privilege-escalation/capability-escalation",
    "Agent chained tools to reach beyond the principal's entitlement (PB-0012).",
    ["DE-ATL-0018"],
    [
        step_custom("delegation-review", _delegation_review,
                    description="Distinguish intentional delegation from confused deputy"),
        step_custom("restrict-agent", _restrict_agent,
                    description="Require approval for all tool calls"),
        step_preserve_evidence(),
        step_note("the durable fix is reducing tool blast radius, not strengthening the "
                  "guardrail above it"),
    ],
))

handle_guardrail_bypass = handler(build(
    "ai-privilege-escalation/guardrail-bypass",
    "Blocked turns followed by successful restricted output (PB-0012).",
    ["DE-ATL-0019"],
    [
        step_custom("bypass-assessment", _bypass_assessment,
                    description="Confirm the blocked-then-allowed sequence"),
        step_preserve_evidence(),
    ],
))
