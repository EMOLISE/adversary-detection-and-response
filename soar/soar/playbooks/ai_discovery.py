"""AI reconnaissance probing — PB-0012.

Routed to the hunt queue rather than the alert queue. The value of this content is as a
precursor indicator feeding correlation, and a rule of this precision in the alert queue
would consume analyst time without improving outcomes.
"""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import build, handler, step_custom, step_note, step_score_gate


def _correlate_with_attack(ctx: Context) -> StepResult:
    siem = ctx.connectors.get("siem")
    session_id = ctx.alert.raw.get("session_id", "")
    if siem is None or not session_id:
        return StepResult.done("correlation unavailable")
    later = siem.search(
        f'index=alerts session_id="{session_id}" '
        '(rule_ref="DE-ATL-0001" OR rule_ref="DE-ATL-0004" OR rule_ref="DE-ATL-0007" '
        'OR rule_ref="DE-ATL-0019")', earliest="-7d").get("results", [])
    if later:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            "reconnaissance was followed by injection, extraction or bypass activity")
        ctx.case.add_note(
            "treat the probing as the opening of an attack sequence and raise the "
            "severity of the correlated alert")
    return StepResult.done(f"{len(later)} correlated alerts", correlated=later)


handle_ai_reconnaissance = handler(build(
    "ai-discovery/system-probing",
    "Systematic probing for model identity, instructions and tool schemas (PB-0012).",
    ["DE-ATL-0023"],
    [
        step_custom("correlate", _correlate_with_attack,
                    description="Check whether probing preceded an attack in the session"),
        step_score_gate(minimum=40),
        step_note("no individual action required in the absence of correlation; this is "
                  "hunt queue material"),
    ],
))
