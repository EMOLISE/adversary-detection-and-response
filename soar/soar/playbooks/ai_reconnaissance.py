"""Retrieval corpus mapping — PB-0012 (hunt queue)."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import build, handler, step_custom, step_note, step_score_gate


def _scope_breadth(ctx: Context) -> StepResult:
    """Does retrieval reach sources outside the principal's normal working scope?"""
    siem = ctx.connectors.get("siem")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    sources = int(ctx.alert.raw.get("distinct_sources", 0) or 0)
    if siem is None or principal is None:
        return StepResult.done("scope data unavailable")
    scope = siem.search(
        f'index=identity type=project_scope principal="{principal}"').get("results", [])
    expected = len(scope)
    if expected and sources > expected * 3:
        ctx.case.raise_severity(
            Severity.P3_MEDIUM,
            f"retrieval reached {sources} sources against an expected scope of {expected}")
    return StepResult.done(f"{sources} sources against expected {expected}",
                           distinct_sources=sources, expected_scope=expected)


handle_corpus_mapping = handler(build(
    "ai-reconnaissance/corpus-mapping",
    "Systematic enumeration of retrieval corpus contents (PB-0012).",
    ["DE-ATL-0028"],
    [
        step_custom("scope-breadth", _scope_breadth,
                    description="Compare retrieval breadth against the principal's scope"),
        step_score_gate(minimum=40),
        step_note("hunt queue material; escalate only on correlation with a leakage or "
                  "entitlement detection"),
    ],
))
