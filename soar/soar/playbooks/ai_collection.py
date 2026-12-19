"""AI artefact collection — PB-0011."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.playbooks._common import build, handler, step_custom, step_note, step_preserve_evidence


def _governance_gate(ctx: Context) -> StepResult:
    """As PB-0011: technical validity only until HR and Legal authorise."""
    ctx.case.add_note(
        "PB-0011 governance gate: HR and Legal authorisation required before any "
        "individual-focused investigation of AI workspace access")
    ctx.case.status = "awaiting-authorisation"
    return StepResult.halt("halted pending HR and Legal authorisation")


handle_artifact_collection = handler(build(
    "ai-collection/artifact-collection",
    "Bulk collection of notebooks, datasets and model artefacts (PB-0011).",
    ["DE-ATL-0024"],
    [
        step_preserve_evidence(),
        step_note("measure access outside the principal's project membership rather than "
                  "raw volume; volume alone is not defensible"),
        step_custom("governance-gate", _governance_gate,
                    description="Halt pending HR and Legal authorisation"),
    ],
))
