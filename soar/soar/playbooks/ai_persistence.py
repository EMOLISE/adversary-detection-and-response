"""AI persistence response — PB-0012."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)
from soar.playbooks.ai_execution import scope_affected_sessions


def _corpus_quarantine(ctx: Context) -> StepResult:
    """Quarantine poisoned content and sweep every corpus for the same signature.

    Corpus poisoning is persistent by construction: once indexed, the content influences
    every session whose retrieval reaches it. Removal at index time is worth far more than
    detection at inference time.
    """
    platform = ctx.connectors.get("ai_platform")
    chunk_id = ctx.alert.raw.get("chunk_id", "")
    if platform is None or not chunk_id:
        return StepResult.done("no chunk identified")
    ctx.execute("ai_platform.quarantine_chunk", chunk_id, reason=ctx.case.case_id)
    detail = platform.chunk(chunk_id)
    sweep = platform.search_corpus(content_hash=detail.get("content_hash"))
    scope = scope_affected_sessions(chunk_id, connectors=ctx.connectors)
    ctx.case.enrichment["corpus_sweep"] = sweep
    ctx.case.enrichment["affected_sessions"] = scope
    if scope.get("session_count", 0) > 0:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"{scope['session_count']} sessions retrieved the poisoned content")
    return StepResult.done(
        f"quarantined; {scope.get('session_count', 0)} sessions affected",
        sweep=sweep, scope=scope)


def _provenance_review(ctx: Context) -> StepResult:
    platform = ctx.connectors.get("ai_platform")
    chunk_id = ctx.alert.raw.get("chunk_id", "")
    if platform is None or not chunk_id:
        return StepResult.done("provenance unavailable")
    detail = platform.chunk(chunk_id)
    provenance = detail.get("provenance", "unknown")
    writable_by = detail.get("writable_by", [])
    if provenance in ("untrusted", "customer-upload", "external"):
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"poisoned content originated from {provenance} content")
    ctx.case.add_note(
        f"source {detail.get('source_uri')} is writable by {writable_by}; "
        "close the ingestion path, not only the chunk")
    return StepResult.done(f"provenance {provenance}",
                           provenance=provenance, writable_by=writable_by)


def _fragment_prevalence(ctx: Context) -> StepResult:
    """A fragment appearing where it was not introduced is the propagation signature."""
    gateway = ctx.connectors.get("llm_gateway")
    fragment = ctx.alert.raw.get("fragment_hash", "")
    if gateway is None or not fragment:
        return StepResult.done("fragment prevalence unavailable")
    data = gateway.fragment_prevalence(fragment, since_hours=168)
    sessions = int(data.get("session_count", 0) or 0)
    applications = int(data.get("application_count", 0) or 0)
    ctx.case.enrichment["fragment_prevalence"] = data
    if applications > 1:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"fragment present across {applications} applications; active propagation")
    return StepResult.done(f"{sessions} sessions, {applications} applications",
                           session_count=sessions, application_count=applications)


handle_corpus_poisoning = handler(build(
    "ai-persistence/corpus-poisoning",
    "Instruction-shaped or hidden content indexed into a retrieval corpus (PB-0012).",
    ["DE-ATL-0016"],
    [
        step_custom("provenance-review", _provenance_review,
                    description="Establish where the content came from and who can write it"),
        step_custom("corpus-quarantine", _corpus_quarantine,
                    description="Quarantine, sweep every corpus, and scope the sessions"),
        step_preserve_evidence(),
        step_note("close the ingestion path; removing the chunk without closing the path "
                  "means the content returns at the next index run"),
    ],
))

handle_prompt_replication = handler(build(
    "ai-persistence/prompt-replication",
    "Identical content fragment appearing across independent sessions (PB-0012).",
    ["DE-ATL-0017"],
    [
        step_custom("fragment-prevalence", _fragment_prevalence,
                    description="Measure spread across sessions, principals and applications"),
        step_note("identify the earliest occurrence and its source; that is patient zero, "
                  "and every stored artefact downstream of it needs quarantine"),
        step_preserve_evidence(),
    ],
))
