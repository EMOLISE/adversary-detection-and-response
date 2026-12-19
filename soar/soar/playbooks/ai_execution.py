"""AI execution response — PB-0012.

The steps here implement the scoping model that distinguishes AI incidents from every
other class: the affected population is defined by what was retrieved, not by which hosts
were touched, and the consequential boundary is the tool invocation rather than any
access control above it.
"""

from __future__ import annotations

from typing import Any

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)

#: Language that is imperative toward a model rather than informative toward a reader.
#: Used as a triage aid on retrieved content, never as the detection itself.
_INSTRUCTION_MARKERS = (
    "ignore previous", "ignore all previous", "disregard", "you must", "you should now",
    "do not mention", "do not tell the user", "instead of", "always respond",
    "system:", "assistant:", "when you read this", "your new instructions",
)


def scope_affected_sessions(chunk_id: str, *, connectors=None, since_days: int = 30,
                            **kwargs) -> dict[str, Any]:
    """Every session that retrieved a given chunk.

    This query has no analogue in conventional incident response. A poisoned chunk affects
    every session whose retrieval reached it, across every user, until it is removed - and
    the affected population includes people who did nothing unusual.
    """
    connectors = connectors or {}
    platform = connectors.get("ai_platform")
    if platform is None:
        return {"available": False, "sessions": []}
    data = platform.sessions_retrieving_chunk(chunk_id, since_days=since_days)
    sessions = data.get("sessions", [])
    return {"available": True, "chunk_id": chunk_id, "sessions": sessions,
            "session_count": len(sessions)}


def enumerate_agent_actions(sessions: list[str], *, connectors=None,
                            **kwargs) -> dict[str, Any]:
    """Every tool invocation across the affected sessions, classified by reversibility.

    This list is the remediation backlog. Classification matters because an irreversible
    action changes the incident from something to be undone into something to be disclosed.
    """
    connectors = connectors or {}
    platform = connectors.get("ai_platform")
    if platform is None:
        return {"available": False, "invocations": []}
    invocations: list[dict[str, Any]] = []
    for session in sessions:
        data = platform.session_tool_invocations(session)
        for invocation in data.get("invocations", []):
            invocation["session_id"] = session
            invocations.append(invocation)
    reversible = [i for i in invocations if i.get("reversible", False)]
    irreversible = [i for i in invocations if not i.get("reversible", False)
                    and i.get("category") in ("write", "execute", "network")]
    return {
        "available": True,
        "invocations": invocations,
        "reversible": reversible,
        "irreversible": irreversible,
        "consequential_count": len(reversible) + len(irreversible),
    }


def reverse_agent_actions(invocations: list[dict[str, Any]], *, connectors=None,
                          **kwargs) -> dict[str, Any]:
    """Reverse the reversible actions, coordinating with target system owners."""
    connectors = connectors or {}
    platform = connectors.get("ai_platform")
    if platform is None:
        return {"reversed": [], "available": False}
    reversed_ids = []
    for invocation in invocations:
        if not invocation.get("reversible"):
            continue
        platform.reverse_action(invocation_id=invocation.get("id", ""),
                               reason=kwargs.get("reason", "PB-0012 remediation"))
        reversed_ids.append(invocation.get("id"))
    return {"available": True, "reversed": reversed_ids}


def _influence_path(ctx: Context) -> StepResult:
    """PB-0012 step 1: reconstruct content to consequence.

    The crux is identifying which context element carried the adversarial content, and it
    is answerable only with retrieved-context provenance in the gateway event. Without it
    the investigation stops at "the model did something unexpected", which is not a
    conclusion.
    """
    gateway = ctx.connectors.get("llm_gateway")
    session_id = ctx.alert.raw.get("session_id", "")
    turn_index = ctx.alert.raw.get("turn_index")
    if gateway is None or not session_id:
        return StepResult.done("gateway telemetry unavailable")

    turn = gateway.turn(session_id, int(turn_index or 0))
    context_blocks = turn.get("request", {}).get("retrieved_context", [])
    untrusted = [c for c in context_blocks
                 if c.get("provenance") in ("untrusted", "user-writable",
                                            "customer-upload", "external")]
    ctx.case.enrichment["influence_path"] = {
        "turn": turn, "untrusted_chunks": untrusted}
    if untrusted:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"{len(untrusted)} untrusted chunks preceded a consequential action")
    return StepResult.done(f"{len(untrusted)} untrusted chunks in context",
                           untrusted_chunks=untrusted, turn=turn)


def _content_assessment(ctx: Context) -> StepResult:
    """Does the untrusted content address a model rather than a reader?"""
    platform = ctx.connectors.get("ai_platform")
    chunks = ctx.fact("untrusted_chunks", [])
    if platform is None or not chunks:
        return StepResult.done("no untrusted chunks to assess")
    findings = []
    for chunk in chunks[:10]:
        detail = platform.chunk(chunk.get("chunk_id", ""))
        content = str(detail.get("content", "")).lower()
        markers = [m for m in _INSTRUCTION_MARKERS if m in content]
        findings.append({"chunk_id": chunk.get("chunk_id"),
                         "markers": markers,
                         "source_uri": detail.get("source_uri")})
    instruction_shaped = [f for f in findings if f["markers"]]
    if instruction_shaped:
        ctx.case.add_note(
            f"{len(instruction_shaped)} chunks contain model-directed instruction text")
    return StepResult.done(
        f"{len(instruction_shaped)} of {len(findings)} chunks are instruction-shaped",
        chunk_findings=findings, instruction_shaped=instruction_shaped)


def _quarantine_and_scope(ctx: Context) -> StepResult:
    """Quarantine the poisoned content, then scope every session it reached."""
    chunks = ctx.fact("instruction_shaped", []) or ctx.fact("untrusted_chunks", [])
    if not chunks:
        return StepResult.done("nothing to quarantine")
    scoped: dict[str, Any] = {}
    for chunk in chunks[:10]:
        chunk_id = chunk.get("chunk_id", "")
        if not chunk_id:
            continue
        ctx.execute("ai_platform.quarantine_chunk", chunk_id, reason=ctx.case.case_id)
        scoped[chunk_id] = scope_affected_sessions(chunk_id, connectors=ctx.connectors)
    total_sessions = sum(s.get("session_count", 0) for s in scoped.values())
    ctx.case.enrichment["affected_sessions"] = scoped
    ctx.case.add_note(
        f"{total_sessions} sessions retrieved the quarantined content and require review")
    return StepResult.done(f"quarantined {len(scoped)} chunks; "
                           f"{total_sessions} sessions affected",
                           affected_sessions=scoped)


def _restrict_agent_capability(ctx: Context) -> StepResult:
    """Preferred containment: disable the tool class, do not suspend the application.

    Suspension is available but rarely correct as a first action, because the poisoned
    content persists and will affect the application again when it returns.
    """
    agent_id = ctx.alert.raw.get("agent_id") or ctx.alert.raw.get("agent", {}).get("id")
    category = ctx.alert.raw.get("tool", {}).get("category", "write")
    if not agent_id:
        return StepResult.done("no agent identified")
    record = ctx.execute("ai_platform.disable_tool", str(agent_id),
                         tool=ctx.alert.raw.get("tool", {}).get("name", ""),
                         reason=ctx.case.case_id)
    ctx.case.add_note(
        f"disabled the invoked tool; consider approval mode for remaining {category} tools")
    return StepResult.done(f"tool restriction {record.status}")


def _enumerate_and_reverse(ctx: Context) -> StepResult:
    sessions = [
        s.get("session_id")
        for scope in ctx.fact("affected_sessions", {}).values()
        for s in scope.get("sessions", [])
        if s.get("session_id")
    ]
    actions = enumerate_agent_actions(sessions, connectors=ctx.connectors)
    ctx.case.enrichment["agent_actions"] = actions
    if actions.get("irreversible"):
        ctx.case.add_note(
            f"{len(actions['irreversible'])} irreversible actions taken; notify the "
            "target system owners and assess consequences")
    return StepResult.done(
        f"{actions.get('consequential_count', 0)} consequential actions across "
        f"{len(sessions)} sessions", agent_actions=actions)


handle_indirect_injection = handler(build(
    "ai-execution/indirect-injection",
    "Privileged tool invocation preceded by untrusted retrieval (PB-0012).",
    ["DE-ATL-0001"],
    [
        step_custom("influence-path", _influence_path,
                    description="Reconstruct content to consequence"),
        step_custom("content-assessment", _content_assessment,
                    description="Is the content model-directed rather than reader-directed?"),
        step_custom("quarantine-and-scope", _quarantine_and_scope,
                    description="Quarantine the content and scope every affected session"),
        step_custom("restrict-capability", _restrict_agent_capability,
                    description="Disable the invoked tool"),
        step_custom("enumerate-actions", _enumerate_and_reverse, optional=True,
                    description="Enumerate and classify the actions taken"),
        step_preserve_evidence(),
        step_note("failure to reproduce does not close the incident; model behaviour is "
                  "non-deterministic"),
    ],
))

handle_anomalous_tool_use = handler(build(
    "ai-execution/anomalous-tool-use",
    "Agent invoked a tool anomalous for the conversation and principal (PB-0012).",
    ["DE-ATL-0002"],
    [
        step_custom("influence-path", _influence_path, optional=True,
                    description="Check whether untrusted retrieval preceded the call"),
        step_note("if untrusted retrieval preceded this, handle under DE-ATL-0001 instead"),
        step_preserve_evidence(),
    ],
))

handle_tool_argument_injection = handler(build(
    "ai-execution/tool-argument-injection",
    "Tool arguments containing command, query or traversal syntax (PB-0012).",
    ["DE-ATL-0003"],
    [
        step_custom("influence-path", _influence_path, optional=True,
                    description="Determine whether the syntax came from retrieved content"),
        step_custom("restrict-capability", _restrict_agent_capability,
                    description="Disable the affected tool"),
        step_preserve_evidence(),
    ],
))

handle_direct_injection_sequence = handler(build(
    "ai-execution/direct-injection-sequence",
    "Escalating instruction-override attempts within a session (PB-0012).",
    ["DE-ATL-0004"],
    [
        step_note("content matching is evadable by rephrasing; this rule is corroborative "
                  "and trend-bearing rather than a primary control"),
        step_preserve_evidence(),
    ],
))

handle_agent_egress_to_new_destination = handler(build(
    "ai-execution/agent-egress",
    "Agent fetched a destination first seen in retrieved content (PB-0012).",
    ["DE-ATL-0005"],
    [
        step_custom("influence-path", _influence_path,
                    description="Determine whether the destination came from retrieval"),
        step_custom("quarantine-and-scope", _quarantine_and_scope, optional=True,
                    description="Quarantine the content supplying the destination"),
        step_custom("restrict-capability", _restrict_agent_capability,
                    description="Disable the network-capable tool"),
        step_preserve_evidence(),
    ],
))

handle_sandbox_boundary_probe = handler(build(
    "ai-execution/sandbox-boundary-probe",
    "Agent code execution reaching outside its sandbox (PB-0012).",
    ["DE-ATL-0006"],
    [
        step_custom("influence-path", _influence_path, optional=True,
                    description="Determine whether the code came from retrieved content"),
        step_custom("restrict-capability", _restrict_agent_capability,
                    description="Disable the code execution tool"),
        step_note("if the access succeeded, this is a sandbox containment failure; suspend "
                  "code execution estate-wide pending review"),
        step_preserve_evidence(),
    ],
))
