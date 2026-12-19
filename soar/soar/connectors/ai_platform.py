"""AI platform connector: agent runtime, retrieval index, and guardrails.

This connector has no equivalent in a conventional SOAR deployment. Its methods exist
because the containment actions available for an AI incident are different in kind from
those available elsewhere: there is no host to isolate and frequently no account to
disable. Containment operates on capability - which tools an agent may call - and on
content - which chunks are retrievable.
"""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class AIPlatformConnector(Connector):
    name = "ai_platform"

    # -- containment: content ----------------------------------------------
    def quarantine_chunk(self, chunk_id: str, *, reason: str = "") -> dict[str, Any]:
        """Remove a chunk from retrieval without a full re-index.

        The ability to do this quickly is a precondition of PB-0012. Where it is absent,
        poisoned content stays retrievable for the duration of the incident.
        """
        return self._call("POST", f"/retrieval/chunks/{chunk_id}/quarantine",
                          json={"reason": reason})

    def quarantine_source(self, source_uri: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("POST", "/retrieval/sources/quarantine",
                          json={"source_uri": source_uri, "reason": reason})

    def suspend_ingestion(self, pipeline: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/ingestion/{pipeline}/suspend",
                          json={"reason": reason})

    # -- containment: capability -------------------------------------------
    def disable_tool(self, agent_id: str, *, tool: str, reason: str = ""
                     ) -> dict[str, Any]:
        return self._call("POST", f"/agents/{agent_id}/tools/{tool}/disable",
                          json={"reason": reason})

    def disable_tool_class(self, agent_id: str, *, category: str,
                           reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/agents/{agent_id}/tools/disable-class",
                          json={"category": category, "reason": reason})

    def set_approval_mode(self, agent_id: str, *, mode: str = "all-tools",
                          reason: str = "") -> dict[str, Any]:
        """Require human approval for tool calls.

        A middle option between full function and suspension, and usually the right
        containment for an agent under suspected influence: it preserves the read paths
        that make the agent useful while gating the write paths that make it dangerous.
        """
        return self._call("POST", f"/agents/{agent_id}/approval-mode",
                          json={"mode": mode, "reason": reason})

    def suspend_application(self, app_id: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/applications/{app_id}/suspend",
                          json={"reason": reason})

    # -- enumeration --------------------------------------------------------
    def sessions_retrieving_chunk(self, chunk_id: str, *, since_days: int = 30
                                  ) -> dict[str, Any]:
        """Every session that received a given chunk.

        This is the scoping query that has no analogue in conventional incident response:
        the affected population is defined by what was retrieved, not by which hosts were
        touched.
        """
        return self._call("GET", "/retrieval/sessions",
                          params={"chunk_id": chunk_id, "since_days": since_days})

    def session_tool_invocations(self, session_id: str) -> dict[str, Any]:
        return self._call("GET", f"/agents/sessions/{session_id}/tool-invocations")

    def session_context(self, session_id: str, *, turn: int | None = None
                        ) -> dict[str, Any]:
        return self._call("GET", f"/agents/sessions/{session_id}/context",
                          params={"turn": turn})

    def chunk(self, chunk_id: str) -> dict[str, Any]:
        return self._call("GET", f"/retrieval/chunks/{chunk_id}")

    def tool_registry(self, agent_id: str) -> dict[str, Any]:
        return self._call("GET", f"/agents/{agent_id}/tools")

    def search_corpus(self, *, content_hash: str | None = None,
                      pattern: str | None = None) -> dict[str, Any]:
        """Sweep every corpus for a content signature."""
        return self._call("POST", "/retrieval/search",
                          json={"content_hash": content_hash, "pattern": pattern})

    def reverse_action(self, *, invocation_id: str, reason: str = "") -> dict[str, Any]:
        return self._call("POST", "/agents/actions/reverse",
                          json={"invocation_id": invocation_id, "reason": reason})
