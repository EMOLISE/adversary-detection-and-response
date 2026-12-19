"""LLM gateway connector.

The gateway is the chokepoint through which every model call passes, and therefore the
single most important telemetry source for the ATLAS rule set. See docs/04 section 8.
"""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class LLMGatewayConnector(Connector):
    name = "llm_gateway"

    def completions(self, *, session_id: str | None = None,
                    principal: str | None = None, app_id: str | None = None,
                    since_hours: int = 24) -> dict[str, Any]:
        return self._call("GET", "/events/completions",
                          params={"session_id": session_id, "principal": principal,
                                  "app_id": app_id, "since_hours": since_hours})

    def turn(self, session_id: str, turn_index: int) -> dict[str, Any]:
        """A single turn including retrieved context and tool calls."""
        return self._call("GET", f"/events/completions/{session_id}/{turn_index}")

    def token_usage(self, *, principal: str | None = None, model: str | None = None,
                    since_hours: int = 24) -> dict[str, Any]:
        return self._call("GET", "/usage/tokens",
                          params={"principal": principal, "model": model,
                                  "since_hours": since_hours})

    def provider_usage(self, *, provider: str, period: str) -> dict[str, Any]:
        """Provider-side usage, for reconciliation against gateway accounting.

        The reconciliation is the only detection available for gateway bypass, because a
        bypassing caller produces no gateway events by definition.
        """
        return self._call("GET", "/usage/provider",
                          params={"provider": provider, "period": period})

    def rate_limit(self, principal: str, *, requests_per_hour: int,
                   reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/policy/rate-limit/{principal}",
                          json={"requests_per_hour": requests_per_hour,
                                "reason": reason})

    def suspend_principal(self, principal: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/policy/suspend/{principal}",
                          json={"reason": reason})

    def application_registry(self) -> dict[str, Any]:
        return self._call("GET", "/registry/applications")

    def fragment_prevalence(self, fragment_hash: str, *, since_hours: int = 24
                            ) -> dict[str, Any]:
        """How many sessions, principals and applications contain a content fragment.

        Used to detect self-replicating prompt payloads, whose signature is a fragment
        appearing where it was not introduced.
        """
        return self._call("GET", "/analysis/fragment-prevalence",
                          params={"fragment_hash": fragment_hash,
                                  "since_hours": since_hours})
