"""Firewall and proxy connectors."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class FirewallConnector(Connector):
    name = "firewall"

    def block_source(self, source: str, *, reason: str = "",
                     expires_hours: int = 168) -> dict[str, Any]:
        """Block an inbound source.

        Expiry is set by default. A permanent block accumulated over years becomes an
        unreviewable rule base, and adversary infrastructure is rented and short-lived.
        """
        return self._call("POST", "/policy/deny-inbound",
                          json={"source": source, "reason": reason,
                                "expires_hours": expires_hours})

    def block_segment(self, segment: str, *, direction: str = "both",
                      reason: str = "") -> dict[str, Any]:
        return self._call("POST", "/policy/isolate-segment",
                          json={"segment": segment, "direction": direction,
                                "reason": reason})

    def flows(self, *, source: str | None = None, destination: str | None = None,
              since_minutes: int = 60) -> dict[str, Any]:
        return self._call("GET", "/flows",
                          params={"source": source, "destination": destination,
                                  "since_minutes": since_minutes})


class ProxyConnector(Connector):
    name = "proxy"

    def block_destination(self, destination: str, *, reason: str = "",
                          category: str = "security") -> dict[str, Any]:
        return self._call("POST", "/policy/block",
                          json={"destination": destination, "reason": reason,
                                "category": category})

    def requests(self, *, source: str | None = None, destination: str | None = None,
                 since_hours: int = 24) -> dict[str, Any]:
        return self._call("GET", "/requests",
                          params={"source": source, "destination": destination,
                                  "since_hours": since_hours})

    def egress_volume(self, source: str, *, since_hours: int = 24) -> dict[str, Any]:
        """Outbound byte totals by destination for a source."""
        return self._call("GET", "/egress/volume",
                          params={"source": source, "since_hours": since_hours})
