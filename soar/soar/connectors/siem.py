"""SIEM connector: search, baselines, and correlation."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class SIEMConnector(Connector):
    name = "siem"

    def search(self, query: str, *, earliest: str = "-24h",
               latest: str = "now", limit: int = 1000) -> dict[str, Any]:
        return self._call("POST", "/search",
                          json={"query": query, "earliest": earliest,
                                "latest": latest, "limit": limit})

    def count(self, query: str, *, earliest: str = "-24h") -> int:
        result = self._call("POST", "/search/count",
                            json={"query": query, "earliest": earliest})
        return int(result.get("count", 0))

    def baseline(self, key: str, entity: str) -> dict[str, Any]:
        """Fetch a stored baseline, e.g. per-principal SPN request volume."""
        return self._call("GET", f"/baselines/{key}/{entity}")

    def prevalence(self, indicator_type: str, value: str,
                   *, days: int = 30) -> dict[str, Any]:
        """How many distinct hosts or principals have seen this indicator.

        Prevalence is the single most useful enrichment available and is consistently
        under-used: a destination contacted by one host means something quite different
        from one contacted by nine hundred.
        """
        return self._call("GET", "/prevalence",
                          params={"type": indicator_type, "value": value, "days": days})

    def correlated_alerts(self, *, hostname: str | None = None,
                          principal: str | None = None,
                          window_hours: int = 24) -> dict[str, Any]:
        return self._call("GET", "/alerts/correlated",
                          params={"hostname": hostname, "principal": principal,
                                  "window_hours": window_hours})

    def asset(self, hostname: str) -> dict[str, Any]:
        return self._call("GET", f"/assets/{hostname}")

    def identity_context(self, principal: str) -> dict[str, Any]:
        return self._call("GET", f"/identities/{principal}")
