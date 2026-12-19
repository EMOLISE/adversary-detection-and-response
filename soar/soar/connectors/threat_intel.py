"""Threat intelligence enrichment connector."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class ThreatIntelConnector(Connector):
    name = "threat_intel"

    def enrich_observables(self, observables: list[str], *, types: list[str] | None = None
                           ) -> dict[str, Any]:
        return self._call("POST", "/enrich",
                          json={"observables": observables, "types": types or []})

    def reputation(self, value: str, *, type_: str = "domain") -> dict[str, Any]:
        return self._call("GET", "/reputation", params={"value": value, "type": type_})

    def domain_age(self, domain: str) -> dict[str, Any]:
        """Registration age and registrar. Recency is a strong signal for adversary
        infrastructure and is cheap to obtain."""
        return self._call("GET", "/whois", params={"domain": domain})

    def asn_classification(self, ip: str) -> dict[str, Any]:
        """Classify the network: hosting, consumer ISP, corporate, anonymising, tor."""
        return self._call("GET", "/asn", params={"ip": ip})

    def file_report(self, sha256: str) -> dict[str, Any]:
        return self._call("GET", f"/files/{sha256}")

    def record_observable(self, value: str, *, type_: str, case_id: str,
                          confidence: str = "medium") -> dict[str, Any]:
        return self._call("POST", "/observables",
                          json={"value": value, "type": type_,
                                "case_id": case_id, "confidence": confidence})

    def package_metadata(self, ecosystem: str, name: str) -> dict[str, Any]:
        """Registry metadata for a package: age, downloads, maintainers.

        Used by the slopsquatting detection: a package that is new, low-download, and
        lexically close to a widely used one is the shape this attack takes.
        """
        return self._call("GET", f"/packages/{ecosystem}/{name}")
