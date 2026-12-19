"""Email security gateway connector."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class EmailSecurityConnector(Connector):
    name = "email_security"

    def search(self, *, sender: str | None = None, subject: str | None = None,
               attachment_sha256: str | None = None, url: str | None = None,
               since_hours: int = 168) -> dict[str, Any]:
        """Retrospective search.

        PB-0002 requires searching on several independent axes because adversaries vary
        each of them; this method is called once per axis rather than being given a
        combined filter.
        """
        return self._call("POST", "/messages/search",
                          json={"sender": sender, "subject": subject,
                                "attachment_sha256": attachment_sha256,
                                "url": url, "since_hours": since_hours})

    def purge(self, message_id: str, *, scope: str = "all-recipients",
              reason: str = "") -> dict[str, Any]:
        return self._call("POST", "/messages/purge",
                          json={"message_id": message_id, "scope": scope,
                                "reason": reason})

    def block(self, indicator: str, *, type_: str = "sender",
              reason: str = "") -> dict[str, Any]:
        return self._call("POST", "/policy/block",
                          json={"indicator": indicator, "type": type_, "reason": reason})

    def detonate(self, *, url: str | None = None, sha256: str | None = None
                 ) -> dict[str, Any]:
        """Detonate in the sandbox. Analysts must never visit a suspicious URL directly."""
        return self._call("POST", "/detonate", json={"url": url, "sha256": sha256})

    def message(self, message_id: str) -> dict[str, Any]:
        """Full message including headers, for preservation before purge."""
        return self._call("GET", f"/messages/{message_id}")

    def click_events(self, url: str, *, since_hours: int = 168) -> dict[str, Any]:
        return self._call("GET", "/clicks", params={"url": url, "since_hours": since_hours})
