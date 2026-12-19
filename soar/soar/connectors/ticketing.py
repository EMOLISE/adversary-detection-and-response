"""Ticketing / case management connector."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class TicketingConnector(Connector):
    name = "ticketing"

    def create_case(self, case_id: str, *, title: str, severity: str,
                    description: str = "") -> dict[str, Any]:
        return self._call("POST", "/cases",
                          json={"external_id": case_id, "title": title,
                                "severity": severity, "description": description})

    def comment(self, case_id: str, body: str) -> dict[str, Any]:
        return self._call("POST", f"/cases/{case_id}/comments", json={"body": body})

    def attach(self, case_id: str, *, name: str, content_type: str,
               sha256: str) -> dict[str, Any]:
        return self._call("POST", f"/cases/{case_id}/attachments",
                          json={"name": name, "content_type": content_type,
                                "sha256": sha256})

    def set_severity(self, case_id: str, severity: str, reason: str) -> dict[str, Any]:
        return self._call("PATCH", f"/cases/{case_id}",
                          json={"severity": severity, "reason": reason})

    def change_records(self, *, hostname: str | None = None,
                       principal: str | None = None,
                       window_hours: int = 24) -> dict[str, Any]:
        """Look for an approved change covering an action.

        Used at triage across several playbooks. An approved change is enrichment, not a
        suppression: the playbooks require the change scope to match before closing.
        """
        return self._call("GET", "/changes",
                          params={"hostname": hostname, "principal": principal,
                                  "window_hours": window_hours})
