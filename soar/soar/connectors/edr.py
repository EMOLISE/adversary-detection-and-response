"""Endpoint detection and response connector."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class EDRConnector(Connector):
    name = "edr"

    # -- containment --------------------------------------------------------
    def isolate_host(self, hostname: str, *, reason: str = "", keep_management: bool = True
                     ) -> dict[str, Any]:
        """Network-isolate a host, retaining the management channel.

        Management connectivity is retained so that the host remains investigable and
        recoverable. An isolation that also cuts the EDR channel converts a contained host
        into an unreachable one.
        """
        return self._call("POST", f"/hosts/{hostname}/isolate",
                          json={"reason": reason, "keep_management": keep_management})

    def release_host(self, hostname: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/hosts/{hostname}/release", json={"reason": reason})

    def kill_process(self, hostname: str, *, pid: int | None = None,
                     process_guid: str | None = None) -> dict[str, Any]:
        return self._call("POST", f"/hosts/{hostname}/processes/kill",
                          json={"pid": pid, "process_guid": process_guid})

    def quarantine_file(self, hostname: str, *, path: str = "", sha256: str = ""
                        ) -> dict[str, Any]:
        return self._call("POST", f"/hosts/{hostname}/files/quarantine",
                          json={"path": path, "sha256": sha256})

    def block_hash(self, sha256: str, *, comment: str = "") -> dict[str, Any]:
        return self._call("POST", "/policy/blocklist",
                          json={"sha256": sha256, "comment": comment})

    # -- telemetry ----------------------------------------------------------
    def process_tree(self, hostname: str, *, process_guid: str,
                     depth: int = 5) -> dict[str, Any]:
        return self._call("GET", f"/hosts/{hostname}/process-tree",
                          params={"process_guid": process_guid, "depth": depth})

    def network_connections(self, hostname: str, *, since_minutes: int = 60
                            ) -> dict[str, Any]:
        return self._call("GET", f"/hosts/{hostname}/connections",
                          params={"since_minutes": since_minutes})

    def agent_status(self, hostname: str) -> dict[str, Any]:
        """Agent health. Absence of a heartbeat is itself a finding - see docs/04 section 9."""
        return self._call("GET", f"/hosts/{hostname}/agent")

    def enumerate_persistence(self, hostname: str) -> dict[str, Any]:
        """Enumerate autostart surfaces. Used by PB-0004 step 3."""
        return self._call("GET", f"/hosts/{hostname}/persistence")

    def collect_memory(self, hostname: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/hosts/{hostname}/collect/memory",
                          json={"reason": reason})

    def sweep(self, *, indicator_type: str, value: str,
              since_days: int = 30) -> dict[str, Any]:
        """Estate-wide search for an indicator."""
        return self._call("POST", "/sweep",
                          json={"type": indicator_type, "value": value,
                                "since_days": since_days})
