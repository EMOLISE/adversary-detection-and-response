"""Cloud control plane connector (AWS-shaped, adaptable to Azure and GCP)."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class CloudConnector(Connector):
    name = "cloud"

    # -- containment --------------------------------------------------------
    def revoke_role_sessions(self, role_arn: str, *, reason: str = "") -> dict[str, Any]:
        """Invalidate active sessions for a role.

        More effective than deactivating the originating key, because assumed-role
        sessions persist after the key is disabled. PB-0007 requires both, sessions first.
        """
        return self._call("POST", "/iam/roles/revoke-sessions",
                          json={"role_arn": role_arn, "reason": reason})

    def deactivate_access_key(self, access_key_id: str, *, reason: str = ""
                              ) -> dict[str, Any]:
        return self._call("POST", "/iam/access-keys/deactivate",
                          json={"access_key_id": access_key_id, "reason": reason})

    def attach_deny_policy(self, principal_arn: str, *, reason: str = ""
                           ) -> dict[str, Any]:
        return self._call("POST", "/iam/deny-policy",
                          json={"principal_arn": principal_arn, "reason": reason})

    def restore_trail(self, trail_name: str, *, reason: str = "") -> dict[str, Any]:
        """Re-enable a stopped audit trail.

        Executed before other containment where logging was disabled, so that the
        containment itself is recorded.
        """
        return self._call("POST", "/cloudtrail/start-logging",
                          json={"trail": trail_name, "reason": reason})

    def isolate_instance(self, instance_id: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/ec2/instances/{instance_id}/isolate",
                          json={"reason": reason})

    # -- enumeration --------------------------------------------------------
    def principal_activity(self, principal_arn: str, *, since_hours: int = 168,
                           all_regions: bool = True) -> dict[str, Any]:
        """All API calls by a principal.

        ``all_regions`` defaults to True because adversaries operate in regions the
        organisation does not use, precisely because nobody looks there.
        """
        return self._call("GET", "/cloudtrail/principal-activity",
                          params={"principal_arn": principal_arn,
                                  "since_hours": since_hours,
                                  "all_regions": all_regions})

    def privilege_changes(self, *, since_hours: int = 168) -> dict[str, Any]:
        return self._call("GET", "/iam/privilege-changes",
                          params={"since_hours": since_hours})

    def trail_status(self) -> dict[str, Any]:
        return self._call("GET", "/cloudtrail/status")

    def instance_metadata(self, instance_id: str) -> dict[str, Any]:
        return self._call("GET", f"/ec2/instances/{instance_id}")

    def instance_ip_inventory(self) -> dict[str, Any]:
        """Instance to address mapping, used to detect off-instance credential use."""
        return self._call("GET", "/ec2/instance-ips")

    def backup_inventory(self) -> dict[str, Any]:
        return self._call("GET", "/backup/inventory")

    def reconcile_iac(self, *, stack: str) -> dict[str, Any]:
        """Compare live infrastructure against the declared desired state."""
        return self._call("POST", "/iac/reconcile", json={"stack": stack})
