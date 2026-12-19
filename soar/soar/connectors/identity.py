"""Identity provider connector (Entra ID / Okta shaped)."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class IdentityConnector(Connector):
    name = "identity"

    # -- containment --------------------------------------------------------
    def revoke_sessions(self, principal: str, *, reason: str = "") -> dict[str, Any]:
        """Revoke sessions and refresh tokens.

        This is executed before a credential reset, always. A reset without revocation
        leaves existing refresh tokens valid, which is the most common containment failure
        in cloud identity incidents (PB-0003 CP-02).
        """
        return self._call("POST", f"/users/{principal}/revokeSignInSessions",
                          json={"reason": reason})

    def reset_credential(self, principal: str, *, force_change: bool = True,
                         reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/users/{principal}/resetPassword",
                          json={"forceChangeNextSignIn": force_change, "reason": reason})

    def disable_account(self, principal: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("PATCH", f"/users/{principal}",
                          json={"accountEnabled": False, "reason": reason})

    def enable_account(self, principal: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("PATCH", f"/users/{principal}",
                          json={"accountEnabled": True, "reason": reason})

    def remove_auth_method(self, principal: str, *, method_id: str) -> dict[str, Any]:
        return self._call("DELETE", f"/users/{principal}/authentication/methods/{method_id}")

    def revoke_oauth_grant(self, principal: str, *, grant_id: str) -> dict[str, Any]:
        return self._call("DELETE", f"/oauth2PermissionGrants/{grant_id}",
                          json={"principal": principal})

    def disable_service_principal(self, app_id: str, *, reason: str = "") -> dict[str, Any]:
        return self._call("PATCH", f"/servicePrincipals/{app_id}",
                          json={"accountEnabled": False, "reason": reason})

    # -- enumeration --------------------------------------------------------
    def sign_ins(self, principal: str, *, since_hours: int = 168,
                 include_non_interactive: bool = True) -> dict[str, Any]:
        return self._call("GET", "/auditLogs/signIns",
                          params={"principal": principal, "since_hours": since_hours,
                                  "non_interactive": include_non_interactive})

    def audit_events(self, principal: str, *, since_hours: int = 168) -> dict[str, Any]:
        return self._call("GET", "/auditLogs/directoryAudits",
                          params={"principal": principal, "since_hours": since_hours})

    def auth_methods(self, principal: str) -> dict[str, Any]:
        return self._call("GET", f"/users/{principal}/authentication/methods")

    def registered_devices(self, principal: str) -> dict[str, Any]:
        return self._call("GET", f"/users/{principal}/registeredDevices")

    def oauth_grants(self, principal: str) -> dict[str, Any]:
        return self._call("GET", "/oauth2PermissionGrants", params={"principal": principal})

    def group_memberships(self, principal: str) -> dict[str, Any]:
        return self._call("GET", f"/users/{principal}/memberOf")

    def profile(self, principal: str) -> dict[str, Any]:
        return self._call("GET", f"/users/{principal}")

    def mailbox_rules(self, principal: str) -> dict[str, Any]:
        return self._call("GET", f"/users/{principal}/mailFolders/inbox/messageRules")

    def remove_mailbox_rule(self, principal: str, *, rule_id: str) -> dict[str, Any]:
        return self._call(
            "DELETE", f"/users/{principal}/mailFolders/inbox/messageRules/{rule_id}")
