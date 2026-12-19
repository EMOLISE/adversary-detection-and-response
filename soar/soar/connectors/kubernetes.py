"""Kubernetes connector."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class KubernetesConnector(Connector):
    name = "kubernetes"

    def cordon_node(self, node: str, *, drain: bool = False,
                    reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/nodes/{node}/cordon",
                          json={"drain": drain, "reason": reason})

    def delete_pod(self, pod: str, *, namespace: str = "default",
                   reason: str = "") -> dict[str, Any]:
        return self._call("DELETE", f"/namespaces/{namespace}/pods/{pod}",
                          json={"reason": reason})

    def apply_network_policy(self, namespace: str, *, policy: dict[str, Any]
                             ) -> dict[str, Any]:
        return self._call("POST", f"/namespaces/{namespace}/networkpolicies",
                          json=policy)

    def audit_events(self, *, principal: str | None = None,
                     namespace: str | None = None,
                     since_hours: int = 24) -> dict[str, Any]:
        return self._call("GET", "/audit",
                          params={"principal": principal, "namespace": namespace,
                                  "since_hours": since_hours})

    def pod_spec(self, pod: str, *, namespace: str = "default") -> dict[str, Any]:
        return self._call("GET", f"/namespaces/{namespace}/pods/{pod}")

    def service_account_tokens(self, *, node: str) -> dict[str, Any]:
        """Tokens mounted on a node, needed for rotation after a container escape."""
        return self._call("GET", f"/nodes/{node}/mounted-tokens")

    def namespace_environment(self, namespace: str) -> dict[str, Any]:
        return self._call("GET", f"/namespaces/{namespace}/labels")
