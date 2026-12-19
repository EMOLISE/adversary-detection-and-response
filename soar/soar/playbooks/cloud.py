"""Cloud platform helpers — PB-0007."""

from __future__ import annotations

from typing import Any


def reconcile_desired_state(alert, *, connectors=None, stack: str = "",
                            **kwargs) -> dict[str, Any]:
    """Compare live infrastructure against its declared desired state.

    Every difference is either legitimate drift or adversary action, and each must be
    classified. Reconciliation is what makes that classification possible; without it, an
    adversary's changes are indistinguishable from ordinary drift.
    """
    connectors = connectors or {}
    cloud = connectors.get("cloud")
    if cloud is None or not stack:
        return {"available": False, "differences": []}
    result = cloud.reconcile_iac(stack=stack)
    differences = result.get("differences", [])
    return {
        "available": True,
        "stack": stack,
        "differences": differences,
        "difference_count": len(differences),
        "note": ("each difference requires classification as drift or adversary action; "
                 "an unclassified difference is an open finding"),
    }
