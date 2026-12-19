"""Enrichment layer.

Enrichment is the highest-value automation in a SOC because it is entirely safe: it
changes nothing, and it removes the majority of the manual work in triage. The functions
here are used as playbook steps and are deliberately written to degrade gracefully - a
missing enrichment source produces a recorded gap rather than a failed playbook, because
an analyst can still work with partial context but cannot work with a crashed automation.
"""

from __future__ import annotations

from typing import Any

from soar.models import Alert, Asset, Identity, Observable


def extract_observables(alert: Alert) -> list[Observable]:
    """Return alert observables plus anything extractable from its raw payload."""
    found = list(alert.observables)
    seen = {o.key for o in found}
    for key in ("command_line", "CommandLine", "message", "url", "query", "TargetFilename"):
        value = alert.raw.get(key)
        if isinstance(value, str):
            for obs in Alert.extract_observables(value, source=f"raw.{key}"):
                if obs.key not in seen:
                    seen.add(obs.key)
                    found.append(obs)
    return found


def asset_context(connectors: dict[str, Any], hostname: str) -> Asset:
    """Resolve asset context, defaulting to unknown rather than raising."""
    siem = connectors.get("siem")
    if siem is None:
        return Asset(hostname=hostname)
    try:
        data = siem.asset(hostname)
    except Exception:  # noqa: BLE001 - enrichment must not break the playbook
        return Asset(hostname=hostname)
    return Asset(
        hostname=hostname,
        tier=data.get("tier", "unknown"),
        criticality=data.get("criticality", "unknown"),
        internet_facing=bool(data.get("internet_facing", False)),
        owner=data.get("owner"),
        groups=list(data.get("groups", [])),
    )


def identity_context(connectors: dict[str, Any], principal: str) -> Identity:
    siem = connectors.get("siem")
    if siem is None:
        return Identity(principal=principal)
    try:
        data = siem.identity_context(principal)
    except Exception:  # noqa: BLE001
        return Identity(principal=principal)
    return Identity(
        principal=principal,
        privileged=bool(data.get("privileged", False)),
        break_glass=bool(data.get("break_glass", False)),
        service_account=bool(data.get("service_account", False)),
        risk_score=int(data.get("risk_score", 0)),
        groups=list(data.get("groups", [])),
    )


def reputation(connectors: dict[str, Any], observables: list[Observable]
               ) -> dict[str, Any]:
    ti = connectors.get("threat_intel")
    if ti is None or not observables:
        return {"available": False, "results": {}}
    values = [o.value for o in observables]
    try:
        data = ti.enrich_observables(values, types=[o.type for o in observables])
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc), "results": {}}
    return {"available": True, "results": data}


def prevalence(connectors: dict[str, Any], observable: Observable,
               days: int = 30) -> dict[str, Any]:
    """How widespread is this indicator in the estate?

    Prevalence flips the interpretation of many indicators. A destination contacted by one
    host is a strong signal; the same destination contacted by most of the estate is a
    vendor endpoint that nobody inventoried.
    """
    siem = connectors.get("siem")
    if siem is None:
        return {"available": False}
    try:
        return {"available": True, **siem.prevalence(observable.type, observable.value,
                                                     days=days)}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc)}


def correlated_alerts(connectors: dict[str, Any], alert: Alert,
                      window_hours: int = 24) -> dict[str, Any]:
    """Other alerts on the same host or principal.

    Correlation is what converts a stream of individually unremarkable alerts into an
    incident, and it is the enrichment analysts most often lack time to perform manually.
    """
    siem = connectors.get("siem")
    if siem is None:
        return {"available": False, "alerts": []}
    try:
        data = siem.correlated_alerts(
            hostname=alert.asset.hostname if alert.asset else None,
            principal=alert.identity.principal if alert.identity else None,
            window_hours=window_hours)
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc), "alerts": []}
    return {"available": True, "alerts": data.get("alerts", [])}


def change_record(connectors: dict[str, Any], alert: Alert,
                  window_hours: int = 24) -> dict[str, Any]:
    """Is there an approved change covering this activity?

    An approved change is enrichment, not a suppression. Several playbooks require the
    change's scope to match the observed activity before closing, because "there was a
    change window" is not the same as "this action was the change".
    """
    ticketing = connectors.get("ticketing")
    if ticketing is None:
        return {"available": False, "changes": []}
    try:
        data = ticketing.change_records(
            hostname=alert.asset.hostname if alert.asset else None,
            principal=alert.identity.principal if alert.identity else None,
            window_hours=window_hours)
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc), "changes": []}
    return {"available": True, "changes": data.get("changes", [])}


def score(enrichment: dict[str, Any]) -> int:
    """Combine enrichment into a coarse 0-100 investigative priority score.

    This is a triage ordering aid, not a verdict. It is deliberately coarse: a finer score
    would imply a precision the inputs do not support, and analysts correctly ignore
    scores that pretend to more accuracy than they have.
    """
    value = 0
    rep = enrichment.get("reputation", {}).get("results", {})
    if isinstance(rep, dict) and rep.get("malicious"):
        value += 40
    prev = enrichment.get("prevalence", {})
    if prev.get("available") and prev.get("host_count", 999) <= 2:
        value += 20
    corr = enrichment.get("correlated", {}).get("alerts", [])
    value += min(len(corr) * 10, 30)
    if enrichment.get("change_record", {}).get("changes"):
        value -= 25
    asset = enrichment.get("asset")
    if isinstance(asset, Asset) and asset.is_tier0:
        value += 20
    identity = enrichment.get("identity")
    if isinstance(identity, Identity) and identity.privileged:
        value += 15
    return max(0, min(100, value))
