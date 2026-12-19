"""Discovery response — PB-0004, PB-0007, PB-0009.

Discovery detections are individually low-precision and collectively valuable. Most of
them are routed to the hunt queue rather than the alert queue, which is what the score
gate in these playbooks implements.
"""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence, step_score_gate,
)


def _ancestry_root(ctx: Context) -> StepResult:
    """The root of the process ancestry determines whether a discovery burst matters.

    A burst rooted in a logon script is routine. The same burst rooted in a web server or
    an Office application is post-exploitation orientation.
    """
    edr = ctx.connectors.get("edr")
    asset = ctx.alert.asset
    guid = ctx.alert.raw.get("ParentProcessGuid") or ctx.alert.raw.get("ProcessGuid")
    if edr is None or asset is None or not guid:
        return StepResult.done("ancestry unavailable")
    tree = edr.process_tree(asset.hostname, process_guid=str(guid), depth=6)
    root = str(tree.get("root", {}).get("image", "")).lower()
    suspicious_roots = ("w3wp.exe", "httpd", "nginx", "winword.exe", "excel.exe",
                        "outlook.exe", "java.exe", "php-fpm")
    if any(marker in root for marker in suspicious_roots):
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"discovery burst rooted in {root}; treat as post-exploitation")
    ctx.case.enrichment["ancestry_root"] = root
    return StepResult.done(f"ancestry root: {root or 'unknown'}", ancestry_root=root)


def _enumeration_breadth(ctx: Context) -> StepResult:
    """Breadth across object classes distinguishes attack path mapping from an application."""
    classes = set(ctx.alert.raw.get("classes", []) or [])
    entries = int(ctx.alert.raw.get("entries", 0) or 0)
    if len(classes) >= 4 and entries > 500:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"enumeration spans {len(classes)} object classes and {entries} entries")
    return StepResult.done(f"{len(classes)} classes, {entries} entries",
                           class_breadth=len(classes), entries=entries)


def _denial_rate(ctx: Context) -> StepResult:
    """A high access-denied rate indicates an identity probing its own boundaries."""
    denied = int(ctx.alert.raw.get("denied", 0) or 0)
    total = int(ctx.alert.raw.get("total", 0) or 0)
    rate = denied / total if total else 0.0
    if rate > 0.25:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"{rate:.0%} of enumeration calls were denied; boundary probing indicated")
    return StepResult.done(f"denial rate {rate:.0%}", denial_rate=rate)


handle_discovery_burst = handler(build(
    "discovery/host-discovery-burst",
    "Burst of host and domain discovery commands under a common ancestry (PB-0004).",
    ["DE-ATK-0048"],
    [
        step_custom("ancestry-root", _ancestry_root,
                    description="Identify what the discovery burst descends from"),
        step_score_gate(minimum=30),
        step_preserve_evidence(),
        step_note("monitor the host and account closely for 24 hours; discovery precedes "
                  "lateral movement"),
    ],
))

handle_ldap_enumeration = handler(build(
    "discovery/ldap-enumeration",
    "Bulk directory enumeration consistent with attack path mapping (PB-0009).",
    ["DE-ATK-0049"],
    [
        step_custom("enumeration-breadth", _enumeration_breadth,
                    description="Measure breadth across object classes"),
        step_score_gate(minimum=30),
        step_preserve_evidence(),
    ],
))

handle_cloud_enumeration = handler(build(
    "discovery/cloud-enumeration",
    "Broad read-only enumeration across cloud services (PB-0007).",
    ["DE-ATK-0050"],
    [
        step_custom("denial-rate", _denial_rate,
                    description="Measure the access-denied rate"),
        step_score_gate(minimum=25),
        step_preserve_evidence(),
    ],
))

handle_k8s_enumeration = handler(build(
    "discovery/kubernetes-enumeration",
    "Secrets, service accounts and RBAC enumerated across namespaces (PB-0007).",
    ["DE-ATK-0051"],
    [
        step_custom("denial-rate", _denial_rate,
                    description="Measure the forbidden-response rate"),
        step_note("a workload service account enumerating other namespaces is either an "
                  "RBAC defect or an intrusion; both need an owner"),
        step_preserve_evidence(),
    ],
))
