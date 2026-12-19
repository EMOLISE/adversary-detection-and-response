"""Lateral movement response — PB-0006, PB-0007."""

from __future__ import annotations

from typing import Any

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_isolate_host, step_note, step_preserve_evidence,
)


def build_movement_graph(alert, *, connectors=None, window_hours: int = 24,
                         **kwargs) -> dict[str, Any]:
    """Construct the host and account movement graph in both directions.

    Building in one direction only is the standard error: it finds where the adversary
    went and misses where they came from, which is where the entry vector lives.
    """
    connectors = connectors or {}
    siem = connectors.get("siem")
    if siem is None:
        return {"available": False, "nodes": [], "edges": []}

    seeds: list[str] = []
    if alert.asset:
        seeds.append(alert.asset.hostname)
    nodes: set[str] = set(seeds)
    edges: list[dict[str, Any]] = []
    frontier = list(seeds)
    depth = 0

    while frontier and depth < 3:
        next_frontier: list[str] = []
        for host in frontier:
            outbound = siem.search(
                f'index=wineventlog EventCode=4624 LogonType IN (3,10) '
                f'WorkstationName="{host}"', earliest=f"-{window_hours}h"
            ).get("results", [])
            inbound = siem.search(
                f'index=wineventlog EventCode=4624 LogonType IN (3,10) host="{host}"',
                earliest=f"-{window_hours}h").get("results", [])
            for event in outbound:
                target = event.get("host")
                if target:
                    edges.append({"from": host, "to": target,
                                  "account": event.get("TargetUserName"),
                                  "logon_type": event.get("LogonType"),
                                  "time": event.get("_time")})
                    if target not in nodes:
                        nodes.add(target)
                        next_frontier.append(target)
            for event in inbound:
                source = event.get("WorkstationName") or event.get("IpAddress")
                if source:
                    edges.append({"from": source, "to": host,
                                  "account": event.get("TargetUserName"),
                                  "logon_type": event.get("LogonType"),
                                  "time": event.get("_time")})
                    if source not in nodes:
                        nodes.add(source)
                        next_frontier.append(source)
        frontier = next_frontier
        depth += 1

    accounts = sorted({e.get("account") for e in edges if e.get("account")})
    return {"available": True, "nodes": sorted(nodes), "edges": edges,
            "accounts": accounts, "depth": depth}


def credential_exposure_set(graph: dict[str, Any], *, connectors=None,
                            **kwargs) -> dict[str, Any]:
    """Every host where any account in the graph has valid credentials.

    This set is almost always larger than the observed movement graph, and containment
    scoped to the graph alone leaves the adversary the remainder of it.
    """
    connectors = connectors or {}
    siem = connectors.get("siem")
    accounts = graph.get("accounts", [])
    if siem is None or not accounts:
        return {"available": False, "hosts": [], "accounts": accounts}
    hosts: set[str] = set(graph.get("nodes", []))
    for account in accounts:
        results = siem.search(
            f'index=wineventlog EventCode=4624 TargetUserName="{account}"',
            earliest="-30d").get("results", [])
        hosts.update(r.get("host") for r in results if r.get("host"))
    return {"available": True, "accounts": accounts, "hosts": sorted(h for h in hosts if h)}


def _graph_step(ctx: Context) -> StepResult:
    graph = build_movement_graph(ctx.alert, connectors=ctx.connectors)
    exposure = credential_exposure_set(graph, connectors=ctx.connectors)
    ctx.case.enrichment["movement_graph"] = graph
    ctx.case.enrichment["credential_exposure"] = exposure
    node_count = len(graph.get("nodes", []))
    if node_count >= 3:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"movement graph spans {node_count} hosts")
    ctx.case.add_note(
        f"credential exposure extends to {len(exposure.get('hosts', []))} hosts, "
        f"beyond the {node_count} hosts in the observed graph")
    return StepResult.done(f"graph: {node_count} nodes, "
                           f"{len(graph.get('edges', []))} edges",
                           movement_graph=graph, credential_exposure=exposure)


def _objective_assessment(ctx: Context) -> StepResult:
    """Where is the movement converging? Protect the objective, not only the path."""
    graph = ctx.fact("movement_graph", {})
    siem = ctx.connectors.get("siem")
    if siem is None or not graph.get("nodes"):
        return StepResult.done("objective assessment unavailable")
    tiers = {}
    for host in graph["nodes"]:
        tiers[host] = siem.asset(host).get("tier", "unknown")
    tier0 = [h for h, t in tiers.items() if t == "tier0"]
    if tier0:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"movement has reached tier-0 assets: {', '.join(tier0)}")
        ctx.case.add_note(
            "consider pre-emptive protection of backup infrastructure and hypervisor "
            "management planes (PB-0006 section 6)")
    return StepResult.done(f"{len(tier0)} tier-0 hosts in the graph", tier0_hosts=tier0)


def isolate_graph(alert, *, connectors=None, graph=None, **kwargs) -> dict[str, Any]:
    """Isolate every host in the movement graph simultaneously.

    Sequencing matters: isolating one host at a time tells the adversary they are detected
    and accelerates them. Where the graph is understood, isolate all of it at once.
    """
    connectors = connectors or {}
    edr = connectors.get("edr")
    hosts = (graph or {}).get("nodes", [])
    if edr is None or not hosts:
        return {"isolated": []}
    isolated = []
    for host in hosts:
        edr.isolate_host(host, reason=kwargs.get("reason", "lateral movement containment"))
        isolated.append(host)
    return {"isolated": isolated}


handle_remote_service_execution = handler(build(
    "lateral-movement/remote-service-execution",
    "Admin share write followed by service creation; remote execution (PB-0006).",
    ["DE-ATK-0052"],
    [
        step_custom("movement-graph", _graph_step,
                    description="Build the graph in both directions"),
        step_custom("objective-assessment", _objective_assessment, optional=True,
                    description="Determine what the movement is converging on"),
        step_preserve_evidence(),
        step_isolate_host(reason="remote service execution target"),
    ],
))

handle_remote_management_execution = handler(build(
    "lateral-movement/remote-management",
    "WinRM or WMI execution originating from a workstation (PB-0006).",
    ["DE-ATK-0053"],
    [
        step_custom("movement-graph", _graph_step,
                    description="Build the graph in both directions"),
        step_custom("objective-assessment", _objective_assessment, optional=True,
                    description="Determine the apparent objective"),
        step_preserve_evidence(),
    ],
))

handle_rdp_new_peer = handler(build(
    "lateral-movement/rdp-new-peer",
    "RDP session to a host the account has never accessed (PB-0006).",
    ["DE-ATK-0055"],
    [
        step_custom("movement-graph", _graph_step,
                    description="Build the graph around the new edge"),
        step_note("verify with the account owner out of band before containment; new "
                  "access edges are frequently legitimate role changes"),
    ],
))

handle_cross_account_assumption = handler(build(
    "lateral-movement/cross-account-assumption",
    "First-seen principal, role and network combination in AWS (PB-0007).",
    ["DE-ATK-0054"],
    [
        step_preserve_evidence(),
        step_note("baseline on the three-part key; a stolen credential used from a new "
                  "network must alert even when the principal and role are familiar"),
    ],
))
