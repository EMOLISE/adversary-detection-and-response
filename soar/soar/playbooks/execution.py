"""Execution response — PB-0004, PB-0005, PB-0006, PB-0007."""

from __future__ import annotations

import base64
from typing import Any

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_block_observables, step_custom, step_enumerate_host_persistence,
    step_isolate_host, step_note, step_preserve_evidence, step_sweep_observables,
)

#: Constructs whose presence in a decoded script materially changes the verdict.
_HIGH_RISK_CONSTRUCTS = (
    "downloadstring", "downloadfile", "invoke-expression", "iex(",
    "virtualalloc", "writeprocessmemory", "createremotethread",
    "reflection.assembly", "frombase64string", "amsiscanbuffer",
    "-encodedcommand", "bypass", "hidden",
)


def decode_powershell(command_line: str) -> dict[str, Any]:
    """Decode a base64 PowerShell payload where one is present.

    PowerShell encodes with UTF-16LE, so a naive UTF-8 decode produces interleaved null
    bytes and a misleading result. Both decodings are attempted and the one that yields
    printable text is returned.
    """
    lowered = command_line.lower()
    for flag in (" -enc ", " -encodedcommand ", " -ec ", " -e "):
        if flag not in lowered:
            continue
        index = lowered.index(flag) + len(flag)
        candidate = command_line[index:].strip().split(" ")[0]
        padded = candidate + "=" * (-len(candidate) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)
        except Exception:  # noqa: BLE001
            continue
        for encoding in ("utf-16-le", "utf-8"):
            try:
                text = raw.decode(encoding)
            except UnicodeDecodeError:
                continue
            printable = sum(c.isprintable() or c.isspace() for c in text)
            if text and printable / len(text) > 0.9:
                return {"decoded": True, "encoding": encoding, "script": text}
    return {"decoded": False, "script": ""}


def _analyse_command_line(ctx: Context) -> StepResult:
    command_line = str(ctx.alert.raw.get("CommandLine")
                       or ctx.alert.raw.get("command_line") or "")
    decoded = decode_powershell(command_line)
    script = decoded.get("script") or command_line
    hits = [c for c in _HIGH_RISK_CONSTRUCTS if c in script.lower()]
    ctx.case.enrichment["command_line_analysis"] = {
        "decoded": decoded.get("decoded"), "constructs": hits}
    if hits:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"decoded payload contains {', '.join(hits[:4])}")
    return StepResult.done(f"{len(hits)} high-risk constructs found",
                           decoded_script=script, constructs=hits)


def _process_tree(ctx: Context) -> StepResult:
    edr = ctx.connectors.get("edr")
    asset = ctx.alert.asset
    guid = ctx.alert.raw.get("ProcessGuid") or ctx.alert.raw.get("process_guid")
    if edr is None or asset is None or not guid:
        return StepResult.done("process tree unavailable")
    tree = edr.process_tree(asset.hostname, process_guid=str(guid))
    connections = edr.network_connections(asset.hostname, since_minutes=30)
    ctx.case.enrichment["process_tree"] = tree
    ctx.case.enrichment["network_connections"] = connections
    outbound = connections.get("connections", [])
    if outbound:
        ctx.case.raise_severity(
            Severity.P2_HIGH, "outbound connections followed execution")
    return StepResult.done(f"process tree retrieved; {len(outbound)} connections",
                           process_tree=tree, connections=outbound)


def _remote_origin(ctx: Context) -> StepResult:
    """Correlate remote execution back to its originating host.

    The nearest preceding network logon is the link between "something executed here" and
    "someone executed it from there", and it is what turns an execution alert into a
    lateral movement investigation.
    """
    siem = ctx.connectors.get("siem")
    asset = ctx.alert.asset
    if siem is None or asset is None:
        return StepResult.done("SIEM unavailable")
    logons = siem.search(
        f'index=wineventlog EventCode=4624 LogonType=3 host="{asset.hostname}"',
        earliest="-10m").get("results", [])
    ctx.case.enrichment["remote_origin"] = logons
    if logons:
        ctx.case.add_note(f"remote execution appears to originate from {logons[0]}")
        ctx.case.raise_severity(Severity.P2_HIGH, "remote execution observed")
    return StepResult.done(f"{len(logons)} candidate origin logons", origins=logons)


handle_encoded_powershell = handler(build(
    "execution/encoded-powershell",
    "Encoded or obfuscated PowerShell invocation (PB-0004).",
    ["DE-ATK-0012"],
    [
        step_preserve_evidence(),
        step_custom("analyse-command-line", _analyse_command_line,
                    description="Decode the payload and classify its constructs"),
        step_custom("process-tree", _process_tree, optional=True,
                    description="Reconstruct ancestry and outbound activity"),
        step_isolate_host(reason="encoded payload with high-risk constructs"),
        step_block_observables(),
        step_sweep_observables(),
    ],
))

handle_suspicious_script_block = handler(build(
    "execution/suspicious-script-block",
    "Script block containing memory-manipulation APIs or a download cradle (PB-0004).",
    ["DE-ATK-0013"],
    [
        step_preserve_evidence(),
        step_custom("analyse-command-line", _analyse_command_line,
                    description="Classify constructs in the deobfuscated script"),
        step_enumerate_host_persistence(),
        step_isolate_host(reason="offensive tooling constructs in script block"),
    ],
))

handle_wmi_process_creation = handler(build(
    "execution/wmi-process-creation",
    "Process created through WMI; possible remote execution (PB-0006).",
    ["DE-ATK-0014"],
    [
        step_custom("remote-origin", _remote_origin,
                    description="Identify the originating host for the WMI call"),
        step_custom("process-tree", _process_tree, optional=True,
                    description="Reconstruct what was executed"),
    ],
))

handle_lolbin_proxy_execution = handler(build(
    "execution/lolbin-proxy-execution",
    "Signed binary proxy execution with a remote or user-writable payload (PB-0004).",
    ["DE-ATK-0015"],
    [
        step_preserve_evidence(),
        step_custom("analyse-command-line", _analyse_command_line,
                    description="Classify the payload location and form"),
        step_custom("process-tree", _process_tree, optional=True,
                    description="Reconstruct ancestry and outbound activity"),
        step_isolate_host(reason="signed binary proxy execution with remote payload"),
        step_block_observables(),
    ],
))

handle_reverse_shell = handler(build(
    "execution/reverse-shell",
    "Interactive shell with a redirected network descriptor (PB-0005).",
    ["DE-ATK-0016"],
    [
        step_preserve_evidence(),
        step_custom("process-tree", _process_tree, optional=True,
                    description="Identify the parent service and the destination"),
        step_isolate_host(reason="reverse shell established"),
        step_block_observables(),
    ],
))

handle_container_exec = handler(build(
    "execution/container-exec",
    "Interactive exec into a production workload (PB-0007).",
    ["DE-ATK-0017"],
    [
        step_note("verify whether the principal is a human user or a service account"),
        step_preserve_evidence(),
    ],
))

handle_scheduled_task_creation = handler(build(
    "execution/scheduled-task-creation",
    "Scheduled task created referencing a user-writable path (PB-0004).",
    ["DE-ATK-0018"],
    [
        step_preserve_evidence(),
        step_enumerate_host_persistence(),
        step_custom("analyse-command-line", _analyse_command_line, optional=True,
                    description="Classify the task action"),
    ],
))

handle_macos_script_execution = handler(build(
    "execution/macos-script-execution",
    "AppleScript or curl-to-shell execution on macOS (PB-0004).",
    ["DE-ATK-0019"],
    [
        step_preserve_evidence(),
        step_custom("process-tree", _process_tree, optional=True,
                    description="Identify the parent and any launch item written"),
        step_block_observables(),
    ],
))


def block_observables(alert, *, connectors: dict[str, Any] | None = None, **kwargs: Any):
    """Block every network observable on an alert. Used from PB-0004 eradication."""
    connectors = connectors or {}
    blocked = []
    for obs in alert.observables:
        if obs.type == "ipv4" and "firewall" in connectors:
            connectors["firewall"].block_source(obs.value, reason=kwargs.get("reason", ""))
            blocked.append(obs.value)
        elif obs.type in ("domain", "url") and "proxy" in connectors:
            connectors["proxy"].block_destination(obs.value, reason=kwargs.get("reason", ""))
            blocked.append(obs.value)
    return {"blocked": blocked}


def sweep_observables(alert, *, connectors: dict[str, Any] | None = None,
                      days: int = 30, **kwargs: Any):
    """Estate-wide sweep for every observable, recording absence as well as presence."""
    connectors = connectors or {}
    edr = connectors.get("edr")
    if edr is None:
        return {"available": False, "results": {}}
    results = {
        obs.key: edr.sweep(indicator_type=obs.type, value=obs.value, since_days=days)
        for obs in alert.observables
        if obs.type in ("sha256", "md5", "domain", "ipv4", "url")
    }
    return {"available": True, "results": results}
