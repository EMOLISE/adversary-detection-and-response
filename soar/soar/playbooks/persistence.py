"""Persistence response — PB-0003, PB-0004, PB-0005, PB-0006."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_block_observables, step_custom, step_enumerate_host_persistence,
    step_enumerate_identity_persistence, step_isolate_host, step_note,
    step_preserve_evidence, step_sweep_observables,
)


def _artifact_assessment(ctx: Context) -> StepResult:
    """Assess the artefact a persistence mechanism points at.

    The mechanism is rarely the interesting part; the target is. An autorun value pointing
    at a signed vendor binary in Program Files is an installer, and one pointing at an
    unsigned file created an hour ago in AppData is an implant.
    """
    ti = ctx.connectors.get("threat_intel")
    target = (ctx.alert.raw.get("Details") or ctx.alert.raw.get("ImagePath")
              or ctx.alert.raw.get("TargetFilename") or "")
    hashes = [o.value for o in ctx.fact("observables", []) if o.type == "sha256"]
    findings = {"target": target, "reports": {}}
    if ti is not None:
        for digest in hashes[:5]:
            findings["reports"][digest] = ti.file_report(digest)
    unsigned = not str(ctx.alert.raw.get("Signature", "")).strip()
    user_writable = any(
        marker in str(target).lower()
        for marker in ("\\users\\", "\\appdata\\", "\\programdata\\", "\\temp\\", "/tmp/"))
    if unsigned and user_writable:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            "persistence points at an unsigned binary in a user-writable path")
    ctx.case.enrichment["persistence_artifact"] = findings
    return StepResult.done("artefact assessed",
                           unsigned=unsigned, user_writable=user_writable, **findings)


def _service_origin(ctx: Context) -> StepResult:
    """Was the service created locally or by a remote logon?"""
    siem = ctx.connectors.get("siem")
    asset = ctx.alert.asset
    if siem is None or asset is None:
        return StepResult.done("SIEM unavailable")
    logons = siem.search(
        f'index=wineventlog EventCode=4624 LogonType=3 host="{asset.hostname}"',
        earliest="-5m").get("results", [])
    if logons:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "service created immediately after a network logon; remote execution")
    return StepResult.done(f"{len(logons)} preceding network logons", origins=logons)


handle_autorun_persistence = handler(build(
    "persistence/autorun",
    "Autorun value created pointing at a user-writable or interpreter path (PB-0004).",
    ["DE-ATK-0020"],
    [
        step_preserve_evidence(),
        step_custom("artifact-assessment", _artifact_assessment,
                    description="Assess the target of the persistence mechanism"),
        step_enumerate_host_persistence(),
        step_sweep_observables(),
    ],
))

handle_wmi_subscription = handler(build(
    "persistence/wmi-subscription",
    "WMI permanent event subscription created (PB-0004).",
    ["DE-ATK-0021"],
    [
        step_preserve_evidence(),
        step_note("preserve the full subscription definition before removing it"),
        step_custom("artifact-assessment", _artifact_assessment,
                    description="Assess the consumer destination"),
        step_isolate_host(reason="filesystem-independent persistence established"),
    ],
))

handle_service_installation = handler(build(
    "persistence/service-installation",
    "Service installed with an unusual image path (PB-0006).",
    ["DE-ATK-0022"],
    [
        step_preserve_evidence(),
        step_custom("service-origin", _service_origin,
                    description="Determine whether creation followed a remote logon"),
        step_custom("artifact-assessment", _artifact_assessment,
                    description="Assess the service binary"),
        step_sweep_observables(),
    ],
))

handle_systemd_unit_change = handler(build(
    "persistence/systemd-unit",
    "systemd unit or timer written outside package management (PB-0004).",
    ["DE-ATK-0023"],
    [
        step_preserve_evidence(),
        step_custom("artifact-assessment", _artifact_assessment,
                    description="Assess the unit ExecStart target"),
        step_enumerate_host_persistence(),
    ],
))

handle_ssh_key_addition = handler(build(
    "persistence/ssh-authorized-keys",
    "SSH authorized_keys modified outside configuration management (PB-0004).",
    ["DE-ATK-0024"],
    [
        step_preserve_evidence(),
        step_note("preserve the added key before removal; the fingerprint is needed to "
                  "search sshd logs for use"),
        step_enumerate_host_persistence(),
        step_isolate_host(reason="credential-independent persistence established"),
    ],
))

handle_sp_credential_added = handler(build(
    "persistence/service-principal-credential",
    "Credential or certificate added to an application or service principal (PB-0003).",
    ["DE-ATK-0025"],
    [
        step_enumerate_identity_persistence(),
        step_note("check the application's Graph permissions; directory-wide scopes make "
                  "this a P1 regardless of who added the credential"),
    ],
))

handle_webshell_written = handler(build(
    "persistence/web-shell",
    "Executable content written to a web root by the web server process (PB-0005).",
    ["DE-ATK-0026"],
    [
        step_preserve_evidence(),
        step_note("preserve the file content before removal; it is the record of what the "
                  "adversary could do"),
        step_isolate_host(reason="web shell deployed"),
        step_block_observables(),
        step_sweep_observables(),
    ],
))


def enumerate_persistence(alert, *, connectors=None, **kwargs):
    """Enumerate every host persistence surface. Used from PB-0004 step 3."""
    connectors = connectors or {}
    edr = connectors.get("edr")
    if edr is None or alert.asset is None:
        return {"available": False}
    return {"available": True, **edr.enumerate_persistence(alert.asset.hostname)}
