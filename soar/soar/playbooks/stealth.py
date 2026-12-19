"""Stealth (ATT&CK v19 TA0005) response — PB-0004."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_enumerate_host_persistence, step_isolate_host,
    step_note, step_preserve_evidence, step_sweep_observables,
)


def _unbacked_memory_check(ctx: Context) -> StepResult:
    """A call trace with no backing module indicates execution from injected memory."""
    call_trace = str(ctx.alert.raw.get("CallTrace", ""))
    start_module = str(ctx.alert.raw.get("StartModule", "")).strip()
    unbacked = ("UNKNOWN" in call_trace) or (not start_module)
    if unbacked:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "thread starts in unbacked memory; shellcode execution indicated")
    return StepResult.done("unbacked memory: %s" % unbacked, unbacked=unbacked)


def _metadata_mismatch(ctx: Context) -> StepResult:
    """Compare OriginalFileName against the on-disk name.

    OriginalFileName comes from the PE version resource and survives renaming, so a
    mismatch is strong evidence of masquerading and is not something an adversary can
    change without rebuilding the binary.
    """
    image = str(ctx.alert.raw.get("Image", ""))
    original = str(ctx.alert.raw.get("OriginalFileName", ""))
    on_disk = image.replace("/", "\\").split("\\")[-1]
    mismatch = bool(original) and original.lower() != on_disk.lower()
    if mismatch:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"OriginalFileName {original!r} does not match on-disk name {on_disk!r}")
    return StepResult.done("metadata mismatch: %s" % mismatch,
                           mismatch=mismatch, original_file_name=original)


def _memory_capture(ctx: Context) -> StepResult:
    edr = ctx.connectors.get("edr")
    asset = ctx.alert.asset
    if edr is None or asset is None:
        return StepResult.done("EDR unavailable")
    result = edr.collect_memory(asset.hostname, reason=ctx.case.case_id)
    ctx.case.add_note("memory capture requested before isolation")
    return StepResult.done("memory capture requested", capture=result)


handle_process_injection = handler(build(
    "stealth/process-injection",
    "Cross-process memory write or remote thread creation (PB-0004).",
    ["DE-ATK-0032"],
    [
        step_custom("unbacked-memory", _unbacked_memory_check,
                    description="Detect execution from unbacked memory"),
        step_custom("memory-capture", _memory_capture, optional=True,
                    description="Capture memory before isolation destroys it"),
        step_isolate_host(reason="process injection observed"),
        step_preserve_evidence(),
    ],
))

handle_masquerading_binary = handler(build(
    "stealth/masquerading-binary",
    "System binary name executed from outside the system directories (PB-0004).",
    ["DE-ATK-0033"],
    [
        step_custom("metadata-mismatch", _metadata_mismatch,
                    description="Compare OriginalFileName with the on-disk name"),
        step_preserve_evidence(),
        step_sweep_observables(),
        step_isolate_host(reason="masqueraded system binary executed"),
    ],
))

handle_timestomp = handler(build(
    "stealth/timestomp",
    "Creation timestamp modified on executable content (PB-0004).",
    ["DE-ATK-0034"],
    [
        step_preserve_evidence(),
        step_note("collect the affected file; timestamp modification implies the file "
                  "matters to the adversary"),
        step_enumerate_host_persistence(),
    ],
))

handle_alternate_data_stream = handler(build(
    "stealth/alternate-data-stream",
    "Executable content written to or run from an NTFS alternate data stream (PB-0004).",
    ["DE-ATK-0035"],
    [
        step_preserve_evidence(),
        step_note("collect the stream contents; they are invisible to ordinary directory "
                  "listing and to many inspection tools"),
        step_isolate_host(reason="execution from a hidden stream"),
    ],
))

handle_powershell_downgrade = handler(build(
    "stealth/powershell-downgrade",
    "PowerShell version 2 engine explicitly requested (PB-0004).",
    ["DE-ATK-0036"],
    [
        step_note("script block logging is absent for this session by design; reconstruct "
                  "from PowerShell classic events, process creation and network telemetry"),
        step_custom("memory-capture", _memory_capture, optional=True,
                    description="Capture memory, since script content was not logged"),
        step_isolate_host(reason="deliberate logging evasion via engine downgrade"),
        step_preserve_evidence(),
    ],
))
