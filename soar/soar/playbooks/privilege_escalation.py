"""Privilege escalation response — PB-0004, PB-0007."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_enumerate_host_persistence, step_isolate_host,
    step_note, step_preserve_evidence,
)


def _elevation_check(ctx: Context) -> StepResult:
    """Did a SYSTEM-integrity process follow from a medium-integrity parent?"""
    siem = ctx.connectors.get("siem")
    asset = ctx.alert.asset
    if siem is None or asset is None:
        return StepResult.done("SIEM unavailable")
    elevated = siem.search(
        f'index=sysmon EventCode=1 host="{asset.hostname}" IntegrityLevel=System',
        earliest="-2m").get("results", [])
    if elevated:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL, "elevation to SYSTEM achieved")
    return StepResult.done(f"{len(elevated)} elevated processes observed",
                           elevated=elevated)


def _iam_change_assessment(ctx: Context) -> StepResult:
    """Assess a cloud privilege change: what was granted, to whom, by whom."""
    cloud = ctx.connectors.get("cloud")
    if cloud is None:
        return StepResult.done("cloud connector unavailable")
    principal = ctx.alert.raw.get("userIdentityArn", "")
    findings = {
        "activity": cloud.principal_activity(principal, since_hours=24),
        "privilege_changes": cloud.privilege_changes(since_hours=24),
    }
    ctx.case.enrichment["iam_assessment"] = findings
    parameters = str(ctx.alert.raw.get("requestParameters", "")).lower()
    if "administratoraccess" in parameters or '"action":"*"' in parameters:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL, "wildcard or administrator policy granted")
    return StepResult.done("IAM change assessed", **findings)


def _pod_spec_assessment(ctx: Context) -> StepResult:
    k8s = ctx.connectors.get("kubernetes")
    if k8s is None:
        return StepResult.done("kubernetes connector unavailable")
    namespace = ctx.alert.raw.get("namespace", "default")
    pod = ctx.alert.raw.get("pod", "")
    spec = k8s.pod_spec(pod, namespace=namespace) if pod else {}
    body = str(spec).lower()
    dangerous = [m for m in ("docker.sock", "containerd.sock", '"path":"/"', "sys_admin",
                             "hostpid", "hostnetwork") if m in body]
    if dangerous:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"workload requests host access: {', '.join(dangerous)}")
    ctx.case.enrichment["pod_spec"] = spec
    return StepResult.done(f"{len(dangerous)} dangerous grants", dangerous=dangerous)


handle_uac_bypass = handler(build(
    "privilege-escalation/uac-bypass",
    "Registry hijack of an auto-elevating binary (PB-0004).",
    ["DE-ATK-0027"],
    [
        step_preserve_evidence(),
        step_custom("elevation-check", _elevation_check,
                    description="Confirm whether elevation actually occurred"),
        step_isolate_host(reason="UAC bypass attempted"),
    ],
))

handle_linux_shell_escape = handler(build(
    "privilege-escalation/linux-shell-escape",
    "sudo or SUID binary used to escape to a privileged shell (PB-0004).",
    ["DE-ATK-0028"],
    [
        step_preserve_evidence(),
        step_enumerate_host_persistence(),
        step_note("check for a shell process whose parent is the escape binary; that "
                  "pairing is the confirmation"),
    ],
))

handle_privileged_pod = handler(build(
    "privilege-escalation/privileged-workload",
    "Workload created with a privileged security context or host mount (PB-0007).",
    ["DE-ATK-0029"],
    [
        step_custom("pod-spec-assessment", _pod_spec_assessment,
                    description="Determine exactly what host access was requested"),
        step_preserve_evidence(),
    ],
))

handle_iam_privilege_expansion = handler(build(
    "privilege-escalation/iam-expansion",
    "Cloud identity privilege expanded via policy or trust modification (PB-0007).",
    ["DE-ATK-0030"],
    [
        step_custom("iam-assessment", _iam_change_assessment,
                    description="Determine what was granted and to whom"),
        step_preserve_evidence(),
    ],
))

handle_token_manipulation = handler(build(
    "privilege-escalation/token-manipulation",
    "Named pipe impersonation or token theft (PB-0004).",
    ["DE-ATK-0031"],
    [
        step_preserve_evidence(),
        step_custom("elevation-check", _elevation_check,
                    description="Confirm whether elevation followed"),
        step_isolate_host(reason="token manipulation observed"),
    ],
))
