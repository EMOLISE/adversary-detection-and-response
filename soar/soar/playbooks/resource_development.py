"""Adversary infrastructure and capability response — PB-0002, PB-0004."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_block_observables, step_custom, step_preserve_evidence,
    step_sweep_observables,
)


def _domain_assessment(ctx: Context) -> StepResult:
    """Registration age plus internal prevalence.

    Age alone produces noise; age combined with low internal prevalence and a POST to the
    destination is the shape that matters.
    """
    ti = ctx.connectors.get("threat_intel")
    proxy = ctx.connectors.get("proxy")
    domains = [o.value for o in ctx.fact("observables", []) if o.type == "domain"]
    findings: dict[str, dict] = {}
    for domain in domains[:10]:
        entry: dict = {}
        if ti is not None:
            entry["whois"] = ti.domain_age(domain)
            entry["reputation"] = ti.reputation(domain, type_="domain")
        if proxy is not None:
            entry["requests"] = proxy.requests(destination=domain, since_hours=24)
        findings[domain] = entry
    ctx.case.enrichment["domain_assessment"] = findings
    posted = any(
        r.get("method") == "POST"
        for entry in findings.values()
        for r in entry.get("requests", {}).get("requests", [])
    )
    if posted:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            "credential submission to a lookalike domain observed")
    return StepResult.done(f"assessed {len(findings)} domains",
                           credential_submission=posted, domains=findings)


def _signer_history(ctx: Context) -> StepResult:
    siem = ctx.connectors.get("siem")
    signer = ctx.alert.raw.get("Signature") or ctx.alert.raw.get("signer")
    if siem is None or not signer:
        return StepResult.done("signer history unavailable")
    prevalence = siem.prevalence("signer", str(signer), days=60)
    ctx.case.enrichment["signer_prevalence"] = prevalence
    hosts = int(prevalence.get("host_count", 0))
    if hosts <= 2:
        ctx.case.add_note(
            f"signer {signer!r} observed on {hosts} host(s); treat as first-seen")
    return StepResult.done(f"signer seen on {hosts} hosts", signer_hosts=hosts)


handle_lookalike_domain = handler(build(
    "resource-development/lookalike-domain",
    "Assess a newly registered lookalike domain resolved from inside the estate (PB-0002).",
    ["DE-ATK-0003"],
    [
        step_preserve_evidence(),
        step_custom("domain-assessment", _domain_assessment,
                    description="Registration age, reputation and internal request history"),
        step_block_observables(types=("domain", "url")),
        step_sweep_observables(),
    ],
))

handle_unknown_signer = handler(build(
    "resource-development/unknown-signer",
    "Assess execution of a binary signed by a first-seen certificate (PB-0004).",
    ["DE-ATK-0004"],
    [
        step_preserve_evidence(),
        step_custom("signer-history", _signer_history, optional=True,
                    description="Estate prevalence for the signing certificate"),
        step_sweep_observables(),
    ],
))
