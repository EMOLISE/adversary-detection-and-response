"""Shared step factories and the handler builder.

Playbooks in this framework are assembled from a small library of steps rather than
written as long procedural functions. There are two reasons. The first is that the steps
are the parts worth reviewing, and a library makes them reviewable once instead of once
per playbook. The second is that a playbook expressed as a list of named steps is legible
to a responder reading it during an incident, which a hundred-line function is not.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable

from soar import enrichment
from soar.core.engine import Context, Engine, Playbook, Step, StepResult
from soar.core import case as case_module
from soar.core import notify
from soar.models import Alert, Observable, Severity


# --------------------------------------------------------------------------- steps

def step_enrich(*, window_hours: int = 24) -> Step:
    """Gather asset, identity, reputation, prevalence and correlation context."""

    def run(ctx: Context) -> StepResult:
        alert = ctx.alert
        observables = enrichment.extract_observables(alert)
        facts: dict[str, Any] = {"observables": observables}

        if alert.asset:
            facts["asset"] = enrichment.asset_context(
                ctx.connectors, alert.asset.hostname)
            alert.asset = facts["asset"]
        if alert.identity:
            facts["identity"] = enrichment.identity_context(
                ctx.connectors, alert.identity.principal)
            alert.identity = facts["identity"]

        facts["reputation"] = enrichment.reputation(ctx.connectors, observables)
        facts["correlated"] = enrichment.correlated_alerts(
            ctx.connectors, alert, window_hours)
        facts["change_record"] = enrichment.change_record(
            ctx.connectors, alert, window_hours)
        network = [o for o in observables if o.type in ("domain", "ipv4", "url")]
        if network:
            facts["prevalence"] = enrichment.prevalence(ctx.connectors, network[0])
        facts["priority_score"] = enrichment.score(facts)

        ctx.case.enrichment.update({
            k: v for k, v in facts.items() if k != "observables"})
        return StepResult.done(
            f"enriched {len(observables)} observables, "
            f"priority {facts['priority_score']}", **facts)

    return Step("enrich", run, description="Gather context for triage")


def step_change_gate(*, close_message: str = "approved change covers this activity") -> Step:
    """Stop the playbook when an approved change explains the activity.

    The gate records the change reference rather than silently closing, because a change
    whose scope does not match the observed activity is itself a finding.
    """

    def run(ctx: Context) -> StepResult:
        changes = ctx.fact("change_record", {}).get("changes", [])
        if not changes:
            return StepResult.done("no approved change found")
        ctx.case.add_note(f"change records found: {changes}")
        ctx.case.status = "pending-verification"
        return StepResult.halt(close_message)

    return Step("change-gate", run,
                description="Halt if an approved change explains the activity")


def step_score_gate(*, minimum: int) -> Step:
    """Halt when the enrichment score is below the threshold for this playbook."""

    def run(ctx: Context) -> StepResult:
        score = int(ctx.fact("priority_score", 0))
        if score < minimum:
            return StepResult.halt(
                f"priority {score} below threshold {minimum}; routed to the hunt queue")
        return StepResult.done(f"priority {score} meets threshold {minimum}")

    return Step("score-gate", run, description="Route low-priority findings to the hunt queue")


def step_isolate_host(*, reason: str = "automated containment") -> Step:
    def run(ctx: Context) -> StepResult:
        asset = ctx.alert.asset
        if asset is None:
            return StepResult.done("no host in scope", isolated=False)
        record = ctx.execute("edr.isolate_host", asset.hostname, reason=reason)
        return StepResult.done(f"isolation {record.status}",
                               isolated=record.status == "succeeded")

    return Step("isolate-host", run, description="Network-isolate the affected host")


def step_block_observables(*, types: Iterable[str] = ("domain", "url", "ipv4")) -> Step:
    """Block network observables at the proxy and firewall."""

    def run(ctx: Context) -> StepResult:
        blocked: list[str] = []
        for obs in ctx.fact("observables", []):
            if obs.type not in types:
                continue
            action = ("firewall.block_source" if obs.type == "ipv4"
                      else "proxy.block_destination")
            record = ctx.execute(action, obs.value, reason=ctx.case.case_id)
            if record.status == "succeeded":
                blocked.append(obs.value)
        return StepResult.done(f"blocked {len(blocked)} observables", blocked=blocked)

    return Step("block-observables", run, description="Block network indicators")


def step_contain_identity(*, revoke: bool = True, reset: bool = True,
                          disable: bool = False) -> Step:
    """Contain an identity in the order required by CP-02.

    Revocation precedes reset, always. A reset that is not preceded by revocation leaves
    existing refresh tokens valid, which is containment that does not contain.
    """

    def run(ctx: Context) -> StepResult:
        identity = ctx.alert.identity
        if identity is None:
            return StepResult.done("no identity in scope")
        results: dict[str, str] = {}
        if revoke:
            results["revoke"] = ctx.execute(
                "identity.revoke_sessions", identity.principal,
                reason=ctx.case.case_id).status
        if reset:
            results["reset"] = ctx.execute(
                "identity.reset_credential", identity.principal,
                reason=ctx.case.case_id).status
        if disable:
            results["disable"] = ctx.execute(
                "identity.disable_account", identity.principal,
                reason=ctx.case.case_id).status
        return StepResult.done(f"identity containment {results}", containment=results)

    return Step("contain-identity", run, description="Revoke, then reset, then disable")


def step_enumerate_identity_persistence() -> Step:
    """Enumerate every identity persistence surface listed in PB-0003 step 3."""

    def run(ctx: Context) -> StepResult:
        identity = ctx.alert.identity
        connector = ctx.connectors.get("identity")
        if identity is None or connector is None:
            return StepResult.done("identity connector unavailable")
        findings = {
            "auth_methods": connector.auth_methods(identity.principal),
            "devices": connector.registered_devices(identity.principal),
            "oauth_grants": connector.oauth_grants(identity.principal),
            "groups": connector.group_memberships(identity.principal),
            "mailbox_rules": connector.mailbox_rules(identity.principal),
            "audit": connector.audit_events(identity.principal),
        }
        ctx.case.enrichment["identity_persistence"] = findings
        return StepResult.done("identity persistence enumerated", persistence=findings)

    return Step("enumerate-identity-persistence", run, optional=True,
                description="Enumerate MFA methods, devices, grants, rules, roles")


def step_enumerate_host_persistence() -> Step:
    def run(ctx: Context) -> StepResult:
        asset = ctx.alert.asset
        edr = ctx.connectors.get("edr")
        if asset is None or edr is None:
            return StepResult.done("EDR unavailable")
        findings = edr.enumerate_persistence(asset.hostname)
        ctx.case.enrichment["host_persistence"] = findings
        return StepResult.done("host persistence enumerated", persistence=findings)

    return Step("enumerate-host-persistence", run, optional=True,
                description="Enumerate autostart surfaces on the host")


def step_sweep_observables(*, days: int = 30) -> Step:
    """Estate-wide sweep for each observable. Records absence as well as presence."""

    def run(ctx: Context) -> StepResult:
        edr = ctx.connectors.get("edr")
        if edr is None:
            return StepResult.done("EDR unavailable")
        results: dict[str, Any] = {}
        for obs in ctx.fact("observables", []):
            if obs.type in ("sha256", "domain", "ipv4", "url"):
                results[obs.key] = edr.sweep(
                    indicator_type=obs.type, value=obs.value, since_days=days)
        ctx.case.enrichment["sweep"] = results
        return StepResult.done(f"swept {len(results)} observables", sweep=results)

    return Step("sweep-estate", run, optional=True,
                description="Search the estate for each observable")


def step_preserve_evidence(kind: str = "log-range") -> Step:
    from soar.core import evidence as evidence_module

    def run(ctx: Context) -> StepResult:
        payload = str(ctx.alert.raw)
        item = evidence_module.preserve(
            f"{ctx.case.case_id}-alert-{ctx.alert.rule_ref}",
            payload, kind=kind, source=ctx.alert.rule_ref)
        ctx.case.enrichment.setdefault("evidence", []).append(item.identifier)
        return StepResult.done(f"preserved {item.identifier} ({item.sha256[:12]})")

    return Step("preserve-evidence", run, optional=True,
                description="Hash and record the triggering evidence")


def step_escalate(*, at_or_above: Severity = Severity.P2_HIGH) -> Step:
    def run(ctx: Context) -> StepResult:
        if ctx.case.severity <= at_or_above:
            notification = notify.escalate(ctx.case, connectors=ctx.connectors)
            return StepResult.done(
                f"escalated to {', '.join(notification.recipients) or 'nobody'}")
        return StepResult.done(f"severity {ctx.case.severity.name}; no escalation required")

    return Step("escalate", run, description="Page the roles required by severity")


def step_note(text: str, *, name: str = "note") -> Step:
    def run(ctx: Context) -> StepResult:
        ctx.case.add_note(text)
        return StepResult.done(text)

    return Step(name, run, description=text)


def step_custom(name: str, fn: Callable[[Context], StepResult], *,
                optional: bool = False, description: str = "") -> Step:
    return Step(name, fn, optional=optional, description=description)


def raise_if(condition: Callable[[Context], bool], severity: Severity,
             reason: str, *, name: str = "severity-review") -> Step:
    def run(ctx: Context) -> StepResult:
        if condition(ctx):
            ctx.case.raise_severity(severity, reason)
            return StepResult.done(f"severity raised to {severity.name}: {reason}")
        return StepResult.done("severity unchanged")

    return Step(name, run, description=f"Raise to {severity.name} when {reason}")


# --------------------------------------------------------------------- builders

def build(name: str, description: str, triggers: list[str],
          steps: list[Step]) -> Playbook:
    """Assemble a playbook with the standard opening and closing steps."""
    opening = [step_enrich()]
    closing = [step_escalate()]
    return Playbook(name=name, description=description,
                    steps=opening + steps + closing, triggers=triggers)


def handler(playbook: Playbook) -> Callable[..., Any]:
    """Wrap a playbook as the callable referenced from detection metadata."""

    def run(alert: Alert, *, engine: Engine | None = None, **kwargs: Any):
        engine = engine or Engine()
        case = kwargs.pop("case", None) or case_module.create(
            alert, connectors=engine.connectors)
        return engine.run(playbook, alert, case=case, **kwargs)

    run.__name__ = playbook.name.replace("/", "_").replace("-", "_")
    run.__doc__ = f"{playbook.description}\n\nTriggers: {', '.join(playbook.triggers)}"
    run.playbook = playbook  # type: ignore[attr-defined]
    return run
