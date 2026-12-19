"""Initial access response — PB-0002, PB-0003, PB-0004, PB-0005."""

from __future__ import annotations

from typing import Any

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_block_observables, step_contain_identity, step_custom,
    step_enumerate_identity_persistence, step_isolate_host, step_note,
    step_preserve_evidence, step_sweep_observables,
)


def _campaign_scope(ctx: Context) -> StepResult:
    """PB-0002 step 3: search the gateway on independent axes.

    Adversaries vary sender, subject, attachment and URL independently, so a single
    combined query systematically under-scopes the campaign.
    """
    gateway = ctx.connectors.get("email_security")
    if gateway is None:
        return StepResult.done("email gateway unavailable")
    raw = ctx.alert.raw
    axes = {
        "sender": gateway.search(sender=raw.get("sender")),
        "subject": gateway.search(subject=raw.get("subject")),
        "attachment": gateway.search(attachment_sha256=raw.get("attachment_sha256")),
        "url": gateway.search(url=raw.get("url")),
    }
    recipients: set[str] = set()
    for result in axes.values():
        for message in result.get("messages", []):
            recipients.update(message.get("recipients", []))
    ctx.case.enrichment["campaign"] = {"axes": axes, "recipients": sorted(recipients)}
    if len(recipients) > 20:
        ctx.case.raise_severity(
            Severity.P2_HIGH, f"campaign affects {len(recipients)} recipients")
    return StepResult.done(f"campaign scope: {len(recipients)} recipients",
                           campaign_recipients=sorted(recipients))


def _purge_campaign(ctx: Context) -> StepResult:
    gateway = ctx.connectors.get("email_security")
    campaign = ctx.case.enrichment.get("campaign", {})
    if gateway is None or not campaign:
        return StepResult.done("nothing to purge")
    purged = 0
    for result in campaign.get("axes", {}).values():
        for message in result.get("messages", []):
            record = ctx.execute("email_security.purge", message.get("id", "unknown"),
                                 reason=ctx.case.case_id)
            purged += record.status == "succeeded"
    return StepResult.done(f"purged {purged} messages", purged=purged)


def _signin_assessment(ctx: Context) -> StepResult:
    """Assess an anomalous sign-in: device posture, ASN class, and follow-on actions."""
    identity_conn = ctx.connectors.get("identity")
    ti = ctx.connectors.get("threat_intel")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    findings: dict[str, Any] = {}
    if identity_conn and principal:
        findings["sign_ins"] = identity_conn.sign_ins(principal, since_hours=168)
        findings["audit"] = identity_conn.audit_events(principal, since_hours=24)
    source_ips = [o.value for o in ctx.fact("observables", []) if o.type == "ipv4"]
    if ti and source_ips:
        findings["asn"] = ti.asn_classification(source_ips[0])
    ctx.case.enrichment["signin_assessment"] = findings

    provider_class = findings.get("asn", {}).get("class")
    if provider_class in ("hosting", "vpn", "proxy", "tor"):
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"successful authentication from a {provider_class} network")
    persistence_ops = [
        event for event in findings.get("audit", {}).get("events", [])
        if any(marker in str(event.get("operation", "")).lower()
               for marker in ("security info", "device", "consent", "credential"))
    ]
    if persistence_ops:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "identity persistence action followed the anomalous sign-in")
    return StepResult.done(
        f"assessment complete; {len(persistence_ops)} persistence actions found",
        persistence_ops=persistence_ops)


def _revoke_oauth_grants(ctx: Context) -> StepResult:
    identity_conn = ctx.connectors.get("identity")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    if identity_conn is None or principal is None:
        return StepResult.done("identity connector unavailable")
    grants = identity_conn.oauth_grants(principal).get("grants", [])
    revoked = 0
    for grant in grants:
        if grant.get("approved") is True:
            continue
        record = ctx.execute("identity.revoke_oauth_grant", principal,
                             grant_id=grant.get("id", "unknown"))
        revoked += record.status == "succeeded"
    return StepResult.done(f"revoked {revoked} grants", revoked_grants=revoked)


handle_web_server_shell = handler(build(
    "initial-access/web-server-shell",
    "Web server process spawned an interpreter; suspected exploitation (PB-0005).",
    ["DE-ATK-0005"],
    [
        step_preserve_evidence(),
        step_note("preserve web content before removal; removal destroys the artefact"),
        step_isolate_host(reason="suspected web application compromise"),
        step_block_observables(),
        step_sweep_observables(),
    ],
))

handle_office_child_process = handler(build(
    "initial-access/office-child-process",
    "Office application spawned an interpreter; suspected malicious document (PB-0002).",
    ["DE-ATK-0006"],
    [
        step_preserve_evidence(),
        step_custom("campaign-scope", _campaign_scope, optional=True,
                    description="Scope the delivery campaign across independent axes"),
        step_custom("purge-campaign", _purge_campaign, optional=True,
                    description="Retrospectively remove delivered copies"),
        step_isolate_host(reason="document payload executed"),
        step_block_observables(),
    ],
))

handle_suspicious_signin = handler(build(
    "initial-access/suspicious-signin",
    "Successful authentication from an anomalous source (PB-0003).",
    ["DE-ATK-0007"],
    [
        step_custom("signin-assessment", _signin_assessment,
                    description="Device posture, network class and follow-on actions"),
        step_enumerate_identity_persistence(),
        step_contain_identity(revoke=True, reset=False),
    ],
))

handle_mfa_fatigue = handler(build(
    "initial-access/mfa-fatigue",
    "Repeated MFA denials followed by an approval (PB-0003).",
    ["DE-ATK-0008"],
    [
        step_custom("signin-assessment", _signin_assessment,
                    description="Confirm the deny-then-approve sequence and its follow-on"),
        step_contain_identity(revoke=True, reset=True),
        step_enumerate_identity_persistence(),
        step_note("contact the user out of band; the mailbox may be under adversary control"),
    ],
))

handle_auth_method_registration = handler(build(
    "initial-access/auth-method-registration",
    "Authentication method or device registered after an anomalous sign-in (PB-0003).",
    ["DE-ATK-0009"],
    [
        step_custom("signin-assessment", _signin_assessment,
                    description="Establish whether the preceding sign-in was anomalous"),
        step_enumerate_identity_persistence(),
        step_contain_identity(revoke=True, reset=True),
    ],
))

handle_oauth_consent = handler(build(
    "initial-access/oauth-consent",
    "Consent granted to an unapproved application with high-privilege scopes (PB-0003).",
    ["DE-ATK-0010"],
    [
        step_custom("revoke-grants", _revoke_oauth_grants,
                    description="Revoke unapproved OAuth grants for the principal"),
        step_enumerate_identity_persistence(),
        step_note("enumerate what the application accessed while the grant was live"),
    ],
))

handle_removable_media_execution = handler(build(
    "initial-access/removable-media",
    "Executable launched from removable media (PB-0004).",
    ["DE-ATK-0011"],
    [
        step_preserve_evidence(),
        step_sweep_observables(),
        step_note("check device control audit logs for the same volume on other hosts"),
    ],
))


def sweep_webshells(ctx_or_alert: Any, **kwargs: Any):
    """Sweep every internet-facing service for the same web shell signature.

    Called from PB-0005 eradication. Exposed as a plain function rather than a playbook
    because it is invoked against the estate rather than against a single alert.
    """
    connectors = kwargs.get("connectors", {})
    edr = connectors.get("edr")
    signature = kwargs.get("signature", "")
    if edr is None or not signature:
        return {"available": False, "hits": []}
    return edr.sweep(indicator_type="filename", value=signature, since_days=90)
