"""Credential access response — PB-0003, PB-0007, PB-0009."""

from __future__ import annotations

from typing import Any

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_contain_identity, step_custom,
    step_enumerate_identity_persistence, step_isolate_host, step_note,
    step_preserve_evidence,
)


def _sessions_on_host(ctx: Context) -> StepResult:
    """Every account with a session on the host is compromised.

    This is the step that determines whether a credential-dumping incident is one host or
    the whole estate, and it is the step most often skipped.
    """
    siem = ctx.connectors.get("siem")
    asset = ctx.alert.asset
    if siem is None or asset is None:
        return StepResult.done("SIEM unavailable")
    sessions = siem.search(
        f'index=wineventlog EventCode=4624 host="{asset.hostname}"',
        earliest="-12h").get("results", [])
    principals = sorted({s.get("TargetUserName") for s in sessions if s.get("TargetUserName")})
    ctx.case.enrichment["exposed_principals"] = principals
    if principals:
        ctx.case.add_note(
            f"{len(principals)} principals had sessions on this host and must be "
            "treated as compromised")
    privileged = [p for p in principals if str(p).lower().startswith(("adm", "svc", "da-"))]
    if privileged:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "privileged principals were exposed on the affected host")
    return StepResult.done(f"{len(principals)} principals exposed",
                           exposed_principals=principals)


def _replication_scope(ctx: Context) -> StepResult:
    """Determine how much of the directory was replicated."""
    siem = ctx.connectors.get("siem")
    if siem is None:
        return StepResult.done("SIEM unavailable")
    events = siem.search(
        'index=wineventlog EventCode=4662 Properties="*1131f6aa*"',
        earliest="-24h").get("results", [])
    objects = {e.get("ObjectName") for e in events}
    krbtgt = any("krbtgt" in str(o).lower() for o in objects)
    ctx.case.raise_severity(
        Severity.P1_CRITICAL, "directory replication rights exercised")
    if krbtgt:
        ctx.case.add_note(
            "krbtgt material replicated: krbtgt double reset and full domain credential "
            "reset are required (PB-0009 section 6)")
    return StepResult.done(f"{len(objects)} objects replicated",
                           replicated_objects=len(objects), krbtgt=krbtgt)


def _spn_baseline_comparison(ctx: Context) -> StepResult:
    siem = ctx.connectors.get("siem")
    principal = ctx.alert.identity.principal if ctx.alert.identity else None
    if siem is None or principal is None:
        return StepResult.done("baseline unavailable")
    baseline = siem.baseline("spn_request_volume", principal)
    observed = int(ctx.alert.raw.get("distinct_spns", 0))
    expected = int(baseline.get("p95", 5) or 5)
    ratio = observed / max(expected, 1)
    if ratio >= 3:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            f"service ticket volume {ratio:.1f}x the principal's baseline")
    return StepResult.done(f"observed {observed} vs baseline p95 {expected}",
                           spn_ratio=ratio)


def _offinstance_credential_use(ctx: Context) -> StepResult:
    """Instance role credentials used from an address that is not the instance's."""
    cloud = ctx.connectors.get("cloud")
    if cloud is None:
        return StepResult.done("cloud connector unavailable")
    inventory = cloud.instance_ip_inventory().get("instances", {})
    source = ctx.alert.raw.get("sourceIPAddress", "")
    instance = ctx.alert.raw.get("instanceId", "")
    known = inventory.get(instance, {}) if isinstance(inventory, dict) else {}
    addresses = {known.get("private_ip"), known.get("public_ip")}
    off_instance = bool(source) and source not in addresses
    if off_instance:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            "instance role credentials used from outside the instance")
    return StepResult.done("off-instance use: %s" % off_instance,
                           off_instance=off_instance)


handle_lsass_access = handler(build(
    "credential-access/lsass-access",
    "LSASS opened with credential-dumping access rights (PB-0003).",
    ["DE-ATK-0042"],
    [
        step_preserve_evidence(),
        step_custom("sessions-on-host", _sessions_on_host,
                    description="Enumerate every principal exposed on the host"),
        step_isolate_host(reason="credential dumping observed"),
        step_note("every credential present on this host is compromised, including cached "
                  "domain credentials and any credential in configuration files"),
    ],
))

handle_dcsync = handler(build(
    "credential-access/dcsync",
    "Directory replication rights exercised by a non-domain-controller principal (PB-0009).",
    ["DE-ATK-0043"],
    [
        step_custom("replication-scope", _replication_scope,
                    description="Determine how much of the directory was replicated"),
        step_contain_identity(revoke=True, reset=True, disable=True),
        step_preserve_evidence(),
        step_note("PB-0009: plan the krbtgt double reset and the full domain credential "
                  "reset before recovery begins"),
    ],
))

handle_kerberoasting = handler(build(
    "credential-access/kerberoasting",
    "Anomalous service ticket request volume (PB-0009).",
    ["DE-ATK-0044"],
    [
        step_custom("spn-baseline", _spn_baseline_comparison,
                    description="Compare against the principal's own baseline"),
        step_preserve_evidence(),
        step_note("reset targeted service account passwords with high-entropy values; "
                  "offline cracking continues regardless of containment"),
    ],
))

handle_credential_hive_extraction = handler(build(
    "credential-access/hive-extraction",
    "NTDS database or registry credential hives extracted (PB-0009).",
    ["DE-ATK-0045"],
    [
        step_preserve_evidence(),
        step_custom("sessions-on-host", _sessions_on_host,
                    description="Enumerate exposed principals"),
        step_isolate_host(reason="credential material extraction"),
        step_note("if a domain controller is involved, treat every credential in the "
                  "domain as compromised, including unused accounts"),
    ],
))

handle_imds_credential_access = handler(build(
    "credential-access/instance-metadata",
    "Instance metadata credentials retrieved or used off-instance (PB-0007).",
    ["DE-ATK-0046"],
    [
        step_custom("off-instance-use", _offinstance_credential_use,
                    description="Test whether credentials were used away from the instance"),
        step_preserve_evidence(),
    ],
))

handle_password_spray = handler(build(
    "credential-access/password-spray",
    "Low-volume authentication attempts across many principals (PB-0003).",
    ["DE-ATK-0047"],
    [
        step_preserve_evidence(),
        step_note("query for successful authentication by any targeted principal from the "
                  "same source; that conversion is the transition to PB-0003"),
    ],
))


# ---------------------------------------------------------------- helper functions

def enumerate_identity_persistence(alert, *, connectors=None, **kwargs) -> dict[str, Any]:
    """PB-0003 step 3, callable outside a playbook run."""
    connectors = connectors or {}
    identity = connectors.get("identity")
    principal = alert.identity.principal if alert.identity else None
    if identity is None or principal is None:
        return {"available": False}
    return {
        "available": True,
        "auth_methods": identity.auth_methods(principal),
        "devices": identity.registered_devices(principal),
        "oauth_grants": identity.oauth_grants(principal),
        "groups": identity.group_memberships(principal),
        "mailbox_rules": identity.mailbox_rules(principal),
    }


def enumerate_access(alert, *, connectors=None, since_hours: int = 168,
                     **kwargs) -> dict[str, Any]:
    """PB-0003 step 4: what did the identity access during the exposure window?"""
    connectors = connectors or {}
    siem = connectors.get("siem")
    principal = alert.identity.principal if alert.identity else None
    if siem is None or principal is None:
        return {"available": False}
    return {
        "available": True,
        "file_access": siem.search(
            f'index=o365 UserId="{principal}" Operation=File*',
            earliest=f"-{since_hours}h"),
        "cloud_activity": siem.search(
            f'index=cloudtrail userIdentity.arn="*{principal}*"',
            earliest=f"-{since_hours}h"),
    }


def rotate_host_credentials(alert, *, connectors=None, **kwargs) -> dict[str, Any]:
    """Rotate every credential exposed on a host.

    Re-imaging a host from which credentials were dumped does not undo the dumping. This
    is the step that closes that gap and is the most commonly under-performed part of
    endpoint eradication.
    """
    connectors = connectors or {}
    identity = connectors.get("identity")
    principals = kwargs.get("principals", [])
    if identity is None or not principals:
        return {"rotated": []}
    rotated = []
    for principal in principals:
        identity.revoke_sessions(principal, reason=kwargs.get("reason", "host compromise"))
        identity.reset_credential(principal, reason=kwargs.get("reason", "host compromise"))
        rotated.append(principal)
    return {"rotated": rotated}


def rotate_credential_set(alert, *, connectors=None, **kwargs) -> dict[str, Any]:
    """Rotate a named credential set, sessions first, in dependency order."""
    connectors = connectors or {}
    identity = connectors.get("identity")
    principals = list(kwargs.get("principals", []))
    if identity is None:
        return {"rotated": [], "available": False}
    service_accounts = [p for p in principals if str(p).lower().startswith("svc")]
    users = [p for p in principals if p not in service_accounts]
    rotated: list[str] = []
    for principal in users + service_accounts:
        identity.revoke_sessions(principal, reason=kwargs.get("reason", ""))
        identity.reset_credential(principal, reason=kwargs.get("reason", ""))
        rotated.append(principal)
    return {"rotated": rotated, "service_accounts_last": service_accounts}


def enumerate_directory_persistence(alert, *, connectors=None, **kwargs) -> dict[str, Any]:
    """PB-0009 step 4: directory persistence survives host rebuilds and credential resets."""
    connectors = connectors or {}
    siem = connectors.get("siem")
    if siem is None:
        return {"available": False}
    queries = {
        "acl_changes": 'index=wineventlog EventCode=5136 ObjectClass=domainDNS',
        "gpo_changes": 'index=wineventlog EventCode=5136 ObjectClass=groupPolicyContainer',
        "adminsdholder": 'index=wineventlog EventCode=5136 ObjectDN="*AdminSDHolder*"',
        "delegation": 'index=wineventlog EventCode=5136 AttributeLDAPDisplayName='
                      '"msDS-AllowedToActOnBehalfOfOtherIdentity"',
        "sid_history": 'index=wineventlog EventCode=4765 OR EventCode=4766',
        "new_privileged_members": 'index=wineventlog EventCode=4728 OR EventCode=4732',
        "spn_additions": 'index=wineventlog EventCode=5136 AttributeLDAPDisplayName='
                         '"servicePrincipalName"',
    }
    return {"available": True,
            **{name: siem.search(query, earliest="-30d") for name, query in queries.items()}}
