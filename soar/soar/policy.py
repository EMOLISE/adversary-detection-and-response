"""Automation authority model.

The central design decision in this framework is that automation authority is a function
of the action, not of the detection. A detection's confidence tells you how likely it is
that something bad is happening; it tells you nothing about what happens if you are wrong.
Gating automation on confidence therefore optimises the wrong variable: a high-confidence
detection can still justify a catastrophic automated response, and a low-confidence one can
safely trigger a trivially reversible one.

This module gates on two properties of the action itself:

    blast radius   how many things are affected if this action is wrong
    reversibility  how expensive it is to undo

Actions that are narrow and reversible are auto-approved. Actions that are broad or
irreversible require a human, at any confidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable

from soar.models import Alert, Asset, Identity, Severity


class AutomationClass(str, Enum):
    OBSERVE = "observe"
    ENRICH = "enrich"
    CONTAIN_AUTO = "contain-auto"
    CONTAIN_WITH_APPROVAL = "contain-with-approval"


class BlastRadius(str, Enum):
    SINGLE = "single"        # one host, one identity, one artefact
    NARROW = "narrow"        # a handful of related entities
    MODERATE = "moderate"    # a service, a team, a segment
    BROAD = "broad"          # a business unit or a shared control
    ESTATE = "estate"        # organisation-wide


class Reversibility(str, Enum):
    TRIVIAL = "trivial"      # undone by clicking a button, no side effects
    MODERATE = "moderate"    # undone with effort or a short outage
    HARD = "hard"            # requires re-provisioning or user action
    IRREVERSIBLE = "irreversible"


@dataclass(frozen=True)
class ActionPolicy:
    """The policy attached to a connector action."""

    name: str
    blast_radius: BlastRadius
    reversibility: Reversibility
    requires_business_owner: bool = False
    forbidden_on_tier0: bool = False

    def authority(self) -> AutomationClass:
        """Derive the automation class from the action's own properties."""
        if self.reversibility is Reversibility.IRREVERSIBLE:
            return AutomationClass.CONTAIN_WITH_APPROVAL
        if self.blast_radius in (BlastRadius.BROAD, BlastRadius.ESTATE):
            return AutomationClass.CONTAIN_WITH_APPROVAL
        if self.requires_business_owner:
            return AutomationClass.CONTAIN_WITH_APPROVAL
        if (self.blast_radius is BlastRadius.MODERATE
                and self.reversibility is not Reversibility.TRIVIAL):
            return AutomationClass.CONTAIN_WITH_APPROVAL
        return AutomationClass.CONTAIN_AUTO


#: Registry of every containment action the framework can take, with its policy.
#: Adding a connector action without adding it here makes it unavailable to the engine,
#: which is deliberate - an unregistered action has no authority.
ACTION_POLICIES: dict[str, ActionPolicy] = {
    # Endpoint
    "edr.isolate_host": ActionPolicy(
        "edr.isolate_host", BlastRadius.SINGLE, Reversibility.TRIVIAL),
    "edr.kill_process": ActionPolicy(
        "edr.kill_process", BlastRadius.SINGLE, Reversibility.IRREVERSIBLE),
    "edr.quarantine_file": ActionPolicy(
        "edr.quarantine_file", BlastRadius.SINGLE, Reversibility.TRIVIAL),
    "edr.block_hash": ActionPolicy(
        "edr.block_hash", BlastRadius.ESTATE, Reversibility.TRIVIAL),

    # Identity
    "identity.revoke_sessions": ActionPolicy(
        "identity.revoke_sessions", BlastRadius.SINGLE, Reversibility.MODERATE),
    "identity.reset_credential": ActionPolicy(
        "identity.reset_credential", BlastRadius.SINGLE, Reversibility.HARD),
    "identity.disable_account": ActionPolicy(
        "identity.disable_account", BlastRadius.SINGLE, Reversibility.TRIVIAL),
    "identity.remove_auth_method": ActionPolicy(
        "identity.remove_auth_method", BlastRadius.SINGLE, Reversibility.HARD),
    "identity.revoke_oauth_grant": ActionPolicy(
        "identity.revoke_oauth_grant", BlastRadius.MODERATE, Reversibility.MODERATE),

    # Network
    "firewall.block_source": ActionPolicy(
        "firewall.block_source", BlastRadius.NARROW, Reversibility.TRIVIAL),
    "proxy.block_destination": ActionPolicy(
        "proxy.block_destination", BlastRadius.NARROW, Reversibility.TRIVIAL),
    "firewall.block_segment": ActionPolicy(
        "firewall.block_segment", BlastRadius.BROAD, Reversibility.TRIVIAL,
        requires_business_owner=True),

    # Email
    "email_security.purge": ActionPolicy(
        "email_security.purge", BlastRadius.NARROW, Reversibility.MODERATE),
    "email_security.block": ActionPolicy(
        "email_security.block", BlastRadius.NARROW, Reversibility.TRIVIAL),

    # Cloud and container
    "cloud.revoke_role_sessions": ActionPolicy(
        "cloud.revoke_role_sessions", BlastRadius.MODERATE, Reversibility.MODERATE),
    "cloud.deactivate_access_key": ActionPolicy(
        "cloud.deactivate_access_key", BlastRadius.SINGLE, Reversibility.TRIVIAL),
    "cloud.restore_trail": ActionPolicy(
        "cloud.restore_trail", BlastRadius.MODERATE, Reversibility.TRIVIAL),
    "kubernetes.cordon_node": ActionPolicy(
        "kubernetes.cordon_node", BlastRadius.MODERATE, Reversibility.TRIVIAL,
        requires_business_owner=True),
    "kubernetes.delete_pod": ActionPolicy(
        "kubernetes.delete_pod", BlastRadius.SINGLE, Reversibility.IRREVERSIBLE),

    # AI platform
    "ai_platform.quarantine_chunk": ActionPolicy(
        "ai_platform.quarantine_chunk", BlastRadius.NARROW, Reversibility.TRIVIAL),
    "ai_platform.disable_tool": ActionPolicy(
        "ai_platform.disable_tool", BlastRadius.MODERATE, Reversibility.TRIVIAL),
    "ai_platform.set_approval_mode": ActionPolicy(
        "ai_platform.set_approval_mode", BlastRadius.BROAD, Reversibility.TRIVIAL,
        requires_business_owner=True),
    "ai_platform.suspend_application": ActionPolicy(
        "ai_platform.suspend_application", BlastRadius.BROAD, Reversibility.TRIVIAL,
        requires_business_owner=True),
    "model_registry.quarantine_artifact": ActionPolicy(
        "model_registry.quarantine_artifact", BlastRadius.NARROW, Reversibility.TRIVIAL),
    "model_registry.rollback_deployment": ActionPolicy(
        "model_registry.rollback_deployment", BlastRadius.BROAD, Reversibility.MODERATE,
        requires_business_owner=True),

    # Ticketing and comms are never gated
    "ticketing.create_case": ActionPolicy(
        "ticketing.create_case", BlastRadius.SINGLE, Reversibility.TRIVIAL),
    "ticketing.comment": ActionPolicy(
        "ticketing.comment", BlastRadius.SINGLE, Reversibility.TRIVIAL),
}


@dataclass
class PolicyDecision:
    allowed: bool
    requires_approval: bool
    reason: str


class PolicyEngine:
    """Evaluates whether an action may be executed automatically in a given context."""

    def __init__(self, *, tier0_requires_approval: bool = True,
                 break_glass_requires_approval: bool = True,
                 global_dry_run: bool = False) -> None:
        self.tier0_requires_approval = tier0_requires_approval
        self.break_glass_requires_approval = break_glass_requires_approval
        self.global_dry_run = global_dry_run

    def evaluate(self, action: str, *, alert: Alert | None = None,
                 asset: Asset | None = None,
                 identity: Identity | None = None) -> PolicyDecision:
        policy = ACTION_POLICIES.get(action)
        if policy is None:
            return PolicyDecision(
                allowed=False, requires_approval=True,
                reason="action %r is not registered in ACTION_POLICIES" % action)

        asset = asset or (alert.asset if alert else None)
        identity = identity or (alert.identity if alert else None)

        # Context escalations. These make an otherwise auto-approved action require a
        # human, and they never make a gated action automatic.
        if asset is not None and asset.is_tier0 and self.tier0_requires_approval:
            return PolicyDecision(True, True, "target is a tier-0 asset")
        if asset is not None and policy.forbidden_on_tier0 and asset.is_tier0:
            return PolicyDecision(False, True, "action is forbidden on tier-0 assets")
        if identity is not None and identity.break_glass and self.break_glass_requires_approval:
            return PolicyDecision(True, True, "principal holds a break-glass role")
        if (identity is not None and identity.service_account
                and action.startswith("identity.disable")):
            return PolicyDecision(
                True, True,
                "disabling a service account can cause an unplanned outage; rotate instead")

        authority = policy.authority()
        if authority is AutomationClass.CONTAIN_WITH_APPROVAL:
            return PolicyDecision(
                True, True,
                "blast radius %s, reversibility %s" % (
                    policy.blast_radius.value, policy.reversibility.value))
        return PolicyDecision(True, False, "narrow and reversible")


#: Severity modifiers applied at alert time, per docs/03 section 6. Expressed as functions
#: so they evaluate against live asset and identity context rather than being baked into
#: detection logic.
SeverityModifier = Callable[[Alert], int]

MODIFIERS: list[tuple[str, SeverityModifier]] = [
    ("tier0 asset", lambda a: 1 if a.asset and a.asset.is_tier0 else 0),
    ("privileged identity", lambda a: 1 if a.identity and a.identity.privileged else 0),
    ("break-glass identity", lambda a: 1 if a.identity and a.identity.break_glass else 0),
    ("internet-facing host", lambda a: 1 if a.asset and a.asset.internet_facing else 0),
    ("elevated identity risk", lambda a: 1 if a.identity and a.identity.risk_score >= 70 else 0),
]


def apply_modifiers(alert: Alert) -> tuple[Severity, list[str]]:
    """Return the modified severity and the reasons that produced it."""
    steps = 0
    reasons: list[str] = []
    for name, fn in MODIFIERS:
        delta = fn(alert)
        if delta:
            steps += delta
            reasons.append(name)
    return (alert.severity.raised(steps) if steps else alert.severity), reasons
