from soar.models import Alert, Asset, Identity, Severity
from soar.policy import (
    ACTION_POLICIES, ActionPolicy, AutomationClass, BlastRadius, PolicyEngine,
    Reversibility, apply_modifiers,
)


def test_narrow_reversible_action_is_auto_approved():
    policy = ActionPolicy("x", BlastRadius.SINGLE, Reversibility.TRIVIAL)
    assert policy.authority() is AutomationClass.CONTAIN_AUTO


def test_irreversible_action_requires_approval_regardless_of_radius():
    policy = ActionPolicy("x", BlastRadius.SINGLE, Reversibility.IRREVERSIBLE)
    assert policy.authority() is AutomationClass.CONTAIN_WITH_APPROVAL


def test_broad_action_requires_approval_even_when_trivially_reversible():
    policy = ActionPolicy("x", BlastRadius.ESTATE, Reversibility.TRIVIAL)
    assert policy.authority() is AutomationClass.CONTAIN_WITH_APPROVAL


def test_every_registered_action_has_a_derivable_authority():
    for name, policy in ACTION_POLICIES.items():
        assert policy.authority() in AutomationClass, name


def test_unregistered_action_is_refused():
    decision = PolicyEngine().evaluate("edr.launch_missiles")
    assert not decision.allowed
    assert "not registered" in decision.reason


def test_tier0_target_escalates_to_approval():
    engine = PolicyEngine()
    alert = Alert("r", "t", Severity.P2_HIGH, asset=Asset("DC-01", tier="tier0"))
    decision = engine.evaluate("edr.isolate_host", alert=alert)
    assert decision.allowed and decision.requires_approval


def test_break_glass_identity_escalates_to_approval():
    engine = PolicyEngine()
    alert = Alert("r", "t", Severity.P2_HIGH,
                  identity=Identity("brk", break_glass=True))
    decision = engine.evaluate("identity.revoke_sessions", alert=alert)
    assert decision.requires_approval


def test_service_account_disable_is_gated_with_a_useful_reason():
    engine = PolicyEngine()
    alert = Alert("r", "t", Severity.P2_HIGH,
                  identity=Identity("svc-x", service_account=True))
    decision = engine.evaluate("identity.disable_account", alert=alert)
    assert decision.requires_approval
    assert "rotate" in decision.reason


def test_ordinary_host_isolation_is_automatic():
    engine = PolicyEngine()
    alert = Alert("r", "t", Severity.P2_HIGH, asset=Asset("WK-01", tier="workstation"))
    decision = engine.evaluate("edr.isolate_host", alert=alert)
    assert decision.allowed and not decision.requires_approval


def test_modifiers_raise_severity_and_report_reasons():
    alert = Alert("r", "t", Severity.P3_MEDIUM,
                  asset=Asset("DC-01", tier="tier0"),
                  identity=Identity("adm", privileged=True))
    severity, reasons = apply_modifiers(alert)
    assert severity is Severity.P1_CRITICAL
    assert "tier0 asset" in reasons and "privileged identity" in reasons


def test_modifiers_leave_unremarkable_alerts_alone():
    alert = Alert("r", "t", Severity.P3_MEDIUM, asset=Asset("WK-01"))
    severity, reasons = apply_modifiers(alert)
    assert severity is Severity.P3_MEDIUM and reasons == []
