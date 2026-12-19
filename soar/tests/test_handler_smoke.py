"""Smoke test across every playbook handler.

The purpose is not to assert behaviour - the behavioural tests do that - but to prove that
every handler runs to completion against a minimal alert without raising. A handler that
crashes during an incident is worse than one that does nothing, and this test catches the
class of error that only appears when a step reads a field the alert does not carry.
"""

import inspect

import pytest

from soar.core.engine import PlaybookResult
from soar.models import Alert, Asset, Identity, Observable, Severity
from soar.playbooks import __all__ as MODULE_NAMES
import soar.playbooks as playbooks_pkg
from soar.policy import ACTION_POLICIES


def _all_handlers():
    found = []
    for module_name in MODULE_NAMES:
        module = getattr(playbooks_pkg, module_name)
        for attribute in dir(module):
            if not attribute.startswith("handle_"):
                continue
            fn = getattr(module, attribute)
            if callable(fn) and hasattr(fn, "playbook"):
                found.append((f"{module_name}.{attribute}", fn))
    return found


HANDLERS = _all_handlers()


def test_handler_discovery_found_the_expected_scale():
    assert len(HANDLERS) >= 50


@pytest.mark.parametrize("name,fn", HANDLERS, ids=[n for n, _ in HANDLERS])
def test_handler_runs_to_completion(name, fn, engine):
    alert = Alert(
        rule_ref=fn.playbook.triggers[0] if fn.playbook.triggers else "DE-ATK-0000",
        title=f"smoke: {name}",
        severity=Severity.P2_HIGH,
        observables=[Observable("ipv4", "198.51.100.10"),
                     Observable("domain", "example.invalid"),
                     Observable("sha256", "a" * 64)],
        asset=Asset(hostname="WKSTN-001"),
        identity=Identity(principal="a.smith@example.com"),
        raw={
            "CommandLine": "powershell -enc SQBFAFgA",
            "ProcessGuid": "{guid}",
            "Image": "C:\\Users\\a\\AppData\\evil.exe",
            "OriginalFileName": "evil.exe",
            "session_id": "sess-1",
            "turn_index": 1,
            "agent_id": "ops-assistant",
            "tool": {"name": "run_runbook", "category": "write"},
            "chunk_id": "kb#1",
            "package_name": "reqeusts",
            "ecosystem": "pypi",
            "dataset": "fraud-v1",
            "version": "3",
            "model_name": "fraud-scorer",
            "model_version": "7",
            "artifact_sha256": "b" * 64,
            "namespace": "prod",
            "pod": "api-1",
            "repositories": ["sharepoint://finance"],
            "Parameters": "ForwardTo:x@example.invalid",
            "attempted_principals": ["a.smith", "b.jones"],
        },
    )
    approvals = {action: "SMOKE-APPROVAL" for action in ACTION_POLICIES}
    result = fn(alert, engine=engine, approvals=approvals)
    assert isinstance(result, PlaybookResult)
    failures = [(step, outcome) for step, outcome in result.steps
                if not outcome.ok]
    assert failures == [], f"{name} produced failing steps: {failures}"


@pytest.mark.parametrize("name,fn", HANDLERS, ids=[n for n, _ in HANDLERS])
def test_handler_dry_run_executes_no_real_action(name, fn, engine, transport):
    alert = Alert(
        rule_ref=fn.playbook.triggers[0] if fn.playbook.triggers else "DE-ATK-0000",
        title=f"dry: {name}",
        severity=Severity.P3_MEDIUM,
        asset=Asset(hostname="WKSTN-001"),
        identity=Identity(principal="a.smith@example.com"),
        raw={"session_id": "s", "turn_index": 0, "agent_id": "a"},
    )
    approvals = {action: "SMOKE-APPROVAL" for action in ACTION_POLICIES}
    result = fn(alert, engine=engine, dry_run=True, approvals=approvals)
    executed = [a for a in result.case.actions if a.status == "succeeded"]
    assert all(a.dry_run for a in executed), name


def test_every_handler_documents_its_triggers():
    for name, fn in HANDLERS:
        assert fn.__doc__ and "Triggers:" in fn.__doc__, name


def test_handler_signatures_accept_the_standard_arguments():
    for name, fn in HANDLERS:
        signature = inspect.signature(fn)
        assert "alert" in signature.parameters, name
