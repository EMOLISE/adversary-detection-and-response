import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from soar.connectors import build_default_connectors
from soar.connectors.base import SimulationTransport
from soar.core.engine import Engine
from soar.core.ledger import AuditLedger
from soar.models import Alert, Asset, Identity, Observable, Severity
from soar.policy import PolicyEngine


@pytest.fixture
def transport():
    return SimulationTransport(responses={
        "GET /assets/WKSTN-001": {"tier": "workstation", "criticality": "medium",
                                  "internet_facing": False, "owner": "a.smith"},
        "GET /assets/DC-01": {"tier": "tier0", "criticality": "critical",
                              "internet_facing": False, "owner": "infra"},
        "GET /identities/a.smith@example.com": {"privileged": False, "risk_score": 10},
        "GET /identities/svc-backup": {"service_account": True, "privileged": True},
        "GET /identities/brk-glass": {"break_glass": True, "privileged": True},
        "POST /search": {"results": []},
        "POST /search/count": {"count": 0},
        "GET /alerts/correlated": {"alerts": []},
        "GET /changes": {"changes": []},
        "GET /prevalence": {"host_count": 1},
        "POST /enrich": {"malicious": False},
    })


@pytest.fixture
def connectors(transport):
    return build_default_connectors(transport)


@pytest.fixture
def engine(connectors):
    return Engine(connectors=connectors, ledger=AuditLedger(), policy=PolicyEngine())


@pytest.fixture
def alert():
    return Alert(
        rule_ref="DE-ATK-0012",
        title="Encoded PowerShell invocation",
        severity=Severity.P2_HIGH,
        observables=[Observable("ipv4", "203.0.113.10"),
                     Observable("domain", "malicious.example")],
        asset=Asset(hostname="WKSTN-001"),
        identity=Identity(principal="a.smith@example.com"),
        raw={"CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAKAA=",
             "ProcessGuid": "{abc}"},
    )
