from soar.connectors import build_default_connectors
from soar.connectors.base import SimulationTransport


def test_default_set_covers_every_policy_namespace():
    from soar.policy import ACTION_POLICIES
    connectors = build_default_connectors()
    namespaces = {name.split(".")[0] for name in ACTION_POLICIES}
    assert namespaces <= set(connectors)


def test_every_registered_action_resolves_to_a_connector_method():
    from soar.policy import ACTION_POLICIES
    connectors = build_default_connectors()
    missing = [
        name for name in ACTION_POLICIES
        if not hasattr(connectors[name.split(".")[0]], name.split(".", 1)[1])
    ]
    assert missing == []


def test_simulation_transport_records_calls():
    transport = SimulationTransport()
    connectors = build_default_connectors(transport)
    connectors["edr"].isolate_host("HOST-1", reason="test")
    assert transport.called("POST", "/hosts/HOST-1/isolate")


def test_simulation_transport_returns_configured_response():
    transport = SimulationTransport(responses={"GET /assets/H1": {"tier": "tier0"}})
    connectors = build_default_connectors(transport)
    assert connectors["siem"].asset("H1")["tier"] == "tier0"


def test_simulation_transport_supports_wildcards():
    transport = SimulationTransport(responses={"GET /assets/.*": {"tier": "server"}})
    connectors = build_default_connectors(transport)
    assert connectors["siem"].asset("anything")["tier"] == "server"


def test_isolation_retains_management_by_default():
    transport = SimulationTransport()
    connectors = build_default_connectors(transport)
    connectors["edr"].isolate_host("H1")
    _, _, kwargs = transport.calls[-1]
    assert kwargs["json"]["keep_management"] is True


def test_connector_health_reports_transport_type():
    connectors = build_default_connectors()
    assert connectors["identity"].health()["transport"] == "SimulationTransport"
