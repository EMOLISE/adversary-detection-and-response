"""Connector implementations.

``build_default_connectors`` returns a connector set backed by the simulation transport,
which is what the tests and the documentation examples use.
"""

from soar.connectors.base import (
    Connector, Transport, HttpTransport, SimulationTransport, TransportError,
)
from soar.connectors.edr import EDRConnector
from soar.connectors.identity import IdentityConnector
from soar.connectors.siem import SIEMConnector
from soar.connectors.ticketing import TicketingConnector
from soar.connectors.threat_intel import ThreatIntelConnector
from soar.connectors.email_security import EmailSecurityConnector
from soar.connectors.network import FirewallConnector, ProxyConnector
from soar.connectors.cloud import CloudConnector
from soar.connectors.kubernetes import KubernetesConnector
from soar.connectors.ai_platform import AIPlatformConnector
from soar.connectors.model_registry import ModelRegistryConnector
from soar.connectors.llm_gateway import LLMGatewayConnector

__all__ = [
    "Connector", "Transport", "HttpTransport", "SimulationTransport", "TransportError",
    "EDRConnector", "IdentityConnector", "SIEMConnector", "TicketingConnector",
    "ThreatIntelConnector", "EmailSecurityConnector", "FirewallConnector",
    "ProxyConnector", "CloudConnector", "KubernetesConnector", "AIPlatformConnector",
    "ModelRegistryConnector", "LLMGatewayConnector", "build_default_connectors",
]


def build_default_connectors(transport=None) -> dict[str, Connector]:
    """Return the standard connector set, simulated unless a transport is supplied."""
    return {
        "edr": EDRConnector(transport),
        "identity": IdentityConnector(transport),
        "siem": SIEMConnector(transport),
        "ticketing": TicketingConnector(transport),
        "threat_intel": ThreatIntelConnector(transport),
        "email_security": EmailSecurityConnector(transport),
        "firewall": FirewallConnector(transport),
        "proxy": ProxyConnector(transport),
        "cloud": CloudConnector(transport),
        "kubernetes": KubernetesConnector(transport),
        "ai_platform": AIPlatformConnector(transport),
        "model_registry": ModelRegistryConnector(transport),
        "llm_gateway": LLMGatewayConnector(transport),
    }
