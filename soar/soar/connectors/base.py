"""Connector base classes and the simulation transport.

Every connector implements a small, explicit method surface and talks to the outside world
through a ``Transport``. Two transports are provided:

``HttpTransport``     issues real HTTP requests against a configured base URL.
``SimulationTransport`` returns recorded, shape-accurate responses without a network call.

The simulation transport exists so the test suite and the documentation examples run with
no credentials and no external dependency, and so that a playbook can be exercised
end-to-end in review. It is not a mock in the unit-testing sense: it returns the response
shape the real API returns, so a playbook that works against it is exercising the same
parsing code it will use in production.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable


class TransportError(RuntimeError):
    pass


class Transport(ABC):
    @abstractmethod
    def call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        ...


@dataclass
class HttpTransport(Transport):
    base_url: str
    token: str = ""
    timeout: float = 15.0
    verify: bool = True

    def call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            import requests  # imported lazily so the package works without it installed
        except ImportError as exc:  # pragma: no cover
            raise TransportError("requests is required for HttpTransport") from exc

        url = self.base_url.rstrip("/") + "/" + path.lstrip("/")
        headers = {"Authorization": f"Bearer {self.token}",
                   "Content-Type": "application/json"}
        response = requests.request(
            method, url, headers=headers, timeout=self.timeout,
            verify=self.verify, json=kwargs.get("json"), params=kwargs.get("params"))
        if response.status_code >= 400:
            raise TransportError(
                f"{method} {path} returned {response.status_code}: {response.text[:200]}")
        if not response.content:
            return {}
        return response.json()


@dataclass
class SimulationTransport(Transport):
    """Returns shape-accurate canned responses and records every call made."""

    responses: dict[str, Any] = field(default_factory=dict)
    calls: list[tuple[str, str, dict[str, Any]]] = field(default_factory=list)
    default_factory: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None

    def call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append((method, path, kwargs))
        key = f"{method} {path}"
        if key in self.responses:
            return _clone(self.responses[key])
        for pattern, value in self.responses.items():
            if pattern.startswith(method + " ") and re.fullmatch(
                    pattern.split(" ", 1)[1].replace("*", ".*"), path):
                return _clone(value)
        if self.default_factory:
            return self.default_factory(method, path, kwargs)
        return {"simulated": True, "method": method, "path": path}

    def called(self, method: str, path_fragment: str) -> bool:
        return any(m == method and path_fragment in p for m, p, _ in self.calls)


def _clone(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


class Connector(ABC):
    """Base class for all connectors.

    Connectors are thin. They translate a domain action into an API call and normalise the
    response. They contain no decision logic - decisions belong in playbooks, where they
    are reviewable alongside the rest of the response procedure.
    """

    name: str = "connector"

    def __init__(self, transport: Transport | None = None) -> None:
        self.transport = transport or SimulationTransport()

    def _call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        return self.transport.call(method, path, **kwargs)

    def health(self) -> dict[str, Any]:
        return {"connector": self.name, "transport": type(self.transport).__name__}
