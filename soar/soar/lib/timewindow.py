"""Time window helpers.

Windows are expressed as SIEM-style relative strings so that playbook code reads the same
way the detections do.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}
_PATTERN = re.compile(r"^-?(\d+)([smhdw])$")


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime

    @property
    def duration(self) -> timedelta:
        return self.end - self.start

    def contains(self, moment: datetime) -> bool:
        return self.start <= moment <= self.end

    def widen(self, before: timedelta = timedelta(0),
              after: timedelta = timedelta(0)) -> "Window":
        return Window(self.start - before, self.end + after)


def parse_window(spec: str, *, anchor: datetime | None = None) -> Window:
    """Parse a relative window such as ``-24h`` into an absolute window."""
    match = _PATTERN.match(spec.strip())
    if not match:
        raise ValueError(f"unrecognised window specification: {spec!r}")
    amount, unit = int(match.group(1)), match.group(2)
    end = anchor or datetime.now(timezone.utc)
    delta = timedelta(**{_UNITS[unit]: amount})
    return Window(end - delta, end)
