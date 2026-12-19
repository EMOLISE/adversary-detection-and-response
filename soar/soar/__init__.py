"""Vendor-neutral security orchestration and automated response framework.

The package is organised in four layers:

    soar.models        typed domain objects (alerts, observables, actions, cases)
    soar.core          the playbook engine, audit ledger, case, evidence, notify
    soar.connectors    integrations behind a uniform interface with a simulation transport
    soar.playbooks     response logic, one module per ATT&CK / ATLAS tactic

Design intent is documented in ``docs/09-soar-architecture.md``. The two decisions
that shape everything else:

1. Automation authority is gated on the blast radius and reversibility of an action,
   not on the confidence of the detection that triggered it.
2. Every action is recorded in an append-only ledger before it is attempted and again
   after it completes, so that a partially executed playbook is reconstructable.
"""

__version__ = "1.0.0"

from soar.models import Alert, Observable, ActionRecord, Case, Severity
from soar.core.engine import Engine, Playbook, Step, StepResult, PlaybookResult
from soar.policy import AutomationClass, BlastRadius, ActionPolicy

__all__ = [
    "Alert", "Observable", "ActionRecord", "Case", "Severity",
    "Engine", "Playbook", "Step", "StepResult", "PlaybookResult",
    "AutomationClass", "BlastRadius", "ActionPolicy",
]
