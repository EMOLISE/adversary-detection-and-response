# SOAR — Security Orchestration and Automated Response Framework

A vendor-neutral Python automation framework implementing the response logic referenced by
the detection content in this repository. Architecture and rationale are documented in
[`../docs/09-soar-architecture.md`](../docs/09-soar-architecture.md).

## Why a package rather than vendor playbook exports

The purpose of this component is to demonstrate engineering, not proficiency with one
product's drag-and-drop canvas. A Python package is reviewable in a pull request, testable
without a licence, and portable between platforms. The connectors implement real API shapes
behind a `Transport` abstraction, so the same playbook code runs against a live API or
against the simulation transport that the test suite uses.

## Layout

```
soar/
├── models.py            typed domain objects: Alert, Observable, Asset, Identity, Case
├── policy.py            automation authority model and severity modifiers
├── enrichment.py        context gathering, written to degrade rather than fail
├── core/
│   ├── engine.py        playbook engine: idempotency, retry, dry-run, approval gating
│   ├── ledger.py        hash-chained append-only audit ledger
│   ├── case.py          case creation, merging, de-duplication
│   ├── evidence.py      preservation with hashing and chain of custody
│   └── notify.py        escalation and response-structure paging
├── connectors/          EDR, identity, SIEM, ticketing, threat intel, email, network,
│                        cloud, kubernetes, AI platform, model registry, LLM gateway
├── playbooks/           one module per ATT&CK or ATLAS tactic
└── lib/                 redaction, fingerprinting, time windows
```

## The two decisions that shape everything else

**1. Automation authority is a property of the action, not of the detection.**

The common design gates automation on detection confidence. That optimises the wrong
variable: confidence tells you how likely it is that something bad is happening, and tells
you nothing about what happens if you are wrong. `soar/policy.py` gates instead on the
action's blast radius and reversibility. Isolating one non-critical endpoint is narrow and
trivially reversible, so it is automatic at any confidence. Killing a process is
irreversible, so it is not — at any confidence.

```python
ACTION_POLICIES["edr.isolate_host"] = ActionPolicy(
    "edr.isolate_host", BlastRadius.SINGLE, Reversibility.TRIVIAL)   # auto
ACTION_POLICIES["edr.kill_process"] = ActionPolicy(
    "edr.kill_process", BlastRadius.SINGLE, Reversibility.IRREVERSIBLE)  # gated
```

Context escalates but never de-escalates: a tier-0 target or a break-glass principal turns
an otherwise automatic action into a gated one, and nothing turns a gated action automatic.

**2. Every action is written to the ledger before it is attempted and again when it
completes.**

A ledger that records only completions cannot distinguish "we never tried" from "we tried
and the connector never answered". The first is safe to retry and the second is not, and
that distinction matters during recovery from a partially executed playbook.

## Running

```bash
pip install -r ../requirements.txt
python -m pytest -q                       # 287 tests
python -m pytest -q --cov=soar            # ~84% statement coverage
```

Everything runs against `SimulationTransport`, which returns shape-accurate responses
without a network call. No credentials are required.

## Example

```python
from soar.connectors import build_default_connectors
from soar.core.engine import Engine
from soar.models import Alert, Asset, Identity, Observable, Severity
from soar.playbooks import execution

engine = Engine(connectors=build_default_connectors())

alert = Alert(
    rule_ref="DE-ATK-0012",
    title="Encoded PowerShell invocation",
    severity=Severity.P2_HIGH,
    asset=Asset(hostname="WKSTN-4417"),
    identity=Identity(principal="a.smith@example.com"),
    observables=[Observable("domain", "cdn.example.invalid")],
    raw={"CommandLine": "powershell -nop -w hidden -enc SQBFAFgAKAAnAGgAaQAnACkA"},
)

result = execution.handle_encoded_powershell(alert, engine=engine)
print(result.summary)
for action in result.case.actions:
    print(f"  {action.status:<18} {action.action} -> {action.target}")
for action in result.pending_approvals:
    print(f"  APPROVAL NEEDED: {action.action} ({action.detail['reason']})")
```

## Writing a playbook

Playbooks are assembled from a step library rather than written as procedural functions,
so that the steps are reviewable once instead of once per playbook, and so that a
responder reading a playbook during an incident sees a list of named steps rather than a
hundred-line function.

```python
from soar.playbooks._common import (
    build, handler, step_custom, step_isolate_host, step_preserve_evidence,
)

def _my_assessment(ctx):
    ...  # returns StepResult

handle_my_thing = handler(build(
    "tactic/behaviour",
    "One-line description referencing the written playbook.",
    ["DE-ATK-0099"],
    [
        step_preserve_evidence(),
        step_custom("my-assessment", _my_assessment, description="..."),
        step_isolate_host(reason="..."),
    ],
))
```

`build` prepends enrichment and appends escalation, so every playbook gathers context
before deciding and pages the right roles afterwards without each one re-implementing it.

## Known gaps

Stated plainly, because a reference implementation that claims production readiness is
less useful than one that says where the work remains. The full list is in
[`../docs/10-deployment-guide.md`](../docs/10-deployment-guide.md) §8.

- No persistent state store: cases live in memory for the duration of a run.
- No approval workflow implementation: gated actions are recorded as awaiting approval and
  the framework expects an external system to supply the token.
- No rate limiting or circuit breaking on connectors.
- No multi-tenancy.
- `HttpTransport` implements authentication as a bearer token only.
