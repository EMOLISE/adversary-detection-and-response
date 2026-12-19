# 09 — SOAR Architecture

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026
**Implementation:** [`../soar/`](../soar/)

---

## 1. Scope and intent

This document describes the automation framework that implements the response logic
referenced by every rule's `metadata.response.soar_entrypoint`. It covers the design
decisions and their reasoning; the code is in [`../soar/`](../soar/) and the operational
notes are in [`../soar/README.md`](../soar/README.md).

The framework is written as a Python package rather than as vendor playbook exports. That
is a deliberate choice with a cost — it is not deployable into a SOAR platform without
adaptation — and three benefits: it is reviewable in a pull request, it is testable without
a licence, and its logic is portable between platforms in a way that a vendor's canvas
export is not.

---

## 2. Layering

```
   ┌──────────────────────────────────────────────────────────────┐
   │  soar.playbooks           response logic, one module         │
   │                           per ATT&CK / ATLAS tactic          │
   ├──────────────────────────────────────────────────────────────┤
   │  soar.core.engine         steps, idempotency, retry,         │
   │                           dry-run, approval gating           │
   │  soar.core.ledger         hash-chained audit ledger          │
   │  soar.core.case           case creation, merge, dedupe       │
   │  soar.core.evidence       preservation, hashing, custody     │
   │  soar.core.notify         escalation, structure paging       │
   ├──────────────────────────────────────────────────────────────┤
   │  soar.policy              automation authority model         │
   │  soar.enrichment          context gathering                  │
   ├──────────────────────────────────────────────────────────────┤
   │  soar.connectors          13 integrations behind one         │
   │                           interface + simulation transport   │
   ├──────────────────────────────────────────────────────────────┤
   │  soar.models              typed domain objects               │
   └──────────────────────────────────────────────────────────────┘
```

Two properties of this layering are load-bearing.

**Connectors contain no decision logic.** They translate a domain action into an API call
and normalise the response. Every decision lives in a playbook, where it sits next to the
rest of the response procedure and is reviewable as part of it. A connector that decides
whether to isolate a host has moved a security decision somewhere nobody reviews.

**The engine is small.** Everything it does — idempotency, retry, dry-run, approval gating,
audit — is something every playbook needs. Complexity in an orchestration engine tends to
pull the interesting logic out of the playbooks and into the framework, where it becomes
invisible to review.

---

## 3. The playbook engine

A playbook is an ordered list of named steps. Each step takes a `Context` and returns a
`StepResult`.

```python
handle_encoded_powershell = handler(build(
    "execution/encoded-powershell",
    "Encoded or obfuscated PowerShell invocation (PB-0004).",
    ["DE-ATK-0012"],
    [
        step_preserve_evidence(),
        step_custom("analyse-command-line", _analyse_command_line, ...),
        step_custom("process-tree", _process_tree, optional=True, ...),
        step_isolate_host(reason="encoded payload with high-risk constructs"),
        step_block_observables(),
        step_sweep_observables(),
    ],
))
```

`build` prepends enrichment and appends escalation, so every playbook gathers context before
deciding and pages the right roles afterwards without each one re-implementing it.

The step-library approach was chosen over procedural functions for two reasons. The steps
are the parts worth reviewing, and a library makes them reviewable once rather than once per
playbook. And a playbook expressed as a list of named steps is legible to a responder
reading it during an incident, which a hundred-line function is not.

### 3.1 Step outcomes

| Outcome | Meaning | Engine behaviour |
|---|---|---|
| `done` | Step completed | Continue |
| `halt` | Step determined no further action is warranted | Stop, mark the run successful |
| `failed` | Step could not complete | Stop unless the step is `optional` |

The `halt` outcome is what implements the change gate and the prevalence gate: a playbook
that determines an approved change explains the activity should stop, and stopping is a
success, not a failure.

### 3.2 Optional steps

Steps marked `optional` do not halt the playbook on failure. Enrichment steps are optional
by default because an analyst can work with partial context but cannot work with a crashed
automation. Containment steps are never optional.

---

## 4. Idempotency, retry and dry-run

**Idempotency.** Each action is keyed on `action:target:alert_fingerprint`. A repeated
action within a run is recorded as `skipped` rather than executed. This matters because
playbooks are re-run — after an approval arrives, after a transient failure, after a
correlated alert reopens a case — and re-isolating an already-isolated host is harmless
while re-resetting a credential the user has since changed is not.

**Retry.** Bounded exponential backoff, three attempts, **transport errors only**. A
connector that raises a domain error — a host that does not exist, an identity that cannot
be disabled — is not retried, because repeating the call produces the same answer and delays
the rest of the playbook.

**Dry-run.** Every playbook runs end to end with `dry_run=True`, recording every action it
would take without executing any. This is how a new playbook is reviewed before deployment
and how a change to an existing one is assessed. The test suite asserts that every handler
in the repository produces only simulated actions in dry-run.

---

## 5. The automation authority model

This is the central design decision and the one most likely to differ from a reader's
expectations.

### 5.1 The problem with confidence-based gating

The common design gates automation on detection confidence: automate when confidence exceeds
a threshold. That optimises the wrong variable. Confidence tells you how likely it is that
something bad is happening. It tells you nothing about what happens if you are wrong.

A high-confidence detection can still justify a catastrophic automated response — disabling
a break-glass account on a true positive can lock out the responders. A low-confidence
detection can safely trigger a trivially reversible one — isolating one workstation on a
false positive costs a user an hour.

### 5.2 The model used

Authority is derived from two properties of the action itself:

| Property | Values |
|---|---|
| **Blast radius** | single · narrow · moderate · broad · estate |
| **Reversibility** | trivial · moderate · hard · irreversible |

```python
def authority(self) -> AutomationClass:
    if self.reversibility is Reversibility.IRREVERSIBLE:
        return CONTAIN_WITH_APPROVAL
    if self.blast_radius in (BROAD, ESTATE):
        return CONTAIN_WITH_APPROVAL
    if self.requires_business_owner:
        return CONTAIN_WITH_APPROVAL
    if self.blast_radius is MODERATE and self.reversibility is not TRIVIAL:
        return CONTAIN_WITH_APPROVAL
    return CONTAIN_AUTO
```

Worked examples:

| Action | Radius | Reversibility | Authority | Reasoning |
|---|---|---|---|---|
| `edr.isolate_host` | single | trivial | **auto** | One host, released with a click |
| `edr.kill_process` | single | irreversible | gated | Killing the wrong process on a production server |
| `edr.block_hash` | estate | trivial | gated | A false positive stops a business application everywhere |
| `identity.revoke_sessions` | single | moderate | **auto** | One identity, re-authenticates |
| `identity.reset_credential` | single | hard | gated | Requires user action to recover |
| `firewall.block_source` | narrow | trivial | **auto** | Time-bounded by default |
| `firewall.block_segment` | broad | trivial | gated | Business owner impact |
| `ai_platform.quarantine_chunk` | narrow | trivial | **auto** | One chunk, restored on review |
| `ai_platform.set_approval_mode` | broad | trivial | gated | Throughput impact across an application |
| `model_registry.rollback_deployment` | broad | moderate | gated | Model quality change |

### 5.3 Context escalation

Context makes an action more restricted and never less:

| Condition | Effect |
|---|---|
| Target is a tier-0 asset | Requires approval |
| Principal holds a break-glass role | Requires approval |
| Principal is a service account and the action disables it | Requires approval, with the reason "rotate instead" |
| Action is not registered in `ACTION_POLICIES` | **Refused** |

The last row is a fail-closed default. An action with no declared blast radius has no
authority, so adding a connector method without adding its policy makes it unavailable
rather than unconstrained.

### 5.4 What this produces

Across the rule set: 47 rules carry `contain-auto` or `contain-with-approval`, and the
remainder are `observe` or `enrich`. The automated actions are overwhelmingly the narrow
reversible ones — host isolation, session revocation, indicator blocking, content
quarantine — while every action that changes a credential, kills a process, or affects a
service waits for a human. That distribution is a consequence of the model rather than a
policy decision made rule by rule, which is the point.

---

## 6. The audit ledger

Every action is written twice: once when requested, before the connector is called, and once
when it completes.

The reason for writing before the call is specific. A ledger that records only completions
cannot distinguish *we never tried* from *we tried and the connector never answered*. The
first is safe to retry; the second is not. That distinction matters during recovery from a
partially executed playbook, which is exactly when the ledger is being read.

Entries are hash-chained. This is not tamper-proofing against an adversary with write access
to the store, and the code says so — it detects accidental truncation or reordering, which
is the realistic failure mode.

The ledger also records **decisions**, not only actions: which policy applied, whether
approval was required, and why. An incident review can therefore answer "why did the
automation not isolate that host?" without re-deriving the policy state.

---

## 7. Connectors

Thirteen connectors behind a common interface, each talking to the outside world through a
`Transport`:

| Transport | Use |
|---|---|
| `HttpTransport` | Real HTTP against a configured base URL, bearer authentication |
| `SimulationTransport` | Shape-accurate canned responses, no network, records every call |

The simulation transport is not a mock in the unit-testing sense. It returns the response
*shape* the real API returns, so a playbook exercised against it is running the same parsing
code it will run in production. This is what allows the entire test suite and every
documentation example to run with no credentials.

Connector coverage: EDR, identity, SIEM, ticketing, threat intelligence, email security,
firewall, proxy, cloud, Kubernetes, AI platform, model registry, LLM gateway.

The last three have no equivalent in a conventional SOAR deployment and exist because the
containment actions available for an AI incident are different in kind: there is no host to
isolate and frequently no account to disable, so containment operates on capability — which
tools an agent may call — and on content — which chunks are retrievable.

---

## 8. Enrichment

Enrichment is the highest-value automation in a SOC because it is entirely safe: it changes
nothing and removes most of the manual work in triage. Every enrichment function degrades
rather than fails — a missing source produces a recorded gap, not an exception — for the
same reason enrichment steps are optional.

| Function | Purpose |
|---|---|
| `extract_observables` | Alert observables plus anything extractable from the raw payload |
| `asset_context` / `identity_context` | Tier, criticality, privilege, risk |
| `reputation` | External intelligence |
| `prevalence` | **How many hosts have seen this?** |
| `correlated_alerts` | Other alerts on the same entity |
| `change_record` | Is there an approved change? |
| `score` | Coarse 0–100 triage ordering aid |

`prevalence` deserves emphasis. It is the single most useful enrichment available and is
consistently under-used. A destination contacted by one host and the same destination
contacted by nine hundred are entirely different findings, and the difference is one query.
Two playbooks — beaconing and DNS tunnelling — halt on high prevalence and route the finding
to inventory review instead of the alert queue.

`score` is deliberately coarse. A finer score would imply a precision its inputs do not
support, and analysts correctly ignore scores that pretend to more accuracy than they have.

---

## 9. Testing

| Suite | Coverage |
|---|---|
| `test_models.py` | Severity ordering, fingerprint stability, observable extraction |
| `test_policy.py` | Authority derivation, context escalation, fail-closed on unregistered actions |
| `test_ledger.py` | Chain verification, tamper and reorder detection, durable append |
| `test_engine.py` | Step ordering, halt and failure semantics, approval gating, idempotency, dry-run, retry classification |
| `test_connectors.py` | Every registered action resolves to a connector method |
| `test_enrichment.py` | Graceful degradation, scoring behaviour |
| `test_lib.py` | Redaction, fingerprinting, shingling, time windows |
| `test_playbooks.py` | Decision logic: containment ordering, gates, severity response |
| `test_handler_smoke.py` | **Every handler runs to completion against a minimal alert** |

287 tests, ~84% statement coverage.

The smoke suite is the one worth explaining. It runs every handler in the repository against
a minimal alert, in both live-simulation and dry-run modes, asserting no step fails. Its
purpose is not to assert behaviour but to catch the class of defect that only appears when a
step reads a field the alert does not carry — and a handler that crashes during an incident
is worse than one that does nothing.

`test_connectors.py::test_every_registered_action_resolves_to_a_connector_method` is the
other structural check worth noting: it prevents the policy registry and the connector
surface from drifting apart, which is how a gated action silently becomes uncallable.

---

## 10. Known gaps

Stated plainly, because a reference implementation claiming production readiness is less
useful than one that says where the work remains.

| Gap | Consequence | Effort to close |
|---|---|---|
| No persistent state store | Cases live in memory for the duration of a run | Medium — a case store and a repository interface |
| No approval workflow | Gated actions are recorded as awaiting approval; an external system must supply the token | Medium — integration with the ticketing or chat platform |
| No rate limiting or circuit breaking | A connector outage produces repeated failures rather than a controlled degradation | Low |
| No multi-tenancy | Single-organisation assumptions throughout | High |
| Bearer authentication only | Real deployments need OAuth client credentials, mTLS, and cloud IAM | Low per connector |
| No scheduling | Playbooks are invoked, not scheduled; the reconciliation and heartbeat checks need a scheduler | Low |
| Connectors validated against response shapes, not live APIs | Vendor-specific behaviour will surface on first integration | Medium per connector |

None of these affect the architectural claims. All of them affect deployment, which is why
[`10`](10-deployment-guide.md) §8 treats them as prerequisites rather than as nice-to-haves.
