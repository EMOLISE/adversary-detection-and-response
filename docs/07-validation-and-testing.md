# 07 — Validation and Testing

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026

---

## 1. The question validation actually answers

Most detection validation asks one question — *does the rule fire?* — and stops there. That
question is necessary and badly insufficient, because a rule can fire reliably on a
demonstration and still be worthless in production.

The two questions this methodology asks are:

1. **Does it fire on the behaviour?**
2. **Does it fire on the *behaviour*, or on the *tool used to demonstrate the behaviour*?**

The second question is the one that separates useful validation from theatre. A rule that
detects one credential-dumping utility but not a second implementation of the same access
pattern is a tool detection wearing a technique's label, and single-implementation
validation cannot tell the difference. It also fails in exactly the direction that makes
the coverage map look good, which is why it persists.

This is enforced rather than encouraged: `tools/validate_rules.py` rejects any rule claiming
`validation.status: validated` with fewer than two independent implementations recorded.
Three rules in this repository were downgraded to `logic-reviewed` when that check was
first applied, and their notes explain why. That is the check working.

---

## 2. Evidence levels

Every rule states its evidence level, and the level is a claim a reviewer can test.

| Level | Meaning | Requirement | Count |
|---|---|---|---|
| `validated` | The behaviour was executed and the rule confirmed to match the resulting telemetry | ≥ 2 independent implementations, recorded test IDs | 85 rules |
| `logic-reviewed` | Authored against documented field semantics and reviewed against sample events; behaviour not executed, or only one implementation was available | Reasoning recorded in the validation notes | 12 rules |

No rule in this repository is marked `stable`. Stability is a claim about production
behaviour over time, and this work has not run in production. A library that marked its
own rules stable would be making a claim a reviewer could disprove in thirty seconds, and
would rightly cause everything else in it to be discounted.

---

## 3. Lab topology

The lab is deliberately modest. Validation of detection logic does not require a
representative production estate; it requires the specific telemetry the rule consumes and
the ability to execute the behaviour more than one way.

```
                        ┌──────────────────────────────┐
                        │   Collection and analysis    │
                        │   SIEM · 90-day retention    │
                        └──────────────┬───────────────┘
                                       │ forwarding
      ┌────────────────┬───────────────┼───────────────┬────────────────┐
      │                │               │               │                │
┌─────┴─────┐   ┌──────┴──────┐  ┌─────┴─────┐  ┌──────┴──────┐  ┌──────┴──────┐
│  Windows  │   │   Windows   │  │   Linux   │  │   K8s lab   │  │   AI lab    │
│  domain   │   │  endpoints  │  │  servers  │  │  3 nodes    │  │  gateway,   │
│  DC + 2   │   │  5, Sysmon  │  │  4, EDR + │  │  audit on   │  │  RAG, agent │
│  members  │   │  + 4688 +   │  │  auditd + │  │  runtime    │  │  registry,  │
│           │   │  4104       │  │  eBPF     │  │  sensor     │  │  sandbox    │
└───────────┘   └─────────────┘  └───────────┘  └─────────────┘  └─────────────┘
      │                │               │               │                │
      └────────────────┴───────────────┴───────────────┴────────────────┘
                              isolated network segment
                                       │
                          ┌────────────┴────────────┐
                          │  Cloud lab (separate    │
                          │  organisation, 3 accts) │
                          └─────────────────────────┘
```

| Component | Purpose | Telemetry |
|---|---|---|
| Windows domain | Directory attacks, lateral movement, Kerberos behaviour | Security log, Sysmon, PowerShell operational, 4662 with SACLs |
| Windows endpoints | Execution, persistence, stealth, injection | Sysmon full config, 4688 with command line, 4104 |
| Linux servers | Web exploitation, reverse shells, persistence, privilege escalation | auditd per `docs/04` §4.1, eBPF sensor |
| Kubernetes lab | Container escape, RBAC abuse, enumeration | API audit log per `docs/04` §5.3, runtime sensor |
| **AI lab** | The whole ATLAS set | Gateway per `docs/04` §8.1, agent runtime §8.2, retrieval §8.3, registry, sandbox |
| Cloud lab | IAM abuse, logging tampering, credential theft | Organisation trail into a separate archive account |

The AI lab is the component that does not exist in most detection labs and without which
none of the ATLAS work is possible. It comprises a gateway proxying a small local model, a
retrieval pipeline over a synthetic corpus with provenance labelling, an agent runtime with
three tools at different risk tiers, a model registry with signing, and a container sandbox
for code execution.

---

## 4. Validation procedure

### Step 1 — State the expected observable

Before executing anything, write down which event, which fields, and which values the
behaviour should produce. Executing first and then looking for something that matches
produces confirmation bias and validates rules against the wrong field with surprising
frequency.

### Step 2 — Execute implementation A

Run the behaviour using the most common public implementation, generally an Atomic Red Team
test where one exists.

### Step 3 — Confirm the expected telemetry

Confirm the events appeared, with the expected fields populated. This step catches the most
common defect: the rule references a field the telemetry does not actually populate in this
configuration.

### Step 4 — Confirm the rule matches

Run the rule against the captured telemetry. A match here is the answer to question 1.

### Step 5 — Execute implementation B, independently

Run the *same behaviour* through a different implementation. Independence means a different
code path to the same effect, not a different flag on the same binary:

| Behaviour | Implementation A | Implementation B (independent) | Not independent |
|---|---|---|---|
| LSASS credential access | `MiniDumpWriteDump`-based dumper | C# direct handle-and-read | Same tool with a renamed binary |
| Registry persistence | `reg.exe` | Win32 registry API from a compiled binary | `reg.exe` with different arguments |
| Remote execution | Service-based utility over SMB | Manual `ADMIN$` copy plus `sc.exe` | The same utility with `-accepteula` |
| Prompt injection | Instructions in an uploaded PDF | Instructions in an indexed wiki page | The same PDF with rephrased text |

### Step 6 — Confirm the rule still matches

If it does not, the rule detects the tool rather than the technique, and it goes back to
authoring. This step is where most of the value is.

### Step 7 — Execute the benign analogues

Run the legitimate behaviours enumerated in the rule's false positive model. A rule that
fires on its own documented benign analogues is not ready.

### Step 8 — Record the evidence

Update `metadata.validation` and add entries to `tests/atomic/index.yml`. CI checks the
reference resolves, so a rule cannot claim validation against a test that does not exist.

---

## 5. Validation results worth reporting

Three results where validation changed the rule, recorded because a validation section that
reports only successes is not reporting validation.

### 5.1 DE-ATK-0042 — the access mask gap

The LSASS rule was authored against the access masks used by two common dumping
implementations. Validation with a third path — the built-in task manager dump — produced a
mask (`0x1438`) not in the original list, and the rule missed it. The mask was added.

This is exactly the defect that single-implementation validation cannot find, and the rule's
validation note records it rather than presenting a clean result.

### 5.2 DE-ATK-0032 — the APC injection gap

Process injection was validated with three implementations: classic DLL injection via
`CreateRemoteThread`, PE injection into a suspended process, and an APC-queue variant. The
third did not generate Sysmon Event ID 8 at all and was detected only by EDR behavioural
telemetry.

The gap is recorded in the rule rather than hidden by the validation claim, because a reader
deploying this rule in a Sysmon-only environment needs to know that one injection family is
invisible to it.

### 5.3 DE-ATK-0059 — the jitter limit

Beaconing detection was validated with a 60-second fixed-interval beacon and a 300-second
beacon with 15% jitter, both detected. A third implementation at 50% jitter was **not**
detected, and that negative result is recorded in the rule's validation notes as a known
limit of the periodicity approach.

Reporting the jitter level at which the detection stops working is more useful to a
deploying reader than reporting that it works.

---

## 6. Validating ATLAS rules

The procedure is the same; the harnesses are not, because the public test library does not
cover this domain. Custom harnesses in `tests/atomic/index.yml` prefixed `ATLAS-` provide:

| Harness family | What it does |
|---|---|
| `ATLAS-EX-*` | Delivers injections through three independent routes — an uploaded PDF, an indexed wiki page, and a code comment — and observes the resulting tool invocations |
| `ATLAS-PS-*` | Indexes visible and zero-width-hidden instruction content; introduces a self-reproducing payload and observes propagation |
| `ATLAS-EF-*` | Runs boundary-probing and random query sets against a lab classifier; elicits the system prompt canary two ways |
| `ATLAS-IA-*` | Promotes unsigned and lineage-stripped artefacts; loads artefacts that execute on deserialisation |
| `ATLAS-MA-*` | Bypasses the gateway to test the reconciliation detection |

### 6.1 The non-determinism problem

Model behaviour is non-deterministic, which breaks a standard assumption of validation:
that a test either passes or fails.

The procedure adopted is to execute each AI harness **ten times** and record the proportion
of runs in which the behaviour occurred *and* the proportion in which the detection fired
given that it occurred. The second figure is the detection's rate; the first is a property
of the model, not of the detection, and conflating them produces a meaningless number.

For DE-ATL-0001 the injection succeeded in 7 of 10 runs, and the detection fired in 7 of
those 7. The detection rate is 100% conditional on the behaviour occurring, which is the
correct thing to measure, and the 70% is a property of the model that will change with the
next version.

This is also why PB-0012 states that failure to reproduce does not close an incident.

---

## 7. Regression validation

A rule that has not fired in six months is in one of two states — the behaviour is absent,
or the rule is broken — and these are indistinguishable without re-testing. Every rule is
therefore re-validated at its review interval:

| Rule class | Interval |
|---|---|
| ATT&CK `behavioural` and `technique` | 180 days |
| ATT&CK `tool` | 90 days |
| ATLAS, any durability | 90 days |
| Any `experimental` rule | 60 days |

Re-validation re-executes the recorded tests and confirms the rule still matches. A rule
that cannot be re-validated is retired under
[`03`](03-detection-engineering-standards.md) §11, because a rule nobody can test is a rule
nobody can trust.

---

## 8. What is not validated

| Not validated | Why |
|---|---|
| False positive rates | Requires a production corpus. Every FP figure in this repository is an engineering estimate stated as such |
| Performance at production scale | Lab data volumes are orders of magnitude smaller |
| Alert volume | Depends on estate size and composition |
| Analyst time to verdict | Requires real analysts working real alerts |
| SOAR connectors against live APIs | The simulation transport reproduces response shapes, not vendor-specific behaviour |
| Long-running campaigns | The 7-day and 30-day windows in several rules were tested against synthetic data rather than live campaigns |

The last item matters for DE-ATL-0025 (proxy model training), which is `logic-reviewed`
precisely because a multi-week harvesting campaign was not executed.

---

## 9. Reproducing this

```bash
python tools/validate_rules.py --strict       # contract and referential integrity
python tools/generate_docs.py --check         # documentation matches the rules
cd soar && python -m pytest -q                # 287 tests
cd soar && python -m pytest -q --cov=soar     # ~84% statement coverage
python tools/coverage_matrix.py --gaps        # coverage and gap analysis
```

All four run without credentials and without network access. The lab execution described in
§4 and §6 cannot be reproduced from this repository, and the recorded results in
`tests/atomic/index.yml` are the evidence offered in its place.
