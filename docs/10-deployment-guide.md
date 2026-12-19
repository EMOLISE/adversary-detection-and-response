# 10 — Deployment Guide

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026

---

## 1. Scope

How to take this repository from a library artefact to something running in an
organisation. It is written as a phased plan because deploying 97 rules simultaneously
produces an alert volume nobody can absorb, and the first week determines whether the
programme is trusted afterwards.

The guide is honest about prerequisites. Several of the rules here cannot work without
telemetry that must be built first, and deploying them anyway produces a rule set that
appears healthy while being partly inert.

---

## 2. Prerequisites

| # | Prerequisite | Blocks | Effort |
|---|---|---|---|
| 1 | SIEM with 90-day hot retention and the sources in [`04`](04-telemetry-and-data-sources.md) §2 | Everything | — |
| 2 | Asset inventory resolvable at query time, with tier classification | Severity modifiers, ~34 rules' triage | Medium |
| 3 | Identity context resolvable at query time (privilege, break-glass, service account) | Severity modifiers, ~41 rules | Medium |
| 4 | Process creation with command line across the Windows estate | 23 rules | Low, high volume |
| 5 | Sysmon with the configuration in [`04`](04-telemetry-and-data-sources.md) §3.2 | 27 rules | Medium |
| 6 | Per-source, per-host log heartbeat monitoring | Trustworthiness of everything | Low |
| 7 | Time synchronisation within 5 seconds | All sequence and window rules | Low |
| 8 | **LLM gateway with the schema in [`04`](04-telemetry-and-data-sources.md) §8** | 33 ATLAS rules | Medium, must be built |
| 9 | **Gateway enforcement — direct provider endpoints blocked from application subnets** | Trustworthiness of the entire ATLAS set | Low |

Prerequisites 2 and 3 are the ones organisations underestimate. Roughly a third of the rules
lose a severity modifier without identity context, and a third of the triage blocks become
manual without asset context. Neither is a security project; both sit with other teams.

Prerequisite 9 is not optional and is easy to defer. Without it the ATLAS rules see a subset
of model traffic and produce no alerts on the rest, which is indistinguishable from being
well tuned. DE-ATL-0010 exists to detect exactly this condition and should be deployed
first among the ATLAS rules, before anything that depends on the gateway being complete.

---

## 3. Installation

```bash
git clone https://github.com/EMOLISE/adversary-detection-and-response.git
cd adversary-detection-and-response

python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python tools/validate_rules.py --strict     # expect 0 errors, 0 warnings
python tools/generate_docs.py --check       # expect "generated documentation is current"
cd soar && python -m pytest -q              # expect 287 passed
cd .. && python tools/coverage_matrix.py --navigator --summary
```

### 3.1 Converting rules for a target platform

```bash
pip install sigma-cli
sigma plugin install splunk
sigma convert -t splunk -p sysmon detections/attack/execution/
```

Rules whose `metadata.expressiveness.sigma_complete` is `false` must use the conversion
named in `authoritative_implementation` rather than the Sigma output. `sigma-cli` will
produce something for those rules, and what it produces is an approximation of logic that
requires aggregation the Sigma body does not express. The validator enforces that the
authoritative conversion is present; deployment tooling must respect it.

A practical selection query:

```bash
python - <<'PY'
import sys; sys.path.insert(0, "tools")
from rulelib import load_rules
for rule in load_rules():
    if not rule.sigma_complete:
        print(rule.ref, rule.meta["expressiveness"]["authoritative_implementation"])
PY
```

---

## 4. Phased rollout

Deploying everything at once is the most common way a detection programme loses the SOC's
confidence in week one. The phases below are ordered by fidelity, so the earliest alerts are
the ones most likely to be real.

### Phase 1 — Highest fidelity, lowest volume (weeks 1–2)

Deploy the Defense Impairment and Impact rules. These have almost no benign analogues, very
low volume, and land immediately before the most damaging phase of an intrusion.

| Rules | Expected volume |
|---|---|
| DE-ATK-0037, 0038, 0039, 0040, 0041 | Very low |
| DE-ATK-0065, 0066, 0067 | Very low |
| DE-ATK-0026, 0043, 0045 | Very low |

Success criterion: fewer than five alerts per week across the estate, and every one of them
worth an analyst's time. If the volume is higher, the environment has a change management
problem that must be resolved before proceeding — and finding that out in week one is a
useful outcome.

### Phase 2 — Credential access and lateral movement (weeks 3–6)

| Rules | Notes |
|---|---|
| DE-ATK-0042, 0044, 0046, 0047 | Requires the approved-tool inventory populated first |
| DE-ATK-0052, 0053, 0054, 0055 | DE-ATK-0055 needs 60 days of baseline before it is useful |
| DE-ATK-0027 to 0031 | Privilege escalation |

Baseline-dependent rules (DE-ATK-0044, 0054, 0055) run in **observation mode** for their
baseline period before alerting. Deploying them alerting on day one generates a first-seen
alert for every legitimate access pattern in the organisation.

### Phase 3 — Execution, persistence, stealth (weeks 7–12)

The largest and noisiest group. Deploy in small batches with a tuning pass between each, and
populate the exclusion register from the false positive models rather than from observed
noise — the models are already written, and using them proactively avoids the exclusions
that get added under pressure and destroy the rule.

### Phase 4 — Discovery, collection, C2, exfiltration (weeks 13–18)

Mostly aggregation and baseline rules. Several route to the hunt queue rather than the alert
queue; configure the routing before deployment, not after the volume arrives.

### Phase 5 — ATLAS (weeks 19+, gated on telemetry)

Deploy in this order, and only after DE-ATL-0010 confirms the gateway sees the traffic:

1. DE-ATL-0010 gateway bypass reconciliation — proves the telemetry is complete.
2. DE-ATL-0011 unregistered callers — establishes the application inventory.
3. DE-ATL-0022 secrets in prompts — immediate value, no baseline required.
4. DE-ATL-0009 entitlement bypass — requires the entitlement check to be instrumented.
5. DE-ATL-0001, 0002, 0003, 0005, 0006 — the execution set, once provenance labelling exists.
6. The remainder.

---

## 5. Tuning

The exclusion register is the operational artefact that determines whether the rule set
survives. Its structure:

| Field | Purpose |
|---|---|
| Rule reference | Which rule |
| Exclusion | The exact condition |
| Justification | Why, with the false positive model entry it corresponds to |
| Approver | Who authorised it |
| Expiry | Mandatory; no permanent exclusions |
| Review date | When it is re-examined |

Three standing rules:

1. **Every exclusion expires.** An exclusion added for a migration project must not survive
   the project.
2. **Every exclusion is checked against `tuning.forbidden`.** The rules already state what
   must never be excluded, and those statements exist because they are the exclusions that
   silently destroy a detection.
3. **Exclusions are added to the register before they are added to the SIEM.** An exclusion
   nobody recorded is an exclusion nobody will ever review.

---

## 6. SOAR deployment

The framework is a reference implementation. Deploying it requires the work in §8.

| Step | Detail |
|---|---|
| 1 | Implement the connectors against real APIs, replacing `SimulationTransport` with `HttpTransport` per connector |
| 2 | Add a case store; the in-memory `Case` is per-run only |
| 3 | Integrate an approval workflow that supplies tokens for gated actions |
| 4 | Add scheduling for the reconciliation and heartbeat checks |
| 5 | Run every playbook in `dry_run=True` against production alerts for at least two weeks |
| 6 | Enable `contain-auto` actions first; leave `contain-with-approval` gated indefinitely |

Step 5 is the important one. Dry-run against production alerts shows exactly what the
automation would have done, on real data, with no risk. Two weeks of that produces a list of
the cases where the automation would have been wrong, and that list is worth more than any
amount of pre-deployment reasoning.

---

## 7. Validation after deployment

| Check | When | Pass condition |
|---|---|---|
| Rule executes without error | On deployment | No execution failures for 7 days |
| Rule fires on its atomic test | On deployment | Alert generated within the expected window |
| Volume within estimate | 7 days | Within 3× the estimate in the rule's telemetry block |
| Precision assessment | 30 days | ≥ 0.30, or a documented decision to route to the hunt queue |
| Triage block sufficiency | 30 days | Escalation rate below 0.50 |

A rule that fails the volume check by more than 3× indicates the false positive model missed
a benign source. That is a rule defect, and the response is a rewrite rather than an
exclusion.

---

## 8. Known gaps and prerequisites for production

Carried forward from [`09`](09-soar-architecture.md) §10, restated here as work items with
sequencing.

| # | Gap | Blocks | Priority |
|---|---|---|---|
| 1 | No persistent case store | Any multi-run incident | High |
| 2 | No approval workflow integration | Every gated action | High |
| 3 | Connectors validated against shapes, not live APIs | All automation | High |
| 4 | No scheduling | Reconciliation and heartbeat checks | Medium |
| 5 | No rate limiting or circuit breaking | Resilience under connector outage | Medium |
| 6 | Bearer authentication only | Most real integrations | Medium |
| 7 | No multi-tenancy | Multi-organisation deployment | Low unless required |
| 8 | Baseline computation not implemented | ~14 baseline-dependent rules | High |

Item 8 is the one most likely to be overlooked. Fourteen rules compare against a baseline —
per-principal SPN volume, account-to-host RDP pairings, per-agent tool usage, dataset growth
— and the baselines must be computed and stored somewhere. The rules specify what the
baseline is; nothing in this repository computes it, and that is stated rather than implied.

---

## 9. Adapting to a different environment

The reference environment in [`02`](02-threat-model.md) §2 is a composite. Adapting:

| If your environment | Then |
|---|---|
| Has no Sysmon | Use each rule's `fallback_logsource` block; expect reduced fidelity, and re-read the rules that have no fallback |
| Is Linux-dominant | Prioritise the `auditd` configuration; roughly 20 rules apply directly |
| Has no AI systems | Skip the ATLAS set entirely. Do not deploy it "for coverage" — inert rules on a coverage map are worse than absent ones |
| Has AI systems but no gateway | Build the gateway first. The ATLAS rules are not deployable without it, and DE-ATL-0010 will tell you when it is complete |
| Is smaller than the reference | Volume thresholds scale down; the per-1,000-asset normalisation in [`08`](08-metrics-and-program-management.md) §3 applies |
| Uses a different cloud | The cloud rules are AWS-shaped; Azure and GCP equivalents exist for each and are noted in the rules' conversions |
| Has no tiered administration model | DE-ATK-0053 and several triage blocks lose their discriminator. Build the model; it is worth more than the detections |

---

## 10. What to do first, if you do only one thing

Enable process creation logging with command line capture across the Windows estate, and
enable the log heartbeat monitoring in §2 prerequisite 6.

The first unblocks 23 rules and improves the triage of many more. The second is what makes
every other detection trustworthy, because without it a source can stop and nobody will
notice — and a silent source produces exactly the same output as a well-tuned rule set.
