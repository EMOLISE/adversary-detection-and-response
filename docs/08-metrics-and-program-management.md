# 08 — Metrics and Programme Management

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026

---

## 1. Position

Detection programmes are measured badly, and the characteristic failure is measuring
activity rather than outcome. Rule count, alert volume and closure rate are all easy to
collect, all trending in a direction that looks like progress, and none of them answer the
question a security leader is actually asking: *are we more likely to detect an intrusion
than we were last quarter, and at what cost?*

This document defines the metrics used here, states what each one is for, and — because it
matters more — states which metrics are deliberately not used and why.

---

## 2. Metrics that are not used

| Metric | Why not |
|---|---|
| **Number of rules** | Improves by writing bad rules. It is a measure of effort, not capability, and it rewards the wrong behaviour precisely when the programme is under pressure to show progress |
| **Number of alerts** | Improves by writing noisy rules and degrades by tuning them well |
| **Alerts closed** | Measures throughput, not accuracy. A team closing everything as false positive scores perfectly |
| **Nominal ATT&CK coverage percentage** | Improves by mapping rules to more techniques without improving detection. See [`05`](05-attack-coverage-analysis.md) §1 |
| **Mean time to close** | Improves by closing without investigating |
| **SLA compliance percentage** | Improves by setting achievable SLAs |

Every one of these is a real metric used in real programmes, and every one has an obvious
gaming strategy that is also, unfortunately, the path of least resistance under pressure. A
metric whose easiest improvement path makes the programme worse is not a metric.

---

## 3. Per-rule metrics

| Metric | Definition | Action threshold |
|---|---|---|
| **Precision** | TP ÷ (TP + FP) over the review window | < 0.30 → mandatory rewrite or retire |
| **Volume** | Alerts per day per 1,000 monitored assets | > 5 → tuning review |
| **Unique-value ratio** | Fraction of this rule's alerts not already covered by another rule firing on the same entity within 1 hour | < 0.10 → merge candidate |
| **Time to verdict** | Median analyst minutes from alert to disposition | > 20 → the triage block is deficient |
| **Silence duration** | Days since the last true positive *and* the last successful re-validation | > 180 with no validation → assume broken |
| **Escalation rate** | Fraction escalated beyond Tier 1 | > 0.50 → triage block insufficient for Tier 1 |

### 3.1 On precision

Precision is reported honestly, which means reporting that a low-precision rule is not
automatically a bad rule. Some detections are corroborative by design: DE-ATL-0004
(instruction-override sequences) and DE-ATK-0048 (discovery bursts) will both have poor
precision and real investigative value.

The resolution is queue routing rather than precision thresholds applied uniformly. Rules
whose value is corroborative are routed to the hunt queue, where precision is not the
governing metric, and are excluded from the Tier 1 precision calculation. §5 defines the
routing.

### 3.2 On silence duration

This is the metric most programmes lack, and the one that most reliably surfaces
degradation. A rule that has not fired in six months is either watching for something absent
or is broken, and these look identical from the outside. Pairing silence with re-validation
resolves it: a silent rule that still fires in re-validation is watching for something
absent, and a silent rule that no longer fires in re-validation is broken.

### 3.3 On unique-value ratio

Detection sets accumulate redundancy. Three rules firing on the same host within the same
minute for the same intrusion produce three alerts and one incident, and the marginal
value of the second and third is close to zero while their cost is not. The unique-value
ratio surfaces merge candidates, and merging is a legitimate and under-used maintenance
activity.

---

## 4. Programme metrics

| Metric | Definition | Target direction |
|---|---|---|
| **Telemetry-adjusted coverage** | Per [`05`](05-attack-coverage-analysis.md) §3.2 | Up |
| **Mean technique score** | Per `tools/coverage_matrix.py` | Up |
| **Durability mix** | Share of rules classified `behavioural` or `technique` | Up |
| **Validation rigour** | Share of rules `validated` with ≥ 2 implementations | Up |
| **Detection latency** | Earliest adversary activity → first alert, per incident | Down |
| **Automation ratio** | Automated actions ÷ total response actions | Up, with the caveat below |
| **Telemetry backlog** | Rules blocked on unavailable data sources | Down |
| **Rule debt** | Rules past their review date | Down, target zero |
| **Cost per detection** | SIEM ingest cost ÷ rules that source unblocks | Down |

### 4.1 On automation ratio

Automation ratio is reported but is explicitly *not* a target to maximise. The blast-radius
model in [`09`](09-soar-architecture.md) §5 means some actions should never be automated,
and a programme optimising this number will eventually automate something it should not.
The metric's purpose is to show that safe automation is being adopted, and it is read
alongside the count of gated actions that waited on approval — a rising approval queue is a
staffing signal, not an automation failure.

### 4.2 On detection latency

The single most informative programme metric, and the hardest to collect, because it
requires reconstructing the earliest adversary activity after the fact rather than measuring
from the alert. It is worth the reconstruction effort: it is the only metric that directly
measures the thing the programme exists to change.

---

## 5. Queue routing

Not every detection belongs in the Tier 1 alert queue, and forcing them all there is how
alert fatigue is manufactured.

| Queue | Criteria | Metrics that govern it |
|---|---|---|
| **Alert (Tier 1)** | Precision expected > 0.30; triage block leads to a verdict without escalation; `automation_class` is `contain-auto` or `contain-with-approval` | Precision, time to verdict, escalation rate |
| **Hunt** | Corroborative value; precision expected < 0.30; `automation_class` is `observe` | Contribution to incidents, correlation hit rate |
| **Enrichment-only** | No standalone action; consumed as a severity modifier by other rules | Modifier accuracy |
| **Governance** | Findings requiring an owner rather than a responder — unregistered applications, unmirrored artefacts, missing lineage | Time to owner, remediation rate |

Rules are routed explicitly. DE-ATL-0023 (AI reconnaissance probing) and DE-ATL-0028 (corpus
mapping) both carry a score gate in their SOAR playbooks that routes them to the hunt queue
unless correlation raises them, and their rule text says so.

The governance queue is worth calling out because several rules in this repository produce
findings rather than incidents. An unregistered AI application calling the gateway is a
governance problem with a named owner, not something a SOC analyst can resolve at 3am, and
routing it to the alert queue wastes both their time and the finding.

---

## 6. Health monitoring

The metrics above assume the pipeline works. These confirm it does.

| Check | Frequency | Alert condition |
|---|---|---|
| Per-source, per-host log heartbeat | 15 minutes | Source silent beyond its expected interval |
| EDR agent heartbeat | 15 minutes | Agent not reporting |
| Rule execution success | Per schedule | Rule failed to execute or timed out |
| Ingest volume by source | Hourly | Deviation beyond ±40% of the trailing 7-day median |
| Time synchronisation | Hourly | Drift beyond 5 seconds |
| CI validation | Every commit | Any error |

**Heartbeat monitoring is not optional.** The failure it addresses — a log source stops and
nobody notices — is the most common cause of undetected compromise in organisations that
believe they have good detection coverage, precisely because a silent source and a source
with no malicious activity produce identical output.

The ingest volume check catches the subtler variant: a source that is still reporting but at
a fraction of its normal volume, which happens when a subset of hosts loses forwarding and
is invisible to a simple presence check.

---

## 7. Review cadence

| Activity | Cadence | Owner | Output |
|---|---|---|---|
| Rule review at interval | Per rule, 60–180 days | Rule owner | Keep, tune, rewrite, or retire |
| Precision review | Monthly | Detection Engineering | Tuning backlog |
| Coverage and gap review | Quarterly | Detection Engineering + Threat Intel | Prioritised backlog |
| Telemetry backlog review | Quarterly | Detection Engineering + Platform | Onboarding plan |
| Framework version review | On upstream release | Detection Engineering | Migration plan |
| Programme metric review | Monthly | Security leadership | Resource decisions |
| Post-incident detection review | Per P1/P2 | Detection Engineering | New or amended rules |

The last row is the highest-value one and the most often skipped. Every significant incident
answers, for free, the question the programme spends the rest of its time guessing at: which
detections should have fired and did not. [`11`](11-case-studies.md) works through four
examples of exactly that.

---

## 8. Reporting

### 8.1 To security leadership, monthly

One page:

- Telemetry-adjusted coverage by tactic, with the change since last month.
- Detection latency for incidents in the period.
- Rule debt and telemetry backlog, with trend.
- The three highest-value gaps and what each would cost to close.
- Cost per detection for any newly onboarded source.

Deliberately absent: rule counts, alert volumes, and closure rates.

### 8.2 To the SOC, weekly

- Rules whose precision moved materially, with the tuning decision.
- New rules deployed, with their triage blocks.
- Rules retired, with the reason.
- Hunt queue findings that became incidents.

### 8.3 To the board, quarterly

Two things, and no dashboards:

1. Which adversary behaviours the organisation can detect and which it cannot, in plain
   language, with the reasoning for the deliberate gaps.
2. What the residual risk from those gaps is, and what closing the top three would cost.

A board does not need a coverage heatmap. It needs to know what the organisation would miss
and whether that is an acceptable risk, which is a question only the board can answer and
only if it is asked in those terms.

---

## 9. Backlog management

The detection backlog is prioritised with the function in
[`05`](05-attack-coverage-analysis.md) §6, with three standing rules:

1. **Telemetry work outranks rule work when it unblocks more than five rules.** A source
   that unblocks 22 rules is worth more than 22 individual rule-writing tasks, and it is
   almost always cheaper.
2. **Rewriting a low-precision rule outranks writing a new one.** A rule at 0.15 precision
   is actively consuming analyst time; a missing rule is only a gap.
3. **Post-incident findings enter at the top.** They carry evidence, which nothing else in
   the backlog does.

Backlog items carry the same estimate structure as any engineering work: effort, dependency,
and the specific measurable change expected. "Improve coverage" is not a backlog item;
"enable Script Block Logging on the server estate, unblocking 7 rules at +6 GB/day" is.
