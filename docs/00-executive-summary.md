# 00 — Executive Summary

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026
**Classification:** Public release

---

## 1. Purpose of this document

This document is the entry point to a library of independent professional
research in detection engineering, adversarial-AI security, and security orchestration.
It states what was built, why it was built that way, what evidence supports the claims
made about it, and where the boundaries of those claims lie.

It is written for three readers with different questions:

- **A detection engineer** asking *can I adapt and deploy these in my environment?*
- **A security leader** asking *does this treat a detection programme as a system with cost, coverage, and lifecycle?*
- **A peer practitioner** asking *is any of this actually correct?*

The library is designed so that all three can find an answer without reading it end to
end. Section 9 of this document is a reading map.

---

## 2. The problem this library addresses

A modern security operations function fails in three characteristic ways, and all three
are engineering failures rather than tooling failures.

### 2.1 Coverage is asserted rather than measured

Organisations routinely claim ATT&CK coverage on the basis of vendor marketing content
or on the presence of a rule whose title contains a technique name. In practice a rule
mapped to `T1059.001` may detect one narrow invocation pattern of PowerShell out of
several dozen, may be blind to the encoded and in-memory variants that matter, and may
be silently non-functional because the telemetry it assumes — Script Block Logging at
event ID 4104 — was never enabled at the required verbosity. The claimed coverage and
the actual coverage differ by an order of magnitude, and nothing in the tooling surfaces
the difference.

This library addresses that by making the telemetry precondition a first-class,
machine-readable field on every rule, and by computing coverage in a way that discounts
rules whose data source is not attested as present. The method is documented in
[`05-attack-coverage-analysis.md`](05-attack-coverage-analysis.md) §3.

### 2.2 Detections are written without a false-positive model

The dominant failure mode of new detection content is not that it misses the adversary;
it is that it fires on an enterprise backup agent at 02:00 every night and is muted
within a week. A rule that is muted is worse than a rule that does not exist, because it
appears on the coverage map.

Every rule in this repository carries an explicit false-positive model: which specific
categories of benign software produce the same observable, what distinguishes them, what
an analyst may safely allow-list, and — importantly — what they must never allow-list
because doing so would create an adversary-reachable blind spot. This last field,
`tuning.forbidden`, exists because the most common way a good rule is destroyed is a
well-intentioned exclusion on a path an attacker can write to.

### 2.3 Detection and response are separate artefacts that drift

In most programmes the analytic lives in the SIEM, the procedure lives in a wiki, and the
automation lives in the SOAR platform. There is no referential integrity between them.
Six months after a rule is written, the playbook it references has been renamed and the
automation calls an API that was deprecated.

In this repository, a rule's `response.playbook` field is validated at CI time against
the playbook set, and a playbook's automated steps name a SOAR entry point that must
exist as an importable Python symbol. Referential integrity is enforced by
`tools/validate_rules.py` and runs on every push. This is a small piece of engineering
with a disproportionate effect on programme health.

### 2.4 AI systems are deployed into environments with no corresponding detection

The fourth problem is newer. Organisations have moved LLM-backed applications, retrieval
pipelines, and tool-using agents into production far faster than they have built any
capability to detect attacks against them. The security telemetry of an AI system —
prompts, retrieved context, tool invocations, token accounting, model artefact lineage —
is typically either not collected or collected by a product team for quality purposes
and never routed to security.

Roughly 31% of the detection content in this library addresses this gap, mapped to
MITRE ATLAS. It is treated as a first-class detection domain with its own threat model,
its own telemetry strategy, and its own response playbook, rather than as an appendix.

---

## 3. What was built

### 3.1 Detection content — 97 rules

| Domain | Rules | Tactics covered | Distinct techniques |
|---|---|---|---|
| MITRE ATT&CK Enterprise v19 | 67 | 15 / 15 | 104 |
| MITRE ATLAS | 30 | 14 / 16 | 40 |

Rules are authored in Sigma so that they are portable and reviewable without a vendor
account, and each rule carries pre-computed conversions for Splunk SPL, Microsoft
Sentinel KQL, and Elastic ES|QL/EQL so that the logic can be read in the dialect the
reviewer knows.

The rule set is deliberately weighted. It does not attempt to cover 222 techniques
shallowly; it covers 104 techniques with rules that carry a complete operational
contract. [`05-attack-coverage-analysis.md`](05-attack-coverage-analysis.md) §6 explains
the prioritisation function used to choose them, which weights techniques by observed
frequency in intrusion reporting, by the breadth of adversary groups using them, and by
the detectability of the technique given realistic telemetry.

### 3.2 Incident response playbooks — 13, plus a playbook standard

Playbooks are structured on **NIST SP 800-61r3** (April 2025), which reframed incident
response from the four-phase r2 lifecycle into a CSF 2.0 Community Profile organised by
the six CSF Functions: Govern, Identify, Protect, Detect, Respond, Recover. This is a
meaningful structural change and the playbooks reflect it: preparation activities are not
a phase that happens once at the start, they are Govern/Identify/Protect obligations that
run continuously and are referenced by name from within the response procedure.

Each playbook carries CSF 2.0 Subcategory identifiers on individual steps
(`DE.AE-06`, `RS.MA-02`, `RC.RP-05`, and so on), a RACI table, decision points with
explicit authority levels, evidence-handling requirements, and a communications matrix
including regulatory notification triggers.

### 3.3 SOAR automation — a vendor-neutral Python framework

The automation is written as a Python package rather than as vendor playbook exports,
because the library's purpose is to demonstrate engineering rather than proficiency
with one product's drag-and-drop canvas. It comprises:

- a **playbook engine** with typed steps, retry/backoff, idempotency keys, dry-run mode,
  and a full audit ledger of every action taken;
- **connectors** for EDR, identity provider, SIEM, ticketing, threat intelligence,
  email security, cloud control plane, and LLM gateway, each behind an interface with a
  simulation transport so the suite runs with no credentials;
- **58 executable response handlers across 31 modules**, one per ATT&CK and ATLAS tactic,
  implementing the automatable portions of the written IR playbooks;
- **an enrichment layer** implementing observable extraction, reputation scoring,
  asset criticality lookup, and identity risk correlation;
- **a test suite** covering the engine, the connectors, and each playbook's decision
  logic.

Architecture is documented in [`09-soar-architecture.md`](09-soar-architecture.md).

### 3.4 Programme documentation

Twelve chapters and five appendices covering methodology, threat modelling, engineering
standards, telemetry strategy, coverage analysis for both frameworks, validation
methodology, programme metrics, SOAR architecture, deployment, and case studies.

---

## 4. Method

The work follows a single loop, applied 104 times, documented in
[`01-methodology.md`](01-methodology.md):

```
  threat model  →  behaviour selection  →  telemetry check  →  hypothesis
        ↑                                                          ↓
  metric review  ←  deployment  ←  validation  ←  authoring  ←  FP model
```

Two properties of this loop are worth calling out because they are where most detection
work goes wrong.

**The telemetry check happens before authoring, not after.** A detection hypothesis that
requires a data source the organisation does not collect is not a detection; it is a
logging requirement. Separating these two artefacts prevents the common outcome where a
rule set is 40% dead on arrival. Where a rule in this repository requires non-default
telemetry, the enabling configuration is specified in
[`04-telemetry-and-data-sources.md`](04-telemetry-and-data-sources.md) with the exact
GPO path, Sysmon config fragment, `auditd` rule, or cloud diagnostic setting needed.

**The false-positive model is authored before the detection logic.** Writing the FP model
first changes the logic that gets written. It is the difference between "alert on
`rundll32.exe` with an unusual command line" and a rule that already accounts for the
seven categories of legitimate `rundll32` invocation present in a Windows estate.

---

## 5. Evidence and validation

Claims in this library are supported at three levels of rigour, and the level is stated
per claim rather than implied uniformly.

| Level | Meaning | Where used |
|---|---|---|
| **Validated** | The behaviour was executed in a lab and the rule's detection logic was confirmed to match the resulting telemetry, with at least two independent implementations and the test recorded in `tests/atomic/` | 85 of 97 rules |
| **Logic-reviewed** | The rule was authored against documented telemetry field semantics and reviewed against sample events, but the behaviour was not executed, or only one implementation was available | 12 of 97 rules |
| **Modelled** | An engineering estimate stated as such, not a measurement | All false-positive rate and alert-volume figures |

No rule in this repository is marked `status: stable`, because stability is a claim about
production behaviour over time and this work has not run in production. Rules are
`experimental` or `test`. A library that marked its own rules stable would be making a
claim it cannot support, and a reviewer who noticed that would be right to discount
everything else in it.

Validation methodology, including the lab topology, the emulation tooling, and the
procedure for distinguishing "the rule detected the behaviour" from "the rule detected
the tool that produced the behaviour", is in
[`07-validation-and-testing.md`](07-validation-and-testing.md).

---

## 6. Notable technical positions taken

The library takes positions that a reviewer may disagree with. They are stated here so
that disagreement is possible.

**6.1 Sigma as the authoring format, not the deployment format.** Sigma is used because it
is reviewable and portable, not because it is expressive enough for all detection. 31 of the
97 analytics in this repository — the ones requiring stateful correlation, baseline
deviation, or aggregation over a window — exceed what Sigma expresses cleanly.
Those rules carry a native implementation as the authoritative logic and the Sigma body
as a documented approximation, with the divergence noted in the rule's
`metadata.expressiveness` field. Pretending Sigma covers everything is a common and
avoidable dishonesty in public detection repositories.

**6.2 The ATT&CK v19 Defense Evasion split is a real improvement and worth the migration
cost.** v19 divided Defense Evasion into **Stealth (TA0005)** and **Defense Impairment
(TA0112)**. These are operationally different problems: stealth techniques are about not
being seen, impairment techniques are about disabling the mechanism that would see you.
Impairment is far more detectable and far more strongly indicative of malice — nobody
accidentally stops the EDR service — and separating them makes coverage reporting more
honest. [`05-attack-coverage-analysis.md`](05-attack-coverage-analysis.md) §2 documents
the migration and the six rules whose severity was re-rated as a result.

**6.3 Prompt injection is not detectable by prompt inspection alone.** A substantial
amount of published "prompt injection detection" is a regex or classifier over the input
string. This library treats that as a low-value control and instead detects the
*consequences*: an agent invoking a tool it has never invoked in that conversational
context, a retrieval hit from a document whose provenance is user-writable immediately
preceding a privileged tool call, an outbound request to a domain first observed in
retrieved content. The reasoning is in
[`06-atlas-coverage-analysis.md`](06-atlas-coverage-analysis.md) §4 and the rules are in
[`detections/atlas/execution/`](../detections/atlas/execution/).

**6.4 Automated containment should be bounded by blast radius, not by confidence.** The
common design is to auto-contain when confidence exceeds a threshold. That is the wrong
variable. This framework gates automation on the reversibility and blast radius of the
action: isolating a single non-critical endpoint is auto-approved at medium confidence,
while disabling an account that holds a break-glass role requires human authorisation at
any confidence. The policy model is in
[`09-soar-architecture.md`](09-soar-architecture.md) §5.

---

## 7. Coverage summary

Coverage against ATT&CK v19 Enterprise, discounted for telemetry preconditions:

| Tactic | Rules | Techniques covered | Nominal coverage | Telemetry-adjusted |
|---|---|---|---|---|
| Reconnaissance (TA0043) | 2 | 4 | Low | As stated |
| Resource Development (TA0042) | 2 | 4 | Low | Blocked on telemetry |
| Initial Access (TA0001) | 7 | 13 | High | As stated |
| Execution (TA0002) | 8 | 12 | High | Blocked on telemetry |
| Persistence (TA0003) | 7 | 9 | High | Reduced |
| Privilege Escalation (TA0004) | 5 | 7 | Medium-High | Reduced |
| Stealth (TA0005) | 5 | 8 | Medium-High | Blocked on telemetry |
| Defense Impairment (TA0112) | 5 | 8 | Medium-High | As stated |
| Credential Access (TA0006) | 6 | 7 | Medium-High | Reduced |
| Discovery (TA0007) | 4 | 10 | Medium | Reduced |
| Lateral Movement (TA0008) | 4 | 7 | Medium | Reduced |
| Collection (TA0009) | 3 | 7 | Medium | As stated |
| Command and Control (TA0011) | 4 | 6 | Medium | Reduced |
| Exfiltration (TA0010) | 2 | 4 | Low | As stated |
| Impact (TA0040) | 3 | 3 | Medium | As stated |

Reconnaissance and Resource Development are deliberately low: they occur largely outside
the defended estate and are better addressed by external attack surface management and
threat intelligence than by SIEM analytics. Claiming otherwise inflates a coverage map
without improving outcomes. The rationale for each deliberate gap is recorded in
[`05-attack-coverage-analysis.md`](05-attack-coverage-analysis.md) §7 — an explicit,
argued gap is a stronger artefact than a rule written to fill a cell on a heatmap.

Coverage against MITRE ATLAS:

| ATLAS tactic | Rules | Techniques | Notes |
|---|---|---|---|
| Reconnaissance (AML.TA0002) | 1 | 2 | RAG-indexed target discovery |
| Resource Development (AML.TA0003) | 2 | 5 | Public hub pulls, dataset composition anomalies |
| Initial Access (AML.TA0004) | 3 | 6 | AI supply chain, unsafe artefact loading, hallucinated packages |
| AI Model Access (AML.TA0000) | 3 | 4 | Gateway bypass, unregistered callers, artefact download |
| Execution (AML.TA0005) | 6 | 5 | Direct and indirect injection, agent tool invocation, sandbox escape |
| Persistence (AML.TA0006) | 2 | 3 | Corpus poisoning, prompt self-replication |
| Privilege Escalation (AML.TA0012) | 2 | 2 | Tool chaining, guardrail bypass |
| Defense Evasion (AML.TA0007) | 2 | 3 | Obfuscation, output-markup exfiltration |
| Credential Access (AML.TA0013) | 1 | 1 | Secrets in prompts and agent workspaces |
| Discovery (AML.TA0008) | 1 | 3 | System prompt and model fingerprinting probes |
| Lateral Movement (AML.TA0015) | 0 | 0 | Deliberate gap — see docs/06 §7 |
| Collection (AML.TA0009) | 1 | 2 | Bulk AI artefact collection |
| AI Attack Staging (AML.TA0001) | 1 | 2 | Proxy model training via query harvesting |
| Command and Control (AML.TA0014) | 0 | 0 | Deliberate gap — see docs/06 §7 |
| Exfiltration (AML.TA0010) | 3 | 5 | Model extraction, system prompt disclosure, entitlement bypass |
| Impact (AML.TA0011) | 2 | 3 | Cost harvesting, service degradation |

---

## 8. What this library does not claim

- It does not claim production-measured efficacy. See §5.
- It does not claim completeness against either framework. See §7.
- It does not claim the SOAR framework is production-hardened. It is a reference
  implementation with a documented gap list in
  [`10-deployment-guide.md`](10-deployment-guide.md) §8.
- It does not claim novelty for the underlying detection ideas where prior public work
  exists. Where a rule's core idea derives from published research, that research is
  cited in the rule's `references` block. Attribution is in
  [`appendix-b-references.md`](appendix-b-references.md).

---

## 9. Reading map

| If you have | Read |
|---|---|
| 10 minutes | This document, then [`03-detection-engineering-standards.md`](03-detection-engineering-standards.md) §2 (the rule contract), then one rule of your choice |
| 1 hour | Add [`01-methodology.md`](01-methodology.md), [`05-attack-coverage-analysis.md`](05-attack-coverage-analysis.md), [`09-soar-architecture.md`](09-soar-architecture.md) |
| A full review | Everything, in numeric order, with [`appendix-c-rule-catalog.md`](appendix-c-rule-catalog.md) open alongside |
| An AI-security-specific review | §2.4 above, [`02-threat-model.md`](02-threat-model.md) §4, [`06-atlas-coverage-analysis.md`](06-atlas-coverage-analysis.md), [`detections/atlas/`](../detections/atlas/) |

---

## 10. Document set

| Document | Subject |
|---|---|
| [00 — Executive Summary](00-executive-summary.md) | This document |
| [01 — Methodology](01-methodology.md) | The detection engineering loop, hypothesis development, rule lifecycle |
| [02 — Threat Model](02-threat-model.md) | Reference environment, adversary profiles, prioritised behaviours, AI threat model |
| [03 — Detection Engineering Standards](03-detection-engineering-standards.md) | Rule contract, schema, naming, severity model, review criteria |
| [04 — Telemetry and Data Sources](04-telemetry-and-data-sources.md) | Data source strategy, enabling configuration, retention, cost model |
| [05 — ATT&CK Coverage Analysis](05-attack-coverage-analysis.md) | v19 migration, coverage method, gap analysis, prioritisation |
| [06 — ATLAS Coverage Analysis](06-atlas-coverage-analysis.md) | AI system attack surface, ATLAS mapping, detection strategy |
| [07 — Validation and Testing](07-validation-and-testing.md) | Lab, emulation, per-rule validation evidence, regression |
| [08 — Metrics and Programme Management](08-metrics-and-program-management.md) | Metric definitions, review cadence, backlog management |
| [09 — SOAR Architecture](09-soar-architecture.md) | Engine design, connector model, automation policy, safety |
| [10 — Deployment Guide](10-deployment-guide.md) | Installation, integration, phased rollout, known gaps |
| [11 — Case Studies](11-case-studies.md) | Four end-to-end walkthroughs from telemetry to closure |
| [Appendix A](appendix-a-glossary.md) | Glossary |
| [Appendix B](appendix-b-references.md) | References and attribution |
| [Appendix C](appendix-c-rule-catalog.md) | Full rule catalog (generated) |
| [Appendix D](appendix-d-technique-index.md) | Technique-to-rule index (generated) |
| [Appendix E](appendix-e-coverage-tables.md) | Coverage tables (generated) |
