# 01 — Methodology

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026

---

## 1. Scope of this document

This document describes the method used to produce every detection artefact in this
repository. It is written as a procedure rather than as a narrative, because the value of
a methodology is that it is repeatable by someone else.

The method has seven stages. Each stage has an input, an output, an exit criterion, and a
named failure mode. The failure modes are included because they are the reason each stage
exists; a stage that cannot fail is not a stage, it is a formality.

---

## 2. The loop

```
 ┌────────────────────────────────────────────────────────────────────────┐
 │                                                                        │
 │   1. THREAT MODEL          What adversary, against what, doing what?   │
 │           │                                                            │
 │           ▼                                                            │
 │   2. BEHAVIOUR SELECTION   Which specific observable behaviour?        │
 │           │                                                            │
 │           ▼                                                            │
 │   3. TELEMETRY CHECK       Is the evidence collected? At what fidelity?│
 │           │                                                            │
 │           ├──── no ────►  Emit a LOGGING REQUIREMENT, not a rule       │
 │           ▼                                                            │
 │   4. FALSE POSITIVE MODEL  What benign thing looks identical?          │
 │           │                                                            │
 │           ▼                                                            │
 │   5. AUTHORING             Write logic that separates 2 from 4         │
 │           │                                                            │
 │           ▼                                                            │
 │   6. VALIDATION            Execute the behaviour. Does it fire?        │
 │           │                Execute benign analogues. Does it stay quiet?│
 │           ▼                                                            │
 │   7. OPERATIONALISATION    Triage path, response binding, ownership    │
 │           │                                                            │
 │           ▼                                                            │
 │   8. MEASUREMENT ──────────────────────────────────────────────────────┘
 │      Precision, volume, dwell contribution, decay → back to stage 1
 └────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Stage 1 — Threat model

**Input:** the defended environment, the assets that matter, and current threat
intelligence.
**Output:** a ranked list of adversary objectives expressed as behaviours, not as tools.
**Exit criterion:** every entry names an observable action a defender could in principle
see, and a reason to believe an adversary relevant to this environment performs it.

The reference environment and adversary profiles used throughout this library are in
[`02-threat-model.md`](02-threat-model.md). The important discipline at this stage is to
resist writing the threat model in terms of malware families. "Detect Emotet" is not a
threat model entry; it is a wish. "An adversary establishes persistence on a workstation
using a mechanism that survives reboot and is not the Run key, because the Run key is
already covered" is a threat model entry, because it names a behaviour, a constraint, and
a reason.

**Failure mode:** *tool-shaped threat modelling.* Producing a list of malware names
guarantees a rule set that detects yesterday's binaries. Adversaries change tools far more
cheaply than they change techniques, and they change techniques far more cheaply than
they change objectives. The further down that stack a detection sits, the longer it lives.

### 3.1 The intelligence inputs used

For this library, threat model inputs were drawn from public sources only:

- MITRE ATT&CK group and campaign objects (v19), used for technique frequency across
  documented adversaries;
- public incident reporting and DFIR write-ups, used for the operational detail that
  ATT&CK abstracts away — specific command lines, specific registry paths, specific API
  call sequences;
- CISA advisories and joint advisories, used for currently-exploited technique weighting;
- vulnerability exploitation reporting, used to weight initial access;
- for the AI domain: MITRE ATLAS case studies, OWASP Top 10 for LLM Applications,
  and published adversarial ML research.

Where public reporting was the source of a rule's core idea, it is cited in the rule's
`references` field. This matters: a library that presents derived work as original is
making a claim a reviewer can check and disprove.

---

## 4. Stage 2 — Behaviour selection

**Input:** a threat model entry.
**Output:** one specific, observable behaviour with a defined observable surface.
**Exit criterion:** the behaviour can be stated as "process X does Y to Z, producing
observable O in data source D".

This is the stage where the abstraction level of the eventual detection is decided, and
it is the single highest-leverage decision in the whole loop. David Bianco's Pyramid of
Pain remains the correct model: detections anchored to hashes and IPs are trivially
evaded; detections anchored to tools are moderately durable; detections anchored to
techniques and behaviours impose real cost on the adversary.

In this repository, each rule records where it sits on that spectrum in
`metadata.durability`:

| Value | Meaning | Expected useful life | Share of repo |
|---|---|---|---|
| `atomic` | Keyed to a specific artefact (hash, domain, mutex) | Days–weeks | 0% |
| `tool` | Keyed to a named tool's default behaviour | Weeks–months | 11% |
| `technique` | Keyed to how a technique must work | Months–years | 63% |
| `behavioural` | Keyed to an objective that requires this class of action | Years | 26% |

There are no `atomic` rules in this repository, deliberately. Indicator matching is a
valuable function but it is a threat intelligence platform's job, not a detection
engineer's output, and a library full of IOC rules would demonstrate nothing.

### 4.1 Choosing the invariant

The productive question at this stage is: *what must remain true for the technique to
work at all?* This is the invariant, and the best detections are written against it.

Worked example, Kerberoasting (T1558.003):

| Candidate observable | Invariant? | Evasion cost |
|---|---|---|
| Rubeus.exe on disk | No | Rename the file — trivial |
| Known Rubeus command-line flags | No | Change the tool — low |
| `TGS-REQ` for an SPN with RC4 encryption requested | Nearly | Request AES instead — low, and increasingly the default |
| A single principal requesting service tickets for an anomalous number of distinct SPNs in a short window | **Yes** | The adversary must request tickets to crack them; requesting fewer means cracking fewer | 

The invariant is the volumetric relationship, not the encryption type. The rule in
[`detections/attack/credential-access/`](../detections/attack/credential-access/) is
written against the volumetric relationship, with encryption downgrade as a severity
amplifier rather than as the core condition. This is why that rule is classified
`behavioural` rather than `tool`.

**Failure mode:** *selecting the observable that is easiest to write rather than the one
that is hardest to evade.* Almost every low-value detection in circulation is the result
of this substitution.

---

## 5. Stage 3 — Telemetry check

**Input:** a selected behaviour and its observable surface.
**Output:** either a confirmed data source with field-level detail, or a logging
requirement.
**Exit criterion:** every field the eventual rule will reference is named, its source is
named, and its default availability is stated.

This stage exists because the most common reason a detection programme underperforms its
own coverage map is that a large fraction of the rules reference telemetry that is not
being collected at the required verbosity. Windows Script Block Logging, command-line
process auditing, DNS query logging, PowerShell module logging, `auditd` execve rules,
cloud data-plane logging, and Kubernetes audit policy are all off or partial by default in
common configurations.

The rule schema therefore requires:

```yaml
metadata:
  telemetry:
    - source: "Windows Security Event Log"
      identifier: "EventID 4688"
      default_state: "disabled"
      enabling_config: "Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Detailed Tracking > Audit Process Creation = Success; plus 'Include command line in process creation events' = Enabled"
      fields_used: ["NewProcessName", "CommandLine", "ParentProcessName", "SubjectUserName"]
      volume_class: "high"
```

Consequences of making this explicit:

1. **Coverage can be discounted.** A rule whose telemetry is not attested as present
   contributes zero to adjusted coverage. This is how the two coverage columns in
   [`00`](00-executive-summary.md) §7 are produced.
2. **Logging requirements become a deliverable.** The complete set is aggregated into
   [`04-telemetry-and-data-sources.md`](04-telemetry-and-data-sources.md) §5 as an
   onboarding backlog, prioritised by how many rules each unblocks.
3. **Cost is visible before commitment.** `volume_class` supports the cost model in
   [`04`](04-telemetry-and-data-sources.md) §7, so that "enable this" carries a number.

**Failure mode:** *writing rules against telemetry you assume exists.* This produces a
rule set that is dead on arrival in a way nobody notices, because a rule that never fires
looks identical to a rule with no false positives.

---

## 6. Stage 4 — False positive model

**Input:** a behaviour with confirmed telemetry.
**Output:** an enumerated set of benign phenomena producing the same observable, with a
discriminator for each.
**Exit criterion:** for each enumerated benign case, either a discriminating field is
identified, or the case is accepted as unavoidable noise and the expected volume is
stated.

**This stage precedes authoring, and that ordering is the point.** Writing the FP model
first changes what gets written, because you are forced to design the discriminator
before you have committed to logic that cannot express it.

The model has four parts, all of which are required fields on every rule:

```yaml
metadata:
  false_positives:
    - source: "Enterprise backup agents (Veeam, Commvault) invoking VSS"
      frequency: "daily, scheduled"
      discriminator: "Parent process is a known backup service binary running from Program Files with a valid signature; occurs within the configured backup window"
      handling: "exclude by parent image path AND signer, not by image name"
  tuning:
    permitted:
      - "Parent image path under %ProgramFiles%\\Veeam\\ with signer 'Veeam Software Group GmbH'"
      - "Service account context matching the backup service principal"
    forbidden:
      - "Do not exclude by process name alone — an adversary can name any binary vssadmin.exe"
      - "Do not exclude the entire backup service account — it is a high-value credential and its misuse is precisely what this rule would catch"
      - "Do not exclude user-writable directories (%TEMP%, %APPDATA%, ProgramData subtrees with weak ACLs)"
```

The `tuning.forbidden` field is the most operationally important field in the schema. The
most common way a good rule is destroyed is not by deletion but by an exclusion added
under alert-volume pressure that happens to cover a path the adversary controls. Encoding
the forbidden exclusions alongside the rule means the constraint travels with it into the
SIEM, and survives the departure of the person who wrote it.

### 6.1 The benign-analogue catalogue

Recurring FP sources across the Windows estate, catalogued once and referenced by rules:

| Analogue class | Examples | Typical discriminator |
|---|---|---|
| Software deployment | SCCM/Intune, PDQ, Chocolatey, Winget | Parent chain to a known agent; signed; scheduled window |
| Backup and imaging | Veeam, Commvault, Acronis, Windows Backup | Signer + install path + window |
| Endpoint management | RMM tools (ConnectWise, NinjaOne, TeamViewer) | Install path + signer; **note these are also a real adversary TTP** |
| Vulnerability scanning | Nessus, Qualys, Rapid7 agents/credentialed scans | Source IP in scanner range + service account |
| Developer tooling | Visual Studio, JetBrains, WSL, containerd | User context is a developer; host in a dev OU |
| Security tooling itself | EDR self-tests, DLP agents, forensic collectors | Signer + expected host set |
| Legacy line-of-business | Applications launching `cmd.exe`, using WMI, writing to `%TEMP%` | Enumerated exception list, host-scoped, time-limited |

Note the RMM row. RMM software is simultaneously a legitimate enterprise tool and a
first-class adversary access mechanism; a blanket exclusion for it is a catastrophic
tuning decision. Rules touching RMM behaviour in this repository carry an explicit
`tuning.forbidden` entry against blanket exclusion and instead require an approved-tool
inventory. This is discussed in
[`03-detection-engineering-standards.md`](03-detection-engineering-standards.md) §7.

**Failure mode:** *deferring the FP model to production.* The programme then learns its
FP profile through analyst attrition, and the exclusions that result are written under
time pressure by whoever was on shift.

---

## 7. Stage 5 — Authoring

**Input:** behaviour, telemetry, FP model.
**Output:** a rule conforming to the repository contract in
[`03-detection-engineering-standards.md`](03-detection-engineering-standards.md).
**Exit criterion:** the rule passes `tools/validate_rules.py --strict`.

Authoring conventions used throughout:

1. **Positive selection before negative filtering.** Define what the behaviour looks like,
   then subtract known-benign. Rules built primarily as long exclusion lists are brittle
   and unreviewable.
2. **Field-level precision.** Match on the semantically correct field. Matching a parent
   process name where the parent *image path* is what matters is a defect, because image
   name is adversary-controlled and path is comparatively less so.
3. **Case and encoding awareness.** Windows command lines are case-insensitive and support
   several obfuscation forms (caret insertion, quoting, environment variable substitution,
   base64 with and without BOM). Rules that must survive light obfuscation state so in
   `metadata.obfuscation_resistance` and are validated against obfuscated variants.
4. **Explicit time semantics.** Any rule with a window states the window, the alignment
   (sliding or tumbling), and the reason for its length.
5. **Aggregation stated honestly.** Where the real logic is an aggregation Sigma expresses
   poorly, the native implementation is authoritative and the divergence is recorded.

### 7.1 Rule anatomy

Every rule file has three regions:

```yaml
# ── Region 1: Sigma standard ──────────────────────────────────────
title / id / status / description / references / author / date /
tags / logsource / detection / falsepositives / level / fields

# ── Region 2: Library metadata ──────────────────────────────────
metadata:
  mitre: {...}          # framework, version, tactic, techniques
  telemetry: [...]      # stage 3 output
  false_positives: [...]# stage 4 output
  tuning: {...}         # permitted / forbidden
  durability: ...       # stage 2 classification
  severity_model: {...} # impact × confidence × asset weighting
  triage: [...]         # ordered analyst questions
  response: {...}       # playbook + SOAR entry point
  validation: {...}     # atomic tests, lab evidence, status
  review: {...}         # owner, interval, last review

# ── Region 3: Platform conversions ────────────────────────────────
conversions:
  splunk: |
    ...
  sentinel_kql: |
    ...
  elastic: |
    ...
```

---

## 8. Stage 6 — Validation

**Input:** an authored rule.
**Output:** evidence that the rule fires on the behaviour and stays quiet on its benign
analogues.
**Exit criterion:** a recorded test in `tests/atomic/` with observed telemetry, or an
explicit `logic-reviewed` marking.

Validation asks two questions, and only the first is usually asked in practice:

1. **Does it fire?** Execute the behaviour; confirm the alert.
2. **Does it fire on the *behaviour*, or on the *tool used to demonstrate the
   behaviour*?** This is the question that separates useful validation from theatre.

The second question is answered by executing the same behaviour through at least two
independent implementations. A rule that detects `Invoke-Mimikatz` but not a C# LSASS
reader implementing the same access pattern is a tool detection wearing a technique's
label. The procedure, including the multi-implementation requirement and the lab
topology, is documented in [`07-validation-and-testing.md`](07-validation-and-testing.md).

**Failure mode:** *single-implementation validation.* It systematically overstates
coverage, and it does so in exactly the direction that makes the coverage map look good.

---

## 9. Stage 7 — Operationalisation

**Input:** a validated rule.
**Output:** a rule an analyst can action without asking the author what it means.
**Exit criterion:** `metadata.triage` contains an ordered decision procedure, and
`metadata.response.playbook` resolves to an existing playbook.

The triage block is written as an ordered list of questions with the data needed to
answer each and the verdict each answer implies:

```yaml
  triage:
    - step: 1
      question: "Is the parent process a known software deployment agent?"
      data: "Parent image path, signer, host management OU"
      if_yes: "Likely benign — verify the deployment window in the management console, close as FP-Deployment"
      if_no: "Continue"
    - step: 2
      question: "Is the target host in the developer OU and the user a member of Developers?"
      data: "Asset inventory, identity group membership"
      if_yes: "Reduce severity, continue with reduced urgency"
      if_no: "Continue"
    - step: 3
      question: "Did the process make an outbound connection within 120 seconds?"
      data: "Network telemetry correlated on host + PID"
      if_yes: "Escalate to PB-0004; initiate containment decision"
      if_no: "Collect artefacts and escalate to Tier 2"
```

This is deliberately more prescriptive than a wiki page. The design goal is that a Tier 1
analyst reaches the same verdict as the rule's author on the same evidence, which is the
only meaningful definition of a rule being operational.

**Failure mode:** *shipping a rule with a description and no decision procedure.* The
result is escalation of everything, which converts a detection into a Tier 2 workload.

---

## 10. Stage 8 — Measurement and decay

**Input:** a deployed rule.
**Output:** a decision to keep, tune, rewrite, or retire.
**Exit criterion:** a review record with a decision, at the interval set in
`metadata.review.interval_days`.

Metrics tracked per rule, defined precisely in
[`08-metrics-and-program-management.md`](08-metrics-and-program-management.md):

| Metric | Definition | Action threshold |
|---|---|---|
| Precision | TP / (TP + FP) over the window | < 0.30 → mandatory rewrite or retire |
| Volume | Alerts per day per 1,000 monitored assets | > 5 → tuning review |
| Unique-value ratio | Fraction of alerts not already covered by another firing rule | < 0.10 → merge candidate |
| Time to verdict | Median analyst minutes from alert to disposition | > 20 → triage block deficient |
| Silence duration | Days since last true positive **and** last validation | > 180 with no validation → assume broken |

The last metric is the one most programmes lack. A rule that has not fired in six months
is in one of two states — the behaviour is absent, or the rule is broken — and these are
indistinguishable without periodic re-validation. This repository therefore requires
scheduled re-execution of the atomic test for every rule at its review interval, with the
result recorded. A rule that cannot be re-validated is retired.

### 10.1 Review intervals

| Rule class | Interval | Rationale |
|---|---|---|
| ATT&CK, `behavioural` | 180 days | Invariant-anchored; slow drift |
| ATT&CK, `technique` | 180 days | Framework drift is the main risk |
| ATT&CK, `tool` | 90 days | Tool behaviour changes with versions |
| ATLAS, any | 90 days | Taxonomy and attack techniques changing rapidly |
| Any rule with `status: experimental` | 60 days | Should be promoted or retired promptly |

---

## 11. Applying the loop to AI systems

The loop is unchanged for ATLAS-mapped work, but three stages behave differently and the
differences are substantive enough to state.

**Stage 2 (behaviour selection) has a different observable surface.** The interesting
observables are not process creations and network flows but prompt/response pairs,
retrieval events with provenance, tool invocation records, token accounting, and model
artefact lineage. Most of these are not security telemetry today; they are application
telemetry owned by a product team.

**Stage 3 (telemetry check) usually fails.** For most organisations the honest output of
stage 3 for an ATLAS behaviour is a logging requirement, not a rule. This library
therefore specifies a concrete AI observability schema — the fields an LLM gateway or
agent runtime must emit for the ATLAS rules to function — in
[`06-atlas-coverage-analysis.md`](06-atlas-coverage-analysis.md) §3. Roughly two thirds of
the ATLAS rule set is blocked on this schema in a typical environment, and saying so is
more useful than shipping rules that silently never fire.

**Stage 4 (false positive model) is harder because "benign" is fuzzy.** In classic
detection, a benign analogue is a specific piece of software with a signer and a path. In
LLM security, the benign analogue of a jailbreak attempt is a curious user, a security
researcher on the internal red team, or a legitimate request phrased unusually. The
discriminators are behavioural and volumetric — sequence, escalation, persistence across
sessions, correlation with account risk — rather than content-based. This is the reason
for position 6.3 in [`00-executive-summary.md`](00-executive-summary.md): consequence
detection outperforms content inspection, because consequences have crisper benign
baselines than natural language does.

---

## 12. Summary

| Stage | Output | Primary failure mode avoided |
|---|---|---|
| 1 Threat model | Ranked behaviours | Tool-shaped modelling |
| 2 Behaviour selection | An invariant | Optimising for ease of authoring |
| 3 Telemetry check | Confirmed source or logging requirement | Rules dead on arrival |
| 4 FP model | Discriminators + forbidden exclusions | Learning FP profile through attrition |
| 5 Authoring | Contract-conformant rule | Unreviewable exclusion lists |
| 6 Validation | Multi-implementation evidence | Tool detection labelled as technique detection |
| 7 Operationalisation | Triage + response binding | Rules that escalate everything |
| 8 Measurement | Keep/tune/rewrite/retire decision | Silent rule rot |
