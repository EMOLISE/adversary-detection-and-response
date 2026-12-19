# 05 — MITRE ATT&CK Coverage Analysis

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026
**Framework version:** ATT&CK for Enterprise v19 (released 28 April 2026)

---

## 1. Purpose

This document explains how coverage is measured in this library, what the resulting
numbers mean, and — more importantly — what they deliberately do not claim. Generated
coverage tables are in [`appendix-e-coverage-tables.md`](appendix-e-coverage-tables.md);
this document is the argument behind them.

The position taken here is that most published ATT&CK coverage is overstated by a large
factor, for three specific and correctable reasons:

1. A cell is marked covered when a rule is *mapped* to the technique, regardless of whether
   the rule detects one narrow variant out of many.
2. Coverage is not discounted for telemetry the organisation does not collect, so rules
   that cannot fire still occupy cells.
3. Coverage is not weighted by durability, so a rule keyed to a tool's default file name
   counts the same as one keyed to an invariant of the technique.

The measurement method in §3 addresses all three.

---

## 2. The v19 migration

ATT&CK v19 made a structural change that affects every rule set mapped to earlier versions:
the Defense Evasion tactic was **split into Stealth (TA0005) and Defense Impairment
(TA0112)**, giving 15 Enterprise tactics, 222 techniques and 475 sub-techniques.

### 2.1 Why the split is an improvement

These are operationally different problems and merging them concealed the difference.

| | Stealth (TA0005) | Defense Impairment (TA0112) |
|---|---|---|
| Adversary intent | Not be seen by a control that is functioning | Stop the control functioning |
| Benign analogue | Common — obfuscation, packing, and unusual paths all occur legitimately | Almost none — nobody accidentally stops the EDR service |
| Detection fidelity | Moderate; requires discriminators | Very high; the action is the signal |
| Detection cost | High — needs careful FP modelling | Low — a short list of commands and services |
| Position in the kill chain | Throughout | Overwhelmingly pre-impact |

The consequence for a detection programme is that these two tactics should be resourced
and prioritised differently, and a merged tactic made that invisible. Defense Impairment
detections are cheap, high-fidelity, and land immediately before the most damaging phase
of an intrusion. In this library, Defense Impairment has the highest telemetry-adjusted
coverage of any tactic, and that is a deliberate consequence of the split making the
opportunity legible.

### 2.2 Migration performed

| Action | Detail |
|---|---|
| Directory rename | `detections/attack/defense-evasion/` was replaced by `stealth/` and `defense-impairment/` |
| Rule re-mapping | 12 rules re-assigned; the split is not a simple rename, since some rules map to both |
| Severity re-rating | Six rules re-rated upward on the reasoning in §2.1 — impairment has fewer benign analogues than the merged tactic implied |
| Validator rule | `tools/validate_rules.py` rejects the `defense-evasion` slug for ATT&CK rules outright |
| Pinned reference update | `data/attack_v19_techniques.json` updated; the name-match check surfaced the renames as concrete diffs rather than as a vague concern |

The pinned-reference check is the piece worth highlighting. Because the validator requires
a rule's technique *name* to match the pinned reference exactly, an upstream rename
produces a failing build with a precise list of affected rules, instead of silently
leaving the rule set describing a taxonomy that no longer exists.

### 2.3 Rules affected by the re-rating

| Rule | Change | Reason |
|---|---|---|
| DE-ATK-0037 security service stopped | high → critical | No legitimate analogue outside a change window; immediately pre-impact |
| DE-ATK-0038 log cleared / audit policy modified | high → critical | Destroys the evidence base; the event is itself the last reliable record |
| DE-ATK-0041 Linux audit tampering | high → critical | As above, plus anti-forensic intent |
| DE-ATK-0040 cloud logging disabled | high → critical | Erases everything after it; the disablement is the only detection point |
| DE-ATK-0036 PowerShell v2 downgrade | high → critical | Deliberate logging evasion with no contemporary legitimate use |
| DE-ATK-0039 host firewall disabled | medium → high | Enables inbound lateral movement; rarely legitimate outside troubleshooting |

---

## 3. How coverage is measured here

### 3.1 Nominal coverage

The count of rules and distinct techniques per tactic. This is what most published coverage
maps report, and it is reported here as a baseline for comparison — not because it is
meaningful on its own.

### 3.2 Telemetry-adjusted coverage

Every rule declares its data sources and their default state. A tactic's adjusted coverage
is discounted according to the proportion of its rules that depend on telemetry which is
off by default in a typical estate:

| Proportion of rules with unmet telemetry | Adjusted label |
|---|---|
| < 40% | As stated |
| 40–74% | Reduced |
| ≥ 75% | Blocked on telemetry |

This is the honest number. A rule requiring Script Block Logging in an environment where
Script Block Logging is disabled is not coverage; it is a logging requirement wearing a
rule's clothes, and it is indistinguishable from a well-tuned rule because both produce
zero alerts.

### 3.3 Technique score

`tools/coverage_matrix.py` computes a 0–100 score per technique for the Navigator layers,
combining four inputs in descending weight:

| Input | Weight | Reasoning |
|---|---|---|
| Rule count (diminishing after 3) | up to 45 | More angles on a technique means more of its variants covered |
| Best durability among covering rules | up to 25 | A behavioural rule outlives a tool-keyed one by years |
| Validation rigour | up to 20 | Multi-implementation validation is the only kind that distinguishes technique detection from tool detection |
| Telemetry readiness | up to 10 | A rule that cannot fire scores lower than one that can |

Current means: **59.1 for ATT&CK**, 58.9 for ATLAS. A mean of 59 on this scale describes a
rule set with genuine coverage of the techniques it addresses and real remaining work,
which is an accurate description.

---

## 4. Current coverage

Generated per-tactic tables are in
[`appendix-e-coverage-tables.md`](appendix-e-coverage-tables.md). Summary:

| | ATT&CK |
|---|---|
| Rules | 67 |
| Distinct techniques covered | 104 |
| Tactics with coverage | 15 / 15 |
| Mean technique score | 59.1 |
| Rules with `behavioural` durability | see Appendix E |
| Rules validated with ≥ 2 independent implementations | see Appendix E |

The distribution is deliberately uneven. Execution, Persistence and Initial Access carry
the most rules; Reconnaissance, Resource Development and Exfiltration carry the fewest.
§7 explains why.

---

## 5. What the coverage does not mean

Three statements that a reviewer is entitled to have made explicitly.

**5.1 Covering a technique does not mean covering every variant of it.** T1059.001
(PowerShell) has dozens of invocation patterns. Two rules cover the encoded-invocation and
deobfuscated-content variants well. Neither covers, for example, a fully in-memory
implementation invoked through the .NET runtime without `powershell.exe`. The technique is
covered; it is not exhaustively covered, and no honest coverage map can claim otherwise.

**5.2 Coverage is not efficacy.** These rules have not run in production. Their false
positive rates are modelled, not measured — a point made in
[`00`](00-executive-summary.md) §5 and worth repeating here, because coverage figures
invite an efficacy reading they cannot support.

**5.3 A high score does not mean an adversary would be caught.** It means several
independent, durable, validated detections exist for the technique with telemetry that is
likely present. An adversary who is patient, avoids the specific invariants targeted, and
operates below the volumetric thresholds will not trigger them.

---

## 6. Prioritisation function

Rule selection was driven by:

```
priority = (adversary_prevalence × environment_relevance × detectability)
           ÷ existing_control_strength
```

| Factor | Source | Range |
|---|---|---|
| `adversary_prevalence` | Count of ATT&CK groups and campaigns using the technique, weighted by recency of reporting | 1–5 |
| `environment_relevance` | Applicability to the reference environment in [`02`](02-threat-model.md) §2 | 0–5 |
| `detectability` | Whether a durable observable exists given realistic telemetry | 0–5 |
| `existing_control_strength` | Whether a preventive control already addresses it well | 1–5 |

Worked examples:

| Technique | Prev. | Rel. | Det. | Ctrl | Priority | Outcome |
|---|---|---|---|---|---|---|
| T1562.001 Impair Defenses: Disable Tools | 5 | 5 | 5 | 2 | 62.5 | Two rules, critical severity |
| T1490 Inhibit System Recovery | 4 | 5 | 5 | 1 | 100 | Rule DE-ATK-0065, critical |
| T1003.001 LSASS Memory | 5 | 5 | 4 | 3 | 33.3 | Rule DE-ATK-0042, critical |
| T1595.002 Vulnerability Scanning | 5 | 2 | 2 | 4 | 5 | One low-severity rule |
| T1200 Hardware Additions | 2 | 2 | 3 | 3 | 4 | Folded into DE-ATK-0011 |
| T1584.005 Compromise Infrastructure: Botnet | 3 | 1 | 1 | 3 | 1 | Deliberate gap, §7 |

The `existing_control_strength` denominator is the term most often omitted from
prioritisation, and omitting it produces detection programmes that duplicate preventive
controls. Writing a detection for something the environment already blocks reliably is
effort spent for very little marginal risk reduction.

---

## 7. Deliberate gaps and their rationale

An argued gap is a stronger artefact than a rule written to fill a heatmap cell. These are
the deliberate ones.

### 7.1 Reconnaissance (TA0043) — 2 rules

Most reconnaissance occurs outside the defended estate: OSINT collection, scanning from
infrastructure the organisation does not control, and information gathering from third
parties. The productive controls are external attack surface management, brand monitoring,
and threat intelligence — none of which are SIEM analytics.

The two rules that exist target the point at which reconnaissance becomes observable
internally: scanning that converts to authentication, and account enumeration against
authentication endpoints. Both are written around the *conversion*, not the reconnaissance,
because the conversion is where value lies.

### 7.2 Resource Development (TA0042) — 2 rules

Adversary infrastructure and capability development is by definition external. The two
rules address the point of first contact — a lookalike domain resolving from inside, and a
first-seen code-signing certificate executing inside. Everything else in this tactic is a
threat intelligence function.

### 7.3 Exfiltration (TA0010) — 2 rules

Exfiltration is under-weighted deliberately, for a reason worth stating: by the time
exfiltration is detectable the data has usually left. The higher-value detection surface is
the *collection and staging* that precedes it, which is covered under TA0009, and the
*access* that enables it, covered under TA0006. The two exfiltration rules exist to bound
damage and to establish scope for the notification assessment, not as a primary control.

### 7.4 Command and Control (TA0011) — 4 rules, telemetry-limited

C2 detection depends on network telemetry that is expensive at scale. Full DNS logging
alone is 55 GB/day in the reference environment (see [`04`](04-telemetry-and-data-sources.md)
§7). The rules here are written to be affordable: beaconing periodicity from proxy records
rather than full PCAP, DNS tunnelling with entropy measures on resolver logs rather than
packet inspection.

### 7.5 Techniques with no rule and no plan

| Technique | Reason |
|---|---|
| T1200 Hardware Additions (standalone) | Physical control; detection would require badge and CCTV integration, out of scope per [`02`](02-threat-model.md) §6 |
| T1195.003 Compromise Hardware Supply Chain | Not detectable with the telemetry available at this programme's maturity; accepted risk with an owner |
| T1496 Resource Hijacking | Covered adequately by cost anomaly monitoring outside the security function; duplicating it adds nothing |
| T1499 Endpoint Denial of Service | Handled by an upstream provider; not a SIEM detection problem |
| ICS techniques | No OT estate in the reference environment |

---

## 8. Detection density versus depth

A recurring choice in detection engineering is whether to write one more rule for an
uncovered technique or a better rule for a covered one. This library consistently chose
depth, and the reasoning is worth stating because the opposite choice produces better
coverage maps.

Consider T1219 (Remote Access Software). A single rule matching a list of RMM binary names
scores well on a coverage map and fails in production, because the list is incomplete on
the day it is written and the tooling landscape moves. The approach taken instead — the
two-rule pattern in [`03`](03-detection-engineering-standards.md) §7, with an
inventory-boundary rule plus an anomalous-use rule, backed by `data/approved_tools.yml` —
uses more rules for the same technique and produces a detection that survives new products
entering the market.

The same reasoning drives the count of rules exceeding the count of techniques in several
tactics. Those are not duplicates; they are different angles on techniques whose variants
diverge enough that one rule cannot cover them honestly.

---

## 9. Maintaining coverage

| Activity | Cadence | Owner | Trigger |
|---|---|---|---|
| Framework version review | On each ATT&CK release | Detection Engineering | Upstream release |
| Pinned reference update | With the version review | Detection Engineering | Version review |
| Rule review by durability class | 90 or 180 days per [`01`](01-methodology.md) §10.1 | Rule owner | Calendar |
| Coverage regeneration | Every commit | CI | Push |
| Gap analysis review | Quarterly | Detection Engineering + Threat Intel | Calendar |
| Prioritisation refresh | Quarterly, or on a material threat intelligence change | Threat Intel | Calendar or event |

The framework version review is the one with a real cost. A major ATT&CK release changes
technique identifiers, names and parentage, and a rule set that does not track those
changes silently accumulates broken mappings. The pinned-reference check converts that
silent drift into a build failure, which is the entire reason it exists.

---

## 10. Navigator layers

`tools/coverage_matrix.py --navigator` writes:

- `data/navigator/attack-coverage.json` — 104 techniques scored
- `data/navigator/atlas-coverage.json` — 40 techniques scored

Each technique carries the covering rule references, the telemetry each depends on with its
default state, and the durability and validation status of the covering rules, so that a
reviewer looking at a green cell can see immediately *why* it is green — and, in the
telemetry line, whether that green depends on a source the organisation does not collect.
