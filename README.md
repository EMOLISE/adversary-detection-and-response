# Adversary Detection & Response

**An open library of detection rules, incident response playbooks, and response automation for enterprise and AI systems.**

[![Rule Validation](https://github.com/EMOLISE/adversary-detection-and-response/actions/workflows/validate.yml/badge.svg)](../../actions)
[![SOAR Tests](https://github.com/EMOLISE/adversary-detection-and-response/actions/workflows/soar-tests.yml/badge.svg)](../../actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![ATT&CK v19](https://img.shields.io/badge/MITRE%20ATT%26CK-v19-red.svg)](https://attack.mitre.org/)
[![ATLAS](https://img.shields.io/badge/MITRE%20ATLAS-current-blue.svg)](https://atlas.mitre.org/)
[![NIST SP 800-61r3](https://img.shields.io/badge/NIST-SP%20800--61r3-004b87.svg)](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

---

## What this repository is

This is a complete, self-consistent detection and response program built from scratch as
independent research. It is not a collection of copied rules. Every artifact in this
repository was designed against a stated threat model, mapped to a public framework,
documented with its own rationale and failure modes, and wired into an executable
response path.

The repository contains four interlocking bodies of work:

| # | Body of work | Location | Scale |
|---|---|---|---|
| 1 | **MITRE ATT&CK-mapped detection rules** — Sigma-format analytics across all 15 Enterprise tactics, with Splunk SPL, Microsoft Sentinel KQL, and Elastic conversions | [`detections/attack/`](detections/attack/) | 67 rules |
| 2 | **MITRE ATLAS-mapped AI/ML detection rules** — analytics for attacks against AI systems: prompt injection, model extraction, data poisoning, agent tool abuse, inference-cost abuse | [`detections/atlas/`](detections/atlas/) | 30 rules |
| 3 | **NIST-aligned incident response playbooks** — response procedures structured on NIST SP 800-61r3 and the CSF 2.0 Functions | [`playbooks/`](playbooks/) | 13 playbooks + standard |
| 4 | **SOAR automation** — a vendor-neutral Python automation framework with connectors, enrichment, and runnable response playbooks | [`soar/`](soar/) | ~7,100 LOC, 287 tests |

Supporting all four: [`docs/`](docs/) contains the program documentation — methodology,
threat model, detection engineering standards, telemetry strategy, coverage and gap
analysis, validation methodology, and program metrics.

---

## Why it is structured this way

Most detection content on the internet is a rule body and nothing else. A rule body is
the least interesting part of detection engineering. The parts that determine whether a
detection survives contact with a production SOC are:

- **the telemetry assumption** — what has to be logged, at what verbosity, retained how long;
- **the false positive model** — what benign process in a real enterprise looks identical;
- **the tuning surface** — what an analyst is expected to allow-list, and what they must never allow-list;
- **the triage path** — the specific questions an analyst answers to reach a verdict;
- **the response binding** — what happens automatically, and what requires a human;
- **the validation evidence** — proof the rule fires on the behaviour and not on the tool.

Every rule in this repository carries all six. That is the thesis of the library: a
detection is a product with an operational contract, not a search string.

---

## Repository layout

```
adversary-detection-and-response/
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── .github/workflows/          CI: schema validation, Sigma lint, unit tests
├── docs/                       Program documentation (the written documentation)
│   ├── 00-executive-summary.md
│   ├── 01-methodology.md
│   ├── 02-threat-model.md
│   ├── 03-detection-engineering-standards.md
│   ├── 04-telemetry-and-data-sources.md
│   ├── 05-attack-coverage-analysis.md
│   ├── 06-atlas-coverage-analysis.md
│   ├── 07-validation-and-testing.md
│   ├── 08-metrics-and-program-management.md
│   ├── 09-soar-architecture.md
│   ├── 10-deployment-guide.md
│   ├── 11-case-studies.md
│   ├── appendix-a-glossary.md
│   ├── appendix-b-references.md
│   ├── appendix-c-rule-catalog.md          (generated)
│   ├── appendix-d-technique-index.md       (generated)
│   └── appendix-e-coverage-tables.md       (generated)
├── detections/
│   ├── attack/<tactic>/*.yml   Sigma rules, ATT&CK v19 tactic folders
│   └── atlas/<tactic>/*.yml    Sigma-schema rules mapped to ATLAS
├── playbooks/                  NIST SP 800-61r3-aligned IR playbooks
├── soar/                       Python automation package + tests
├── tools/                      Validators, doc generators, coverage and text tooling
├── data/navigator/             ATT&CK Navigator layer files (generated)
└── tests/atomic/               Atomic Red Team validation mappings
```

---

## Frameworks and versions

This library is written against the following framework versions. Framework drift is a
real maintenance cost in detection engineering, and the repository is explicit about it.

| Framework | Version used | Notes |
|---|---|---|
| MITRE ATT&CK for Enterprise | **v19** (released 28 April 2026) | v19 split the former Defense Evasion tactic into **Stealth (TA0005)** and **Defense Impairment (TA0112)**, giving 15 Enterprise tactics, 222 techniques and 475 sub-techniques. All rules in this repository are mapped to the post-split taxonomy; [`docs/05`](docs/05-attack-coverage-analysis.md) documents the migration. |
| MITRE ATLAS | Current public matrix | 16 tactics covering the adversarial AI lifecycle, including AI Model Access (AML.TA0000) and AI Attack Staging (AML.TA0001), which have no ATT&CK equivalent. 14 of the 16 carry rules; the two deliberate gaps are argued in [`docs/06`](docs/06-atlas-coverage-analysis.md) §7. |
| NIST SP 800-61r3 | April 2025 (final) | Incident response reframed as a CSF 2.0 Community Profile organised by the six Functions — Govern, Identify, Protect, Detect, Respond, Recover — rather than the r2 four-phase lifecycle. |
| NIST CSF 2.0 | February 2024 | Playbook steps carry Subcategory identifiers (e.g. `DE.AE-06`, `RS.MA-02`). |
| Sigma | Current specification | Rule bodies are Sigma-valid; project metadata lives under a non-conflicting `metadata:` key. |

---

## Quick start

```bash
git clone https://github.com/EMOLISE/adversary-detection-and-response.git
cd adversary-detection-and-response

# 1. Environment
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. Validate every rule against the repository schema
python tools/validate_rules.py

# 3. Regenerate the catalog, technique index and coverage tables
python tools/generate_docs.py

# 4. Build ATT&CK / ATLAS Navigator layers
python tools/coverage_matrix.py --navigator

# 5. Run the SOAR test suite
cd soar && python -m pytest -q

# 6. Render the whole documentation set as a single plain-text document
python tools/make_plaintext.py
```

To convert rules to a specific SIEM, use [`sigma-cli`](https://github.com/SigmaHQ/sigma-cli):

```bash
pip install sigma-cli
sigma plugin install splunk
sigma convert -t splunk -p sysmon detections/attack/execution/
```

Pre-generated conversions for the three reference platforms are checked in under
each rule's `conversions:` block, so the repository is readable without tooling.

---

## How to read this library

Depending on why you are here, three different paths through the repository make sense.

**If you are assessing engineering capability**, read in this order:
[`docs/01-methodology.md`](docs/01-methodology.md) →
[`docs/03-detection-engineering-standards.md`](docs/03-detection-engineering-standards.md) →
any three rules from [`detections/attack/`](detections/attack/) →
[`soar/soar/core/engine.py`](soar/soar/core/engine.py) →
[`docs/07-validation-and-testing.md`](docs/07-validation-and-testing.md).

**If you are assessing AI security capability**, read:
[`docs/02-threat-model.md`](docs/02-threat-model.md) §4 (AI system threat model) →
[`docs/06-atlas-coverage-analysis.md`](docs/06-atlas-coverage-analysis.md) →
[`detections/atlas/`](detections/atlas/) →
[`playbooks/PB-0012-ai-system-compromise.md`](playbooks/PB-0012-ai-system-compromise.md).

**If you are assessing programme management capability**, read:
[`docs/00-executive-summary.md`](docs/00-executive-summary.md) →
[`docs/05-attack-coverage-analysis.md`](docs/05-attack-coverage-analysis.md) →
[`docs/08-metrics-and-program-management.md`](docs/08-metrics-and-program-management.md) →
[`docs/10-deployment-guide.md`](docs/10-deployment-guide.md).

---

## Scope, honesty, and limitations

This library is independent research produced without access to a production
enterprise. That constrains it in ways worth stating plainly, because a library that
overclaims is worth less than one that is precise about its own edges:

1. **False positive rates are modelled, not measured.** Where a rule cites an expected
   FP profile, that is an engineering estimate derived from the benign behaviour of the
   named software, not a measurement over a production corpus. Rules carry
   `status: experimental` accordingly; none claim `stable`, and the validator refuses that
   value outright.
2. **Detections are validated against emulation, not real intrusions.** Validation is
   performed with Atomic Red Team, Caldera, and purpose-built harnesses in a lab —
   documented in [`docs/07`](docs/07-validation-and-testing.md).
3. **The SOAR framework is a reference implementation.** Connectors implement real API
   shapes but ship with a simulation transport so the suite runs without credentials.
   Production use requires the deployment work in [`docs/10`](docs/10-deployment-guide.md).
4. **ATLAS detections address a moving target.** Adversarial AI technique taxonomy is
   changing faster than ATT&CK. Rules mapped to ATLAS carry a shorter review interval
   (90 days) than ATT&CK-mapped rules (180 days).

---

## Statistics

| Metric | Value |
|---|---|
| Total detection rules | 97 |
| ATT&CK-mapped rules | 67 |
| ATLAS-mapped rules | 30 |
| Distinct ATT&CK techniques covered | 104 |
| Distinct ATLAS techniques covered | 40 |
| ATT&CK tactics with coverage | 15 / 15 |
| ATLAS tactics with coverage | 14 / 16 |
| IR playbooks | 13, plus a playbook standard |
| SOAR response handlers | 58 across 31 modules |
| SOAR tests | 287, ~84% statement coverage |
| Rules with `behavioural` durability | 70 of 97 (72%) |
| Rules validated with 2+ independent implementations | 85 of 97 (88%) |
| Platforms addressed | Windows, Linux, macOS, Entra ID, AWS, Azure, GCP, Kubernetes, Okta, M365, LLM gateways, MLOps platforms |

Statistics are regenerated by `tools/generate_docs.py` and reflect the checked-in
rule set at build time.

---

## License

MIT — see [LICENSE](LICENSE). Detection logic is provided for defensive use.
Framework names and identifiers (MITRE ATT&CK®, MITRE ATLAS™) are the property of
The MITRE Corporation and are used here for interoperability and attribution.
