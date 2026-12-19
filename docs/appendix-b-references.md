# Appendix B — References and Attribution

---

## 1. Attribution policy

Where a detection idea in this repository derives from published work, the rule's
`references` block cites that work. Presenting derived work as original is a claim a
reviewer can check and disprove, and doing so would rightly cause the rest of the library
to be discounted.

Three categories are distinguished:

| Category | Meaning |
|---|---|
| **Framework** | Taxonomy and structure used as-is: ATT&CK, ATLAS, CSF, SP 800-61r3 |
| **Derived** | The detection idea originates in published research or reporting; the rule's implementation, contract and operational content are original to this repository |
| **Original** | The approach was developed here, generally because no public equivalent existed — which is the case for most of the ATLAS set |

---

## 2. Frameworks and standards

| Reference | Version used | Where |
|---|---|---|
| MITRE ATT&CK for Enterprise | v19, released 28 April 2026 | Throughout; see [`05`](05-attack-coverage-analysis.md) |
| MITRE ATLAS | Current public matrix | Throughout; see [`06`](06-atlas-coverage-analysis.md) |
| NIST SP 800-61r3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile* | April 2025 | Playbook structure; [`PB-0000`](../playbooks/PB-0000-playbook-standard.md) |
| NIST Cybersecurity Framework 2.0 | February 2024 | Subcategory identifiers on playbook steps |
| Sigma specification | Current | Rule format |
| OWASP Top 10 for Large Language Model Applications | Current | AI threat model; [`02`](02-threat-model.md) §4 |
| PCI DSS | v4.x | Retention and notification requirements in the reference environment |
| DORA | In force | Notification timing in the reference environment |

**Trademark notice.** MITRE ATT&CK® is a registered trademark and MITRE ATLAS™ is a
trademark of The MITRE Corporation. This project is not affiliated with or endorsed by The
MITRE Corporation. The frameworks are used for interoperability and attribution.

---

## 3. Concepts drawn from published work

| Concept | Origin | Use here |
|---|---|---|
| Pyramid of Pain | David Bianco | The durability classification in [`01`](01-methodology.md) §4 is a direct application: detections anchored lower in the pyramid impose more cost on the adversary and live longer |
| Detection-as-code | Widely developed across the community | Rules as version-controlled artefacts with CI validation and generated documentation |
| Alerting and Detection Strategy framework | Palantir, published | The rule contract in [`03`](03-detection-engineering-standards.md) §2 is a stricter variant, adding machine-checked telemetry preconditions and forbidden tuning |
| Detection maturity levels | Ryan Stillions | Informs the durability classification |
| Purple team validation | Widely developed | The multi-implementation requirement in [`07`](07-validation-and-testing.md) §4 |
| Atomic testing | Atomic Red Team, Red Canary | Test harnesses referenced in `tests/atomic/index.yml` |
| Tiered administration | Microsoft's published model | The tier-0 concept used throughout severity modelling |
| Assume breach | Widely developed | The threat model's weighting toward post-access detection |

---

## 4. Detection content lineage

| Rule area | Lineage |
|---|---|
| LSASS access masks (DE-ATK-0042) | Derived — the access mask approach is well established in public detection content. The mask list, the signer-plus-path exclusion requirement and the multi-implementation validation that found the `0x1438` gap are original |
| Kerberoasting volumetrics (DE-ATK-0044) | Derived — the volumetric approach is published. The per-principal baseline comparison and the explicit rejection of RC4-only matching are the contributions here |
| WMI event subscription (DE-ATK-0021) | Derived — a long-established detection. The contribution is the baseline-then-alert-on-new approach and the argument for full inclusion despite the perceived cost |
| Web shell parent-child (DE-ATK-0005) | Derived — widely published. The three-implementation validation and the forbidden-tuning list are original |
| Beaconing periodicity (DE-ATK-0059) | Derived — periodicity analysis is well established. The prevalence gate and the recorded 50% jitter limit are contributions |
| Defense Impairment set | Original in composition — the individual commands are published; the v19-split-driven severity re-rating and the estate-sweep-to-PB-0008 escalation logic are original |
| **ATLAS set** | **Substantially original.** Public detection content for ATLAS techniques is sparse. The consequence-over-content approach, the provenance-preceding-tool-call detection, the canary technique for system prompt disclosure, and the gateway-bypass reconciliation control were developed here. Where prior art exists it is cited in the individual rules |

---

## 5. Original contributions

Stated so a reviewer can assess them directly rather than inferring them.

1. **Telemetry preconditions as machine-checked rule metadata.** Every rule declares its data
   sources with default state and enabling configuration, and CI rejects a rule whose source
   is off by default without an enabling configuration. This converts "we have coverage" into
   a checkable claim and produces the telemetry-adjusted coverage in
   [`05`](05-attack-coverage-analysis.md) §3.2.

2. **Forbidden tuning as a first-class field.** Recording what must never be excluded,
   alongside what may be, so the constraint travels with the rule into the SIEM and survives
   the departure of its author.

3. **Automation authority derived from blast radius and reversibility rather than detection
   confidence.** [`09`](09-soar-architecture.md) §5. The argument is that confidence
   optimises the wrong variable, and the implementation derives authority from the action's
   own properties.

4. **Consequence-based prompt injection detection.** [`06`](06-atlas-coverage-analysis.md)
   §4. Detecting the untrusted-retrieval-preceding-privileged-tool-call relationship rather
   than inspecting prompt content, validated across three independent injection routes.

5. **The system prompt canary.** Converting system prompt disclosure detection from a
   semantic problem into an exact string match.

6. **Gateway usage reconciliation as a control-integrity detection.** Reconciling
   provider-reported usage against gateway accounting to detect the condition — bypass — that
   would otherwise make the entire AI rule set silently blind.

7. **Multi-implementation validation as an enforced requirement.** Not a novel idea, but
   enforced in CI rather than recommended, with three rules downgraded when the check was
   first applied.

8. **The AI observability schema.** [`04`](04-telemetry-and-data-sources.md) §8. A concrete
   field-level specification for LLM gateway, agent runtime, retrieval, registry, token
   accounting and training pipeline telemetry, written so it can be handed to a platform team
   as a requirement.

9. **Generated documentation with CI drift enforcement.** The rule catalog, technique index
   and coverage tables are generated and diffed on every commit, so documentation cannot
   drift from the content it describes.

---

## 6. Tooling referenced

| Tool | Use |
|---|---|
| Sigma / `sigma-cli` | Rule format and conversion |
| Atomic Red Team | Validation harnesses for ATT&CK behaviours |
| MITRE ATT&CK Navigator | Coverage visualisation; layers generated by `tools/coverage_matrix.py` |
| Sysmon | Windows telemetry; configuration in [`04`](04-telemetry-and-data-sources.md) §3.2 |
| `auditd` | Linux telemetry; ruleset in [`04`](04-telemetry-and-data-sources.md) §4.1 |
| Falco / Tetragon | eBPF runtime sensing where `auditd` volume is prohibitive |
| pytest | SOAR test suite |
| PyYAML | Rule parsing |

---

## 7. Reading that shaped the approach

Not citations for specific content, but influences on the method. Listed because a library
that presents its method as arriving from nowhere is less credible than one that says where
it came from.

- Work on the economics of detection — that the limiting factor is analyst attention rather
  than analytic capability — shaped the queue routing model in
  [`08`](08-metrics-and-program-management.md) §5.
- Work on detection engineering as a software discipline shaped the decision to make rules
  CI-validated artefacts with generated documentation.
- Incident reporting from extortion intrusions shaped the weighting toward Defense
  Impairment and Impact, and the decision to activate the ransomware playbook on
  pre-encryption indicators rather than on encryption.
- Published adversarial ML research shaped the position that guardrails are a mitigation
  rather than a boundary, and that the tool invocation is the only enforceable boundary in
  an LLM system.
- NIST's reframing of incident response in SP 800-61r3 shaped the decision to express
  preparation as preconditions on each playbook rather than as a phase inside it.
