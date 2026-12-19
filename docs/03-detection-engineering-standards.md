# 03 — Detection Engineering Standards

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026
**Enforced by:** `tools/validate_rules.py` (CI-gated)

---

## 1. Purpose

This document is the normative standard for detection content in this repository. It
defines the rule contract, the schema, naming conventions, the severity model, the review
criteria, and the deprecation process. Everything in it is machine-checked where checking
is possible; the parts that require human judgement are stated as review criteria in §9.

Requirement levels follow RFC 2119: **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**,
**MAY**.

---

## 2. The rule contract

A detection rule in this repository is not a query. It is a contract between the detection
engineer and the SOC, and the contract has six clauses. A rule that does not satisfy all
six is not merged.

| # | Clause | The engineer commits to | Enforced by |
|---|---|---|---|
| 1 | **Intent** | Stating the adversary behaviour targeted and the invariant relied on | `metadata.rationale` (required, min 200 chars) |
| 2 | **Telemetry** | Naming every data source and field, its default state, and the config required to enable it | `metadata.telemetry[]` (required, non-empty) |
| 3 | **Fidelity** | Enumerating benign analogues, giving a discriminator for each, and stating what MUST NOT be excluded | `metadata.false_positives[]`, `metadata.tuning.forbidden[]` |
| 4 | **Actionability** | Providing an ordered triage procedure that leads a Tier 1 analyst to the author's verdict | `metadata.triage[]` (min 2 steps) |
| 5 | **Response** | Binding the rule to a playbook and, where automatable, a SOAR entry point | `metadata.response.playbook` (must resolve) |
| 6 | **Evidence** | Recording how the rule was validated and at what rigour | `metadata.validation.status` ∈ {validated, logic-reviewed} |

The purpose of framing this as a contract is that it makes the deliverable inspectable.
"Is this a good rule?" is a subjective question; "does this rule satisfy clause 3?" is
not.

---

## 3. File and identifier conventions

### 3.1 Location

```
detections/<framework>/<tactic-slug>/<rule-slug>.yml
```

- `<framework>` ∈ {`attack`, `atlas`}
- `<tactic-slug>` is the lowercase, hyphenated tactic name of the rule's **primary**
  tactic. For ATT&CK v19 this MUST use the post-split names (`stealth`,
  `defense-impairment`) and MUST NOT use `defense-evasion`.
- `<rule-slug>` is a lowercase, hyphenated, behaviour-describing name. It MUST NOT contain
  a technique ID (the mapping lives in metadata, and duplicating it in the filename
  creates two sources of truth).

Correct: `detections/attack/defense-impairment/security-service-stopped-via-sc-or-net.yml`
Incorrect: `detections/attack/defense-evasion/T1562-001.yml`

### 3.2 Rule ID

Every rule MUST carry a UUIDv4 in the Sigma `id` field, stable for the life of the rule.
It MUST NOT change on edit. If a rule's logic changes such that it detects a different
behaviour, that is a new rule with a new ID and the old rule is deprecated per §11.

Every rule MUST additionally carry a human-readable library identifier:

```yaml
metadata:
  ref: DE-ATK-0042      # DE-ATK-nnnn for ATT&CK, DE-ATL-nnnn for ATLAS
```

`ref` values are unique, monotonically assigned, and never reused. CI enforces uniqueness.

### 3.3 Title

Titles MUST describe the observable behaviour, not the tool and not the technique ID.

| Verdict | Title |
|---|---|
| Bad | `Mimikatz Detected` — names a tool; trivially evaded by rename |
| Bad | `T1003.001 - LSASS Memory` — names a mapping, tells the analyst nothing |
| Bad | `Suspicious Activity` — meaningless |
| Good | `LSASS Process Access With Credential-Dumping Access Mask From Unsigned Image` |

Titles MUST be ≤ 120 characters and MUST be unique across the repository.

---

## 4. Schema

The full JSON Schema is at `tools/schema/rule.schema.json` and is applied in CI. This
section is the human-readable form.

### 4.1 Region 1 — Sigma standard fields

| Field | Req. | Notes |
|---|---|---|
| `title` | MUST | §3.3 |
| `id` | MUST | UUIDv4 |
| `status` | MUST | `experimental` \| `test`. `stable` MUST NOT be used in this repository (see [`00`](00-executive-summary.md) §5) |
| `description` | MUST | 1–3 sentences, plain language, states what fires and why it matters |
| `references` | MUST | ≥ 1 URL. Where the idea derives from prior work, that work MUST be cited |
| `author` | MUST | |
| `date` / `modified` | MUST / SHOULD | ISO 8601 |
| `tags` | MUST | `attack.<tactic>`, `attack.t<technique>` or `atlas.<tactic>`, `atlas.aml.t####`; plus `car.*`, `cve.*` where applicable |
| `logsource` | MUST | `product` / `service` / `category` |
| `detection` | MUST | Named selections + `condition` |
| `falsepositives` | MUST | Sigma-standard short list; the structured model is in `metadata` |
| `level` | MUST | `informational` \| `low` \| `medium` \| `high` \| `critical` — computed per §6 |
| `fields` | SHOULD | Fields the analyst needs surfaced in the alert |

### 4.2 Region 2 — Library metadata

```yaml
metadata:
  ref: DE-ATK-0042                    # MUST, unique
  durability: technique               # MUST — atomic|tool|technique|behavioural
  adversary_profile: [A, B]           # MUST — from 02-threat-model §3
  platforms: [Windows]                # MUST
  environment_assumptions:            # SHOULD
    - "Sysmon deployed with Event ID 10 enabled and LSASS not excluded"

  mitre:                              # MUST
    framework: attack                 # attack | atlas
    version: "19"
    tactics:
      - {id: TA0006, name: Credential Access}
    techniques:
      - {id: T1003.001, name: "OS Credential Dumping: LSASS Memory"}

  telemetry:                          # MUST, ≥1 entry
    - source: "Sysmon"
      identifier: "Event ID 10 (ProcessAccess)"
      default_state: "not-installed"
      enabling_config: "Deploy Sysmon with a config including ProcessAccess for lsass.exe; see docs/04 §4.2"
      fields_used: [SourceImage, TargetImage, GrantedAccess, CallTrace]
      volume_class: high              # low|medium|high|very-high
      retention_required_days: 90

  fallback_logsource:                 # SHOULD where primary is non-universal
    description: "Where Sysmon is absent, Windows Security 4656/4663 on the LSASS object with SACL configured"
    fidelity: reduced

  false_positives:                    # MUST, ≥1 entry
    - source: "EDR and DLP agents reading process memory"
      frequency: continuous
      discriminator: "SourceImage under %ProgramFiles% with a signature from an approved security vendor"
      handling: "Exclude by full path AND signer; maintain the approved-vendor list as data, not in rule logic"

  tuning:                             # MUST
    permitted: [...]
    forbidden: [...]                  # MUST be non-empty for any rule with tuning surface

  severity_model:                     # MUST
    base_impact: high
    confidence: medium
    modifiers:
      - "+1 if the target host is a domain controller or tier-0 asset"
      - "+1 if the source image is unsigned or resides in a user-writable path"
      - "-1 if the source account is an approved vulnerability scanner principal"

  triage:                             # MUST, ≥2 steps
    - step: 1
      question: "..."
      data: "..."
      if_yes: "..."
      if_no: "..."

  response:                           # MUST
    playbook: playbooks/PB-0003-credential-compromise.md
    soar_entrypoint: soar.playbooks.credential_access.handle_lsass_access
    automation_class: contain-with-approval   # observe|enrich|contain-auto|contain-with-approval

  validation:                         # MUST
    status: validated                 # validated | logic-reviewed
    atomic_tests: ["T1003.001-1", "T1003.001-3"]
    independent_implementations: 2
    notes: "..."

  review:                             # MUST
    owner: "Detection Engineering"
    interval_days: 180
    last_reviewed: 2026-08-30

  expressiveness:                     # SHOULD where Sigma is insufficient
    sigma_complete: false
    reason: "Requires aggregation over a 10-minute window with a distinct-count threshold"
    authoritative_implementation: conversions.splunk
```

### 4.3 Region 3 — Conversions

```yaml
conversions:
  splunk: |
    index=... sourcetype=... | ...
  sentinel_kql: |
    DeviceEvents | where ...
  elastic: |
    process where ...
```

Rules MUST carry at least one conversion. Rules whose `expressiveness.sigma_complete` is
`false` MUST carry the conversion named in `authoritative_implementation`.

---

## 5. Detection logic standards

**5.1 Positive selection first.** Logic MUST be structured as one or more positive
selections, then filters. A rule whose primary structure is a filter list MUST NOT be
merged; it is unreviewable and it fails silently as the environment changes.

**5.2 Field semantics.** Match the semantically correct field.

- Match on **image path**, not image name, where the distinction is available. Image name
  is fully adversary-controlled.
- Match on **parent image path** for parent-child logic; where only the name is available,
  state the weakness in `metadata.environment_assumptions`.
- For signed-binary logic, match on **signer subject**, not on file name or version.
- For network logic, prefer **destination FQDN plus JA4/JA3S** over IP where TLS metadata
  exists; IP-only matching is `atomic` durability and is out of scope per
  [`01`](01-methodology.md) §4.

**5.3 String matching.** Use the most constrained modifier that works:
`|startswith` and `|endswith` over `|contains`; `|contains` over `|re`. Regular
expressions MUST be justified in a comment, MUST be anchored, and MUST NOT contain
unbounded backtracking constructs — a catastrophic-backtracking regex in a SIEM rule is a
self-inflicted denial of service.

**5.4 Obfuscation handling.** Rules targeting command-line content MUST state their
`metadata.obfuscation_resistance` level:

| Level | Meaning |
|---|---|
| `none` | Matches literal strings only |
| `basic` | Survives case variation, quoting, and caret/backtick insertion |
| `moderate` | Additionally survives environment-variable substitution and simple concatenation |
| `strong` | Operates on a normalised or decoded representation (e.g. decoded base64, AMSI-provided script content) |

Rules at `none` targeting a technique with known trivial obfuscation MUST have a
compensating rule at `moderate` or above, or MUST document the gap.

**5.5 Time windows.** Any window MUST state length, alignment (sliding/tumbling), and
justification. Windows MUST NOT be chosen for query-performance convenience without
stating that as the reason.

**5.6 Thresholds.** Numeric thresholds MUST be justified. `> 10` with no explanation is
not acceptable. Acceptable justifications: an observed baseline distribution, a protocol
constraint, a documented product limit, or an explicit statement that the value is an
initial estimate requiring calibration — which is honest and therefore fine.

**5.7 Case sensitivity.** Rules MUST state case expectations for path and command-line
matching. Windows is case-insensitive; Linux and most cloud APIs are not. Getting this
wrong produces silent misses.

---

## 6. Severity model

Severity is computed, not asserted:

```
severity = clamp( base_impact + confidence_adjustment + Σ modifiers )
```

**Base impact** — the consequence if the alert is a true positive:

| Value | Meaning |
|---|---|
| `critical` | Tier-0 compromise, mass impact, or irreversible destruction imminent |
| `high` | Confirmed adversary capability with a direct path to critical assets |
| `medium` | Adversary activity with a plausible path to escalation |
| `low` | Reconnaissance or activity requiring substantial further steps |

**Confidence adjustment** — how strongly the observable implies malice:

| Confidence | Adjustment | Typical case |
|---|---|---|
| `high` | +1 | Behaviour has essentially no legitimate analogue (e.g. EDR service stopped by a non-management process) |
| `medium` | 0 | Legitimate analogues exist but are enumerable and discriminable |
| `low` | −1 | Legitimate analogues are common; value is corroborative |

**Modifiers** are context-dependent and MUST be expressed as rule metadata rather than
baked into logic, so that they can be evaluated at alert time against current asset and
identity data:

| Modifier | Δ |
|---|---|
| Target is tier-0 (DC, PAM, backup infrastructure, CA) | +1 |
| Account is privileged or holds a break-glass role | +1 |
| Source binary unsigned or in a user-writable path | +1 |
| Host is internet-facing | +1 |
| Correlates with an active alert on the same host/account within 60 min | +1 |
| Source is an approved scanner/deployment principal | −1 |
| Host is in the developer OU and the behaviour is a known developer pattern | −1 |

Severity MUST NOT be raised for framework-coverage reasons. Inflating severity to make a
technique look "covered at high confidence" corrupts triage prioritisation, which is the
one thing severity is for.

---

## 7. The RMM and dual-use tooling standard

Dual-use tooling — RMM agents, `PsExec`, `AnyDesk`, `rclone`, `curl`, `certutil`, WSL,
Python — is the single largest source of tuning damage in real programmes, because the
easy exclusion is also the exclusion the adversary wants.

Rules touching dual-use tooling MUST:

1. Reference an **approved-tool inventory** maintained as data (`data/approved_tools.yml`),
   not as inline rule logic;
2. Alert on tooling **outside** the inventory rather than attempting to characterise
   malicious use of tooling inside it;
3. Include in `tuning.forbidden` an explicit prohibition on blanket vendor or
   process-name exclusions;
4. Where a tool is inside the inventory, provide a second rule detecting **anomalous use**
   of it (unusual host, unusual hour, unusual peer, first-seen operator account).

This two-rule pattern — inventory-boundary rule plus anomalous-use rule — is used
throughout `detections/attack/` and is why the repository has more rules than techniques
in several tactics.

---

## 8. Cross-references and referential integrity

CI enforces:

- `metadata.response.playbook` resolves to an existing file under `playbooks/`.
- `metadata.response.soar_entrypoint`, where present, is an importable dotted path
  resolving to a callable in `soar/`.
- `metadata.validation.atomic_tests` entries exist in `tests/atomic/index.yml`.
- Every technique in `metadata.mitre.techniques` exists in the pinned framework version
  file (`data/attack_v19_techniques.json`, `data/atlas_techniques.json`).
- `metadata.ref` is unique.
- Sigma `id` is a valid, unique UUIDv4.
- Titles are unique.

The technique-existence check is the one that catches framework drift. When ATT&CK v19
renamed and re-parented techniques under the Defense Evasion split, this check produced a
concrete migration list rather than a vague concern.

---

## 9. Review criteria (human)

A reviewer approving a rule is attesting to the following. These are the questions asked
in review; they are not machine-checkable.

1. **Invariant.** Does the logic target something the technique *requires*, or something
   the demonstration tool *happened to do*?
2. **Evasion.** Name the cheapest modification that evades this rule. Is that cost
   acceptable? If the answer is "rename the binary", reject.
3. **Blind spot creation.** Does any permitted exclusion create a path an adversary can
   reach? Specifically: can an adversary place a file in an excluded directory, or run
   under an excluded account?
4. **Triage sufficiency.** Could a competent Tier 1 analyst with no context reach a
   verdict using only `metadata.triage` and the alert fields?
5. **Volume plausibility.** Given the reference environment, is the estimated alert volume
   survivable? An unstated volume estimate is grounds for rejection.
6. **Response proportionality.** Is `automation_class` appropriate to the blast radius of
   the response, per [`09`](09-soar-architecture.md) §5?
7. **Honesty.** Does anything in the rule claim more than the evidence supports —
   particularly `validation.status` and any FP rate figure?

---

## 10. Naming, style, and language

- YAML: 2-space indentation, no tabs, LF line endings, UTF-8, file ends with a newline.
- Keys in the order given in §4. The validator warns on reordering (non-blocking) because
  consistent ordering makes diffs readable.
- Prose fields use plain language and avoid marketing adjectives. "Sophisticated",
  "advanced", and "next-generation" MUST NOT appear in rule text.
- British or American spelling is acceptable, consistently within a file.
- Line length in prose fields SHOULD be ≤ 100 characters for diff readability.

---

## 11. Deprecation

Rules are retired, not deleted. Deleting a rule destroys the record of why it existed and
guarantees someone re-writes it.

```yaml
status: deprecated
metadata:
  deprecation:
    date: 2026-08-30
    reason: "Superseded by DE-ATK-0088, which detects the same behaviour via a normalised command line and survives environment-variable obfuscation"
    superseded_by: DE-ATK-0088
    retained_until: 2027-08-30
```

Deprecated rules move to `detections/_deprecated/` and are excluded from coverage
calculations. The exclusion is deliberate: leaving deprecated rules in the coverage
denominator is a common way coverage maps drift away from reality.

Grounds for deprecation:

| Ground | Example |
|---|---|
| Superseded | A better rule covers the same behaviour |
| Framework change | The mapped technique was removed or merged upstream |
| Telemetry gone | The data source is no longer collected |
| Precision failure | Sustained precision < 0.30 with no viable tuning |
| Behaviour extinct | The behaviour is no longer possible (patched, feature removed) |

"Too noisy" alone is not grounds for deprecation; it is grounds for rewrite. The
distinction matters because "too noisy" is usually a statement about the rule's
discriminators, not about the value of the behaviour it targets.

---

## 12. Definition of done

A rule is done when all of the following are true:

- [ ] Passes `tools/validate_rules.py --strict`
- [ ] All six contract clauses (§2) satisfied
- [ ] At least one conversion present and syntactically valid
- [ ] `metadata.validation.status` recorded with evidence, and at least two independent
      implementations tested where `validated` is claimed
- [ ] Triage block leads to a verdict without author consultation
- [ ] `tuning.forbidden` populated for any rule with a tuning surface
- [ ] Response playbook exists and references this rule back
- [ ] Severity computed per §6, not asserted
- [ ] Peer review complete against §9
- [ ] Generated documentation regenerated and committed
