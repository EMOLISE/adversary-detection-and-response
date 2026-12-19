# Appendix A — Glossary

Terms are defined as they are used in this repository. Where a term is used loosely in the
industry, the definition here states the narrower sense intended, because several of these
distinctions carry engineering consequences elsewhere in the documentation.

---

## Detection engineering

**Analytic** — A query executed against telemetry to identify a behaviour. The query body
alone; a *rule* is an analytic plus its operational contract.

**Atomic (durability)** — A detection keyed to a specific artefact such as a hash, domain or
mutex. Evaded by changing the artefact. Not used in this repository; indicator matching is a
threat intelligence platform function.

**Behavioural (durability)** — A detection keyed to an objective that requires a class of
action, such as the volumetric relationship in Kerberoasting. The most durable class, with an
expected useful life measured in years.

**Benign analogue** — A legitimate phenomenon producing the same observable as the targeted
behaviour. Enumerated in every rule's false positive model, with a discriminator for each.

**Blast radius** — How many entities are affected if an action is wrong. One of the two
inputs to automation authority, with reversibility.

**Detection contract** — The six clauses every rule in this repository satisfies: intent,
telemetry, fidelity, actionability, response and evidence. Defined in
[`03`](03-detection-engineering-standards.md) §2 and CI-enforced.

**Discriminator** — The field or condition separating a benign analogue from the targeted
behaviour. A false positive entry without one is not a model, it is an observation.

**Durability** — The expected useful life of a detection, determined by how close its logic
sits to something the technique requires rather than something the demonstration tool
happened to do. Values: atomic, tool, technique, behavioural.

**False positive model** — The structured enumeration of benign analogues, discriminators,
permitted tuning and forbidden tuning. Authored *before* the detection logic, because doing
so changes the logic that gets written.

**Forbidden tuning** — Exclusions that must never be applied, recorded on the rule. The most
operationally important field in the schema, because the most common way a good rule is
destroyed is an exclusion added under alert-volume pressure that happens to cover a path the
adversary controls.

**Invariant** — Something that must remain true for a technique to work at all. The best
detections are written against invariants, because evading them requires abandoning the
technique.

**Logic-reviewed** — Evidence level: authored against documented field semantics and reviewed
against sample events, but the behaviour was not executed. Distinguished from *validated*.

**Nominal coverage** — Coverage counted by rules mapped to techniques, without discounting
for telemetry availability or durability. Reported for comparison, not relied upon.

**Prevalence** — How many hosts or principals in the estate have seen an indicator. The
single most useful enrichment available and consistently under-used.

**Rule** — An analytic plus its complete operational contract: telemetry preconditions,
false positive model, triage procedure, response binding and validation evidence.

**Technique (durability)** — A detection keyed to how a technique must work. Expected useful
life measured in months to years.

**Telemetry-adjusted coverage** — Coverage discounted for rules whose data sources are off by
default. The honest number, because a rule that cannot fire is indistinguishable from a
well-tuned one.

**Tool (durability)** — A detection keyed to a named tool's default behaviour. Evaded by
changing tools. Expected useful life measured in weeks to months.

**Validated** — Evidence level: the behaviour was executed and the rule confirmed to match,
with **at least two independent implementations**. CI-enforced.

---

## Response and incident management

**Automation class** — The authority level for a response action: `observe`, `enrich`,
`contain-auto`, or `contain-with-approval`. Derived from blast radius and reversibility, not
from detection confidence.

**Change gate** — A playbook step that halts when an approved change record explains the
activity. Halting is a success, not a failure.

**Confused deputy** — A component with broader permissions than its caller performing an
action on the caller's behalf that the caller could not perform directly. The structural
privilege escalation path in agent architectures.

**Eviction** — Removal of all adversary access, verified per CP-06: persistence removed,
credentials rotated, access paths closed, monitoring clean for 14 days, and an estate-wide
hunt for the adversary's behaviours completed.

**Governance gate** — A mandatory halt pending HR and Legal authorisation, applied to insider
investigations. The only gate of its kind in the framework.

**Hunt queue** — The destination for detections whose value is corroborative rather than
actionable. Precision is not the governing metric there.

**Idempotency key** — `action:target:alert_fingerprint`. Prevents a repeated action within a
run from executing twice.

**Movement graph** — Hosts and accounts as nodes, authentications and remote executions as
edges. Built in both directions; building in one direction only misses the entry vector.

**Credential exposure set** — Every host where any account in the movement graph has valid
credentials. Almost always larger than the graph, and containment scoped to the graph alone
leaves the adversary the remainder.

**Reversibility** — How expensive an action is to undo: trivial, moderate, hard,
irreversible. The second input to automation authority.

**Tier-0** — Assets whose compromise implies compromise of the identity plane: domain
controllers, PAM infrastructure, certificate authorities, backup infrastructure.

---

## Frameworks

**ATT&CK** — MITRE ATT&CK®. This repository uses Enterprise **v19** (28 April 2026), which
split Defense Evasion into **Stealth (TA0005)** and **Defense Impairment (TA0112)**, giving
15 tactics, 222 techniques and 475 sub-techniques.

**ATLAS** — MITRE ATLAS™, the adversarial threat landscape for AI systems. Includes tactics
with no ATT&CK equivalent: **AI Model Access (AML.TA0000)** and **AI Attack Staging
(AML.TA0001)**.

**CSF 2.0** — NIST Cybersecurity Framework 2.0. Six Functions: Govern, Identify, Protect,
Detect, Respond, Recover. Playbook steps carry its Subcategory identifiers.

**Community Profile** — A CSF 2.0 artefact tailoring the framework to a use case. NIST SP
800-61r3 is the incident response Community Profile.

**Defense Impairment (TA0112)** — ATT&CK v19 tactic covering actions that disable a security
control. Distinguished from Stealth: impairment stops the control working, stealth avoids a
working control. Impairment has almost no benign analogue, which makes it the
highest-fidelity detection surface available.

**Sigma** — A vendor-neutral detection rule format. Used here as the authoring format, not
the deployment format; roughly 40% of these rules exceed what Sigma expresses cleanly and
carry a native implementation as authoritative.

**SP 800-61r3** — NIST Special Publication 800-61 Revision 3 (April 2025), which reframed
incident response from the r2 four-phase lifecycle into a CSF 2.0 Community Profile organised
by the six Functions.

**Stealth (TA0005)** — ATT&CK v19 tactic covering avoidance of detection by a functioning
control. Formerly part of Defense Evasion.

---

## AI systems

**Agent runtime** — The component that executes tool calls a model requests. The location of
the only deterministically enforceable trust boundary in an LLM system.

**Canary (system prompt)** — A unique low-collision string placed in a section of a system
prompt that is never intentionally disclosed. Converts a semantic question — did the model
reveal its instructions? — into an exact string match.

**Context window** — The sequence of tokens a model conditions on. A single trust domain
containing content of radically different provenance, which is the root cause of prompt
injection.

**Direct prompt injection** — Adversarial instructions in the user's own input.

**Indirect prompt injection** — Adversarial instructions in content the model retrieves or
receives from a tool, rather than in the user's input. The higher-impact variant, because
the victim is not the attacker.

**LLM gateway** — A central proxy through which all model calls pass. The chokepoint at
which prompts, responses, tool calls and token accounting are observable in one place. Its
absence makes most ATLAS detection impossible.

**Provenance (retrieval)** — Whether a retrieved chunk originates from trusted internal
content or from something a user could write. The single most valuable field in the AI
telemetry schema.

**RAG** — Retrieval-augmented generation. A model conditioned on documents retrieved at query
time.

**Slopsquatting** — Registering a package name that models commonly hallucinate, so that a
developer following a model's suggestion installs the adversary's package.

**Tool invocation** — The point at which a model's output becomes an action in another
system. The security boundary that actually holds.

---

## Telemetry

**Data source** — A stream of security-relevant events. Each carries a default state, an
enabling configuration, a volume class and a retention requirement in this repository.

**Default state** — Whether a source is collected without configuration: `enabled`,
`partial`, `disabled`, `not-installed`, or `not-present`. Anything other than `enabled`
requires an `enabling_config` on the rule.

**Heartbeat monitoring** — Per-source, per-host confirmation that telemetry is still
arriving. Not optional: a silent source and a source with no malicious activity produce
identical output.

**OriginalFileName** — A PE version resource field that survives file renaming. Materially
more durable than matching an image name.

**Script Block Logging** — Windows PowerShell event 4104, which records script content
*after* deobfuscation. The highest-value Windows telemetry for detecting obfuscated
execution.

**Volume class** — The relative ingest cost of a source: `very-low` through `very-high`.
Feeds the cost model and the onboarding prioritisation.
