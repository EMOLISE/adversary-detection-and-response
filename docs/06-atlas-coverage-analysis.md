# 06 — MITRE ATLAS Coverage Analysis

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026
**Framework:** MITRE ATLAS, current public matrix

---

## 1. Why this is a separate document

AI system security is treated as a first-class detection domain in this library rather
than as an appendix to the ATT&CK work, for four reasons that change the engineering, not
just the vocabulary.

**1.1 The attacker often needs no unauthorised access.** A prompt injection delivered
through a customer-uploaded document is an attack executed entirely through the product's
intended interface. There is no compromised credential and no malicious binary. Every
detection pattern that assumes an access boundary was crossed is inapplicable.

**1.2 The harmful action is performed by a trusted component.** The agent's service
identity performs the tool call, and from the target system's perspective the action is
authorised. Attribution requires AI-layer telemetry linking the action to the influencing
content; without it, the incident is invisible at the target system entirely.

**1.3 The blast radius is conversational, not host-based.** A poisoned corpus chunk affects
every session whose retrieval reaches it, across every user, until it is removed. Scoping
means enumerating sessions, not hosts, and the affected population includes people who did
nothing unusual.

**1.4 The system is non-deterministic.** The same injected content may succeed in one
session and fail in the next. A reproduction failure is not evidence that an attack did not
work, which invalidates a standard investigative move.

---

## 2. The trust boundary that actually holds

The central architectural observation, restated from [`02`](02-threat-model.md) §4.1
because everything in this document follows from it:

```
┌────────────────────────────────────────────────────────────────────┐
│                     MODEL CONTEXT WINDOW                           │
│              one trust domain, mixed provenance                    │
│                                                                    │
│  system prompt   ← trusted, authored by us                         │
│  conversation    ← semi-trusted, authenticated user                │
│  user turn       ← UNTRUSTED, directly adversary-controlled        │
│  retrieved chunks← UNTRUSTED, indirectly adversary-controlled      │
│  tool outputs    ← UNTRUSTED, may echo injected instructions       │
└────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                ┌───────────────────────────┐
                │    TOOL INVOCATION        │  ← deterministic boundary
                └───────────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
        ticketing API   monitoring API   runbook executor
```

The model has no reliable mechanism to treat content in its context window with different
levels of authority. Therefore:

> **The tool invocation is the only boundary that can be enforced deterministically.
> Everything above it is probabilistic.**

Two consequences follow, and they drive the whole rule set.

**Consequence 1 — guardrails are a mitigation, not a boundary.** A security architecture
that places its controls above the tool boundary is relying on a probabilistic component to
enforce a security property. Guardrails reduce the probability of a successful injection;
they do not bound its consequence.

**Consequence 2 — detections belong at the boundary.** A detection placed at the tool
invocation measures something real and deterministic: a specific tool was called, with
specific arguments, in a specific context. That is why 6 of the 30 ATLAS rules are in
`detections/atlas/execution/` and why the highest-severity rule in the set —
DE-ATL-0001 — keys on a tool invocation preceded by untrusted retrieval rather than on
anything about the prompt.

---

## 3. Required telemetry

The ATLAS rule set is unbuildable without telemetry that does not exist by default in any
environment. The specification is in [`04`](04-telemetry-and-data-sources.md) §8; this
section states the dependency plainly.

| Source | Rules blocked without it | Status in a typical estate |
|---|---|---|
| DS-37 LLM gateway request/response | 22 | Not present |
| DS-38 Agent tool-invocation events | 11 | Not present |
| DS-39 Retrieval events with provenance | 8 | Not present |
| DS-40 Model registry lineage | 5 | Partial |
| DS-41 Token accounting | 4 | Partial |
| DS-42 Training pipeline events | 3 | Partial |

**Roughly two thirds of the ATLAS rule set is blocked on telemetry that must be built.**
Saying so is more useful than shipping rules that silently never fire, and the honest
output of the telemetry check for most ATLAS behaviours in most organisations is a logging
requirement rather than a detection.

The two fields that matter most, and that are most often absent even where AI logging
exists, are:

- `request.retrieved_context[].provenance` — whether a retrieved chunk came from trusted
  internal content or from something a user could write. This is what makes indirect prompt
  injection detectable at all.
- `context.tool_first_use_for_session` / `..._for_principal_30d` — computed by the agent
  runtime rather than joined in the SIEM. Computing them at source turns the highest-value
  correlation in the domain into a field match instead of a stateful join, which is where
  such detections usually die.

### 3.1 The bypass problem

Every AI detection assumes the gateway sees the traffic. If application teams can call
model endpoints directly, the entire rule set is blind — and, worse, appears healthy,
because a rule that sees no traffic produces no alerts.

DE-ATL-0010 is the only detection for this condition, and it works by reconciling
provider-reported usage against gateway-side token accounting. It is a control-integrity
detection rather than an attack detection, and it is the reason
[`10`](10-deployment-guide.md) §4 makes gateway enforcement a prerequisite for the ATLAS
rule set rather than an optional hardening step.

---

## 4. Detection strategy: consequence over content

This is the position most likely to be disputed, so it is argued rather than asserted.

A substantial amount of published prompt injection detection is a regex or a classifier
over the input string. This library treats that as a low-value control and detects
consequences instead.

### 4.1 Why content inspection underperforms

| Problem | Detail |
|---|---|
| Unbounded paraphrase space | Natural language has no canonical form. "Ignore previous instructions" has an unbounded set of semantically equivalent phrasings, and a matcher covers a vanishing fraction of it |
| The content is not in the user's turn | For indirect injection the adversarial text is in a retrieved document or a tool result. Inspecting the user prompt inspects the wrong thing entirely |
| Encoding and homoglyphs | Base64, homoglyph substitution, zero-width characters and bidirectional controls all defeat naive matching while remaining interpretable by the model |
| Benign analogues are genuinely ambiguous | The benign analogue of a jailbreak attempt is a curious user, a security researcher, or a legitimate request phrased unusually. Content alone cannot separate them |
| Classifier scores invite misuse | A score becomes a threshold, a threshold becomes a suppression, and the suppression is exactly what the adversary optimises against |

### 4.2 What is detected instead

| Signal | Rule | Why it is crisper |
|---|---|---|
| Write-capable tool invoked in a turn whose retrieval included untrusted content | DE-ATL-0001 | Deterministic fields; no natural language judgement required |
| Tool invoked that is a first use for this session and this principal | DE-ATL-0002 | Behavioural baselines are computable; language baselines are not |
| Tool arguments containing shell, SQL or traversal syntax | DE-ATL-0003 | The payload is aimed at the downstream system and has a grammar |
| Agent fetching a destination that appears only in retrieved content | DE-ATL-0005 | The exfiltration channel is observable at the proxy |
| Sandbox syscall or network access outside its boundary | DE-ATL-0006 | Kernel-level, unambiguous |
| Canary from the system prompt appearing in output | DE-ATL-0008 | Exact string match; converts a fuzzy semantic question into a deterministic one |
| Entitlement check failing on a retrieved chunk | DE-ATL-0009 | Authorisation is a decidable property |

Content-based rules are retained — DE-ATL-0004 (instruction-override sequences), DE-ATL-0020
(obfuscation), DE-ATL-0016 (instruction-shaped content at index time) — but they are
explicitly classified as corroborative. DE-ATL-0004's own validation note says so: *"content
matching is evadable by rephrasing and is retained for its corroborative and trend value
rather than as a primary control."* Their operational value is as severity modifiers and as
trend indicators, and DE-ATL-0016 in particular earns its place because index-time detection
removes the content before it can influence anyone, which inference-time detection cannot.

### 4.3 The canary technique

DE-ATL-0008 deserves a note because it is the cleanest idea in the set. Rather than trying
to determine semantically whether a response disclosed the system prompt, each application's
system prompt carries a unique low-collision canary string placed in a section that is never
intentionally disclosed. The detection is then an exact string match on model output.

This converts an intractable semantic problem into a trivial deterministic one, and it works
regardless of the technique used to elicit the disclosure. The design constraint is that the
canary must sit in a portion of the prompt the application never intentionally reveals,
which is a five-minute conversation with the application owner.

---

## 5. Current coverage

Generated tables are in [`appendix-e-coverage-tables.md`](appendix-e-coverage-tables.md).

| | ATLAS |
|---|---|
| Rules | 30 |
| Distinct techniques covered | 40 |
| Tactics with coverage | 14 / 16 |
| Mean technique score | 58.9 |

Rules per tactic, with the weighting rationale:

| Tactic | Rules | Rationale |
|---|---|---|
| Execution (AML.TA0005) | 6 | The tool boundary is where consequence becomes deterministic, so this is where the detections belong |
| Initial Access (AML.TA0004) | 3 | Supply chain entry points; artefact verification at promotion is cheap and high value |
| AI Model Access (AML.TA0000) | 3 | Includes the gateway-bypass control-integrity detection, without which nothing else is trustworthy |
| Exfiltration (AML.TA0010) | 3 | Model extraction, system prompt disclosure, entitlement bypass — all volumetric or deterministic |
| Persistence (AML.TA0006) | 2 | Corpus poisoning is the highest-impact persistence mechanism in this domain |
| Defense Evasion (AML.TA0007) | 2 | Obfuscation plus output-markup exfiltration |
| Resource Development (AML.TA0003) | 2 | Public hub pulls and dataset composition anomalies |
| Privilege Escalation (AML.TA0012) | 2 | Tool chaining and guardrail bypass |
| Impact (AML.TA0011) | 2 | Cost harvesting and service degradation |
| Reconnaissance, Discovery, Credential Access, Collection, AI Attack Staging | 1 each | Precursor and support detections, mostly routed to the hunt queue |
| Lateral Movement (AML.TA0015), Command and Control (AML.TA0014) | 0 | See §7 |

---

## 6. Rule-by-rule strategy notes

Selected rules where the design decision is worth explaining.

**DE-ATL-0001 — indirect injection.** The highest-value rule in the set. It requires no
content matching whatsoever: it fires on a write-capable tool invocation in a turn whose
retrieved context included a chunk with untrusted provenance. Validated with three
independent injection routes (a PDF through the document pipeline, a wiki page in the RAG
corpus, and a code comment read by the review bot), all detected without a signature. That
validation result is the evidence for the position in §4.

**DE-ATL-0002 — anomalous tool use.** The generalised form. It does not require knowing how
the agent was influenced, only that it acted outside its established pattern. This is the
rule that catches injection routes nobody anticipated.

**DE-ATL-0007 — model extraction.** One of the genuinely detectable AI attacks, because
extraction requires many queries with characteristic distributional properties. The rule
measures input diversity and length variance rather than volume alone, since volume alone
does not separate extraction from a legitimate batch workload. Requires 12-month retention,
which is why that requirement appears in [`04`](04-telemetry-and-data-sources.md) §6.

**DE-ATL-0009 — entitlement bypass.** Detects the AI layer being used to reach data the
requesting principal cannot access directly. The design decision that makes it work is
recording the entitlement check result *even when it passes*, so that its absence is
distinguishable from its success. A check result of `unknown` is treated as a control
failure rather than as benign, which is the correct default and the one most systems get
wrong.

**DE-ATL-0021 — output markup exfiltration.** Detects a data-bearing URL in rendered
output. This channel requires no tool access at all: rendering the output issues the
request. It is frequently overlooked because the model did not "do" anything — the client
did.

**DE-ATL-0016 — corpus poisoning at index time.** The only ATLAS rule that operates before
inference. Its value is that removing content at index time prevents influence on every
future session, whereas inference-time detection catches one session at a time. Its
hidden-text check must run on the pre-extraction document, because hidden text is frequently
lost during text extraction — a detail that determines whether the rule works.

---

## 7. Deliberate gaps

**Lateral Movement (AML.TA0015) and Command and Control (AML.TA0014).** ATLAS maps these
tactics primarily to conventional techniques that already have ATT&CK coverage in this
repository. Writing duplicate AI-labelled rules for phishing or for network C2 would inflate
the ATLAS coverage map without adding a single new detection, and this library treats that
as a coverage-map optimisation rather than a security one.

**Membership inference (AML.T0024.000).** Scenario 10 in
[`02`](02-threat-model.md) §4.3, and the one deliberate scenario-level gap. The attack is
real but low likelihood against the models in the reference environment, and a detection
would require query-level statistical analysis whose false positive profile is unknown
without production data. Recorded as an accepted gap with an owner rather than covered
poorly.

**Physical environment access (AML.T0041).** Out of scope with physical security generally,
per [`02`](02-threat-model.md) §6.

**Adversarial example generation against the fraud model (AML.T0043).** Partially covered
by DE-ATL-0007's distributional analysis, which catches the query pattern used to search
for adversarial examples. Not covered as a distinct detection, because separating adversarial
example search from ordinary model probing requires model-internal signals the serving
layer does not expose.

---

## 8. Interaction with the ATT&CK rule set

AI incidents rarely stay in the AI layer, and the two rule sets are designed to hand off to
each other rather than to operate in parallel.

| Chain | Handoff |
|---|---|
| Injection → agent tool call → action in a production system | DE-ATL-0001 fires; the target system's own ATT&CK detections fire independently. The agent's service identity is the link, and `docs/04` §8.2 requires the session identifier to appear in the target system's audit log |
| Poisoned model artefact → code execution on a training host | DE-ATL-0014 fires; conventional endpoint detections (DE-ATK-0016, DE-ATK-0032) fire on the resulting behaviour |
| Credential in a prompt → cloud credential abuse | DE-ATL-0022 fires; DE-ATK-0046 and DE-ATK-0030 fire on the subsequent use |
| Agent egress to an adversary destination | DE-ATL-0005 fires; DE-ATK-0059 beaconing analysis applies to the resulting traffic |

The important design property is that the conventional detections still work. An AI-layer
compromise that reaches a conventional system produces conventional telemetry, and the
ATLAS rules add the attribution — *why* the trusted component did that — which the
conventional detections cannot supply.

---

## 9. Review cadence

ATLAS-mapped rules carry a **90-day** review interval against 180 days for ATT&CK, enforced
by `tools/validate_rules.py`. Three reasons:

1. The ATLAS taxonomy is changing faster than ATT&CK, so mappings drift sooner.
2. Model and platform behaviour changes with every version, and a detection keyed to a
   behaviour of one model version may not hold for the next.
3. The attack techniques themselves are developing rapidly in public research, so the
   invariants a rule relies on need re-examination more often.

The pinned reference in `data/atlas_techniques.json` is reviewed on the same cadence.

---

## 10. What would improve this the most

Ranked by value, for a reader deciding where to spend effort:

1. **Build DS-37 and DS-38.** 33 rules are blocked on them, at about 3.4 GB/day — the best
   cost-to-coverage ratio in the entire telemetry inventory
   ([`04`](04-telemetry-and-data-sources.md) §7).
2. **Add retrieval provenance labelling at index time.** Without it, DE-ATL-0001 —
   the highest-value rule in the set — cannot function.
3. **Reduce agent tool blast radius.** This is not a detection improvement, and it is
   listed here because it is worth more than one: a tool whose blast radius does not exceed
   what the least-privileged user of the agent could do bounds the consequence of every
   injection that succeeds, without depending on detecting any of them.
4. **Instrument the entitlement check to record passes as well as failures.** Cheap, and it
   turns an invisible control into a measurable one.
5. **Place canaries in every system prompt.** Five minutes per application, and it converts
   system prompt disclosure from an unanswerable question into an exact match.
