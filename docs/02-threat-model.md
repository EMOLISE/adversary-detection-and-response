# 02 — Threat Model

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026

---

## 1. Purpose and approach

Detection content is only meaningful relative to an environment and an adversary. A rule
that is excellent in a 400-seat manufacturer with a flat network and no EDR is worthless
in a cloud-native software company, and vice versa. This document defines the reference
environment against which all 104 rules in this repository were designed, the adversary
profiles considered, and the prioritised list of behaviours that drove rule selection.

The reference environment is synthetic but not arbitrary. It is constructed as a
composite of the configurations most commonly encountered in mid-to-large enterprises, so
that the resulting detection content transfers with minimal modification. Where a rule
depends on a property of this environment, the dependency is stated in the rule's
`metadata.environment_assumptions` field.

The modelling approach combines three complementary methods:

- **Asset-centric** — start from what must not be lost, work backwards to the paths that reach it.
- **Adversary-centric** — start from documented adversary behaviour, work forwards to what it would look like here.
- **Control-centric** — start from the controls present, identify what they cannot see.

Used alone, each has a characteristic blind spot. Asset-centric modelling misses
opportunistic attacks on low-value assets used as beachheads. Adversary-centric modelling
misses novel behaviour. Control-centric modelling produces a list of gaps with no
prioritisation. Used together they intersect usefully.

---

## 2. Reference environment

### 2.1 Organisation profile

| Attribute | Value |
|---|---|
| Sector | Financial services (regulated), with a software engineering division |
| Employees | 6,500 |
| Geography | Three regions: North America, EU, APAC |
| Regulatory obligations | PCI DSS, SOX, GDPR, DORA, state breach notification laws |
| Security team | 24 FTE: 8 SOC analysts (2 tiers, follow-the-sun), 4 detection engineers, 4 IR, 3 threat intel, 3 security engineering, 2 GRC |
| SOC model | Hybrid — in-house Tier 2/3, outsourced Tier 1 out-of-hours |

The regulated-sector framing matters because it sets notification obligations that appear
in the playbooks' communication matrices, and because it justifies the retention periods
in [`04-telemetry-and-data-sources.md`](04-telemetry-and-data-sources.md) §6.

### 2.2 Estate

| Layer | Composition |
|---|---|
| Endpoints | 5,800 Windows 11 workstations, 900 macOS (engineering), 300 Linux workstations |
| Servers | 1,400 Windows Server 2019/2022, 2,100 Linux (RHEL 9, Ubuntu 22.04/24.04) |
| Identity | Hybrid — on-premises Active Directory (2 forests, 6 domains) synchronised to Entra ID; Okta for SaaS federation; 40 privileged accounts under PAM |
| Cloud | AWS (primary, 62 accounts under Organizations), Azure (secondary, 18 subscriptions), GCP (data science, 6 projects) |
| Containers | EKS (14 clusters), some ECS; internal platform on Kubernetes |
| SaaS | Microsoft 365, Salesforce, Workday, GitHub Enterprise Cloud, Atlassian Cloud, Slack |
| Network | Segmented into 6 zones; north-south inspection at egress; limited east-west visibility inside data centre zones |
| Remote access | Zero-trust access proxy for most apps; legacy VPN retained for 3 applications |

### 2.3 AI/ML estate

This is the part of the reference environment that most published threat models omit, and
it is where roughly 29% of this library's detection content applies.

| Component | Description | Exposure |
|---|---|---|
| Customer-facing assistant | RAG chatbot over public product documentation and authenticated account data | Internet-facing, unauthenticated tier + authenticated tier |
| Internal knowledge assistant | RAG over Confluence, SharePoint, Slack archives, ticketing | Internal, all employees |
| Agentic operations assistant | Tool-using agent with read access to monitoring, ticketing, and a constrained set of write actions (create ticket, acknowledge alert, run named runbook) | Internal, SRE and SOC users |
| Code assistant | IDE integration and a CI-integrated review bot | Engineering |
| Fraud scoring models | Classical ML (gradient boosted trees) scoring transactions in real time | Internal, high business impact |
| Document intelligence | OCR + extraction pipeline processing customer-uploaded documents | Processes untrusted input |
| Model registry & MLOps | MLflow registry, feature store, training pipelines on GPU nodes | Internal |
| LLM gateway | Central proxy for all model calls: routing, quota, logging, guardrails | Internal chokepoint |

The LLM gateway is the single most important architectural feature for detection purposes.
It is the chokepoint at which prompts, responses, tool calls, token counts, and model
routing decisions can all be observed in one place. An environment without such a
chokepoint is effectively undetectable for most ATLAS techniques, and the first
recommendation in [`06`](06-atlas-coverage-analysis.md) §3 is to create one.

### 2.4 Security controls present

| Control | Deployment | Detection-relevant limitations |
|---|---|---|
| EDR | 96% of endpoints, 89% of servers | Gaps: appliances, some Linux build agents, no coverage on unmanaged BYOD |
| SIEM | Enterprise, 90-day hot / 13-month cold | Ingest budget constrains verbose sources |
| Sysmon | 78% of Windows endpoints, config based on a public baseline | Non-uniform; version drift across estate |
| Identity protection | Entra ID Protection + Okta ThreatInsight | Risk signals available but under-used in correlation |
| Email security | Cloud gateway with detonation | Post-delivery clawback available |
| Network | NGFW at egress, TLS inspection on ~60% of traffic | Limited east-west; no full PCAP |
| CSPM/CNAPP | AWS + Azure; GCP partial | Alerting on posture, weak on runtime |
| DLP | Endpoint + email | High FP rate; largely tuned to compliance patterns |
| PAM | 40 privileged accounts, session recording | Break-glass accounts outside PAM by design |
| LLM guardrails | Input/output filters at the gateway | Content-based; evadable; see [`06`](06-atlas-coverage-analysis.md) §4 |

### 2.5 Known weaknesses (attacker-relevant)

These are the properties of the environment an adversary would exploit, and they drive
rule prioritisation more than any other input:

1. **East-west visibility inside data centre zones is poor.** Lateral movement between
   servers in the same zone is largely invisible at the network layer, which pushes
   lateral movement detection onto endpoint and authentication telemetry.
2. **Sysmon coverage is 78% and non-uniform.** Any rule depending on Sysmon must degrade
   gracefully to Windows Security Log equivalents. Every Sysmon-dependent rule in this
   repository carries a `fallback_logsource` block.
3. **Two AD forests with a trust.** Cross-forest trust abuse is in scope and
   under-instrumented.
4. **Legacy VPN retained for three applications.** A non-zero-trust path exists and is a
   likely initial access target.
5. **62 AWS accounts with inconsistent guardrails.** Cross-account role assumption is
   routine, making malicious assumption hard to distinguish without baselining.
6. **The agentic operations assistant can take write actions.** This is the highest-value
   AI target in the estate: a successful indirect prompt injection reaching it yields
   actions in production systems.
7. **The document intelligence pipeline processes untrusted customer input.** It is the
   most likely entry point for indirect prompt injection.
8. **Ingest budget constrains telemetry.** Verbose sources such as full DNS logging and
   Script Block Logging are enabled selectively, which is a real constraint on detection
   design rather than a hypothetical one.

---

## 3. Adversary profiles

Four profiles were modelled. Each is a composite of publicly documented behaviour, not an
attribution claim about any specific named group.

### 3.1 Profile A — Financially motivated intrusion operator (ransomware/extortion)

| Attribute | Assessment |
|---|---|
| Objective | Encryption and/or data-theft extortion; monetisation within days |
| Sophistication | Medium-high; commodity tooling used skilfully; hands-on-keyboard |
| Initial access | Purchased access, valid credentials, edge device exploitation, social engineering of help desk for MFA reset |
| Time to impact | 0.5–14 days from access to encryption; increasingly under 24h |
| Detection window | Narrow — the discovery and privilege escalation phase is the practical window |

Representative technique chain in this environment:

```
Valid Accounts (T1078) via purchased credentials, or
Exploit Public-Facing Application (T1190) against the legacy VPN
   ↓
Remote Services (T1021) / RMM tool installation (T1219)
   ↓
Account Discovery (T1087), Domain Trust Discovery (T1482),
Remote System Discovery (T1018)  ── the loudest phase
   ↓
OS Credential Dumping (T1003), Kerberoasting (T1558.003)
   ↓
Lateral movement to a domain controller / backup infrastructure
   ↓
Impair Defenses (TA0112: T1562.001 service stop, T1562.004 firewall,
   T1562.012 log deletion) ── high-fidelity, low-FP detection surface
   ↓
Inhibit System Recovery (T1490), Data Encrypted for Impact (T1486)
```

**Detection implication.** The discovery phase and the defence-impairment phase are the
two highest-yield detection surfaces. Discovery is high volume and low individual
fidelity, so it is detected volumetrically and by sequence rather than atomically.
Defence impairment is low volume and extremely high fidelity — legitimate administration
almost never stops an EDR service or clears a security event log — which is why the
Defense Impairment tactic has the highest telemetry-adjusted coverage in this library.

### 3.2 Profile B — State-aligned espionage operator

| Attribute | Assessment |
|---|---|
| Objective | Long-term access, collection of specific information |
| Sophistication | High; living-off-the-land; custom tooling reserved for late stages |
| Initial access | Spearphishing, supply chain, edge device zero-day, trusted relationship |
| Dwell target | Months to years |
| Detection window | Wide but low signal — every individual action resembles administration |

**Detection implication.** Atomic detections are close to useless here; this adversary's
individual actions are indistinguishable from administration. The productive surfaces are
(a) anomalies relative to a per-principal baseline, (b) rare-combination detections — a
process, host and account triple that has never co-occurred, (c) persistence mechanisms
that are rare in absolute terms across the estate. Rules aimed at this profile are marked
`metadata.adversary_profile: B` and generally have lower individual precision and higher
investigative value; they are routed to a hunt queue rather than the Tier 1 alert queue,
a distinction implemented in
[`08-metrics-and-program-management.md`](08-metrics-and-program-management.md) §5.

### 3.3 Profile C — Insider (malicious and negligent)

| Attribute | Assessment |
|---|---|
| Objective | Data theft (departure to competitor), fraud, or accidental exposure |
| Access | Legitimate, authorised, often to exactly the data being taken |
| Sophistication | Low to medium; occasionally high where the insider is technical staff |
| Detection window | Weeks — behaviour usually escalates before the exit |

**Detection implication.** Authentication and process telemetry contribute little. The
productive surfaces are data access volume relative to a role baseline, access to
repositories outside a person's project assignment, staging behaviour (archive creation
preceding transfer), and — for the technical insider — use of infrastructure access to
reach data outside the normal application path. Insider detection carries the highest
privacy and employment-law sensitivity of any category, so rules in this class require
named authorisation before deployment and are marked
`metadata.governance: requires_hr_legal_review`.

### 3.4 Profile D — AI-system-focused adversary

This profile does not exist in most published threat models and is treated as first-class
here.

| Attribute | Assessment |
|---|---|
| Objective | Varies: extraction of model IP, extraction of data reachable through the model, manipulation of model-driven decisions, abuse of agent capability to reach systems, cost imposition |
| Sophistication | Wide range — from opportunistic jailbreak attempts by ordinary users through to research-grade extraction attacks |
| Access requirement | Frequently *none beyond normal product use* — this is what makes the profile distinctive |
| Detection window | Varies; extraction attacks are volumetric and detectable, single-shot injection is not |

Sub-profiles:

**D1 — The opportunist.** An ordinary user attempting jailbreaks out of curiosity. High
volume, low impact. Important mainly because it sets the noise floor against which real
attacks must be distinguished, and because a detection tuned to catch D1 will drown the
SOC.

**D2 — The extractor.** Systematically queries a model to reconstruct training data,
determine membership, or train a proxy model (AML.T0005, AML.T0024). Detectable
volumetrically: the attack requires many queries with characteristic distributional
properties, which is a real invariant.

**D3 — The injector.** Places adversarial instructions in content that will be retrieved
or processed by an AI system — a document uploaded to the document intelligence pipeline,
a page indexed by RAG, a comment in a code repository read by the review bot
(AML.T0051.001, indirect prompt injection). This is the highest-impact sub-profile in this
environment because of the agentic operations assistant.

**D4 — The supply chain actor.** Publishes poisoned models or datasets, or registers
packages matching names the model hallucinates (AML.T0058, AML.T0060 — "slopsquatting").
Detected at artefact ingestion, not at inference.

Representative D3 chain in this environment:

```
Retrieval Content Crafting (AML.T0066) — adversarial instructions
embedded in a customer-uploaded PDF
   ↓
Document intelligence pipeline ingests and indexes the content
   ↓
An SRE asks the operations assistant a question whose retrieval
hits the poisoned chunk
   ↓
LLM Prompt Injection: Indirect (AML.T0051.001)
   ↓
AI Agent Tool Invocation (AML.T0053) — the agent calls a write-capable
tool it would not normally call in this context
   ↓
Either: Exfiltration via the tool's network reach, or a state change
in a production system (AML.T0048)
```

**Detection implication, and the central AI-security argument of this library.** Every
individual step above is either invisible or ambiguous *except one*: the agent invoking a
tool that is anomalous for the conversational context. Content inspection of the PDF is a
weak control (adversarial content is trivially rephrased); content inspection of the
prompt is a weak control (the injection is in retrieved context, not the user's prompt);
guardrails on the response are a weak control (the harmful effect is the tool call, not
the text). The tool invocation is where the abstraction becomes concrete and where a
crisp behavioural baseline exists. This is why the ATLAS rule set is weighted toward
`detections/atlas/execution/` and `detections/atlas/privilege-escalation/`.

---

## 4. AI system threat model (detail)

### 4.1 Trust boundaries

The critical modelling insight for LLM systems is that **the model's context window is a
single trust domain containing data of radically different provenance**. System prompt,
user input, retrieved documents, tool outputs, and conversation history are concatenated
into one sequence, and the model has no reliable mechanism to treat them with different
levels of authority.

```
┌─────────────────────────────────────────────────────────────────────┐
│                        MODEL CONTEXT WINDOW                         │
│                    ── one trust domain, mixed provenance ──         │
│                                                                     │
│  [system prompt]     ← trusted, authored by us                      │
│  [conversation]      ← semi-trusted, authenticated user             │
│  [user turn]         ← UNTRUSTED, directly adversary-controlled     │
│  [retrieved chunks]  ← UNTRUSTED, indirectly adversary-controlled   │
│  [tool outputs]      ← UNTRUSTED, may contain attacker content      │
│  [prior tool result] ← UNTRUSTED, may echo injected instruction     │
└─────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
                     ┌────────────────────────┐
                     │   TOOL INVOCATION      │  ← the security boundary
                     │   (the real boundary)  │     that actually holds
                     └────────────────────────┘
                                  │
              ┌───────────────────┼───────────────────┐
              ▼                   ▼                   ▼
        ticketing API       monitoring API      runbook executor
```

The consequence: **the tool invocation boundary is the only boundary that can be enforced
deterministically.** Everything above it is probabilistic. A security architecture that
places its controls above that line is relying on a probabilistic component to enforce a
security property, which is why guardrail-only approaches fail. A detection strategy that
places its detections *at* that line is measuring something real.

### 4.2 Assets

| Asset | Confidentiality | Integrity | Availability | Primary threat |
|---|---|---|---|---|
| Fraud model weights | High (IP) | Critical | High | Extraction (AML.T0024.002), evasion (AML.T0015) |
| Fraud model decisions | Medium | **Critical** | High | Evasion, poisoning (AML.T0020) |
| RAG corpus (internal) | High | High | Medium | Leakage via the assistant, poisoning |
| System prompts | Medium | High | — | Extraction (AML.T0056) |
| Agent tool credentials | **Critical** | Critical | High | Abuse via injection (AML.T0053) |
| Training data | High | Critical | Medium | Poisoning, membership inference (AML.T0024.000) |
| Inference budget | — | — | High | Cost harvesting (AML.T0034) |
| Model registry artefacts | Medium | **Critical** | High | Supply chain (AML.T0010.003) |

### 4.3 Prioritised AI threat scenarios

Ranked by (impact × likelihood) ÷ existing control strength:

| # | Scenario | ATLAS | Impact | Likelihood | Existing control | Priority |
|---|---|---|---|---|---|---|
| 1 | Indirect injection via uploaded document reaches the ops agent, triggering an unintended write action | T0051.001 → T0053 | High | Medium | Weak (content filters only) | **Critical** |
| 2 | RAG corpus poisoning causes the internal assistant to emit attacker-chosen guidance to employees | T0020 / T0066 | High | Medium | None | **Critical** |
| 3 | Fraud model evasion — crafted transactions scoring below threshold | T0015 / T0043 | High | Medium | Model monitoring only | **High** |
| 4 | Model extraction of the fraud scorer via systematic API querying | T0024.002 | High | Low-Medium | Rate limiting only | **High** |
| 5 | Data leakage — the internal assistant returns documents the asking user cannot access | T0057 | High | Medium | Retrieval-time ACL filtering (partial) | **High** |
| 6 | Poisoned model artefact promoted through the registry into production | T0010.003 / T0058 | Critical | Low | Signature checks (partial) | **High** |
| 7 | System prompt extraction exposing internal logic and tool schemas | T0056 | Medium | High | None | Medium |
| 8 | Cost harvesting via resource-intensive or agentic queries | T0034 | Medium | Medium | Quota (per-user only) | Medium |
| 9 | Slopsquatting — a hallucinated package name registered by an adversary and installed by the code assistant's suggestion | T0060 | High | Low-Medium | Dependency scanning | Medium |
| 10 | Membership inference against the fraud model revealing customer participation | T0024.000 | Medium | Low | None | Low-Medium |

Rules were written for scenarios 1–9. Scenario 10 is documented as an accepted gap with
rationale in [`06-atlas-coverage-analysis.md`](06-atlas-coverage-analysis.md) §7.

---

## 5. Prioritised behaviour list (rule selection driver)

The following behaviours drove ATT&CK rule selection. Priority is computed as described
in [`05-attack-coverage-analysis.md`](05-attack-coverage-analysis.md) §6:

`priority = (adversary_prevalence × environment_relevance × detectability) ÷ existing_control_strength`

| Rank | Behaviour | Technique(s) | Driver profile |
|---|---|---|---|
| 1 | Security service stop / tamper | T1562.001 | A |
| 2 | Shadow copy deletion & recovery inhibition | T1490 | A |
| 3 | LSASS process access from unexpected callers | T1003.001 | A, B |
| 4 | Anomalous service-ticket request volume | T1558.003 | A, B |
| 5 | Event log clearing / audit policy modification | T1562.002, T1070.001 | A, B |
| 6 | Suspicious parent-child chains from Office and browsers | T1204.002, T1566 | A, B |
| 7 | RMM tool installation outside approved inventory | T1219 | A |
| 8 | AD replication rights abuse (DCSync) | T1003.006 | A, B |
| 9 | Scheduled task / service creation with unusual binary paths | T1053.005, T1543.003 | A, B |
| 10 | Cross-forest / cross-account role assumption anomalies | T1482, T1550 | B |
| 11 | Encoded and obfuscated PowerShell execution | T1059.001, T1027 | A, B |
| 12 | Credential material access in cloud metadata services | T1552.005 | A, B |
| 13 | Archive staging preceding egress | T1560, T1074 | A, B, C |
| 14 | Anomalous authentication geography/impossible travel | T1078.004 | A, B |
| 15 | Web shell indicators on internet-facing servers | T1505.003 | A, B |
| 16 | Container escape and privileged pod creation | T1611 | A, B |
| 17 | Mass file access relative to a role baseline | T1005, T1213 | C |
| 18 | Persistence via WMI subscription and COM hijack | T1546.003, T1546.015 | B |
| 19 | BITS / LOLBin download activity | T1197, T1105 | A, B |
| 20 | Identity provider policy modification | T1556, T1098 | A, B |

---

## 6. Explicitly out of scope

Stating what a threat model excludes is part of the model. The following are out of scope
for this library, with reasons:

| Out of scope | Reason |
|---|---|
| Physical intrusion | No telemetry modelled; would require badge/CCTV integration |
| OT/ICS environments | Not present in the reference environment; ATT&CK for ICS not used |
| Mobile device compromise | MDM telemetry not modelled |
| Denial of service (network layer) | Handled by an upstream provider; not a SIEM detection problem |
| Supply chain compromise of the SIEM/EDR itself | Modelled as an assumption of trust; noted as a residual risk |
| Nation-state zero-day against the hypervisor | Accepted risk; no realistic detection at this programme's maturity |

---

## 7. Assumptions and their fragility

| # | Assumption | If false |
|---|---|---|
| 1 | EDR telemetry is trustworthy and not tampered with | Defence-impairment rules become the primary control; §3.1 chain detection degrades to authentication telemetry only |
| 2 | Time is synchronised across the estate within 5 seconds | All sequence- and window-based rules degrade; correlation becomes unreliable |
| 3 | Asset inventory is 85%+ accurate | Severity weighting by asset criticality mis-fires; triage step ordering degrades |
| 4 | The LLM gateway sees all model calls | ATLAS coverage drops to near zero; direct SDK calls bypass every AI detection |
| 5 | Identity data (group membership, privileged status) is available to the SIEM at query time | Roughly one third of rules lose their severity modifier |
| 6 | The SOC can action a P1 within 15 minutes 24×7 | Automated containment policy in [`09`](09-soar-architecture.md) §5 must be widened |

Assumption 4 is the most fragile and the most consequential. It is the reason the LLM
gateway is treated as a security control rather than as a platform convenience, and the
reason [`10-deployment-guide.md`](10-deployment-guide.md) §4 makes gateway enforcement —
network-level blocking of direct model endpoints — a prerequisite for the ATLAS rule set
rather than an optional hardening step.
