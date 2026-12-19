# PB-0012 — AI System Compromise

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0 · **Threat model:** MITRE ATLAS

---

## 1. Scope and triggers

Covers compromise or abuse of deployed AI systems: prompt injection reaching a consequential
action, agent tool abuse, model extraction, data leakage through retrieval, guardrail bypass,
corpus poisoning, and inference-cost abuse.

**Invoked by** DE-ATL-0001 through DE-ATL-0028 excluding the supply chain rules, which use
[PB-0013](PB-0013-ai-supply-chain-compromise.md).

---

## 2. What makes this playbook different

Four properties distinguish AI system incidents from every other class in this repository,
and each changes the response.

**2.1 The attacker frequently needs no unauthorised access.** A prompt injection delivered
through a customer-uploaded document is an attack executed entirely through the product's
intended interface. There is no compromised credential to disable and no malicious binary to
quarantine. Containment operates on capability — which tools an agent may call, which
corpora are retrievable — rather than on access.

**2.2 The harmful action is taken by a trusted component.** The agent's service identity
performs the tool call. From the target system's perspective, the action is authorised and
legitimate. Attribution requires the AI-layer telemetry to link the action back to the
influencing content, and without that telemetry the incident is invisible at the target
system.

**2.3 The blast radius is conversational, not host-based.** A poisoned corpus chunk affects
every session whose retrieval reaches it, across every user, until it is removed. Scoping
means enumerating sessions, not hosts, and the affected population may include people who
never did anything unusual.

**2.4 Model behaviour is not deterministic.** The same injected content may succeed in one
session and fail in another. "It did not work when we tested it" is not evidence that it did
not work when the adversary tried it, and a reproduction failure does not close the incident.

---

## 3. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | LLM gateway logging per `docs/04` §8.1, including retrieved-context provenance | DE.CM-01 | The incident is not detectable and not investigable |
| P2 | Agent tool-invocation logging per `docs/04` §8.2 | DE.CM-01 | Cannot link an action to the content that caused it |
| P3 | Retrieval events with chunk identity and provenance | DE.CM-01 | Cannot identify the poisoned content or its reach |
| P4 | Ability to disable individual tools or tool classes at runtime | RS.MI-01 | Containment requires taking the whole application down |
| P5 | Ability to remove a chunk or source from the retrieval index without a full re-index | RS.MI-01 | Poisoned content persists through the incident |
| P6 | Agent actions are logged in the target systems with the originating session identifier | RS.AN-06 | Cannot enumerate what to reverse |
| P7 | Gateway enforcement — direct model endpoints blocked from application networks | PR.IR-01 | Detection coverage is unknown and probably partial |

Preconditions P1 to P3 do not exist by default in any environment. They must be built, and
[`docs/04`](../docs/04-telemetry-and-data-sources.md) §8 specifies them precisely for that
reason.

---

## 4. Severity

| Condition | Severity |
|---|---|
| Injection or jailbreak attempt, unsuccessful | P4 |
| Successful guardrail bypass, no tool call and no data disclosure | P3 |
| System prompt or tool schema disclosed | P3 |
| Model extraction pattern observed | P2 |
| Data disclosed to a principal not entitled to it | **P1** |
| Injection resulting in a write, execute, or network tool invocation | **P1** |
| Poisoned content in a production retrieval corpus | **P1** |
| Agent action taken against a production system under adversary influence | **P1** |

---

## 5. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Investigation | Lead Investigator | IC | AI Platform Engineering | — |
| Session and corpus scoping | AI Platform Engineering | IC | Data Owners | — |
| Tool capability restriction | AI Platform Engineering | IC | Application Owner | Users |
| Corpus quarantine | AI Platform Engineering | IC | Data Owner | Users |
| Action reversal in target systems | Responder | IC | Target System Owner | Users |
| Data exposure assessment | Lead Investigator | IC | Legal, Privacy | Data Owner |
| Model or guardrail change | AI Platform Engineering | Application Owner | IC | Users |

---

## 6. Detection and analysis

**Step 1 — Establish the influence path** *(RS.AN-03)*

Reconstruct, in order:

1. the tool invocation or disclosure that constitutes the harm;
2. the model turn that produced it, from the gateway event;
3. the context of that turn — user prompt, conversation history, retrieved chunks, prior
   tool results;
4. which context element carried the adversarial content;
5. how that element entered the system.

Step 4 is the crux, and it is answerable only with retrieved-context provenance in the
gateway event. Without it, the investigation stops at "the model did something unexpected",
which is not an incident conclusion.

**Step 2 — Determine the injection vector** *(RS.AN-03)*

| Vector | Evidence | Reach |
|---|---|---|
| Direct — user's own prompt | Adversarial content in the user turn | One session; the user is the actor |
| Indirect via retrieval | Untrusted-provenance chunk preceding the action | Every session retrieving that chunk |
| Indirect via tool output | Adversarial content in a prior tool result | Sessions calling that tool against that data |
| Indirect via attachment | Content in a user-supplied document | The processing session and anything it wrote |
| Corpus poisoning | Instruction-shaped content indexed | Every session, until removed |

**Step 3 — Scope the affected session population** *(DE.AE-03)*

For an indirect vector, this is the critical scoping step and it has no analogue in
conventional incident response. Query the retrieval logs for every session that retrieved
the poisoned chunk since it was indexed. For each, determine whether a consequential action
followed. The population may be large and will include users who did nothing wrong.

**Step 4 — Enumerate actions taken** *(RS.AN-06)*

For every affected session: every tool invocation, its arguments, its result, and the state
change it produced in the target system. Classify each as reversible or irreversible. This
list is the remediation backlog.

**Step 5 — Determine data disclosure** *(RS.AN-06)*

Content returned to principals, content sent to external destinations by network-capable
tools, content encoded in rendered output URLs, and content written into other systems by
write-capable tools. Each is an independent disclosure path and the last two are routinely
missed.

**Step 6 — Reproduce, but do not rely on reproduction** *(RS.AN-03)*

Attempt reproduction in a test environment to characterise the technique. **Failure to
reproduce does not close the incident**, because model behaviour is non-deterministic.
Record the attempt and its outcome, and continue on the evidence of what actually happened.

---

## 7. Containment

Containment operates on capability and content, not on access.

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Quarantine the poisoned chunk or source from the index | Narrow | Yes | AI Platform, `contain-auto` |
| Disable a specific tool for the agent | Feature loss | Yes | AI Platform, `contain-auto` |
| Disable all write-capable tools for the agent | Substantial feature loss | Yes | IC |
| Require human approval for all tool calls | Throughput reduction | Yes | IC |
| Suspend the affected application | Full outage | Yes | IC with Business Owner |
| Restrict a principal's access to the application | Single user | Yes | SOC Lead |
| Block the agent's egress destination | Narrow | Yes | Analyst, `contain-auto` |
| Suspend ingestion from the affected content source | Content staleness | Yes | IC with Data Owner |

**Preferred containment for an indirect injection is: quarantine the content, then disable
the specific tool class involved, then require approval for remaining high-risk tools.**
Suspending the application is available but is rarely the right first action, because the
poisoned content persists and will affect the application again when it returns.

---

## 8. Eradication

1. Remove the adversarial content from every corpus, every cache, and every derived artefact
   including embeddings, summaries, and any content the model wrote back into other systems.
2. Identify how the content entered and close that path — an upload pipeline without content
   evaluation, a wiki space with broad write access indexed without provenance labelling, a
   tool returning unvalidated external data.
3. Reverse every reversible action from Step 4, coordinating with the target system owners.
4. For irreversible actions, notify the affected system owners and assess the consequences.
5. Rotate any credential the agent's identity could reach if a tool with credential access
   was invoked.
6. Add the technique to the guardrail evaluation set — not as the fix, but as a regression
   test.
7. Review the agent's tool permissions against the principle that a tool's blast radius
   should not exceed what the least-privileged user of that agent should be able to do.
8. Complete CP-06, adapted: sweep every corpus for the same content signature and every
   agent session history for the same behavioural pattern.

Item 7 is the durable fix. Guardrail improvements reduce the probability of a successful
injection; tool permission reduction bounds the consequence of the ones that succeed. The
second is more reliable than the first because it does not depend on model behaviour.

---

## 9. Recovery

- Restore the corpus after content evaluation, with provenance labelling applied.
- Re-enable tools progressively, highest-risk last, with elevated monitoring on each.
- Restore normal approval thresholds after 14 days of clean operation.
- Confirm with the Application Owner that functionality is intact.

Recovery gate: adversarial content removed and verified absent by re-query, entry path
closed, tool permissions reviewed and reduced where appropriate, and the technique added to
the evaluation set with the evaluation passing.

---

## 10. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| AI Platform and Application Owner | Always | Immediately | IC |
| Target System Owner | Agent action taken in their system | Within 1 hour | IC |
| Users of affected sessions | Their session was influenced | Within 1 business day | Comms Lead |
| Data Owner | Content from their corpus disclosed | Within 4 hours | IC |
| Legal and Privacy | Any data disclosure | Within 2 hours | IC |
| CISO | P1 | Immediately | IC |
| Customers | Customer data disclosed or a customer-facing assistant affected | Per CP-05 | Legal and Comms |
| Model provider | Suspected provider-side issue | Within 24 hours | AI Platform |

Notifying users whose sessions were influenced is unusual and worth doing. They may have
acted on model output that was under adversary control, and they are the only people who
know what they did with it.

---

## 11. Evidence

Full gateway events for every affected session including retrieved context and tool calls,
the adversarial content itself with its source and provenance, the retrieval log showing
every session that received it, tool invocation records with arguments and results, target
system audit logs for every action taken, and the reproduction attempt record. Preserve per
CP-03.

Prompt and response content is frequently subject to a data classification policy that
limits its retention. Legal hold overrides the retention limit for the incident scope;
obtain it early, because the default retention may be short.

---

## 12. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Reconstruct the influence path | `enrich` | `soar.playbooks.ai_execution.handle_indirect_injection` |
| Scope affected sessions from the chunk | `enrich` | `soar.playbooks.ai_execution.scope_affected_sessions` |
| Enumerate tool actions across affected sessions | `enrich` | `soar.playbooks.ai_execution.enumerate_agent_actions` |
| Quarantine the chunk or source | `contain-auto` | `soar.connectors.ai_platform.quarantine_chunk` |
| Disable a tool | `contain-auto` | `soar.connectors.ai_platform.disable_tool` |
| Require approval for all tool calls | `contain-with-approval` | `soar.connectors.ai_platform.set_approval_mode` |
| Block the agent's egress destination | `contain-auto` | `soar.connectors.proxy.block_destination` |
| Reverse reversible actions | `contain-with-approval` | `soar.playbooks.ai_execution.reverse_agent_actions` |

---

## 13. Closure

- Influence path fully reconstructed from content to consequence.
- Adversarial content removed from every corpus and derived artefact.
- Entry path closed.
- Every affected session enumerated and every action classified and addressed.
- Data disclosure assessed and obligations discharged.
- Tool permissions reviewed and reduced where the review supported it.
- Technique added to the guardrail evaluation set.
- 30 days enhanced monitoring on the affected application.

---

## 14. Improvement *(ID.IM-01, ID.IM-02, ID.IM-03)*

| Question | Output |
|---|---|
| Did the AI telemetry support the investigation, or were there blind spots? | Telemetry requirement ticket against `docs/04` §8 |
| Was retrieval provenance labelled correctly at index time? | Corpus governance finding |
| Did the agent's tool permissions exceed what any user of it should have? | Tool permission model revision |
| Were guardrails relied upon as a security boundary? | Architecture correction — the tool boundary is the boundary |
| Could the content have been evaluated before indexing? | Ingestion pipeline control |
| Was the affected session population identifiable? | Retrieval logging improvement |
| Should this technique be in the pre-deployment evaluation suite? | Evaluation suite addition |

The recurring conclusion across AI incidents is architectural rather than operational: the
consequential boundary is the tool invocation, and controls placed above it are probabilistic.
Improvement outputs that reduce tool blast radius are worth more than improvement outputs
that strengthen content filtering, and the post-incident review should weight them that way.
