# PB-0013 — AI Supply Chain Compromise

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0 · **Threat model:** MITRE ATLAS

---

## 1. Scope and triggers

Covers compromise arriving through AI artefacts and their dependencies: poisoned or
backdoored models, poisoned datasets, unsafe artefact deserialisation, malicious packages
including hallucinated-name registrations, and unverified promotion of artefacts to
production.

**Invoked by** DE-ATL-0013 (unverified promotion), DE-ATL-0014 (unsafe deserialisation),
DE-ATL-0015 (suspicious package installation), DE-ATL-0029 (public hub pull into a build or
serving environment), DE-ATL-0030 (dataset contribution anomaly).

---

## 2. What makes this playbook different

An AI supply chain compromise has two distinct harm modes that require different responses,
and conflating them is the main way these incidents are mishandled.

**Mode A — Code execution.** Several model serialisation formats execute code on load. A
poisoned artefact loaded in a training or serving environment is arbitrary code execution
with the privileges of that environment. This mode is handled largely like a conventional
compromise: contain the host, rebuild, rotate credentials.

**Mode B — Behavioural compromise.** A backdoored model or a poisoned dataset produces a
model that behaves correctly on ordinary inputs and incorrectly on inputs containing a
trigger. There is no malicious code and no host compromise. Detection by conventional means
is impossible, remediation means retraining, and the harm is expressed as wrong decisions
rather than as system compromise.

Mode B is the harder case. An organisation that responds to every AI supply chain incident as
Mode A will contain the wrong thing and leave a compromised model in production.

---

## 3. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Model artefacts signed at the end of training and verified at promotion | PR.DS-06, GV.SC-05 | Cannot distinguish a legitimate artefact from a substituted one |
| P2 | Artefact lineage: model version to training run to dataset version | ID.AM-08, GV.SC-07 | Cannot determine what a compromised dataset affected |
| P3 | Internal mirror for public models, datasets, and packages, with scanning | GV.SC-05 | Artefacts arrive unscanned and unpinned |
| P4 | Model loading confined to a sandbox with no production credentials | PR.IR-01 | Mode A becomes full environment compromise |
| P5 | Dataset versioning with composition statistics | ID.AM-08 | Poisoning is undetectable |
| P6 | Ability to roll back a deployed model to a prior version quickly | RC.RP-01 | Containment for Mode B requires an outage |
| P7 | A behavioural evaluation suite, including trigger and backdoor probes | ID.IM-02 | Cannot assess whether a model is behaviourally compromised |

---

## 4. Severity

| Condition | Severity |
|---|---|
| Unverified artefact pulled to a research host | P4 |
| Unverified artefact pulled to a build or training host | P3 |
| Unsafe artefact loaded, no execution evidence | P2 |
| Code execution from artefact loading | **P1** |
| Poisoned artefact promoted to production | **P1** |
| Dataset poisoning affecting a deployed model | **P1** |
| Malicious package installed on a build agent | **P1** |

---

## 5. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Investigation | Lead Investigator | IC | ML Engineering | — |
| Artefact analysis | ML Engineering | IC | Threat Intel | — |
| Model rollback | ML Engineering | IC | Application Owner | Users |
| Retraining decision | ML Engineering | Model Owner | IC, Business Owner | Users |
| Behavioural evaluation | ML Engineering | Model Owner | IC | — |
| Environment rebuild | Platform Engineering | IC | ML Engineering | — |

---

## 6. Detection and analysis

**Step 1 — Determine the harm mode** *(RS.AN-03)*

Establish whether this is Mode A, Mode B, or both. Evidence for Mode A: process creation,
network activity, or file writes from the loading process. Evidence for Mode B: the artefact
came from an untrusted source, or the dataset composition changed anomalously, with no
execution evidence.

An artefact can be both. Assess for both rather than stopping at the first answer.

**Step 2 — Establish artefact provenance** *(GV.SC-07)*

Where did it come from, who published it, was it signed, was it scanned, was it mirrored, and
does its hash match a known training run output? An artefact with no lineage in a production
path is a finding regardless of whether it is malicious.

**Step 3 — Trace lineage forward** *(ID.AM-08)*

For a compromised dataset: every training run that used it, every model version produced,
and every deployment of those versions. For a compromised model artefact: every environment
it was loaded in and every system that consumed its outputs.

Lineage tracing is the step that determines scope, and it is impossible without precondition
P2. Where lineage is incomplete, the scope is every model trained since the artefact entered
the environment.

**Step 4 — For Mode A: establish execution scope** *(DE.AE-02)*

Standard endpoint investigation per [PB-0004](PB-0004-endpoint-malware-execution.md) §5:
process chain, persistence, network, and — critically — credential exposure. Training and
serving environments frequently hold high-value credentials: data lake access, model registry
credentials, and cloud roles.

**Step 5 — For Mode B: assess behavioural compromise** *(RS.AN-03)*

- Run the behavioural evaluation suite against the suspect model version and against the
  last known-good version, and compare.
- Probe for trigger patterns where the poisoning technique suggests them.
- Compare production decision distributions before and after deployment of the suspect
  version.
- For a poisoned dataset, examine the added records directly for label inconsistency or
  trigger patterns.

A negative result is weak evidence. Backdoors are designed to be inert without the trigger,
and an evaluation suite that does not contain the trigger will not find it. State this
explicitly in the assessment rather than reporting "evaluation passed".

**Step 6 — Assess decision impact** *(RS.AN-06)*

Where a compromised model was in production, determine what decisions it made and whether any
were wrong in a way that caused harm. For the fraud scoring model in the reference
environment, this means transactions scored during the deployment window.

---

## 7. Containment

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Quarantine the artefact in the registry | Narrow | Yes | ML Engineering, `contain-auto` |
| Block the artefact hash from loading | Narrow | Yes | ML Engineering, `contain-auto` |
| Roll back the deployed model to a known-good version | Model quality change | Yes | IC with Model Owner |
| Isolate the training or serving host | Pipeline outage | Yes | IC |
| Suspend the training pipeline | Development delay | Yes | IC |
| Block the source hub or registry at egress | Broad developer impact | Yes | IC |
| Quarantine the dataset version | Training blocked | Yes | ML Engineering |

For Mode B, rollback is the containment action, and it should be taken on suspicion rather
than on proof. The cost of running a known-good older model is a quality regression; the cost
of running a backdoored model is unbounded.

---

## 8. Eradication

**Mode A**

1. Rebuild every environment where the artefact was loaded. Do not clean.
2. Rotate every credential reachable from those environments, including registry credentials,
   data lake access, and cloud roles.
3. Remove the artefact from every registry, cache, and mirror.
4. Complete CP-06 for the affected environments.

**Mode B**

1. Roll back to the last model version whose lineage is fully verified and whose training
   data predates the poisoning.
2. Remove the poisoned data from the dataset, or roll the dataset back to a verified version.
3. Retrain from verified data. This is a project with a timeline, not an action, and the
   timeline must be communicated to the Business Owner immediately.
4. Extend the behavioural evaluation suite with probes for the technique used.
5. Verify the retrained model against the extended suite before promotion.

**Both modes**

6. Close the entry path: enforce mirror-only artefact retrieval, enforce signature
   verification at promotion, add the format or source to the scanning policy.
7. Sweep every registry, cache, and environment for the same artefact hash and the same
   publisher.

---

## 9. Recovery

- Restore the pipeline after environment rebuild and credential rotation.
- Promote the retrained or rolled-back model after behavioural verification.
- Restore mirror synchronisation with scanning enforced.
- Monitor model behaviour at elevated sensitivity for 90 days — longer than other playbooks,
  because behavioural compromise may only manifest when a trigger appears in production.

Recovery gate: artefact removed everywhere, environments rebuilt, credentials rotated,
deployed model version verified against the extended evaluation suite, and lineage complete
for the deployed version.

---

## 10. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| ML Engineering and Model Owner | Always | Immediately | IC |
| Business Owner | Model rollback or retraining required | Within 2 hours | IC |
| CISO | P1 | Immediately | IC |
| Executive | Production model behaviourally compromised | Within 4 hours | CISO |
| Customers | Decisions affecting them may have been wrong | Per Legal and CP-05 | Legal and Comms |
| Regulator | Automated decision-making affected, where regulated | Per obligation | Legal |
| Hub or package registry | Malicious artefact published there | Within 24 hours | Threat Intel |
| Wider community | Malicious package or model affecting others | Coordinated, via the registry | Threat Intel |

Notification for Mode B is unusually difficult: the organisation must explain that decisions
may have been wrong without being able to say precisely which ones. Engage Legal early and
frame the communication around the decision window rather than around individual decisions.

---

## 11. Evidence

The artefact itself with its hash and provenance, registry audit records, lineage records
linking dataset to training run to model version to deployment, host images for Mode A,
behavioural evaluation results for both the suspect and known-good versions, dataset
composition statistics across versions, and the production decision distribution comparison.
Preserve per CP-03.

---

## 12. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Verify artefact signature, scan, and lineage | `enrich` | `soar.playbooks.ai_initial_access.handle_unverified_model_promotion` |
| Detect unsafe artefact loading and child processes | `enrich` | `soar.playbooks.ai_initial_access.handle_unsafe_model_load` |
| Trace lineage forward from a dataset or artefact | `enrich` | `soar.playbooks.ai_supply_chain.trace_lineage` |
| Quarantine the artefact in the registry | `contain-auto` | `soar.connectors.model_registry.quarantine_artifact` |
| Roll back the deployed model | `contain-with-approval` | `soar.connectors.model_registry.rollback_deployment` |
| Sweep registries and caches for the hash | `enrich` | `soar.playbooks.ai_supply_chain.sweep_artifact_hash` |
| Package installation triage | `enrich` | `soar.playbooks.ai_initial_access.handle_suspicious_package_install` |

---

## 13. Closure

- Harm mode determined, and both modes assessed rather than only the obvious one.
- Provenance and lineage established, or the scope widened to compensate for missing lineage.
- Mode A: environments rebuilt, credentials rotated.
- Mode B: model rolled back or retrained, and verified against an extended evaluation suite.
- Entry path closed with mirror and signature enforcement.
- Estate-wide sweep for the artefact and publisher complete.
- Decision impact assessed where a compromised model reached production.
- 90 days behavioural monitoring.

---

## 14. Improvement *(ID.IM-01, ID.IM-02, ID.IM-03)*

| Question | Output |
|---|---|
| Was artefact signing enforced at promotion, and did it hold? | Supply chain control finding |
| Was lineage complete enough to scope the incident? | Lineage instrumentation ticket |
| Did artefacts bypass the internal mirror, and why? | Egress and developer workflow review |
| Was model loading sandboxed away from production credentials? | Environment isolation finding |
| Did the behavioural evaluation suite contain anything that would have caught this? | Evaluation suite expansion |
| Were unsafe serialisation formats in use where safe alternatives exist? | Format migration programme |
| How long was a compromised model in production before detection? | Detection latency metric for the AI estate |
