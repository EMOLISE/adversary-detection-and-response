# PB-0000 — Playbook Standard and Common Procedures

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Applies to:** every playbook in this directory

---

## 1. Framework alignment

Playbooks in this repository are structured on **NIST SP 800-61r3, *Incident Response
Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community
Profile*** (April 2025), and reference **NIST CSF 2.0** Subcategory identifiers directly on
individual steps.

This matters because r3 changed the shape of incident response guidance in a way that
affects how playbooks should be written. The r2 model presented incident response as four
sequential phases — Preparation; Detection and Analysis; Containment, Eradication and
Recovery; Post-Incident Activity — performed by a distinct team. The r3 model presents
incident response as a set of activities distributed across all six CSF Functions, with
continuous improvement flowing throughout rather than accumulating at the end.

The practical consequences for these playbooks:

1. **Preparation is not a phase inside the playbook.** It is a set of Govern, Identify and
   Protect obligations that must already be satisfied for the playbook to be executable.
   Each playbook therefore opens with a **Preconditions** section listing exactly what must
   exist beforehand, mapped to GV, ID and PR Subcategories. If a precondition is unmet, the
   playbook says what degrades.
2. **Detection and analysis steps carry DE Subcategory references**, principally DE.AE
   (Adverse Event Analysis) and DE.CM (Continuous Monitoring), which ties the response to
   the detection content in `detections/`.
3. **Response steps carry RS references** — RS.MA (Incident Management), RS.AN (Incident
   Analysis), RS.CO (Incident Response Reporting and Communication), RS.MI (Incident
   Mitigation).
4. **Recovery steps carry RC references** — RC.RP (Incident Recovery Plan Execution),
   RC.CO (Incident Recovery Communication).
5. **Improvement is a first-class output, not an afterthought.** Each playbook ends with an
   Improvement section mapped to ID.IM (Improvement), which r3 emphasises specifically.
   Lessons feed back into Govern, Identify and Protect, not only into the next incident.

---

## 2. Playbook structure

Every playbook follows this structure. Deviations are noted in the playbook itself.

| Section | Contents |
|---|---|
| 1. Scope and triggers | What this playbook covers, which detections invoke it, what it explicitly does not cover |
| 2. Preconditions (GV / ID / PR) | What must exist for this playbook to work, and what degrades if it does not |
| 3. Severity and classification | How to assign severity, and what each severity obliges |
| 4. Roles (RACI) | Who does what, with named roles rather than individuals |
| 5. Detection and analysis (DE / RS.AN) | Ordered investigative procedure with the data required at each step |
| 6. Containment (RS.MI) | Actions with their blast radius, reversibility, and authorisation level |
| 7. Eradication | Removing the adversary's access and artefacts |
| 8. Recovery (RC) | Restoring service, with verification gates |
| 9. Communication (RS.CO) | Internal, external, and regulatory, with timing |
| 10. Evidence handling | What to preserve, how, and for how long |
| 11. Automation | Which steps the SOAR framework performs and at what authority |
| 12. Closure criteria | The conditions under which the incident is closed |
| 13. Improvement (ID.IM) | Required post-incident outputs |

---

## 3. Severity model

Severity determines the obligations that attach to an incident: response time, who is
notified, and what authority is available. It is assigned at declaration and re-assessed at
each phase transition.

| Severity | Definition | Response time | Notification | Authority available |
|---|---|---|---|---|
| **P1 Critical** | Active adversary with access to tier-0 assets, active data exfiltration, or impact to a critical business service | 15 min, 24×7 | Incident Commander, CISO, executive on-call | Emergency change, service isolation, mass credential reset |
| **P2 High** | Confirmed compromise contained to non-critical assets, or credible threat to critical assets | 1 hour business / 2 hours out of hours | Incident Commander, security leadership | Standard containment, targeted credential reset |
| **P3 Medium** | Suspicious activity requiring investigation, or contained low-impact compromise | 4 business hours | Security operations lead | Endpoint isolation, account disable with approval |
| **P4 Low** | Policy violation, unsuccessful attack, or informational | 2 business days | Analyst queue | Documentation and monitoring |

**Severity is a floor, not a ceiling.** Any responder may raise severity unilaterally.
Lowering severity requires the Incident Commander.

---

## 4. Standard roles

| Role | Responsibility |
|---|---|
| **Incident Commander (IC)** | Owns the incident. Makes containment decisions. Not the person doing the technical work |
| **Lead Investigator** | Owns the technical investigation and the timeline |
| **Responder** | Executes containment, eradication, and recovery actions |
| **Communications Lead** | Owns internal and external messaging; the single voice out |
| **Legal / Privacy** | Owns notification obligation assessment and legal privilege |
| **Business Owner** | Owns the risk acceptance decisions for their service |
| **Scribe** | Maintains the incident log; mandatory for P1 and P2 |

The IC and the Lead Investigator must be different people at P1 and P2. Combining them is
the most common cause of poor containment decisions, because the person deepest in the
technical detail is the worst placed to make time-boxed judgements about business impact.

---

## 5. Common procedures

These procedures are referenced by identifier from within individual playbooks rather than
repeated.

### CP-01 — Endpoint isolation

1. Confirm the host identifier against the asset inventory; isolating the wrong host is a
   real and recurring error.
2. Check for business-critical role (domain controller, hypervisor, database primary,
   life-safety system). If present, IC approval is required before isolation.
3. Isolate through the EDR console, retaining management-plane connectivity.
4. Verify isolation took effect — confirm the agent reports isolated state and that the host
   no longer reaches test destinations.
5. Notify the host's user and their manager through a channel not dependent on the host.
6. Record the isolation time in the incident log. Isolation time is a required field for
   MTTC metrics.

**Do not** power off the host. Powering off destroys volatile memory, which is frequently
the only place the adversary's tooling exists.

### CP-02 — Account containment

1. Determine account type: standard user, privileged, service, break-glass, or machine.
2. For standard and privileged users: revoke all active sessions and refresh tokens **first**,
   then reset the credential. Resetting without revoking leaves existing tokens valid, which
   is the single most common containment failure in cloud identity incidents.
3. Re-register MFA methods; remove any method added within the incident window.
4. For service accounts: identify dependent services before disabling. Rotate the credential
   rather than disabling where a dependency exists, and coordinate with the service owner.
5. For break-glass accounts: never disable without IC and CISO approval; verify an alternative
   break-glass path exists first.
6. Review and revoke OAuth grants and application consents for the principal.
7. Record all actions with timestamps.

### CP-03 — Evidence preservation

1. Capture volatile data before any containment action that would destroy it, where the
   delay is acceptable: memory image, network connections, running processes, logged-on
   sessions.
2. Capture disk images for hosts material to the investigation, using write-blocking or
   platform snapshot facilities.
3. Export relevant log ranges from the SIEM to the evidence store, with the query used.
4. Record a hash for every artefact at collection time.
5. Maintain chain of custody: who collected, when, from where, and every subsequent handover.
6. Retain per the legal hold instruction; default retention for incident evidence is 7 years
   in the reference environment given its regulatory obligations.

Evidence handling decisions taken in the first hour determine whether the incident can later
support a regulatory submission or a legal action. Where there is any doubt, preserve.

### CP-04 — Threat intelligence enrichment

1. Extract observables from the incident: hashes, domains, addresses, certificates, user
   agents, tool artefacts, and behavioural patterns.
2. Enrich against internal history first — has this been seen in the estate before? This is
   more valuable than external reputation and is consistently underused.
3. Enrich against external sources.
4. Sweep the estate for each observable, recording both hits and the absence of hits.
5. Record observables in the intelligence platform with the incident reference.

### CP-05 — Notification obligation assessment

1. Determine whether personal data was accessed, acquired, or reasonably may have been.
2. Determine the jurisdictions of affected data subjects.
3. Determine whether the affected systems fall within scope of sector-specific obligations
   (PCI DSS, DORA, and any others applicable).
4. Engage Legal and Privacy **before** the notification clock is at risk, not after the facts
   are fully established — several regimes run from awareness rather than from confirmation.
5. Record the assessment and its reasoning, including a decision not to notify.

### CP-06 — Adversary eviction verification

Eviction is not confirmed by the absence of alerts. Confirm all of:

1. Every identified persistence mechanism removed and verified absent on re-enumeration.
2. Every credential the adversary could have accessed rotated, including service accounts
   and any credential stored on a compromised host.
3. Every identified access path closed — accounts, keys, tokens, application grants,
   authorised keys, registered devices, and remote access tooling.
4. Enhanced monitoring in place for at least 14 days with no recurrence.
5. A threat hunt executed against the adversary's known behaviours across the estate, not
   only against the known-affected hosts.

Declaring eviction without item 5 is the most common cause of a repeat incident with the
same adversary two to six weeks later.

---

## 6. Automation authority model

Each playbook step is marked with the automation authority that applies, matching the
`automation_class` field on the detections that invoke it. The model is described in
[`../docs/09-soar-architecture.md`](../docs/09-soar-architecture.md) §5 and summarised here:

| Class | Meaning |
|---|---|
| `observe` | Automation records and correlates only |
| `enrich` | Automation gathers context and attaches it to the case |
| `contain-auto` | Automation may execute containment without human approval |
| `contain-with-approval` | Automation prepares the action; a human authorises execution |

The gate is the **blast radius and reversibility** of the action, not the confidence of the
detection. Isolating one non-critical endpoint is reversible and narrow, so it is
auto-approved. Disabling an account that holds a break-glass role is neither, so it is not,
at any confidence level.

---

## 7. Incident log requirements

Every P1 and P2 incident maintains a log with, at minimum:

- Declaration time, declarer, and the detection or report that triggered it
- Severity at declaration and every change, with the reason
- Every action taken, with time, actor, and result
- Every decision, with the decision-maker and the information available at the time
- Every external communication
- Timeline of adversary activity as reconstructed, distinguished clearly from actions taken

The distinction in the last item matters. A timeline that mixes adversary actions with
responder actions is unusable for post-incident analysis and misleading in any subsequent
review.

---

## 8. Metrics emitted

Every playbook execution emits:

| Metric | Definition |
|---|---|
| Time to detect | Earliest adversary activity → first alert |
| Time to triage | Alert → analyst verdict |
| Time to declare | Verdict → incident declaration |
| Time to contain | Declaration → first effective containment action |
| Time to evict | Declaration → eviction verified per CP-06 |
| Time to recover | Declaration → normal service restored |
| Automation ratio | Automated actions ÷ total actions |
| Escalation accuracy | Whether the initial severity matched the final severity |

Definitions are in [`../docs/08-metrics-and-program-management.md`](../docs/08-metrics-and-program-management.md) §3.
