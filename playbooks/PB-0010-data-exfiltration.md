# PB-0010 — Data Exfiltration

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers confirmed or suspected removal of organisational data by an external adversary,
including staging, transfer, and extortion follow-through. Insider-driven theft uses
[PB-0011](PB-0011-insider-data-theft.md), which has different legal and HR handling.

**Invoked by** DE-ATK-0056 (archive staging), DE-ATK-0063 (bulk outbound transfer),
DE-ATK-0064 (bulk export), DE-ATL-0009 (entitlement bypass in retrieval), and escalation from
PB-0003, PB-0005, PB-0007, or PB-0012.

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Data classification applied to major repositories | ID.AM-07 | Impact cannot be assessed; notification analysis becomes guesswork |
| P2 | Egress logging with byte counts and user attribution | DE.CM-01 | Volume and destination unknown |
| P3 | File and object access logging on sensitive repositories | DE.CM-01 | Cannot determine what was accessed, only that something left |
| P4 | Notification obligation matrix by jurisdiction and data type | GV.OC-03 | Legal analysis starts from zero during the clock |
| P5 | Records of processing activities identifying data locations | ID.AM-07 | Cannot map affected systems to data subjects |
| P6 | Ability to determine data subject counts per repository | ID.AM-07 | Notification scope cannot be quantified |

Preconditions P1, P5 and P6 are the ones that determine whether the notification assessment
takes hours or weeks, and they are all owned outside the security function.

---

## 3. Severity

| Condition | Severity |
|---|---|
| Staging observed, no transfer | P2 |
| Transfer confirmed, non-sensitive data | P2 |
| Transfer confirmed, personal or regulated data | **P1** |
| Transfer confirmed, volume exceeding 1 GB or 1,000 records | **P1** |
| Extortion contact received | **P1** |
| Published on a leak site | **P1** |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Technical scoping | Lead Investigator | IC | Data Owners | — |
| Data identification | Data Owner | IC | Privacy | Legal |
| Notification assessment | Legal Lead | Executive Sponsor | Privacy, Data Owner | Regulator |
| Containment | Responder | IC | Business Owner | Users |
| Customer communication | Comms Lead | Executive Sponsor | Legal | Customers |

---

## 5. Detection and analysis

**Step 1 — Confirm transfer and quantify volume** *(DE.AE-06)*

Establish, per source host and identity: total outbound bytes over the window, destinations,
protocols, and timing. Distinguish transferred volume from staged volume. Staging without
transfer is a materially different incident and is frequently the point at which detection
succeeded.

**Step 2 — Identify what was taken** *(RS.AN-06)*

This is the hard part and the part that determines the legal position. Work from multiple
angles:

- file and object access logs for the sources involved;
- the contents of staged archives where they remain on disk;
- the repositories the compromised identity could reach;
- volume reconciliation — does transferred volume match the size of the identified data set?

Where precise identification is impossible, define the outer bound: everything the identity
could reach. Notification analysis proceeds on the outer bound until it can be narrowed, and
narrowing it later is a legitimate and expected outcome.

**Step 3 — Classify the data** *(ID.AM-07)*

For the identified or bounded set, determine: personal data and its categories, special
category data, payment data, health data, intellectual property, and commercially
confidential information. Count data subjects and identify their jurisdictions.

**Step 4 — Determine the exfiltration path** *(RS.AN-03)*

Cloud storage upload, transfer utility, DNS or protocol tunnelling, email, removable media,
or a legitimate business channel abused. The path determines both containment and the
control gap to remediate.

**Step 5 — Assess for ongoing transfer** *(DE.AE-03)*

Is the channel still active? Ongoing transfer changes containment from investigative pace to
immediate.

---

## 6. Containment

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Block the destination | Narrow | Yes | Analyst, `contain-auto` |
| Isolate the source host | Narrow | Yes | Analyst, `contain-auto` |
| Disable the identity | Single identity | Yes | SOC Lead, `contain-auto` |
| Revoke application or API access | Per application | Yes | IC |
| Restrict repository access | Broad, operational impact | Yes | IC with Data Owner |
| Block a transfer service category at the proxy | Broad | Yes | IC |

Containment stops further loss; it does not undo the loss. The value of speed here is bounded
by how much data remains untransferred, which should be estimated explicitly rather than
assumed.

---

## 7. Eradication

1. Close the access path — the compromised identity, the vulnerable application, or the
   excessive permission.
2. Remove any adversary tooling used for transfer.
3. Revoke and rotate credentials that provided repository access.
4. Correct the permission or classification error that made the data reachable, where one
   existed.
5. Complete CP-06.

---

## 8. Recovery

Data recovery is not applicable — exfiltration is a confidentiality loss, not an availability
loss. Recovery here means restoring the affected systems to a trustworthy state and
restoring normal access for legitimate users.

Where data integrity may also have been affected, verify repository contents against backups.

---

## 9. Communication

Communication is the dominant workstream in this playbook, and its timing is legally
constrained.

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Legal and Privacy | Suspected personal data involvement | Immediately, before facts are complete | IC |
| Executive Sponsor | P1 | Within 1 hour | CISO |
| Data Owners | Their data is involved | Within 2 hours | IC |
| Regulator | Per obligation matrix | Several regimes run from awareness; GDPR is 72 hours | Legal Lead |
| Data subjects | Where risk to rights and freedoms is high | Without undue delay | Legal and Comms |
| Customers | Per contractual obligation | Per contract | Comms Lead |
| Payment brands | Payment data involved | Per PCI DSS | Legal Lead |
| Law enforcement | Extortion or criminal activity | Per Legal direction | Legal Lead |
| Cyber insurer | Per policy | Within policy terms | Legal Lead |

Engage Legal before the facts are complete. Several notification clocks start at awareness of
a personal data breach rather than at confirmation of its scope, and waiting for certainty is
a common and expensive error.

---

## 10. Evidence

Egress records with volumes and destinations, staged archives and their contents, file and
object access logs, repository access control state at the time of the incident, the data
classification determination and its reasoning, and any actor communications. Preserve per
CP-03 with legal hold from declaration.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Quantify outbound volume by host and identity | `enrich` | `soar.playbooks.exfiltration.handle_bulk_outbound_transfer` |
| Enumerate repository access for the identity | `enrich` | `soar.playbooks.credential_access.enumerate_access` |
| Classify affected repositories | `enrich` | `soar.playbooks.exfiltration.classify_affected_data` |
| Block destination | `contain-auto` | `soar.connectors.proxy.block_destination` |
| Disable identity | `contain-auto` | `soar.connectors.identity.disable_account` |
| Assemble the notification assessment pack | `enrich` | `soar.playbooks.exfiltration.build_notification_pack` |

The last item is unusual for a SOAR framework and disproportionately useful: assembling the
data set, classification, subject counts, and jurisdictions into a single pack for Legal
saves hours at the point where hours matter most.

---

## 12. Closure

- Transfer scope quantified and the data set identified or bounded.
- Access path closed.
- Data classification determination recorded with reasoning.
- All notification obligations discharged or documented as inapplicable, with the reasoning.
- Control gap that permitted the access remediated.
- 30 days monitoring for renewed activity.

---

## 13. Improvement *(ID.IM-01, ID.IM-02)*

| Question | Output |
|---|---|
| Was the data classified before the incident? | Data governance finding |
| Should the identity have had access to that data? | Access review finding |
| Did DLP or egress controls detect or prevent anything? | Control effectiveness review |
| How long between staging and transfer, and was that window detectable? | Detection engineering input |
| Could the notification assessment have been faster with better records? | Records of processing improvement |
