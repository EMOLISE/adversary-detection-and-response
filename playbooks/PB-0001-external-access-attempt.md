# PB-0001 — External Access Attempt and Perimeter Reconnaissance

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers reconnaissance and unsuccessful or unconfirmed access attempts against
internet-facing services: scanning that converts to authentication attempts, account
enumeration against authentication endpoints, and credential-stuffing patterns that have
not yet produced a confirmed successful authentication.

**Invoked by**

| Detection | Behaviour |
|---|---|
| DE-ATK-0001 | External scanning followed by authentication attempts |
| DE-ATK-0002 | Account enumeration against authentication endpoints |
| DE-ATK-0047 | Password spray across many principals |

**Not covered.** A confirmed successful authentication from an anomalous source moves to
[PB-0003](PB-0003-credential-compromise.md) immediately. Exploitation of a public-facing
application moves to [PB-0005](PB-0005-web-application-compromise.md).

**Why this playbook exists at all.** Most of what it covers will be closed as background
internet noise. Its value is that it defines the transition point at which noise becomes an
incident, and that transition — enumeration followed by a successful authentication — is
routinely missed because the two halves are handled by different queues.

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Perimeter firewall logs both permitted and denied inbound flows | DE.CM-01 | The reconnaissance half of DE-ATK-0001 is blind; only the authentication half functions |
| P2 | Authentication events from all internet-facing services reach the SIEM with source address | DE.CM-01, DE.CM-03 | Correlation between scanning and authentication is impossible |
| P3 | An external attack surface inventory exists and is current within 30 days | ID.AM-01, ID.AM-04 | Cannot determine whether a probed service should be exposed at all |
| P4 | Authorised testing engagements are recorded with source addresses and dates | GV.SC-07 | Every penetration test generates a false incident |
| P5 | ASN and geolocation enrichment is available at triage time | ID.RA-02 | Severity modifiers cannot be applied; triage becomes manual |
| P6 | Account lockout and smart lockout policies are configured and documented | PR.AA-03 | Cannot distinguish spray tuned below the threshold from ordinary failure noise |

---

## 3. Severity

| Condition | Severity |
|---|---|
| Enumeration or spray with no successful authentication | P4 |
| Enumeration or spray targeting privileged principals | P3 |
| Any successful authentication from the same source within 24 hours | **P2, and transition to PB-0003** |
| Successful authentication by a privileged principal | **P1, and transition to PB-0003** |
| Activity against a service that should not be internet-facing | P3, plus an exposure finding |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Triage and enrichment | Analyst (T1) | SOC Lead | Threat Intel | — |
| Determine transition to PB-0003 | Analyst (T2) | SOC Lead | IC | — |
| Source blocking | Network Engineering | SOC Lead | Service Owner | Users |
| Proactive credential reset for targeted principals | IAM | IC | Service Owner | Affected users |
| Exposure finding for an unexpected service | Security Engineering | CISO | Service Owner | Risk |

---

## 5. Detection and analysis

**Step 1 — Establish the shape of the activity** *(DE.AE-02)*

Determine, for the source or sources:

- distinct destination ports and services probed;
- distinct principals attempted, and attempts per principal;
- error code distribution — "user not found" versus "bad password" separates enumeration
  from spraying;
- time distribution — even spacing indicates automation.

**Step 2 — Determine authorisation** *(GV.SC-07)*

Check the source against the authorised testing record. If matched, confirm the engagement
dates cover the activity and close as authorised, recording the match. Do not create a
standing exclusion.

**Step 3 — Test for conversion to access** *(DE.AE-06)*

This is the step that matters. Query for successful authentication:

- from the same source address, any principal, ±24 hours;
- for any attempted principal, any source, ±24 hours;
- for any attempted principal, from an ASN in the same class as the source, ±7 days.

The third query catches the common pattern where enumeration and exploitation are performed
from different infrastructure. If any query returns results, declare P2 and transition to
[PB-0003](PB-0003-credential-compromise.md).

**Step 4 — Assess target selection** *(RS.AN-03)*

Compare the attempted principal list against the directory. A high match rate against the
organisation's naming convention indicates a curated list obtained from OSINT or a prior
breach corpus, rather than a dictionary. That distinction changes the response: a curated
list justifies proactive credential reset for matched principals and a threat intelligence
notification.

**Step 5 — Assess exposure** *(ID.RA-01)*

Confirm every probed service is intended to be internet-facing. An unexpected exposure is a
finding in its own right and is often more valuable than the incident that surfaced it.

---

## 6. Containment

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Block source address at the perimeter | Narrow | Yes | Analyst, `contain-auto` |
| Block source ASN or netblock | Broad — may affect legitimate users | Yes | SOC Lead |
| Enable conditional access restriction for targeted principals | Moderate | Yes | IAM with SOC Lead |
| Proactive credential reset for targeted principals | Broad, user-visible | No | IC |
| Take the exposed service offline | Very broad | Yes | IC with Business Owner |

Source blocking is of limited durability against an adversary who can rent new
infrastructure in minutes. It is worth doing because it costs nothing and raises the
adversary's cost slightly; it is not worth treating as containment.

---

## 7. Eradication

Not applicable where no access was obtained. Where access was obtained, eradication is
performed under PB-0003.

---

## 8. Recovery

Not applicable. Where a service was taken offline, restore after confirming the exposure
decision is deliberate and the service is patched to current.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Targeted users | Proactive reset performed | With the reset | Comms Lead |
| Service Owner | Their service was targeted | Within 1 business day | SOC Lead |
| Threat Intelligence | Curated target list identified | Within 4 hours | Analyst |
| Risk | Unexpected exposure identified | Within 1 business day | Security Engineering |
| Regulator | Only on transition to a confirmed breach | Per CP-05 | Legal |

---

## 10. Evidence

Preserve per [CP-03](PB-0000-playbook-standard.md#cp-03--evidence-preservation): the source
address set, the full attempted-principal list, error code distribution, and the queries
used. The attempted-principal list is the artefact most often needed later and most often
not preserved.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Enrich source with ASN, geolocation, reputation | `enrich` | `soar.playbooks.reconnaissance.handle_external_scanning` |
| Query for conversion to successful authentication | `enrich` | `soar.playbooks.reconnaissance.handle_account_enumeration` |
| Compare attempted principals against the directory | `enrich` | same |
| Block source at the perimeter | `contain-auto` | `soar.connectors.firewall.block_source` |
| Open a case with enrichment attached | `enrich` | `soar.core.case.create` |

---

## 12. Closure

- No successful authentication from the source or against targeted principals in 7 days.
- Source blocked or a documented decision not to block.
- Any exposure finding raised with an owner.
- Where a curated target list was identified, threat intelligence notified and any proactive
  reset completed.

---

## 13. Improvement *(ID.IM-01, ID.IM-03)*

| Question | Output |
|---|---|
| Did the conversion query in Step 3 have the data it needed? | Telemetry gap ticket if not |
| Was the targeted principal list predictable from public sources? | Feed to the OSINT exposure review |
| Was lockout policy effective against the observed spray rate? | Policy review with IAM |
| Did any probed service turn out to be unintentionally exposed? | Attack surface management finding |
