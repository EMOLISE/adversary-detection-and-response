# PB-0011 — Insider Data Theft and Misuse

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers misuse of legitimate access by an employee, contractor, or partner: data theft on
departure, unauthorised access outside role scope, and misuse of privileged access.

**Invoked by** DE-ATK-0058 (mass file access relative to role baseline), DE-ATK-0056
(archive staging), DE-ATK-0063 (bulk transfer to personal storage), DE-ATL-0024 (bulk AI
artefact collection), and by HR or manager referral.

---

## 2. Governance constraint — read before acting

**This playbook has a mandatory gate that no other playbook has.** Investigative steps that
identify or monitor a specific individual must not begin until HR and Legal have authorised
them, and the authorisation must be recorded.

The reasons are practical as well as legal:

- Employment law, works council agreements, and privacy law constrain employee monitoring in
  most jurisdictions, and those constraints differ by jurisdiction within the same
  organisation.
- Evidence gathered outside an authorised process is frequently inadmissible in employment
  proceedings, which means the investigation produces nothing actionable.
- An investigation that becomes known to the subject before it is authorised typically ends
  the ability to gather evidence and creates a grievance.

Technical detections may fire and be triaged for technical validity. Attribution,
correlation across systems, and any enhanced monitoring wait for the gate.

| Gate | Required before |
|---|---|
| HR authorisation | Any investigation focused on a named individual |
| Legal authorisation | Any evidence collection intended for employment or legal proceedings |
| Jurisdictional review | Any monitoring where local law constrains it |
| Works council notification | Where applicable in the jurisdiction |

---

## 3. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Acceptable use and monitoring policy accepted by staff, current, and jurisdiction-appropriate | GV.PO-01, PR.AT-01 | Monitoring may be unlawful and evidence unusable |
| P2 | HR notice-period and leaver data available to security under an agreed process | GV.RR-02 | The highest-risk window cannot be identified |
| P3 | Per-role data access baselines | DE.AE-03 | Anomaly determination is subjective and contestable |
| P4 | Data classification on major repositories | ID.AM-07 | Impact cannot be assessed |
| P5 | Documented joint investigation procedure with HR and Legal | GV.RR-02 | Every case negotiates its own process under time pressure |
| P6 | Leaver process removing access promptly and verifiably | PR.AA-01 | Post-departure access persists |

---

## 4. Severity

| Condition | Severity |
|---|---|
| Anomalous access, no staging or transfer | P3 |
| Staging of data outside role scope | P2 |
| Transfer to personal storage or removable media | P2 |
| Confirmed theft of regulated data, IP, or customer data | **P1** |
| Privileged access misuse, or evidence of evidence destruction | **P1** |

---

## 5. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Technical triage (pre-gate) | Analyst (T2) | SOC Lead | — | — |
| Authorisation decision | HR Lead and Legal Lead | Executive Sponsor | CISO | — |
| Investigation (post-gate) | Lead Investigator | IC | HR, Legal | — |
| Evidence handling | Lead Investigator | Legal Lead | — | — |
| Employment action | HR | HR Lead | Legal | Manager |
| Access removal | IAM | IC | HR | Manager |

The Incident Commander for an insider case should not be the subject's manager or anyone in
their reporting line.

---

## 6. Detection and analysis

**Step 0 — Technical validity only** *(DE.AE-02)*

Before the gate, establish only that the detection is technically valid: the activity
occurred, the volumes are as reported, and there is no benign systemic explanation such as a
migration project or a misconfigured sync client. Do not build a profile of the individual.

**Step 1 — Obtain authorisation** *(GV.RR-02)*

Present the technical finding to HR and Legal. Record the authorisation, its scope, and its
limits. Proceed only within that scope.

**Step 2 — Establish the access pattern** *(DE.AE-03, RS.AN-03)*

Within the authorised scope: what was accessed, when, from where, and how it compares with
the individual's role baseline and their peer group. The peer comparison matters — an
absolute volume means little without it, and a defensible finding requires it.

**Step 3 — Establish staging and movement** *(RS.AN-06)*

Archive creation, copies to removable media, uploads to personal cloud storage, personal
email, printing volumes, screenshots at scale, and repository cloning. Correlate with the
access pattern in time.

**Step 4 — Establish context** *(RS.AN-03)*

Within the authorised scope: notice period or resignation date, role change, performance
process status, and any prior related concerns. Context materially changes the assessment
and is held by HR, not by security.

**Step 5 — Classify the data** *(ID.AM-07)*

As in [PB-0010](PB-0010-data-exfiltration.md) §5.3 — the notification obligations are the
same whether the actor is internal or external, a point that is frequently missed.

---

## 7. Containment

Containment for insider cases is constrained by the need to avoid alerting the subject
prematurely and by employment process requirements. Sequence with HR.

| Action | Blast radius | Reversible | Visible to subject | Authority |
|---|---|---|---|---|
| Enhanced logging for the individual | Narrow | Yes | No | IC post-gate |
| Block personal cloud storage categories | Broad | Yes | Yes, but not targeted | IC |
| Restrict access to specific repositories | Narrow | Yes | Yes | IC with HR |
| Disable removable media on their device | Narrow | Yes | Yes | IC with HR |
| Suspend account | Narrow | Yes | Yes, unambiguous | HR decision |
| Collect the device | Narrow | No | Yes, unambiguous | HR and Legal |

Account suspension and device collection are employment actions with security consequences,
not security actions with employment consequences. HR owns the decision and its timing.

---

## 8. Eradication

1. Remove access in line with the HR outcome.
2. Recover or confirm deletion of data from personal devices and accounts where the
   individual cooperates or where legally compelled.
3. Rotate any shared credentials the individual held.
4. Revoke external access — VPN, SaaS, partner systems, and any API tokens or SSH keys.
5. Where IP was taken, Legal assesses civil remedies and the security team supports with
   evidence rather than leading.

---

## 9. Recovery

No system recovery is typically required. Recovery here means:

- confirming access removal is complete and verified across every system, not only the
  directory;
- restoring any data the individual deleted;
- addressing team impact and any control changes arising.

---

## 10. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| HR and Legal | Before any individual-focused investigation | Before, always | SOC Lead |
| Executive Sponsor | P1 | Within 4 hours | CISO |
| Subject's manager | Per HR direction only | Per HR | HR |
| The individual | Per HR and Legal direction only | Per HR | HR |
| Regulator | Personal data involved | Per CP-05 | Legal |
| Affected customers | Their data involved | Per CP-05 | Legal and Comms |
| Law enforcement | Criminal conduct suspected | Per Legal | Legal |

Security does not communicate with the subject. That is an HR function, and security
involvement in it compromises both the investigation and the employment process.

---

## 11. Evidence

Access logs with the queries used, staging and transfer records, device images where
collected under authorisation, the data classification determination, and the peer-group
comparison. Chain of custody per CP-03 is stricter here than elsewhere because the evidence
is more likely to be tested in a formal process.

Record what was **not** examined as well as what was, and the scope of the authorisation
under which the examination took place.

---

## 12. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Baseline comparison and technical validity | `observe` | `soar.playbooks.collection.handle_mass_file_access` |
| Staging and transfer correlation | `observe` | `soar.playbooks.collection.handle_archive_staging` |
| Evidence pack assembly (post-gate only) | `enrich` | `soar.playbooks.exfiltration.build_notification_pack` |

Every step in this playbook is `observe` or `enrich`. **No containment action is automated**,
because every containment action here has employment consequences that require a human
decision-maker with the appropriate authority.

---

## 13. Closure

- Technical scope established and documented.
- Authorisation obtained and its limits respected throughout.
- HR outcome reached and access removed and verified.
- Data classification and notification obligations discharged.
- Evidence preserved to the standard required by Legal.

---

## 14. Improvement *(ID.IM-01, ID.IM-02)*

| Question | Output |
|---|---|
| Was the access within the individual's role scope? | Access review and least-privilege finding |
| Did the leaver process identify the risk window? | HR and security process integration finding |
| Were the exfiltration channels controlled? | DLP and egress control review |
| Did detection occur before or after departure? | Detection timing metric |
| Was the joint procedure with HR and Legal effective under time pressure? | Procedure revision |
