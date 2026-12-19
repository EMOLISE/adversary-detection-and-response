# PB-0003 — Credential and Identity Compromise

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers confirmed or strongly suspected compromise of user, privileged, service, or
application identities: anomalous successful authentication, MFA bypass, token theft,
credential dumping on an endpoint, OAuth consent abuse, and identity persistence.

**Invoked by**

| Detection | Behaviour |
|---|---|
| DE-ATK-0007 | Successful authentication from a hosting or anonymising network |
| DE-ATK-0008 | MFA push bombing followed by approval |
| DE-ATK-0009 | Authentication method registered after an anomalous sign-in |
| DE-ATK-0010 | OAuth consent with high-privilege scopes |
| DE-ATK-0025 | Credential added to a service principal |
| DE-ATK-0042 | LSASS process access with dumping access rights |
| DE-ATK-0047 | Password spray with a successful authentication |
| DE-ATL-0022 | Credential material present in prompt content |

**Not covered.** Domain-wide credential compromise, including DCSync and NTDS extraction,
escalates to [PB-0009](PB-0009-active-directory-compromise.md), which has different reset
mechanics and a different blast radius.

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Sign-in logs include non-interactive and service principal categories | DE.CM-01 | Token replay and service principal abuse are invisible |
| P2 | Session and token revocation is available and tested | RS.MI-02 | Containment leaves existing tokens valid, which is not containment |
| P3 | Privileged accounts are inventoried and tiered | ID.AM-05, PR.AA-05 | Severity cannot be assessed; blast radius unknown |
| P4 | Service account dependencies are documented | ID.AM-04 | Rotation risks unplanned outage, so it gets deferred, so the adversary keeps access |
| P5 | A per-principal authentication baseline exists | DE.AE-03 | Anomaly determination is subjective |
| P6 | Out-of-band contact details for staff are available independently of email | RS.CO-02 | Cannot verify with the user without using the compromised channel |
| P7 | Break-glass accounts exist, are monitored, and are tested | PR.AA-05, RC.RP-01 | Containment of a privileged account may lock out the responders |

---

## 3. Severity

| Condition | Severity |
|---|---|
| Standard user account, no privileged access, no data access observed | P3 |
| Standard user with access to regulated data | P2 |
| Privileged account, any tier | **P1** |
| Service account with production access | **P1** |
| Application or service principal with directory-wide permissions | **P1** |
| Identity persistence established (MFA method, device, application credential) | Raise one level |
| Evidence of onward lateral movement | **P1**, add [PB-0006](PB-0006-lateral-movement.md) |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Investigation and timeline | Lead Investigator | IC | Threat Intel | — |
| Session revocation and reset | IAM | IC | Service Owner | User |
| Service account rotation | IAM | IC | Application Owner | Dependent teams |
| Persistence enumeration | Lead Investigator | IC | IAM | — |
| Data access assessment | Lead Investigator | IC | Legal, Privacy | Business Owner |
| User contact | SOC Lead | IC | HR | — |

---

## 5. Detection and analysis

**Step 1 — Establish the exposure window** *(RS.AN-03)*

Find the earliest evidence of adversary control, not the first alert. Work backwards from
the alert through the principal's authentication history, looking for the first
authentication inconsistent with the baseline. The window's start determines everything
downstream: what to enumerate, what to reset, and what to notify on.

**Step 2 — Determine the compromise mechanism** *(RS.AN-03)*

| Mechanism | Distinguishing evidence | Implication |
|---|---|---|
| Password compromise | Successful authentication with MFA satisfied normally | Reset resolves it |
| MFA fatigue | Denials then approval | User awareness plus number matching |
| Token theft | Authentication with no corresponding interactive sign-in; unusual token lifetime | **Reset alone does not resolve it — revocation is mandatory** |
| Consent phishing | OAuth grant to an unapproved application | Reset is irrelevant; the grant is the access |
| Credential dumping | LSASS access or hive extraction on a host | Every credential on that host is compromised, not only this one |
| Help-desk social engineering | Reset performed by service desk without user contact | Process failure; check for others |

Getting this wrong produces containment that does not contain. Token theft and consent abuse
both survive a password reset, and both are common.

**Step 3 — Enumerate persistence** *(DE.AE-02)*

Query the full exposure window for every one of these; each is an independent access path:

- authentication methods added or modified;
- devices registered or joined;
- mailbox forwarding rules, inbox rules, and delegation;
- OAuth consents granted;
- application credentials and certificates added;
- role assignments and group memberships changed;
- conditional access policy modifications;
- API keys, personal access tokens, and SSH keys created;
- password writeback or self-service reset configuration changes.

**Step 4 — Establish what the identity accessed** *(RS.AN-06)*

Enumerate resources accessed during the window: mailbox items, files and sites, applications,
cloud control plane actions, source repositories, and database queries where instrumented.
This drives the notification assessment and cannot be reconstructed later if the logs age
out.

**Step 5 — Assess blast radius** *(RS.AN-05)*

What could this identity reach that it did not? Group memberships, role assignments,
delegated permissions, and any credential stored where this identity could read it. The
answer determines whether containment is scoped to this identity or wider.

---

## 6. Containment

**Order matters.** Execute in this sequence:

1. **Revoke sessions and refresh tokens** — do this first, always.
2. **Reset the credential** with a high-entropy value.
3. **Remove adversary-added authentication methods** and re-register the user's own.
4. **Remove adversary-registered devices.**
5. **Revoke OAuth grants** added in the window.
6. **Remove adversary-created rules, delegations, and permissions.**
7. **Apply conditional access restriction** if the user must keep working during
   investigation.

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Revoke sessions | Single identity | No | Analyst, `contain-auto` |
| Reset standard user credential | Single identity | No | Analyst, `contain-auto` |
| Reset privileged credential | Single identity, high impact | No | IC |
| Disable account | Single identity, user blocked | Yes | SOC Lead |
| Rotate service account credential | Dependent services | Yes | IC with Application Owner |
| Disable an application service principal | All consumers | Yes | IC |
| Reset a break-glass credential | Emergency access path | Yes | IC and CISO |

For service accounts, rotate rather than disable where dependencies exist, and coordinate.
Disabling a service account without checking dependencies converts a security incident into
an availability incident, which is how security teams lose the authority to contain.

---

## 7. Eradication

1. Every persistence mechanism from Step 3 removed and verified absent on re-enumeration.
2. Where credential dumping occurred: every credential present on that host rotated,
   including cached domain credentials, service account credentials, and any credential in
   configuration files or credential stores.
3. Where token theft occurred: confirm all refresh tokens are invalidated, including those
   held by applications acting on the user's behalf.
4. Where consent abuse occurred: application removed, service principal disabled, and
   accessed data enumerated.
5. Complete [CP-06](PB-0000-playbook-standard.md#cp-06--adversary-eviction-verification).

---

## 8. Recovery

- Restore the user's own authentication methods through a verified out-of-band process.
- Restore any legitimate configuration removed during containment.
- Remove temporary conditional access restrictions after 14 days of clean monitoring.
- Return rotated service accounts to normal operation after confirming dependent services.

Recovery gate: no anomalous authentication for the principal for 14 days, and every
persistence mechanism verified absent on a second enumeration at least 7 days after the
first.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Affected user | Always | At containment, out of band | SOC Lead |
| User's manager | Privileged account or repeated compromise | Within 4 hours | SOC Lead |
| Application Owner | Service account or service principal | Before rotation | IC |
| CISO | P1 | Immediately | IC |
| Legal and Privacy | Any data access | Within 4 hours | IC |
| Executive | P1 with regulated data | Within 8 hours | CISO |
| Regulator | Per CP-05 | Per jurisdiction | Legal |
| Affected data subjects | Per CP-05 | Per jurisdiction | Legal and Comms |

---

## 10. Evidence

Full sign-in history for the window, audit log entries for every configuration change,
resource access enumeration, the persistence enumeration results, and the queries used.
Preserve per CP-03. Where credential dumping occurred, capture memory from the affected host
before isolation where the delay is acceptable.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Enrich sign-in with ASN, device, risk score | `enrich` | `soar.playbooks.initial_access.handle_suspicious_signin` |
| Enumerate persistence across the window | `enrich` | `soar.playbooks.credential_access.enumerate_identity_persistence` |
| Enumerate resource access | `enrich` | `soar.playbooks.credential_access.enumerate_access` |
| Revoke sessions | `contain-auto` | `soar.connectors.identity.revoke_sessions` |
| Reset standard user credential | `contain-auto` | `soar.connectors.identity.reset_credential` |
| Reset privileged credential | `contain-with-approval` | same, gated |
| Remove added MFA methods | `contain-with-approval` | `soar.connectors.identity.remove_auth_method` |
| Rotate service account | `contain-with-approval` | `soar.playbooks.persistence.handle_sp_credential_added` |

---

## 12. Closure

- Compromise mechanism identified and addressed at its root, not only at its symptom.
- All persistence removed and verified twice.
- All accessible credentials rotated where dumping occurred.
- Data access assessed and notification obligations discharged or documented as absent.
- 14 days clean monitoring.
- CP-06 complete.

---

## 13. Improvement *(ID.IM-01, ID.IM-02, ID.IM-03)*

| Question | Output |
|---|---|
| Could conditional access have prevented this? | Policy change proposal |
| Was the MFA method phishing-resistant? | Authentication strength roadmap input |
| How long between compromise and detection? | Detection gap analysis |
| Was session revocation performed before reset? | Procedure reinforcement if not |
| Were service account dependencies known? | Asset management finding |
| Did the user report anything before detection? | Awareness and reporting review |
