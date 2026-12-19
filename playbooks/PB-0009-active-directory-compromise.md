# PB-0009 — Active Directory and Domain-Wide Credential Compromise

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0
**Severity floor:** P1.

---

## 1. Scope and triggers

Covers compromise of the directory itself: extraction of the directory database, replication
rights abuse, forged tickets, and compromise of domain controllers or tier-0 assets.

**Invoked by** DE-ATK-0043 (directory replication by a non-DC principal), DE-ATK-0044
(kerberoasting), DE-ATK-0045 (NTDS or hive extraction), DE-ATK-0049 (bulk LDAP enumeration),
and escalation from PB-0006 when movement reaches tier-0.

**The defining property of this incident class:** once the directory database or the krbtgt
account material is compromised, every credential in the domain is compromised, including
credentials for accounts that were never used and never logged on. Containment scoped to
observed activity is meaningless here.

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Directory Service Access auditing enabled on domain controllers with the required SACLs | DE.CM-01 | Replication abuse is invisible |
| P2 | Tiered administration model implemented and enforced | PR.AA-05 | Every workstation compromise is a potential domain compromise |
| P3 | krbtgt reset procedure documented and previously exercised | RC.RP-01, PR.AA-01 | The most important remediation step is performed for the first time under pressure |
| P4 | Domain controller backups exist offline and are restorable | PR.DS-11 | Directory recovery may be impossible |
| P5 | Service account inventory with dependencies | ID.AM-04 | Mass rotation causes uncontrolled outage |
| P6 | An out-of-band administrative path exists that does not depend on the domain | RC.RP-01 | Responders lose access at the moment of containment |

---

## 3. Severity

All scenarios in this playbook are P1. The gradations below affect scope, not severity.

| Condition | Scope of remediation |
|---|---|
| Kerberoasting of service accounts | Rotate targeted service account passwords with high-entropy values |
| Bulk LDAP enumeration only | Investigate as pre-positioning; no mass rotation yet |
| Replication rights abused (DCSync) | **Full domain credential reset including krbtgt** |
| NTDS database extracted | **Full domain credential reset including krbtgt** |
| Domain controller compromised | **Full domain credential reset, DC rebuild, forest recovery consideration** |
| Forged ticket evidence | **krbtgt double reset, then full credential reset** |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Investigation and timeline | Lead Investigator | IC | Directory Services | — |
| krbtgt reset execution | Directory Services | IC | Lead Investigator | All IT |
| Mass credential reset planning | IAM | IC | Application Owners, Service Desk | All staff |
| Domain controller rebuild | Directory Services | IC | Infrastructure | — |
| Service account rotation | IAM | IC | Application Owners | Dependent teams |
| Business continuity during reset | Business Continuity | Executive Sponsor | Business Owners | All staff |

---

## 5. Detection and analysis

**Step 1 — Establish what directory material was accessed** *(RS.AN-03)*

| Access | Evidence | Implication |
|---|---|---|
| Selected service tickets | 4769 volume anomaly | Targeted service accounts compromised |
| Replication of specific accounts | 4662 with replication GUIDs, targeted objects | Those accounts compromised |
| Replication of all accounts | 4662 with broad object scope | Whole domain compromised |
| NTDS.dit copied | ntdsutil IFM, shadow copy plus copy, or direct file access | Whole domain compromised, including historical hashes |
| DC compromised at OS level | Endpoint telemetry on the DC | Whole forest at risk |

**Step 2 — Determine the tier-0 path** *(RS.AN-03)*

How did the adversary reach tier-0? Common paths: credential reuse from a workstation where
a domain admin logged on; a service account with excessive rights; ACL misconfiguration
granting replication rights; delegation abuse; a vulnerable certificate template; or an
unpatched domain controller. The path must be closed before recovery, or recovery is
temporary.

**Step 3 — Determine forged-ticket exposure** *(RS.AN-05)*

If krbtgt material was accessed, the adversary can forge tickets for any principal with
arbitrary group membership, valid until krbtgt is reset twice. Ticket forgery produces
limited telemetry, so the assessment is based on whether the material was accessible rather
than on evidence of use. Assume forgery is possible whenever krbtgt was exposed.

**Step 4 — Enumerate directory persistence** *(DE.AE-02)*

- ACL modifications on the domain object, AdminSDHolder, and privileged groups;
- Group Policy Object creation and modification, especially GPOs linked at domain level;
- delegation changes, including resource-based constrained delegation;
- certificate template modifications and enrolment agent grants;
- SID history additions;
- new accounts, particularly those placed in privileged groups;
- service principal name additions to user accounts.

Directory persistence survives host rebuilds and credential resets. It must be enumerated
explicitly, and every item above is an independent path back to domain control.

**Step 5 — Assess forest scope** *(RS.AN-05)*

Where multiple domains or forests exist with trusts, determine whether the compromise
crosses them. A compromised forest root implies compromise of every child domain.

---

## 6. Containment

Containment here is unusually disruptive and must be planned rather than improvised.

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Disable the compromised account | Single identity | Yes | IC, `contain-auto` |
| Isolate the affected domain controller | Authentication capacity reduced | Yes | IC |
| Remove adversary ACL and delegation changes | Narrow | Yes, preserve first | Directory Services with IC |
| Disable all domain admin accounts except break-glass | Administration halted | Yes | IC and CISO |
| Block inter-site replication | Directory consistency risk | Yes | IC |
| **krbtgt first reset** | Existing tickets remain valid | No | IC and CISO |
| **krbtgt second reset** | All Kerberos tickets invalidated; authentication disruption | No | IC and CISO |

**krbtgt reset procedure**

1. Confirm all domain controllers are replicating healthily. A reset performed during
   replication failure produces authentication outages that are hard to distinguish from the
   incident.
2. Perform the first reset.
3. Wait for full replication convergence across all domain controllers — verify, do not
   assume, and do not rely on a fixed time interval.
4. Wait at least the maximum ticket lifetime (default 10 hours) so that legitimately issued
   tickets expire naturally.
5. Perform the second reset.
6. Expect authentication disruption: service accounts, scheduled tasks, and long-lived
   sessions will need attention. Have the service desk staffed.

Both resets are required. A single reset leaves forged tickets valid, because the previous
key remains accepted.

---

## 7. Eradication

1. Close the tier-0 path identified in Step 2.
2. Remove every directory persistence artefact from Step 4, after preserving its definition.
3. Rebuild every compromised domain controller from media, never clean.
4. krbtgt double reset per §6.
5. Reset every account in the domain. Sequence: tier-0 administrative accounts, then service
   accounts by dependency order, then privileged users, then all users. Machine account
   passwords rotate automatically but should be verified.
6. Reset the Directory Services Restore Mode password on every domain controller.
7. Rotate certificate authority material where certificate templates were abused.
8. Complete CP-06 with a forest-wide hunt.

Step 5 is a programme rather than a task. It requires service desk capacity, business
communication, and a defined sequence agreed with Application Owners.

---

## 8. Recovery

- Restore domain controllers from offline backups only where rebuilding is not viable, and
  only from a restore point predating the earliest adversary activity.
- Restore Group Policy from a verified backup, comparing against the pre-incident state.
- Re-enable administrative accounts progressively with new credentials and enforced
  privileged access workstation use.
- Monitor directory changes at elevated sensitivity for 90 days.

Recovery gate: krbtgt double reset complete and converged, all directory persistence
verified absent on a second enumeration, tier-0 path closed and verified, and no anomalous
directory modification for 14 days.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Executive and Board | Playbook activation | Immediately | CISO |
| All IT staff | krbtgt reset scheduled | 24 hours before, and immediately before | Comms Lead |
| All staff | Mass password reset | 48 hours before, with clear instructions | Comms Lead |
| Application Owners | Service account rotation | Before each rotation | IAM |
| Service Desk | Any reset activity | Before, with expected volume and scripts | IC |
| Regulator | Per CP-05 | Per jurisdiction | Legal |
| External IR retainer | Always for this playbook | Within 2 hours | IC |

---

## 10. Evidence

Domain controller memory and disk images, Security event log exports covering the full
window from every domain controller, directory object and ACL state before and after, Group
Policy exports, certificate template configuration, and the full replication audit record.
Preserve per CP-03 with legal hold.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Detect and enrich replication abuse | `enrich` | `soar.playbooks.credential_access.handle_dcsync` |
| Enumerate directory persistence | `enrich` | `soar.playbooks.credential_access.enumerate_directory_persistence` |
| Kerberoasting target and severity assessment | `enrich` | `soar.playbooks.credential_access.handle_kerberoasting` |
| Disable compromised accounts | `contain-auto` | `soar.connectors.identity.disable_account` |
| Isolate domain controller | `contain-with-approval` | `soar.connectors.edr.isolate_host` |
| Service account rotation orchestration | `contain-with-approval` | `soar.playbooks.credential_access.rotate_credential_set` |

krbtgt reset is deliberately not automated. It is irreversible, forest-wide, and requires
verification steps that cannot be safely inferred by automation.

---

## 12. Closure

- Directory material exposure fully characterised.
- Tier-0 path closed and verified.
- All directory persistence removed and verified twice.
- krbtgt double reset complete with confirmed convergence.
- Full domain credential reset complete.
- Compromised domain controllers rebuilt.
- Forest-wide hunt complete.
- 90 days enhanced directory monitoring.

---

## 13. Improvement *(ID.IM-01, ID.IM-02)*

| Question | Output |
|---|---|
| How was tier-0 reached? | Tiered administration programme finding with executive ownership |
| Were privileged credentials exposed on lower-tier hosts? | Privileged access workstation programme |
| Were replication rights correctly scoped? | Directory ACL review and ongoing monitoring |
| Was the krbtgt procedure exercised before this? | Add to the exercise calendar regardless |
| Were service account dependencies known well enough to sequence rotation? | Asset management programme finding |
| Did directory change monitoring exist? | Detection engineering backlog item |
