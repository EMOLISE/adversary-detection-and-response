# PB-0008 — Ransomware and Destructive Attack

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0
**Severity floor:** P1. This playbook has no lower severity.

---

## 1. Scope and triggers

Covers extortion and destructive attacks in all phases: the pre-encryption sequence
(defence impairment, recovery inhibition, backup destruction), active encryption, and
data-theft extortion with or without encryption.

**Invoked by** DE-ATK-0037 (security tooling tampering), DE-ATK-0065 (recovery inhibition),
DE-ATK-0066 (mass file modification), DE-ATK-0067 (backup tampering), and by escalation from
PB-0004, PB-0006, or PB-0009 when pre-impact indicators appear.

**Activate on pre-encryption indicators, not on encryption.** The window between defence
impairment and encryption is frequently minutes to hours. A playbook that activates on
encryption has already lost.

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Immutable or offline backup copies exist for tier-0 and business-critical data, tested for restoration | PR.DS-11, RC.RP-01 | Recovery may be impossible; the incident becomes a business continuity event |
| P2 | Backup infrastructure has an independent identity plane | PR.AA-05 | Domain compromise implies backup compromise |
| P3 | Network isolation can be applied at segment level within minutes | RS.MI-01 | Containment cannot outpace propagation |
| P4 | An offline copy of the incident response plan and contact list exists | RS.MA-01, RC.CO-03 | The plan may be encrypted with everything else |
| P5 | Out-of-band communication capability independent of corporate email and telephony | RS.CO-02 | Coordination fails at the moment it is most needed |
| P6 | Recovery time and recovery point objectives are agreed per service | ID.BE, RC.RP-02 | Recovery sequencing becomes an argument during the incident |
| P7 | Cyber insurance and external IR retainer contacts are current and offline | GV.SC-07 | Delays in engaging support at the worst possible time |

Precondition P4 sounds paranoid until it happens. Keep a printed or offline copy.

---

## 3. Severity and phase

| Phase | Indicators | Immediate action |
|---|---|---|
| **Phase 1 — Pre-positioning** | Lateral movement, credential access, discovery bursts | Full investigation under PB-0006; treat as ransomware precursor |
| **Phase 2 — Preparation** | Security tooling tampering, firewall disablement, log clearing | **Activate this playbook.** Estate-wide sweep, pre-emptive protection of backups and hypervisors |
| **Phase 3 — Inhibition** | Shadow copy deletion, backup destruction, recovery disablement | **Encryption is imminent.** Pre-emptive isolation of file servers and hypervisors |
| **Phase 4 — Encryption** | Mass file modification, ransom notes | Containment at segment level; damage bounding |
| **Phase 5 — Extortion** | Contact from the actor, leak site posting | Legal-led; do not respond without counsel |

---

## 4. Roles

Ransomware requires a larger structure than other incidents. Establish it immediately.

| Role | Responsibility |
|---|---|
| Incident Commander | Overall authority; makes isolation and recovery sequencing decisions |
| Deputy IC | Runs the operational bridge so the IC can handle escalation |
| Lead Investigator | Owns the timeline, scope, and entry vector |
| Containment Lead | Executes isolation across network, endpoint, and identity |
| Recovery Lead | Owns restoration sequencing and verification |
| Backup Lead | Owns backup integrity assessment and restoration execution |
| Communications Lead | Internal, customer, and public messaging |
| Legal Lead | Notification obligations, privilege, actor contact, sanctions screening |
| Executive Sponsor | Business decisions, including any payment consideration |
| Scribe | Continuous incident log |

Establish an out-of-band bridge immediately. Assume corporate email and telephony may be
unavailable or monitored.

---

## 5. Detection and analysis

**Step 1 — Determine phase and scope, in that order** *(DE.AE-03)*

Run these queries estate-wide before anything else. Their results determine the response:

- security service tampering, last 48 hours;
- shadow copy deletion and recovery inhibition, last 48 hours;
- backup repository and snapshot deletion, last 7 days;
- mass file modification with extension uniformity, last 4 hours;
- ransom note file names appearing across directories.

**Step 2 — Assess backup integrity immediately** *(RC.RP-01)*

This determines whether the organisation has a recovery path, and it is the single most
consequential fact in the incident. Establish:

- which backup copies are immutable or offline and therefore beyond adversary reach;
- the most recent restore point verified good for each critical service;
- whether backup infrastructure credentials are in the compromised credential set;
- whether backup restoration has been tested at the required scale.

Protect surviving backups before continuing the investigation. If the adversary is still
active, the backups are a target.

**Step 3 — Identify the entry vector and dwell time** *(RS.AN-03)*

Work backwards from the earliest pre-positioning activity. Typical dwell before encryption
ranges from hours to weeks. The entry vector determines whether the adversary can return
immediately after recovery, which is the most common cause of a second encryption event
during recovery.

**Step 4 — Establish the propagation mechanism** *(RS.AN-03)*

Group policy deployment, scheduled task or service on each host, PsExec-style remote
execution, hypervisor-level encryption of virtual machine files, or manual execution. The
mechanism determines the containment action: a GPO-based deployment is stopped by removing
the GPO, not by isolating hosts one at a time.

**Step 5 — Determine data theft** *(RS.AN-06)*

Modern extortion is data theft first, encryption second. Query for archive creation, bulk
outbound transfer, cloud storage uploads, and transfer utility execution across the dwell
window. Assume theft occurred until the evidence says otherwise; the opposite assumption is
usually wrong and delays notification.

---

## 6. Containment

**Containment sequencing for ransomware differs from other incidents.** Speed is worth more
than precision, because the marginal cost of over-isolating is an outage while the marginal
cost of under-isolating is unrecoverable data.

Priority order:

1. **Protect surviving backups.** Isolate backup infrastructure from the production network;
   verify immutable copies; suspend any replication that could propagate encryption.
2. **Protect hypervisors and storage management planes.** Encryption at the hypervisor layer
   destroys every virtual machine at once and is a common late-stage action.
3. **Contain the propagation mechanism.** Remove the malicious GPO, disable the deploying
   account, block the remote execution path.
4. **Isolate at segment level.** Faster and more complete than per-host isolation when
   propagation is active.
5. **Disable the compromised credential set.** Every account in the movement graph plus every
   credential exposed on affected hosts.
6. **Isolate affected hosts individually** once propagation has stopped.

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Isolate backup infrastructure | Backup operations pause | Yes | IC, `contain-auto` |
| Isolate a network segment | Full segment outage | Yes | IC |
| Disable all domain admin accounts | Administration blocked | Yes | IC and CISO |
| Shut down hypervisor management | Broad | Yes | IC with Business Owner |
| Block the propagation account | Narrow | Yes | Containment Lead, `contain-auto` |
| Isolate individual hosts | Narrow | Yes | Analyst, `contain-auto` |

Do not power off encrypting hosts unless the alternative is worse. Powering off destroys
memory that may contain key material and may leave files in a partially encrypted state that
is harder to recover than either extreme.

---

## 7. Eradication

Eradication for ransomware is estate-wide, not host-wide.

1. Identify and close the entry vector.
2. Rebuild every affected host from known-good media. Cleaning is not permitted in this
   playbook.
3. Rotate every credential in the estate that the adversary could have accessed. Where a
   domain controller was compromised, this includes the krbtgt double-reset procedure in
   [PB-0009](PB-0009-active-directory-compromise.md).
4. Remove every persistence mechanism across every affected host.
5. Rebuild the backup infrastructure's authentication if its credentials were exposed.
6. Complete CP-06 with an estate-wide hunt for the adversary's full technique set before
   declaring eviction. Recovery that begins before eviction is verified frequently results in
   re-encryption.

---

## 8. Recovery

Recovery is sequenced by business priority against the agreed recovery objectives, and every
service passes a verification gate before returning to production.

**Sequence**

1. Identity and directory services.
2. Network and security infrastructure.
3. Backup and recovery infrastructure.
4. Business-critical applications in agreed priority order.
5. Remaining services.

**Per-service verification gate**

- Restored from a restore point confirmed to predate the earliest adversary activity, not
  merely the encryption.
- Restored system scanned and confirmed clean before reconnection.
- All credentials for the service rotated.
- Enhanced monitoring active.
- Business Owner confirms functional correctness.

**Do not restore into a compromised environment.** Restoring before eviction is verified is
the most common cause of a second encryption event, and it consumes the restore points that
would have supported the second recovery.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Executive and Board | Playbook activation | Immediately | CISO |
| All staff | Any service disruption | Within 1 hour, out of band | Comms Lead |
| Legal and Insurer | Playbook activation | Within 1 hour | Legal Lead |
| External IR retainer | Phase 3 or later | Within 2 hours | IC |
| Law enforcement | Confirmed extortion | Within 24 hours | Legal Lead |
| Regulator | Per CP-05 and sector obligations | Per jurisdiction; DORA and similar regimes have short clocks | Legal Lead |
| Customers | Service impact or data theft | Per contract and CP-05 | Comms and Legal |
| Actor | Never without Legal Lead direction | — | Legal Lead |

**Sanctions screening is mandatory before any consideration of payment**, and payment is an
executive and legal decision, never a security decision. This playbook does not recommend
payment and does not provide a procedure for it; it requires that the question is routed to
Legal and the Executive Sponsor.

---

## 10. Evidence

Ransom notes, encrypted file samples with their originals where available, the encrypting
binary, memory images from encrypting hosts, full audit and authentication logs for the
dwell window, backup system logs, exfiltration evidence, and all actor communications.
Preserve per CP-03 with legal hold applied from the moment of activation.

Evidence preservation competes with recovery speed. Resolve the conflict explicitly: capture
images of a representative sample of affected hosts before rebuilding them, rather than
attempting to image everything or nothing.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Estate-wide pre-impact indicator sweep | `enrich` | `soar.playbooks.impact.check_pre_impact_indicators` |
| Backup integrity assessment | `enrich` | `soar.playbooks.impact.handle_backup_tampering` |
| Isolate backup infrastructure | `contain-auto` | `soar.playbooks.impact.protect_backups` |
| Mass host isolation | `contain-with-approval` | `soar.playbooks.impact.handle_mass_encryption` |
| Disable the propagation account | `contain-auto` | `soar.connectors.identity.disable_account` |
| Estate-wide credential rotation | `contain-with-approval` | `soar.playbooks.credential_access.rotate_credential_set` |
| Notify the response structure | `contain-auto` | `soar.core.notify.page_incident_structure` |

Automation for this playbook is weighted toward speed on reversible protective actions —
isolating backups, paging the response structure — because the cost of delay is
disproportionate.

---

## 12. Closure

- Entry vector identified and closed.
- Adversary evicted and verified per CP-06 with an estate-wide hunt.
- All affected systems rebuilt, never cleaned.
- All credentials rotated, including krbtgt where applicable.
- All services restored and verified by their Business Owners.
- Data theft assessed and notification obligations discharged.
- 60 days enhanced monitoring — longer than any other playbook, because re-targeting is
  common.

---

## 13. Improvement *(ID.IM-01, ID.IM-02, ID.IM-03)*

| Question | Output |
|---|---|
| What was the entry vector, and was it a known gap? | Prioritised remediation with an executive-level owner |
| What was the dwell time, and which detections should have fired earlier? | Detection engineering programme input |
| Did pre-impact detections fire, and were they actioned in time? | Alert triage and escalation review |
| Were backups adequate, immutable, and restorable at scale? | Business continuity programme finding |
| Did segmentation limit propagation? | Network architecture programme finding |
| Was the response structure effective, and was out-of-band communication usable? | Response plan revision and exercise scenario |
| How long did recovery take against the agreed objectives? | Recovery objective revision with Business Owners |

A ransomware incident is the most expensive lesson an organisation buys. The improvement
outputs above are the return on that expenditure, and they belong at executive level rather
than inside the security function.
