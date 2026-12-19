# PB-0006 — Lateral Movement and Internal Propagation

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers adversary movement between hosts or accounts inside the estate: remote service
execution, remote management protocol abuse, authentication material reuse, and
cross-account movement in cloud environments.

**Invoked by** DE-ATK-0014, 0017, 0029, 0039, 0052, 0053, 0054, 0055.

**Not covered.** Domain-level compromise moves to
[PB-0009](PB-0009-active-directory-compromise.md). This playbook always runs alongside
another — lateral movement is never the whole incident, and treating it as such produces
containment scoped to the wrong thing.

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Authentication events collected from all servers, not only domain controllers | DE.CM-01 | Movement between member servers is invisible |
| P2 | Process telemetry with parent attribution on servers | DE.CM-01 | Cannot distinguish remote execution from local activity |
| P3 | Network segmentation exists and is documented | PR.IR-01 | Containment options are limited to per-host isolation |
| P4 | Asset inventory maps hosts to tiers and owners | ID.AM-01 | Cannot prioritise which movement matters |
| P5 | A tiered administration model is implemented | PR.AA-05 | Every administrative logon looks equally normal |
| P6 | Time synchronisation within 5 seconds across the estate | ID.AM-08 | Sequence reconstruction is unreliable |

Precondition P6 is unglamorous and decisive. Lateral movement analysis is sequence analysis,
and sequence analysis fails silently when clocks disagree.

---

## 3. Severity

| Condition | Severity |
|---|---|
| Single unexplained remote execution, contained | P2 |
| Movement to a server | P2 |
| Movement to tier-0 or to backup infrastructure | **P1** |
| Movement using privileged credentials | **P1** |
| Three or more hosts in the movement graph | **P1** |
| Movement toward hypervisor or storage management planes | **P1** |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Movement graph construction | Lead Investigator | IC | — | — |
| Containment sequencing | IC | IC | Network, Business Owners | — |
| Host isolation | Responder | SOC Lead | Asset Owners | Users |
| Segmentation change | Network Engineering | IC | Business Owners | Users |
| Credential rotation | IAM | IC | Application Owners | Users |

---

## 5. Detection and analysis

**Step 1 — Build the movement graph** *(DE.AE-03, RS.AN-03)*

Nodes are hosts and accounts; edges are authentications and remote executions with
timestamps. Build it in both directions from the known point: where did the adversary come
from, and where did they go. Do not stop at the first hop in either direction.

For each edge record: source host, destination host, account used, protocol, timestamp, and
what executed on the destination.

**Step 2 — Determine the movement technique** *(RS.AN-03)*

| Technique | Evidence | Implication |
|---|---|---|
| Remote service creation | Admin share write plus service installation within minutes | Requires local admin on the target |
| WMI or WinRM execution | Process with WmiPrvSE or wsmprovhost parent | Requires remote management rights |
| RDP | Logon type 10 | Interactive; check for session artefacts |
| Pass-the-hash | Logon type 3 with NTLM and no corresponding interactive logon | Credential material stolen, not the password |
| Pass-the-ticket | Kerberos logon with anomalous ticket properties | Ticket material stolen; requires krbtgt consideration |
| SSH key reuse | Authentication with a key added recently | Key persistence in place |
| Cross-account role assumption | STS AssumeRole from an unusual principal or network | Cloud identity chain compromised |

**Step 3 — Determine the credential set in play** *(RS.AN-05)*

For every account in the graph, determine where its credentials were exposed. Then determine
every other host where those credentials are valid. That set is the adversary's reachable
surface, and it is almost always larger than the observed movement graph. Containment scoped
to the observed graph leaves the adversary the rest of it.

**Step 4 — Determine direction and objective** *(RS.AN-06)*

Is movement converging on tier-0, on backup infrastructure, on file servers, or on a
specific application? The objective determines what to protect first, and pre-emptive
protection of the objective is usually more effective than chasing the movement.

**Step 5 — Check for pre-impact indicators** *(DE.AE-06)*

Query for defence impairment, shadow copy deletion, and backup tampering across the estate.
Their presence alongside lateral movement means encryption is imminent and the incident
becomes [PB-0008](PB-0008-ransomware.md) immediately.

---

## 6. Containment

**Sequencing matters more than speed.** Isolating one host in a movement graph tells the
adversary they are detected and accelerates them. Where the graph is small and fully
understood, contain all nodes simultaneously. Where it is not, prefer credential-level
containment, which is less visible to the adversary than host isolation.

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Isolate a single host | Narrow | Yes | Analyst, `contain-auto` |
| Isolate all hosts in the graph simultaneously | Moderate to broad | Yes | IC |
| Disable the account used for movement | Single identity | Yes | SOC Lead |
| Rotate the credential set from Step 3 | Broad, may affect services | No | IC |
| Block SMB, WinRM, or RDP between segments | Broad, operational impact | Yes | IC with Network |
| Pre-emptively isolate the apparent objective | Depends on the asset | Yes | IC with Business Owner |

Pre-emptive protection of the objective identified in Step 4 is frequently the highest-value
action available and is routinely omitted because it protects a host that has not yet been
attacked.

---

## 7. Eradication

1. Every host in the graph re-imaged or fully cleaned under PB-0004 rules.
2. Every credential in the Step 3 set rotated, including service accounts and any credential
   stored on any graph host.
3. All persistence removed from every graph host.
4. Remote access mechanisms the adversary created removed — services, tasks, SSH keys, RMM
   agents, registered devices.
5. Complete CP-06, with the estate-wide hunt covering the movement technique, not only the
   observed hosts.

---

## 8. Recovery

- Return hosts to service progressively, highest business priority first, each after
  independent verification.
- Restore segmentation changes after eradication is verified.
- Monitor every graph host at elevated sensitivity for 30 days.

Recovery gate: no unexplained authentication involving any graph account or host for 14
days, and the estate hunt complete with no further hits.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Asset Owners | Their host is in the graph | Before isolation where possible | IC |
| CISO | Always at this severity | Immediately | IC |
| Executive | Tier-0 involvement | Within 2 hours | CISO |
| Business Owners | Segmentation or service impact | Before action | IC |
| Users | Host isolation | At isolation | SOC Lead |

---

## 10. Evidence

Authentication event exports for every graph account and host, process telemetry for remote
execution on each destination, network flow records between graph hosts, memory images from
representative hosts, and the movement graph itself with timestamps. Preserve per CP-03.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Build the movement graph | `enrich` | `soar.playbooks.lateral_movement.build_movement_graph` |
| Determine credential exposure set | `enrich` | `soar.playbooks.lateral_movement.credential_exposure_set` |
| Check pre-impact indicators estate-wide | `enrich` | `soar.playbooks.impact.check_pre_impact_indicators` |
| Isolate graph hosts simultaneously | `contain-with-approval` | `soar.playbooks.lateral_movement.isolate_graph` |
| Disable movement accounts | `contain-with-approval` | `soar.connectors.identity.disable_account` |
| Rotate the credential set | `contain-with-approval` | `soar.playbooks.credential_access.rotate_credential_set` |

---

## 12. Closure

- Movement graph complete in both directions with no unexplained edges.
- Entry point into the graph identified.
- All graph hosts eradicated.
- Full credential exposure set rotated.
- Pre-impact indicators absent estate-wide.
- 30 days clean monitoring.
- CP-06 complete.

---

## 13. Improvement *(ID.IM-01, ID.IM-02)*

| Question | Output |
|---|---|
| Which segmentation boundary should have stopped this? | Network architecture finding |
| Was the tiered administration model bypassed, and how? | Identity architecture finding |
| Was local administrator credential reuse a factor? | LAPS or equivalent coverage review |
| How many hops occurred before detection? | Detection latency by hop count |
| Was time synchronisation adequate for reconstruction? | Infrastructure ticket if not |
