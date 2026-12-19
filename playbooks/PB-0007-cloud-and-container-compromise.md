# PB-0007 — Cloud Control Plane and Container Platform Compromise

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers compromise of cloud identities and control planes, and of container orchestration
platforms: privilege expansion, cross-account movement, instance credential theft, container
escape, and audit logging tampering.

**Invoked by** DE-ATK-0017, 0029, 0030, 0040, 0046, 0050, 0051, 0054, 0067.

**Not covered.** Compromise of an application running in the cloud, without control plane
involvement, uses [PB-0005](PB-0005-web-application-compromise.md).

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Organisation-wide audit trail delivered to a separate log archive account with immutable storage | PR.PS-04, DE.CM-01 | An adversary with control plane access can erase the record of their activity |
| P2 | Kubernetes audit logging enabled per the documented policy | DE.CM-01 | Container platform activity is entirely invisible |
| P3 | Infrastructure defined as code with a reconcilable desired state | RC.RP-01 | Cannot distinguish adversary changes from legitimate drift |
| P4 | Identity inventory covering roles, service accounts, and their permissions | ID.AM-05 | Blast radius unknown |
| P5 | Break-glass access path independent of the compromised identity plane | RC.RP-01 | Containment may lock out responders |
| P6 | IMDSv2 or equivalent enforced | PR.AA-05 | Instance credential theft via SSRF is trivial |

---

## 3. Severity

| Condition | Severity |
|---|---|
| Enumeration only, no privilege change | P3 |
| Privilege expansion by any identity | **P1** |
| Instance or workload credentials used off-instance | **P1** |
| Container escape to a node | **P1** |
| Audit logging disabled or narrowed | **P1** |
| Cross-account movement into a higher-trust account | **P1** |
| Backup or snapshot deletion | **P1**, add [PB-0008](PB-0008-ransomware.md) |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Investigation | Lead Investigator | IC | Cloud Platform | — |
| Containment | Cloud Platform | IC | Business Owners | Users |
| Identity remediation | IAM | IC | Cloud Platform | Application Owners |
| Infrastructure reconciliation | Cloud Platform | IC | Development | — |
| Data exposure assessment | Lead Investigator | IC | Legal, Privacy | Business Owner |

---

## 5. Detection and analysis

**Step 1 — Establish audit trail integrity first** *(RS.AN-03)*

Before anything else, confirm the audit trail is intact and was intact throughout the
suspected window. Check for trail stop, deletion, event selector narrowing, and delivery
gaps. If the trail was tampered with, the investigation proceeds on the assumption that the
gap concealed activity, and secondary sources — flow logs, service-specific logs, the
archive account copy — become primary.

**Step 2 — Enumerate the identity's activity** *(DE.AE-02)*

Every API call by the compromised identity across the window, in every account and region.
Region coverage matters: adversaries operate in regions the organisation does not use,
because nobody is looking there.

**Step 3 — Determine privilege changes** *(RS.AN-05)*

Policy attachments, inline policies, trust relationship modifications, role creations, access
key creations, group membership changes, and Kubernetes RBAC changes. Each is an independent
access path that survives revocation of the original credential.

**Step 4 — Determine resource impact** *(RS.AN-06)*

Compute resources created (including in unused regions, a common cryptomining and staging
pattern), storage accessed or modified, secrets read, network configuration changed, and
snapshots or backups deleted.

**Step 5 — Determine the entry vector** *(RS.AN-03)*

| Vector | Evidence |
|---|---|
| Leaked long-lived access key | Key used from an unexpected network; check code repositories and build logs |
| Instance credential theft | Instance role credentials used from a non-instance address |
| Federated identity compromise | Assumed role via SAML or OIDC from an anomalous source |
| CI/CD pipeline compromise | Pipeline role used outside a pipeline run |
| Container escape | Node-level activity originating from a workload identity |
| Over-permissive trust policy | Role assumed from an unexpected principal or external account |

**Step 6 — Reconcile against desired state** *(RS.AN-03)*

Compare current infrastructure against the infrastructure-as-code definition. Every
difference is either legitimate drift or adversary action, and each must be classified.

---

## 6. Containment

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Revoke active role sessions | Single identity | No | Analyst, `contain-auto` |
| Deactivate access keys | Single identity | Yes | Analyst, `contain-auto` |
| Attach an explicit deny policy to the identity | Single identity | Yes | SOC Lead |
| Delete adversary-created identities and keys | Narrow | No, preserve first | Cloud Platform with IC |
| Restore audit logging | Broad benefit | — | Cloud Platform, `contain-auto` |
| Isolate compute resources by security group | Per resource | Yes | Cloud Platform |
| Cordon and drain a compromised node | Workload rescheduling | Yes | Cloud Platform |
| Suspend a compromised account from the organisation | Very broad | Yes | IC and CISO |

Revoking sessions is more effective than deactivating keys, because assumed-role sessions
persist after the originating key is disabled. Do both, sessions first.

Restore audit logging before other containment actions where it was disabled, so that the
containment itself is recorded.

---

## 7. Eradication

1. Remove every adversary-created identity, key, policy, and trust relationship, after
   preserving their definitions.
2. Rotate every credential the compromised identity could read — secrets manager entries,
   parameter store values, Kubernetes secrets, and any credential in compute instance
   configuration.
3. Terminate and rebuild every compute resource the adversary touched. Do not clean cloud
   instances; rebuilding from an image is fast and certain.
4. For container escape: rebuild the node, rotate every service account token that was
   mounted on it, and review the pod security policy that permitted the escape.
5. Reconcile infrastructure to the desired state, reviewing every difference.
6. Complete CP-06 across every account in the organisation, not only the affected one.

---

## 8. Recovery

- Restore legitimate resources from the infrastructure-as-code definition.
- Restore data from snapshots taken before the compromise, after verification.
- Re-enable identities with corrected permissions rather than their previous ones.
- Monitor the affected accounts at elevated sensitivity for 30 days.

Recovery gate: audit logging verified intact and complete, all adversary artefacts removed,
infrastructure reconciled, and no unexplained API activity for 14 days.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Cloud Platform Owner | Always | Immediately | IC |
| CISO | Always at this severity | Immediately | IC |
| Executive | Control plane compromise | Within 2 hours | CISO |
| Business Owners | Resource impact | Before containment where possible | IC |
| Cloud provider | Suspected provider-side issue | Within 4 hours | Cloud Platform |
| Legal and Privacy | Data access | Within 2 hours | IC |
| Regulator and customers | Per CP-05 | Per jurisdiction | Legal |

---

## 10. Evidence

Full audit trail export for the window across all accounts and regions, identity and policy
definitions before and after, resource inventory before and after, snapshots of affected
compute and storage, Kubernetes audit log export, and the infrastructure reconciliation
report. Preserve per CP-03.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Verify audit trail integrity | `enrich` | `soar.playbooks.defense_impairment.handle_cloud_logging_disabled` |
| Enumerate identity activity across accounts and regions | `enrich` | `soar.playbooks.discovery.handle_cloud_enumeration` |
| Enumerate privilege changes | `enrich` | `soar.playbooks.privilege_escalation.handle_iam_privilege_expansion` |
| Revoke role sessions | `contain-auto` | `soar.connectors.cloud.revoke_role_sessions` |
| Deactivate access keys | `contain-auto` | `soar.connectors.cloud.deactivate_access_key` |
| Restore audit logging | `contain-auto` | `soar.connectors.cloud.restore_trail` |
| Cordon a node | `contain-with-approval` | `soar.connectors.kubernetes.cordon_node` |
| Reconcile against IaC | `enrich` | `soar.playbooks.cloud.reconcile_desired_state` |

---

## 12. Closure

- Audit trail integrity verified for the entire window.
- Entry vector identified and closed.
- All adversary-created identities and resources removed.
- All reachable credentials rotated.
- Infrastructure reconciled with every difference explained.
- 30 days clean monitoring across the organisation.
- CP-06 complete.

---

## 13. Improvement *(ID.IM-01, ID.IM-02)*

| Question | Output |
|---|---|
| Was the compromised identity least-privileged? | Permission review; move toward permission boundaries |
| Were long-lived access keys in use where federation was possible? | Credential strategy finding |
| Did guardrails (SCPs, policies) exist and hold? | Guardrail coverage review |
| Was IMDSv2 enforced on the affected instances? | Configuration baseline ticket |
| Could the audit trail have been deleted? | Immutability configuration review |
| Was infrastructure drift detectable before the incident? | Drift detection ticket |
