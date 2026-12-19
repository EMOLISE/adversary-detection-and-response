# PB-0002 — Phishing and Social Engineering

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers delivery-stage social engineering: malicious attachments and links delivered by email
or messaging, credential harvesting pages, consent phishing, and help-desk social
engineering targeting credential or MFA reset.

**Invoked by**

| Detection | Behaviour |
|---|---|
| DE-ATK-0006 | Office application spawning a script interpreter |
| DE-ATK-0003 | Internal resolution of a newly registered lookalike domain |
| DE-ATK-0010 | OAuth consent granted to an unapproved application |
| User report | Reported suspicious message |

**Not covered.** Post-execution endpoint compromise moves to
[PB-0004](PB-0004-endpoint-malware-execution.md). Confirmed account takeover moves to
[PB-0003](PB-0003-credential-compromise.md). Both transitions are common and should be made
early rather than after this playbook completes.

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Email gateway supports retrospective search and post-delivery removal | PR.PS-05, RS.MI-01 | Campaign scoping is manual; removal requires per-mailbox action |
| P2 | Users have a low-friction reporting mechanism | PR.AT-01, DE.CM-01 | Detection depends entirely on technical controls |
| P3 | Proxy logs record user attribution for outbound web requests | DE.CM-01 | Cannot determine which users visited a harvesting page |
| P4 | Application consent is restricted, or consent events are alerted | PR.AA-05 | Consent phishing is invisible until the application acts |
| P5 | Help-desk identity verification procedure exists and is auditable | PR.AA-01, GV.RR-02 | Help-desk social engineering has no detection or deterrent |
| P6 | A URL detonation capability is available to analysts | DE.AE-02 | Triage depends on analysts visiting suspicious links, which is unacceptable |

Precondition P5 is frequently the weakest. Help-desk social engineering to obtain an MFA
reset is a current and effective initial access technique, and it is a process control
rather than a technical one.

---

## 3. Severity

| Condition | Severity |
|---|---|
| Message delivered, no interaction | P4 |
| Link clicked, no credential submission | P3 |
| Credentials submitted to a harvesting page | **P2, transition to PB-0003** |
| Attachment executed | **P2, transition to PB-0004** |
| OAuth consent granted with mail or file scopes | **P2, transition to PB-0003** |
| Campaign affecting more than 20 recipients | P2 minimum |
| Successful help-desk social engineering resulting in credential or MFA reset | **P1** |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Message analysis and scoping | Analyst (T1) | SOC Lead | — | — |
| Retrospective removal | Email Security | SOC Lead | Comms | Recipients |
| User notification | Comms Lead | SOC Lead | HR | Affected users |
| Credential reset for submitters | IAM | IC | — | Users |
| Consent revocation | IAM | IC | Application Owner | Users |
| Help-desk process review | Security Engineering | CISO | Service Desk Lead | — |

---

## 5. Detection and analysis

**Step 1 — Preserve before acting** *(RS.AN-03)*

Export the full message including headers and attachments to the evidence store before any
removal action. Removal without preservation destroys the artefact needed for scoping and
for any subsequent legal process. This ordering error is common under time pressure.

**Step 2 — Analyse the message** *(DE.AE-02)*

- Sender: envelope sender, header from, reply-to, authentication results (SPF, DKIM, DMARC),
  and sending infrastructure.
- Content: pretext, urgency markers, brand impersonation, requested action.
- Payload: attachment type and behaviour on detonation, or URL destination after following
  redirect chains in the detonation environment.
- Targeting: are recipients selected by role, department, or seniority? Role-targeted
  campaigns are materially more serious than broad ones.

**Step 3 — Scope the campaign** *(DE.AE-03)*

Search the gateway on multiple independent axes, because adversaries vary each of them:

- sender address, sender domain, and sending infrastructure;
- subject and body similarity;
- attachment hash and attachment structural similarity;
- URL, URL domain, and destination infrastructure.

Record recipients, deliveries, and — separately — interactions.

**Step 4 — Determine interaction** *(DE.AE-06)*

This determines the response, so establish it precisely:

| Question | Data |
|---|---|
| Who received it? | Gateway delivery records |
| Who opened it? | Gateway read receipts where available |
| Who clicked? | Proxy logs for the URL and its redirect chain |
| Who submitted credentials? | HTTP POST to the harvesting destination in proxy logs |
| Who executed the attachment? | Endpoint process telemetry for the recipient's host |
| Who granted consent? | Identity provider audit log |

Where TLS inspection is unavailable for the destination, treat any click as potential
submission and reset the credential. Assuming otherwise has a poor expected value.

**Step 5 — Assess for help-desk targeting** *(RS.AN-03)*

If the pretext involves IT support, account issues, or MFA, query the service desk for
related contacts across all recipients in the window. Coordinated phishing plus help-desk
social engineering is a recognised pattern and each half is much less visible alone.

---

## 6. Containment

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Retrospective removal from mailboxes | Narrow | Yes | Analyst, `contain-auto` |
| Block sender and infrastructure at the gateway | Narrow | Yes | Analyst, `contain-auto` |
| Block URL and destination at the proxy | Moderate | Yes | Analyst, `contain-auto` |
| Reset credentials for submitters | Moderate, user-visible | No | SOC Lead |
| Revoke sessions for submitters | Moderate | No | SOC Lead, `contain-auto` |
| Revoke OAuth consent tenant-wide | Broad if the application is legitimate | Yes | IC |
| Isolate hosts where an attachment executed | Narrow per host | Yes | Analyst, `contain-auto` |

Revoke sessions before resetting credentials. A reset without revocation leaves the
adversary's existing tokens valid.

---

## 7. Eradication

1. Confirm removal from every mailbox, including archives and mobile caches where the
   platform supports it.
2. For submitters: reset credential, revoke sessions, re-register MFA, and enumerate any
   changes made to the account during the exposure window — forwarding rules, delegation,
   MFA methods, application consents.
3. For executions: complete eradication under PB-0004.
4. For consent: revoke the grant, disable the service principal, and enumerate what the
   application accessed while the grant was live.

Step 2's enumeration is the step most often skipped, and it is where persistence survives.

---

## 8. Recovery

Restore affected mailbox configuration to its pre-incident state, confirming each change was
either restored or deliberately retained. Return isolated hosts to service after PB-0004
completes. Confirm affected users can authenticate normally.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Individual recipients | Any delivery | Within 4 hours | Comms Lead |
| Submitters | Credential submission | Immediately, and by phone | SOC Lead |
| All staff | Campaign > 100 recipients or a novel pretext | Within 1 business day | Comms Lead |
| Service Desk | Pretext involves IT support | Immediately | SOC Lead |
| Impersonated third party | Their brand was used | Within 2 business days | Legal |
| Regulator | Personal data accessed | Per CP-05 | Legal |

Notify submitters by telephone, not by email. The mailbox may be under adversary control.

---

## 10. Evidence

Full message with headers, attachments with hashes, detonation report, redirect chain,
harvesting page capture, recipient and interaction lists, and all queries used. Retain per
CP-03.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Extract and enrich observables | `enrich` | `soar.playbooks.initial_access.handle_office_child_process` |
| Detonate URL and attachment | `enrich` | `soar.connectors.email_security.detonate` |
| Scope the campaign across axes | `enrich` | `soar.playbooks.resource_development.handle_lookalike_domain` |
| Retrospective removal | `contain-auto` | `soar.connectors.email_security.purge` |
| Block sender, URL, and infrastructure | `contain-auto` | `soar.connectors.email_security.block` |
| Revoke sessions for submitters | `contain-auto` | `soar.connectors.identity.revoke_sessions` |
| Reset credentials | `contain-with-approval` | `soar.connectors.identity.reset_credential` |
| Revoke OAuth consent | `contain-with-approval` | `soar.playbooks.initial_access.handle_oauth_consent` |

---

## 12. Closure

- All copies removed or accounted for.
- Every interaction identified and responded to.
- Submitters reset, sessions revoked, account changes reverted.
- Blocks in place across email, proxy, and DNS.
- No further deliveries from the campaign in 72 hours.

---

## 13. Improvement *(ID.IM-01, ID.IM-02)*

| Question | Output |
|---|---|
| Why did the gateway deliver it? | Gateway tuning ticket |
| Was the pretext novel? | Awareness content update |
| How long from delivery to first report? | Reporting friction review |
| Did any technical control catch it before a user reported it? | If not, a detection gap |
| Was consent restricted appropriately? | Identity configuration review |
| Was the help desk targeted, and did verification hold? | Process control review |
