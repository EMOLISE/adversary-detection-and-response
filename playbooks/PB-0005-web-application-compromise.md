# PB-0005 — Web Application and Internet-Facing Service Compromise

**Status:** Final · **Version:** 1.0 · **Date:** 30 August 2026
**Standard:** [PB-0000](PB-0000-playbook-standard.md) · **Framework:** NIST SP 800-61r3 / CSF 2.0

---

## 1. Scope and triggers

Covers exploitation of an internet-facing application or service: web shell deployment,
deserialisation and injection exploitation, reverse shells from application processes, and
abuse of application service accounts.

**Invoked by** DE-ATK-0005 (web server spawning an interpreter), DE-ATK-0016 (Linux reverse
shell), DE-ATK-0026 (executable content written to a web root), and DE-ATK-0046 (metadata
credential access from an application process).

**Not covered.** Compromise of the underlying cloud control plane escalates to
[PB-0007](PB-0007-cloud-and-container-compromise.md).

---

## 2. Preconditions

| # | Precondition | CSF | If unmet |
|---|---|---|---|
| P1 | Web server access logs are collected with full URI and status | DE.CM-01 | Cannot determine what was requested or when exploitation began |
| P2 | Process telemetry on web servers with parent attribution | DE.CM-01 | The highest-fidelity detection for this class does not function |
| P3 | Application deployment is reproducible from source | RC.RP-01 | Recovery becomes manual reconstruction |
| P4 | File integrity monitoring on web content directories | DE.CM-01 | Web shells are found only by chance |
| P5 | Application service accounts are least-privileged and inventoried | PR.AA-05 | Blast radius from a single compromised application is unbounded |
| P6 | WAF or reverse proxy with virtual patching capability | RS.MI-01 | Containment requires taking the service offline |

---

## 3. Severity

| Condition | Severity |
|---|---|
| Exploitation attempt blocked | P4 |
| Successful code execution, contained to the application process | P2 |
| Web shell deployed | **P1** |
| Application credentials or instance role credentials accessed | **P1** |
| Lateral movement from the application host | **P1** |
| Customer data accessible from the application | **P1** |

---

## 4. Roles

| Activity | R | A | C | I |
|---|---|---|---|---|
| Investigation | Lead Investigator | IC | Application Owner | — |
| Containment decision | IC | IC | Business Owner | Customers |
| Application forensics | Lead Investigator | IC | Development | — |
| Patching and redeployment | Development | Application Owner | IC | Users |
| Credential rotation | IAM | IC | Development | Dependent services |

---

## 5. Detection and analysis

**Step 1 — Confirm and bound exploitation** *(DE.AE-02)*

Correlate the alerting event with web access logs to identify the request that produced it.
Then search backwards for the earliest request from the same source or with the same
signature. The first successful exploitation request is the start of the exposure window;
everything before it is reconnaissance.

**Step 2 — Identify the vulnerability** *(RS.AN-03)*

Determine the exploited weakness precisely: a known CVE in a component, a deserialisation
sink, an injection point, an authentication bypass, or an unrestricted upload. Recovery is
not possible without this, because redeploying the same code restores the vulnerability.

**Step 3 — Enumerate deployed artefacts** *(DE.AE-02)*

- Files written under the web root or any application-writable directory during the window.
- Files written outside the web root by the application process.
- Modified existing application files — compare against the deployment artefact hashes.
- Scheduled tasks, cron entries, and systemd units created by the application user.

**Step 4 — Establish adversary activity** *(RS.AN-06)*

For each web shell or execution path, extract every request in the access logs, including
parameters. These are the adversary's commands and are the most complete record of their
activity available. Reconstruct the command sequence.

**Step 5 — Establish credential and data exposure** *(RS.AN-05)*

- Application configuration credentials: database, message queue, third-party APIs.
- Instance role or managed identity credentials, and whether they were used from elsewhere.
- Data reachable by the application's identity, and evidence of bulk access.

---

## 6. Containment

| Action | Blast radius | Reversible | Authority |
|---|---|---|---|
| Remove web shell files | Narrow | No, preserve first | Analyst |
| Block source addresses | Narrow | Yes | Analyst, `contain-auto` |
| WAF rule for the exploit signature | Moderate | Yes | Security Engineering |
| Isolate the host from the network | Service outage | Yes | IC with Business Owner |
| Take the application offline | Full service outage | Yes | IC with Business Owner |
| Revoke instance role credentials | Application breakage | Yes | IC |
| Rotate application service credentials | Dependent services | Yes | IC |

Preserve every web shell before removing it. Removing first is a common and irreversible
error that destroys the record of what the adversary could do.

Prefer isolating the host and failing over to healthy instances rather than taking the whole
service offline, where the architecture supports it.

---

## 7. Eradication

1. Rebuild the host or container from a known-good image. Do not clean a compromised web
   server in place; the attack surface that allowed the compromise is the same surface that
   allows persistence you have not found.
2. Redeploy the application from source with the vulnerability fixed. Deploying the same
   artefact restores the vulnerability.
3. Rotate every credential the application held or could reach.
4. Remove all deployed artefacts and verify by comparing the deployed tree against the build
   artefact hash set.
5. Confirm the vulnerability is remediated by testing the exploit against the rebuilt
   service in a controlled manner.
6. Complete CP-06, including a sweep for the same web shell and the same exploit signature
   across every other internet-facing service.

---

## 8. Recovery

- Return the rebuilt service to production behind the WAF rule.
- Confirm application functionality with the Application Owner.
- Retain the WAF virtual patch until the code fix is confirmed in production.
- Monitor at elevated sensitivity for 30 days — longer than the endpoint default, because
  internet-facing services are re-targeted.

Recovery gate: vulnerability fixed and verified, host rebuilt, credentials rotated, sweep
across all internet-facing services complete.

---

## 9. Communication

| Audience | Trigger | Timing | Owner |
|---|---|---|---|
| Application Owner and Development | Always | Immediately | IC |
| Business Owner | Any containment affecting service | Before action | IC |
| CISO | P1 | Immediately | IC |
| Legal and Privacy | Customer data reachable | Within 2 hours | IC |
| Customers | Confirmed customer data access | Per CP-05 | Legal and Comms |
| Regulator | Per CP-05 | Per jurisdiction | Legal |
| Vendor | Zero-day in a third-party component | Within 24 hours | Security Engineering |

---

## 10. Evidence

Web shells and all deployed files with hashes, full access log range covering the exposure
window, application logs, host memory and disk images, database query logs where available,
and the deployment artefact manifest for comparison. Preserve per CP-03.

The access log range is the single most valuable artefact and is also the one most likely to
roll over during the incident. Export it first.

---

## 11. Automation

| Step | Class | SOAR entry point |
|---|---|---|
| Correlate alert with access logs | `enrich` | `soar.playbooks.initial_access.handle_web_server_shell` |
| Enumerate files written in the window | `enrich` | `soar.playbooks.persistence.handle_webshell_written` |
| Preserve and hash artefacts | `enrich` | `soar.core.evidence.preserve` |
| Block source addresses | `contain-auto` | `soar.connectors.firewall.block_source` |
| Isolate host | `contain-with-approval` | `soar.connectors.edr.isolate_host` |
| Revoke instance role credentials | `contain-with-approval` | `soar.connectors.cloud.revoke_role_sessions` |
| Sweep other internet-facing services | `enrich` | `soar.playbooks.initial_access.sweep_webshells` |

---

## 12. Closure

- Vulnerability identified, fixed, and verified.
- Host rebuilt from a known-good image.
- All artefacts removed and verified against the build manifest.
- All credentials rotated.
- Estate-wide sweep complete.
- Data exposure assessed and obligations discharged.
- 30 days clean monitoring.

---

## 13. Improvement *(ID.IM-01, ID.IM-02)*

| Question | Output |
|---|---|
| Was the vulnerability known and unpatched? | Patch management finding |
| Would a WAF rule have blocked it pre-emptively? | WAF coverage review |
| Was file integrity monitoring in place on the web root? | Control gap ticket |
| Was the application identity least-privileged? | Identity design review |
| How long between first exploitation and detection? | Detection latency metric |
| Are other services running the same component version? | Estate-wide remediation ticket |
