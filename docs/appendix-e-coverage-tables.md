<!-- GENERATED FILE — do not edit by hand.
     Produced by tools/generate_docs.py from rule metadata.
     CI regenerates and diffs this file; edit the rules instead. -->

# Appendix E — Coverage Tables

Coverage is reported two ways. The nominal column counts rules. The telemetry-adjusted column discounts rules whose data sources are off by default, because a rule with an unmet telemetry precondition contributes nothing and looks identical to a rule with no false positives.

## MITRE ATT&CK for Enterprise (v19)

| Tactic | ID | Rules | Techniques | Nominal | Telemetry-adjusted |
|---|---|---|---|---|---|
| Reconnaissance | `TA0043` | 2 | 4 | Low | As stated |
| Resource Development | `TA0042` | 2 | 4 | Low | Blocked on telemetry |
| Initial Access | `TA0001` | 7 | 13 | High | As stated |
| Execution | `TA0002` | 8 | 12 | High | Blocked on telemetry |
| Persistence | `TA0003` | 7 | 9 | High | Reduced |
| Privilege Escalation | `TA0004` | 5 | 7 | Medium-High | Reduced |
| Stealth | `TA0005` | 5 | 8 | Medium-High | Blocked on telemetry |
| Defense Impairment | `TA0112` | 5 | 8 | Medium-High | As stated |
| Credential Access | `TA0006` | 6 | 7 | Medium-High | Reduced |
| Discovery | `TA0007` | 4 | 10 | Medium | Reduced |
| Lateral Movement | `TA0008` | 4 | 7 | Medium | Reduced |
| Collection | `TA0009` | 3 | 7 | Medium | As stated |
| Command and Control | `TA0011` | 4 | 6 | Medium | Reduced |
| Exfiltration | `TA0010` | 2 | 4 | Low | As stated |
| Impact | `TA0040` | 3 | 3 | Medium | As stated |

## MITRE ATLAS

| Tactic | ID | Rules | Techniques | Nominal | Telemetry-adjusted |
|---|---|---|---|---|---|
| Reconnaissance | `AML.TA0002` | 1 | 2 | Low | Blocked on telemetry |
| Resource Development | `AML.TA0003` | 2 | 5 | Low | As stated |
| Initial Access | `AML.TA0004` | 3 | 6 | Medium | As stated |
| AI Model Access | `AML.TA0000` | 3 | 4 | Medium | Reduced |
| Execution | `AML.TA0005` | 6 | 5 | Medium-High | Blocked on telemetry |
| Persistence | `AML.TA0006` | 2 | 3 | Low | Blocked on telemetry |
| Privilege Escalation | `AML.TA0012` | 2 | 2 | Low | Blocked on telemetry |
| Defense Evasion | `AML.TA0007` | 2 | 3 | Low | Blocked on telemetry |
| Credential Access | `AML.TA0013` | 1 | 1 | Low | Blocked on telemetry |
| Discovery | `AML.TA0008` | 1 | 3 | Low | Blocked on telemetry |
| Lateral Movement | `AML.TA0015` | 0 | 0 | None | None |
| Collection | `AML.TA0009` | 1 | 2 | Low | As stated |
| AI Attack Staging | `AML.TA0001` | 1 | 2 | Low | Blocked on telemetry |
| Command and Control | `AML.TA0014` | 0 | 0 | None | None |
| Exfiltration | `AML.TA0010` | 3 | 5 | Medium | Blocked on telemetry |
| Impact | `AML.TA0011` | 2 | 3 | Low | Reduced |

## Distribution by durability

Durability is the expected useful life of a detection, set by how close its logic sits to something the technique requires rather than something the demonstration tool happened to do.

| Durability | Rules | Share |
|---|---|---|
| behavioural | 70 | 72% |
| technique | 25 | 26% |
| tool | 2 | 2% |
| atomic | 0 | 0% |

## Distribution by validation rigour

| Validation | Rules | Share |
|---|---|---|
| logic-reviewed | 12 | 12% |
| validated | 85 | 88% |

## Distribution by severity

| Level | Rules |
|---|---|
| critical | 18 |
| high | 51 |
| medium | 26 |
| low | 2 |

## Distribution by automation class

Automation class follows the blast-radius model in `docs/09` section 5, not detection confidence.

| Automation class | Rules |
|---|---|
| observe | 6 |
| enrich | 26 |
| contain-auto | 29 |
| contain-with-approval | 36 |

## Platform coverage

| Platform | Rules |
|---|---|
| Windows | 37 |
| Linux | 16 |
| LLM gateway | 14 |
| Agent runtime | 8 |
| Entra ID | 7 |
| Network | 6 |
| AWS | 6 |
| MLOps | 6 |
| Active Directory | 5 |
| Okta | 4 |
| M365 | 4 |
| Azure | 4 |
| Kubernetes | 3 |
| macOS | 3 |
| GCP | 3 |
| RAG pipeline | 3 |
| GitHub | 2 |
| Model serving | 2 |
| Exchange | 1 |
| VPN | 1 |
| File shares | 1 |
| Container | 1 |

## Data source dependency

The number of rules each source unblocks is the input to the onboarding priority in `docs/04` section 10.

| Data source | Rules depending | Default state |
|---|---|---|
| Sysmon | 15 | not-installed |
| LLM gateway | 14 | not-present, partial |
| Windows Security | 6 | disabled, enabled, partial |
| AWS CloudTrail | 6 | enabled |
| Agent runtime | 6 | not-present |
| Sysmon / Windows Security | 5 | disabled |
| auditd | 5 | disabled, partial |
| Entra ID | 4 | enabled, partial |
| Sysmon / auditd | 4 | partial |
| Entra ID audit log | 3 | enabled |
| EDR | 3 | enabled |
| Microsoft 365 unified audit log | 3 | enabled |
| DNS resolver | 2 | partial |
| Sysmon / EDR / auditd | 2 | partial |
| Windows System log | 2 | enabled |
| Kubernetes API server audit log | 2 | disabled |
| Windows Security log (domain controllers) | 2 | disabled, partial |
| GitHub Enterprise audit log | 2 | enabled, partial |
| Sysmon / EDR | 2 | not-installed, partial |
| Proxy | 2 | enabled |
| Egress proxy | 2 | enabled |
| Retrieval service | 2 | not-present |
| Model registry | 2 | partial |
| Perimeter firewall | 1 | enabled |
| Remote access / reverse proxy authentication | 1 | enabled |
| Domain enrichment | 1 | not-present |
| ASN enrichment | 1 | not-present |
| Windows PowerShell operational log | 1 | disabled |
| eBPF sensor | 1 | not-installed |
| Kubernetes API server | 1 | disabled |
| macOS Endpoint Security Framework via EDR | 1 | enabled |
| Windows PowerShell classic log | 1 | enabled |
| Windows Security log | 1 | enabled |
| Azure Activity log | 1 | enabled |
| Host process telemetry | 1 | partial |
| Windows Security (domain controllers) | 1 | enabled |
| Active Directory Diagnostics | 1 | disabled |
| Windows System | 1 | enabled |
| Proxy or firewall | 1 | enabled |
| Proxy / egress firewall | 1 | enabled |
| Backup platform audit log | 1 | partial |
| eBPF runtime sensor in the sandbox | 1 | not-installed |
| LLM gateway / model serving | 1 | not-present |
| Model provider usage API | 1 | partial |
| auditd / EDR | 1 | partial |
| Endpoint process telemetry | 1 | partial |
| Retrieval indexer | 1 | not-present |
| AI workspace platform | 1 | partial |
| Model serving platform | 1 | partial |
| Training pipeline | 1 | partial |

## Playbook linkage

| Playbook | Rules routed |
|---|---|
| [PB-0001-external-access-attempt.md](../playbooks/PB-0001-external-access-attempt.md) | 2 |
| [PB-0002-phishing-and-social-engineering.md](../playbooks/PB-0002-phishing-and-social-engineering.md) | 2 |
| [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) | 9 |
| [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) | 26 |
| [PB-0005-web-application-compromise.md](../playbooks/PB-0005-web-application-compromise.md) | 3 |
| [PB-0006-lateral-movement.md](../playbooks/PB-0006-lateral-movement.md) | 6 |
| [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) | 8 |
| [PB-0008-ransomware.md](../playbooks/PB-0008-ransomware.md) | 4 |
| [PB-0009-active-directory-compromise.md](../playbooks/PB-0009-active-directory-compromise.md) | 4 |
| [PB-0010-data-exfiltration.md](../playbooks/PB-0010-data-exfiltration.md) | 5 |
| [PB-0011-insider-data-theft.md](../playbooks/PB-0011-insider-data-theft.md) | 2 |
| [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) | 21 |
| [PB-0013-ai-supply-chain-compromise.md](../playbooks/PB-0013-ai-supply-chain-compromise.md) | 5 |

## Sigma expressiveness

Rules whose real logic exceeds what Sigma expresses cleanly carry a native implementation as the authoritative version. Pretending Sigma covers everything is a common and avoidable dishonesty in public rule sets.

| Sigma-complete | Rules | Share |
|---|---|---|
| yes | 66 | 68% |
| no | 31 | 32% |
