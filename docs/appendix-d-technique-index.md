<!-- GENERATED FILE — do not edit by hand.
     Produced by tools/generate_docs.py from rule metadata.
     CI regenerates and diffs this file; edit the rules instead. -->

# Appendix D — Technique to Rule Index

144 distinct techniques are covered by 97 rules. A technique covered by more than one rule usually reflects the two-rule pattern in `docs/03` section 7: an inventory-boundary rule plus an anomalous-use rule for the same dual-use tooling.

## MITRE ATT&CK for Enterprise (v19)

104 techniques covered.

| Technique | Name | Rules | Durability |
|---|---|---|---|
| `T1003.001` | OS Credential Dumping: LSASS Memory | [DE-ATK-0042](../detections/attack/credential-access/lsass-process-access-with-credential-dumping-mask.yml) | technique |
| `T1003.002` | OS Credential Dumping: Security Account Manager | [DE-ATK-0045](../detections/attack/credential-access/ntds-or-registry-hive-extraction.yml) | technique |
| `T1003.003` | OS Credential Dumping: NTDS | [DE-ATK-0045](../detections/attack/credential-access/ntds-or-registry-hive-extraction.yml) | technique |
| `T1003.006` | OS Credential Dumping: DCSync | [DE-ATK-0043](../detections/attack/credential-access/directory-replication-requested-by-non-domain-controller.yml) | behavioural |
| `T1005` | Data from Local System | [DE-ATK-0058](../detections/attack/collection/mass-file-access-relative-to-role-baseline.yml) | behavioural |
| `T1016` | System Network Configuration Discovery | [DE-ATK-0048](../detections/attack/discovery/host-and-domain-discovery-command-burst.yml) | behavioural |
| `T1018` | Remote System Discovery | [DE-ATK-0048](../detections/attack/discovery/host-and-domain-discovery-command-burst.yml), [DE-ATK-0049](../detections/attack/discovery/ldap-bulk-directory-enumeration.yml) | behavioural |
| `T1021.001` | Remote Services: Remote Desktop Protocol | [DE-ATK-0055](../detections/attack/lateral-movement/rdp-session-to-first-seen-peer-for-account.yml) | behavioural |
| `T1021.002` | Remote Services: SMB/Windows Admin Shares | [DE-ATK-0052](../detections/attack/lateral-movement/remote-service-execution-over-smb-admin-share.yml) | behavioural |
| `T1021.006` | Remote Services: Windows Remote Management | [DE-ATK-0053](../detections/attack/lateral-movement/winrm-or-wmi-remote-execution-from-workstation.yml) | behavioural |
| `T1021.007` | Remote Services: Cloud Services | [DE-ATK-0054](../detections/attack/lateral-movement/aws-cross-account-role-assumption-anomaly.yml) | behavioural |
| `T1027` | Obfuscated Files or Information | [DE-ATK-0012](../detections/attack/execution/encoded-or-obfuscated-powershell-invocation.yml) | technique |
| `T1036.003` | Masquerading: Rename Legitimate Utilities | [DE-ATK-0033](../detections/attack/stealth/system-binary-name-executed-from-non-system-directory.yml) | technique |
| `T1036.005` | Masquerading: Match Legitimate Resource Name or Location | [DE-ATK-0033](../detections/attack/stealth/system-binary-name-executed-from-non-system-directory.yml) | technique |
| `T1047` | Windows Management Instrumentation | [DE-ATK-0014](../detections/attack/execution/wmi-remote-process-creation.yml), [DE-ATK-0053](../detections/attack/lateral-movement/winrm-or-wmi-remote-execution-from-workstation.yml) | behavioural, technique |
| `T1048` | Exfiltration Over Alternative Protocol | [DE-ATK-0063](../detections/attack/exfiltration/bulk-outbound-transfer-to-personal-cloud-storage.yml) | behavioural |
| `T1053.005` | Scheduled Task/Job: Scheduled Task | [DE-ATK-0018](../detections/attack/execution/scheduled-task-immediate-run-of-user-writable-binary.yml) | technique |
| `T1053.006` | Scheduled Task/Job: Systemd Timers | [DE-ATK-0023](../detections/attack/persistence/linux-systemd-unit-or-timer-created-in-writable-path.yml) | behavioural |
| `T1055.001` | Process Injection: Dynamic-link Library Injection | [DE-ATK-0032](../detections/attack/stealth/cross-process-injection-via-remote-thread-or-memory-write.yml) | technique |
| `T1055.002` | Process Injection: Portable Executable Injection | [DE-ATK-0032](../detections/attack/stealth/cross-process-injection-via-remote-thread-or-memory-write.yml) | technique |
| `T1059.001` | Command and Scripting Interpreter: PowerShell | [DE-ATK-0012](../detections/attack/execution/encoded-or-obfuscated-powershell-invocation.yml), [DE-ATK-0013](../detections/attack/execution/script-block-logging-suspicious-api-and-cradle.yml), [DE-ATK-0036](../detections/attack/stealth/powershell-version-two-engine-invocation.yml) | behavioural, technique |
| `T1059.002` | Command and Scripting Interpreter: AppleScript | [DE-ATK-0019](../detections/attack/execution/macos-osascript-and-curl-pipe-shell.yml) | technique |
| `T1059.004` | Command and Scripting Interpreter: Unix Shell | [DE-ATK-0016](../detections/attack/execution/linux-reverse-shell-socket-pattern.yml) | behavioural |
| `T1069.002` | Permission Groups Discovery: Domain Groups | [DE-ATK-0049](../detections/attack/discovery/ldap-bulk-directory-enumeration.yml) | behavioural |
| `T1070.001` | Indicator Removal: Clear Windows Event Logs | [DE-ATK-0038](../detections/attack/defense-impairment/event-log-cleared-or-audit-policy-modified.yml) | behavioural |
| `T1070.002` | Indicator Removal: Clear Linux or Mac System Logs | [DE-ATK-0041](../detections/attack/defense-impairment/linux-audit-daemon-or-log-tampering.yml) | behavioural |
| `T1070.003` | Indicator Removal: Clear Command History | [DE-ATK-0041](../detections/attack/defense-impairment/linux-audit-daemon-or-log-tampering.yml) | behavioural |
| `T1070.006` | Indicator Removal: Timestomp | [DE-ATK-0034](../detections/attack/stealth/file-timestamp-modification-on-executable-content.yml) | technique |
| `T1071.001` | Application Layer Protocol: Web Protocols | [DE-ATK-0059](../detections/attack/command-and-control/periodic-outbound-beaconing-with-low-jitter.yml) | behavioural |
| `T1071.004` | Application Layer Protocol: DNS | [DE-ATK-0060](../detections/attack/command-and-control/dns-tunneling-high-volume-encoded-subdomains.yml) | behavioural |
| `T1074.001` | Data Staged: Local Data Staging | [DE-ATK-0056](../detections/attack/collection/archive-creation-preceding-outbound-transfer.yml) | behavioural |
| `T1078` | Valid Accounts | [DE-ATK-0007](../detections/attack/initial-access/remote-access-authentication-from-hosting-provider-asn.yml) | behavioural |
| `T1082` | System Information Discovery | [DE-ATK-0048](../detections/attack/discovery/host-and-domain-discovery-command-burst.yml) | behavioural |
| `T1087` | Account Discovery | [DE-ATK-0002](../detections/attack/reconnaissance/owa-and-entra-user-enumeration-timing-oracle.yml), [DE-ATK-0048](../detections/attack/discovery/host-and-domain-discovery-command-burst.yml) | behavioural |
| `T1091` | Replication Through Removable Media | [DE-ATK-0011](../detections/attack/initial-access/executable-launched-from-removable-media.yml) | technique |
| `T1098.001` | Account Manipulation: Additional Cloud Credentials | [DE-ATK-0025](../detections/attack/persistence/credential-added-to-entra-service-principal-or-application.yml) | behavioural |
| `T1098.003` | Account Manipulation: Additional Cloud Roles | [DE-ATK-0030](../detections/attack/privilege-escalation/aws-identity-privilege-expansion.yml) | behavioural |
| `T1098.004` | Account Manipulation: SSH Authorized Keys | [DE-ATK-0024](../detections/attack/persistence/ssh-authorized-keys-modified-by-non-administrative-process.yml) | behavioural |
| `T1098.005` | Account Manipulation: Device Registration | [DE-ATK-0009](../detections/attack/initial-access/new-device-registration-following-anomalous-signin.yml) | behavioural |
| `T1102` | Web Service | [DE-ATK-0062](../detections/attack/command-and-control/command-and-control-over-legitimate-web-service.yml) | behavioural |
| `T1105` | Ingress Tool Transfer | [DE-ATK-0019](../detections/attack/execution/macos-osascript-and-curl-pipe-shell.yml) | technique |
| `T1110.003` | Brute Force: Password Spraying | [DE-ATK-0047](../detections/attack/credential-access/password-spray-low-attempts-across-many-principals.yml) | behavioural |
| `T1114.002` | Email Collection: Remote Email Collection | [DE-ATK-0057](../detections/attack/collection/mailbox-forwarding-or-delegation-configured.yml), [DE-ATK-0064](../detections/attack/exfiltration/large-mailbox-or-repository-export.yml) | behavioural |
| `T1114.003` | Email Collection: Email Forwarding Rule | [DE-ATK-0057](../detections/attack/collection/mailbox-forwarding-or-delegation-configured.yml) | behavioural |
| `T1133` | External Remote Services | [DE-ATK-0007](../detections/attack/initial-access/remote-access-authentication-from-hosting-provider-asn.yml) | behavioural |
| `T1134.001` | Access Token Manipulation: Token Impersonation/Theft | [DE-ATK-0031](../detections/attack/privilege-escalation/token-manipulation-and-named-pipe-impersonation.yml) | tool |
| `T1134.002` | Access Token Manipulation: Create Process with Token | [DE-ATK-0031](../detections/attack/privilege-escalation/token-manipulation-and-named-pipe-impersonation.yml) | tool |
| `T1190` | Exploit Public-Facing Application | [DE-ATK-0005](../detections/attack/initial-access/web-server-process-spawning-command-interpreter.yml) | behavioural |
| `T1200` | Hardware Additions | [DE-ATK-0011](../detections/attack/initial-access/executable-launched-from-removable-media.yml) | technique |
| `T1204.002` | User Execution: Malicious File | [DE-ATK-0006](../detections/attack/initial-access/office-application-spawning-script-interpreter.yml) | behavioural |
| `T1213` | Data from Information Repositories | [DE-ATK-0058](../detections/attack/collection/mass-file-access-relative-to-role-baseline.yml) | behavioural |
| `T1218.005` | System Binary Proxy Execution: Mshta | [DE-ATK-0015](../detections/attack/execution/signed-binary-proxy-execution-lolbin.yml) | technique |
| `T1218.010` | System Binary Proxy Execution: Regsvr32 | [DE-ATK-0015](../detections/attack/execution/signed-binary-proxy-execution-lolbin.yml) | technique |
| `T1218.011` | System Binary Proxy Execution: Rundll32 | [DE-ATK-0015](../detections/attack/execution/signed-binary-proxy-execution-lolbin.yml) | technique |
| `T1219` | Remote Access Software | [DE-ATK-0061](../detections/attack/command-and-control/unapproved-remote-monitoring-and-management-tool.yml) | tool |
| `T1482` | Domain Trust Discovery | [DE-ATK-0049](../detections/attack/discovery/ldap-bulk-directory-enumeration.yml) | behavioural |
| `T1485` | Data Destruction | [DE-ATK-0067](../detections/attack/impact/backup-infrastructure-tampering.yml) | behavioural |
| `T1486` | Data Encrypted for Impact | [DE-ATK-0066](../detections/attack/impact/mass-file-modification-with-encryption-signature.yml) | behavioural |
| `T1490` | Inhibit System Recovery | [DE-ATK-0065](../detections/attack/impact/shadow-copy-deletion-and-recovery-inhibition.yml), [DE-ATK-0067](../detections/attack/impact/backup-infrastructure-tampering.yml) | behavioural |
| `T1505.003` | Server Software Component: Web Shell | [DE-ATK-0005](../detections/attack/initial-access/web-server-process-spawning-command-interpreter.yml), [DE-ATK-0026](../detections/attack/persistence/executable-content-written-to-web-root.yml) | behavioural |
| `T1526` | Cloud Service Discovery | [DE-ATK-0050](../detections/attack/discovery/cloud-control-plane-enumeration-burst.yml) | behavioural |
| `T1528` | Steal Application Access Token | [DE-ATK-0010](../detections/attack/initial-access/oauth-application-consent-with-high-privilege-scopes.yml) | behavioural |
| `T1543.002` | Create or Modify System Process: Systemd Service | [DE-ATK-0023](../detections/attack/persistence/linux-systemd-unit-or-timer-created-in-writable-path.yml) | behavioural |
| `T1543.003` | Create or Modify System Process: Windows Service | [DE-ATK-0022](../detections/attack/persistence/windows-service-installed-with-unusual-image-path.yml) | technique |
| `T1546.003` | Event Triggered Execution: Windows Management Instrumentation Event Subscription | [DE-ATK-0021](../detections/attack/persistence/wmi-permanent-event-subscription-created.yml) | behavioural |
| `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | [DE-ATK-0020](../detections/attack/persistence/run-key-persistence-referencing-user-writable-path.yml) | technique |
| `T1548.001` | Abuse Elevation Control Mechanism: Setuid and Setgid | [DE-ATK-0028](../detections/attack/privilege-escalation/linux-sudo-and-suid-abuse-for-shell-escape.yml) | technique |
| `T1548.002` | Abuse Elevation Control Mechanism: Bypass User Account Control | [DE-ATK-0027](../detections/attack/privilege-escalation/uac-bypass-via-auto-elevating-binary-hijack.yml) | technique |
| `T1548.003` | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | [DE-ATK-0028](../detections/attack/privilege-escalation/linux-sudo-and-suid-abuse-for-shell-escape.yml) | technique |
| `T1550.001` | Use Alternate Authentication Material: Application Access Token | [DE-ATK-0054](../detections/attack/lateral-movement/aws-cross-account-role-assumption-anomaly.yml) | behavioural |
| `T1552.005` | Unsecured Credentials: Cloud Instance Metadata API | [DE-ATK-0046](../detections/attack/credential-access/cloud-instance-metadata-credential-retrieval-by-unexpected-process.yml) | behavioural |
| `T1552.007` | Unsecured Credentials: Container API | [DE-ATK-0051](../detections/attack/discovery/kubernetes-service-account-and-secret-enumeration.yml) | behavioural |
| `T1556.006` | Modify Authentication Process: Multi-Factor Authentication | [DE-ATK-0009](../detections/attack/initial-access/new-device-registration-following-anomalous-signin.yml) | behavioural |
| `T1558.003` | Steal or Forge Kerberos Tickets: Kerberoasting | [DE-ATK-0044](../detections/attack/credential-access/anomalous-service-ticket-request-volume.yml) | behavioural |
| `T1560.001` | Archive Collected Data: Archive via Utility | [DE-ATK-0056](../detections/attack/collection/archive-creation-preceding-outbound-transfer.yml) | behavioural |
| `T1562.001` | Impair Defenses: Disable or Modify Tools | [DE-ATK-0037](../detections/attack/defense-impairment/security-service-stopped-disabled-or-tampered.yml) | behavioural |
| `T1562.002` | Impair Defenses: Disable Windows Event Logging | [DE-ATK-0038](../detections/attack/defense-impairment/event-log-cleared-or-audit-policy-modified.yml) | behavioural |
| `T1562.004` | Impair Defenses: Disable or Modify System Firewall | [DE-ATK-0039](../detections/attack/defense-impairment/host-firewall-disabled-or-rules-flushed.yml) | technique |
| `T1562.008` | Impair Defenses: Disable or Modify Cloud Logs | [DE-ATK-0040](../detections/attack/defense-impairment/cloud-audit-logging-disabled-or-diverted.yml) | behavioural |
| `T1562.010` | Impair Defenses: Downgrade Attack | [DE-ATK-0036](../detections/attack/stealth/powershell-version-two-engine-invocation.yml) | behavioural |
| `T1562.012` | Impair Defenses: Disable or Modify Linux Audit System | [DE-ATK-0041](../detections/attack/defense-impairment/linux-audit-daemon-or-log-tampering.yml) | behavioural |
| `T1564.004` | Hide Artifacts: NTFS File Attributes | [DE-ATK-0035](../detections/attack/stealth/alternate-data-stream-write-or-execution.yml) | technique |
| `T1564.008` | Hide Artifacts: Email Hiding Rules | [DE-ATK-0057](../detections/attack/collection/mailbox-forwarding-or-delegation-configured.yml) | behavioural |
| `T1566.001` | Phishing: Spearphishing Attachment | [DE-ATK-0006](../detections/attack/initial-access/office-application-spawning-script-interpreter.yml) | behavioural |
| `T1566.002` | Phishing: Spearphishing Link | [DE-ATK-0010](../detections/attack/initial-access/oauth-application-consent-with-high-privilege-scopes.yml) | behavioural |
| `T1567` | Exfiltration Over Web Service | [DE-ATK-0064](../detections/attack/exfiltration/large-mailbox-or-repository-export.yml) | behavioural |
| `T1567.002` | Exfiltration Over Web Service: Exfiltration to Cloud Storage | [DE-ATK-0063](../detections/attack/exfiltration/bulk-outbound-transfer-to-personal-cloud-storage.yml) | behavioural |
| `T1569.002` | System Services: Service Execution | [DE-ATK-0022](../detections/attack/persistence/windows-service-installed-with-unusual-image-path.yml) | technique |
| `T1570` | Lateral Tool Transfer | [DE-ATK-0052](../detections/attack/lateral-movement/remote-service-execution-over-smb-admin-share.yml) | behavioural |
| `T1572` | Protocol Tunneling | [DE-ATK-0060](../detections/attack/command-and-control/dns-tunneling-high-volume-encoded-subdomains.yml) | behavioural |
| `T1573` | Encrypted Channel | [DE-ATK-0059](../detections/attack/command-and-control/periodic-outbound-beaconing-with-low-jitter.yml) | behavioural |
| `T1580` | Cloud Infrastructure Discovery | [DE-ATK-0050](../detections/attack/discovery/cloud-control-plane-enumeration-burst.yml) | behavioural |
| `T1583.001` | Acquire Infrastructure: Domains | [DE-ATK-0003](../detections/attack/resource-development/newly-observed-lookalike-domain-resolution.yml) | behavioural |
| `T1584.001` | Compromise Infrastructure: Domains | [DE-ATK-0003](../detections/attack/resource-development/newly-observed-lookalike-domain-resolution.yml) | behavioural |
| `T1587.002` | Develop Capabilities: Code Signing Certificates | [DE-ATK-0004](../detections/attack/resource-development/first-seen-code-signing-certificate-on-executed-binary.yml) | behavioural |
| `T1588.003` | Obtain Capabilities: Code Signing Certificates | [DE-ATK-0004](../detections/attack/resource-development/first-seen-code-signing-certificate-on-executed-binary.yml) | behavioural |
| `T1589.002` | Gather Victim Identity Information: Email Addresses | [DE-ATK-0002](../detections/attack/reconnaissance/owa-and-entra-user-enumeration-timing-oracle.yml) | behavioural |
| `T1590` | Gather Victim Network Information | [DE-ATK-0001](../detections/attack/reconnaissance/external-scanning-preceding-authentication-attempts.yml) | behavioural |
| `T1595.002` | Active Scanning: Vulnerability Scanning | [DE-ATK-0001](../detections/attack/reconnaissance/external-scanning-preceding-authentication-attempts.yml) | behavioural |
| `T1609` | Container Administration Command | [DE-ATK-0017](../detections/attack/execution/kubernetes-exec-into-production-workload.yml) | behavioural |
| `T1611` | Escape to Host | [DE-ATK-0029](../detections/attack/privilege-escalation/kubernetes-privileged-workload-or-host-mount-created.yml) | behavioural |
| `T1613` | Container and Resource Discovery | [DE-ATK-0051](../detections/attack/discovery/kubernetes-service-account-and-secret-enumeration.yml) | behavioural |
| `T1620` | Reflective Code Loading | [DE-ATK-0013](../detections/attack/execution/script-block-logging-suspicious-api-and-cradle.yml) | technique |
| `T1621` | Multi-Factor Authentication Request Generation | [DE-ATK-0008](../detections/attack/initial-access/mfa-push-bombing-followed-by-approval.yml) | behavioural |

## MITRE ATLAS

40 techniques covered.

| Technique | Name | Rules | Durability |
|---|---|---|---|
| `AML.T0002` | Acquire Public AI Artifacts | [DE-ATL-0029](../detections/atlas/resource-development/model-or-dataset-pulled-from-unapproved-public-hub.yml) | behavioural |
| `AML.T0003` | Search Victim-Owned Websites | [DE-ATL-0028](../detections/atlas/reconnaissance/rag-corpus-mapping-via-crafted-retrieval-queries.yml) | behavioural |
| `AML.T0005` | Create Proxy AI Model | [DE-ATL-0007](../detections/atlas/exfiltration/model-extraction-systematic-query-distribution.yml), [DE-ATL-0025](../detections/atlas/ai-attack-staging/proxy-model-training-query-harvesting.yml) | behavioural |
| `AML.T0010.001` | AI Supply Chain Compromise: AI Software | [DE-ATL-0014](../detections/atlas/initial-access/unsafe-serialization-format-model-load.yml) | behavioural |
| `AML.T0010.003` | AI Supply Chain Compromise: Model | [DE-ATL-0013](../detections/atlas/initial-access/unsigned-or-unscanned-model-promoted-to-production.yml) | behavioural |
| `AML.T0011.000` | User Execution: Unsafe AI Artifacts | [DE-ATL-0014](../detections/atlas/initial-access/unsafe-serialization-format-model-load.yml) | behavioural |
| `AML.T0011.001` | User Execution: Malicious Package | [DE-ATL-0015](../detections/atlas/initial-access/hallucinated-or-typosquatted-ai-dependency-installed.yml) | behavioural |
| `AML.T0012` | Valid Accounts | [DE-ATL-0011](../detections/atlas/ai-model-access/inference-access-from-unregistered-principal-or-network.yml) | behavioural |
| `AML.T0013` | Discover AI Model Ontology | [DE-ATL-0023](../detections/atlas/discovery/system-prompt-and-model-fingerprinting-probe-sequence.yml) | technique |
| `AML.T0014` | Discover AI Model Family | [DE-ATL-0023](../detections/atlas/discovery/system-prompt-and-model-fingerprinting-probe-sequence.yml) | technique |
| `AML.T0018` | Manipulate AI Model | [DE-ATL-0016](../detections/atlas/persistence/rag-corpus-content-modified-with-instruction-like-text.yml) | technique |
| `AML.T0019` | Publish Poisoned Datasets | [DE-ATL-0029](../detections/atlas/resource-development/model-or-dataset-pulled-from-unapproved-public-hub.yml) | behavioural |
| `AML.T0020` | Poison Training Data | [DE-ATL-0030](../detections/atlas/resource-development/training-dataset-contribution-anomaly.yml) | behavioural |
| `AML.T0024.002` | Exfiltration via AI Inference API: Extract AI Model | [DE-ATL-0007](../detections/atlas/exfiltration/model-extraction-systematic-query-distribution.yml) | behavioural |
| `AML.T0025` | Exfiltration via Cyber Means | [DE-ATL-0005](../detections/atlas/execution/agent-initiated-outbound-request-to-first-seen-destination.yml) | behavioural |
| `AML.T0029` | Denial of AI Service | [DE-ATL-0026](../detections/atlas/impact/inference-cost-harvesting-and-resource-exhaustion.yml), [DE-ATL-0027](../detections/atlas/impact/model-serving-degradation-from-chaff-or-context-flooding.yml) | behavioural |
| `AML.T0034` | Cost Harvesting | [DE-ATL-0026](../detections/atlas/impact/inference-cost-harvesting-and-resource-exhaustion.yml) | behavioural |
| `AML.T0035` | AI Artifact Collection | [DE-ATL-0012](../detections/atlas/ai-model-access/model-artifact-downloaded-from-registry-by-unexpected-principal.yml), [DE-ATL-0024](../detections/atlas/collection/bulk-ai-artifact-collection-from-workspaces.yml) | behavioural |
| `AML.T0037` | Data from Local System | [DE-ATL-0024](../detections/atlas/collection/bulk-ai-artifact-collection-from-workspaces.yml) | behavioural |
| `AML.T0040` | AI Model Inference API Access | [DE-ATL-0010](../detections/atlas/ai-model-access/gateway-bypass-detected-by-usage-reconciliation.yml), [DE-ATL-0011](../detections/atlas/ai-model-access/inference-access-from-unregistered-principal-or-network.yml) | behavioural |
| `AML.T0042` | Verify Attack | [DE-ATL-0025](../detections/atlas/ai-attack-staging/proxy-model-training-query-harvesting.yml) | behavioural |
| `AML.T0044` | Full AI Model Access | [DE-ATL-0012](../detections/atlas/ai-model-access/model-artifact-downloaded-from-registry-by-unexpected-principal.yml) | behavioural |
| `AML.T0046` | Spamming AI System with Chaff Data | [DE-ATL-0027](../detections/atlas/impact/model-serving-degradation-from-chaff-or-context-flooding.yml) | behavioural |
| `AML.T0050` | Command and Scripting Interpreter | [DE-ATL-0003](../detections/atlas/execution/tool-arguments-containing-command-or-query-injection.yml), [DE-ATL-0006](../detections/atlas/execution/agent-code-execution-escaping-sandbox-boundary.yml) | behavioural, technique |
| `AML.T0051.000` | LLM Prompt Injection: Direct | [DE-ATL-0004](../detections/atlas/execution/direct-prompt-injection-instruction-override-sequence.yml) | technique |
| `AML.T0051.001` | LLM Prompt Injection: Indirect | [DE-ATL-0001](../detections/atlas/execution/indirect-injection-untrusted-retrieval-preceding-tool-call.yml), [DE-ATL-0005](../detections/atlas/execution/agent-initiated-outbound-request-to-first-seen-destination.yml) | behavioural |
| `AML.T0053` | AI Agent Tool Invocation | [DE-ATL-0001](../detections/atlas/execution/indirect-injection-untrusted-retrieval-preceding-tool-call.yml), [DE-ATL-0002](../detections/atlas/execution/agent-tool-invocation-anomalous-for-conversation-context.yml), [DE-ATL-0003](../detections/atlas/execution/tool-arguments-containing-command-or-query-injection.yml), [DE-ATL-0006](../detections/atlas/execution/agent-code-execution-escaping-sandbox-boundary.yml), [DE-ATL-0018](../detections/atlas/privilege-escalation/agent-capability-escalation-via-chained-tool-invocations.yml) | behavioural, technique |
| `AML.T0054` | LLM Jailbreak | [DE-ATL-0019](../detections/atlas/privilege-escalation/jailbreak-followed-by-successful-restricted-capability-use.yml) | behavioural |
| `AML.T0055` | Unsecured Credentials | [DE-ATL-0022](../detections/atlas/credential-access/credential-material-in-prompt-or-agent-workspace.yml) | technique |
| `AML.T0056` | Extract LLM System Prompt | [DE-ATL-0008](../detections/atlas/exfiltration/system-prompt-disclosure-in-model-output.yml) | behavioural |
| `AML.T0057` | LLM Data Leakage | [DE-ATL-0009](../detections/atlas/exfiltration/llm-response-containing-content-outside-requester-entitlement.yml), [DE-ATL-0021](../detections/atlas/defense-evasion/model-output-containing-exfiltration-markup.yml) | behavioural, technique |
| `AML.T0058` | Publish Poisoned Models | [DE-ATL-0013](../detections/atlas/initial-access/unsigned-or-unscanned-model-promoted-to-production.yml), [DE-ATL-0029](../detections/atlas/resource-development/model-or-dataset-pulled-from-unapproved-public-hub.yml) | behavioural |
| `AML.T0059` | Erode Dataset Integrity | [DE-ATL-0030](../detections/atlas/resource-development/training-dataset-contribution-anomaly.yml) | behavioural |
| `AML.T0060` | Publish Hallucinated Entities | [DE-ATL-0015](../detections/atlas/initial-access/hallucinated-or-typosquatted-ai-dependency-installed.yml) | behavioural |
| `AML.T0061` | LLM Prompt Self-Replication | [DE-ATL-0017](../detections/atlas/persistence/prompt-self-replication-marker-across-sessions.yml) | behavioural |
| `AML.T0064` | Gather RAG-Indexed Targets | [DE-ATL-0028](../detections/atlas/reconnaissance/rag-corpus-mapping-via-crafted-retrieval-queries.yml) | behavioural |
| `AML.T0066` | Retrieval Content Crafting | [DE-ATL-0016](../detections/atlas/persistence/rag-corpus-content-modified-with-instruction-like-text.yml) | technique |
| `AML.T0067` | LLM Trusted Output Components Manipulation | [DE-ATL-0021](../detections/atlas/defense-evasion/model-output-containing-exfiltration-markup.yml) | technique |
| `AML.T0068` | LLM Prompt Obfuscation | [DE-ATL-0020](../detections/atlas/defense-evasion/prompt-obfuscation-via-encoding-or-homoglyphs.yml) | technique |
| `AML.T0069.002` | Discover LLM System Information: System Prompt | [DE-ATL-0008](../detections/atlas/exfiltration/system-prompt-disclosure-in-model-output.yml), [DE-ATL-0023](../detections/atlas/discovery/system-prompt-and-model-fingerprinting-probe-sequence.yml) | behavioural, technique |

## Techniques with multiple rules

17 techniques carry more than one rule.

- `AML.T0005` Create Proxy AI Model: DE-ATL-0007, DE-ATL-0025
- `AML.T0029` Denial of AI Service: DE-ATL-0026, DE-ATL-0027
- `AML.T0035` AI Artifact Collection: DE-ATL-0012, DE-ATL-0024
- `AML.T0040` AI Model Inference API Access: DE-ATL-0010, DE-ATL-0011
- `AML.T0050` Command and Scripting Interpreter: DE-ATL-0003, DE-ATL-0006
- `AML.T0051.001` LLM Prompt Injection: Indirect: DE-ATL-0001, DE-ATL-0005
- `AML.T0053` AI Agent Tool Invocation: DE-ATL-0001, DE-ATL-0002, DE-ATL-0003, DE-ATL-0006, DE-ATL-0018
- `AML.T0057` LLM Data Leakage: DE-ATL-0009, DE-ATL-0021
- `AML.T0058` Publish Poisoned Models: DE-ATL-0013, DE-ATL-0029
- `AML.T0069.002` Discover LLM System Information: System Prompt: DE-ATL-0008, DE-ATL-0023
- `T1018` Remote System Discovery: DE-ATK-0048, DE-ATK-0049
- `T1047` Windows Management Instrumentation: DE-ATK-0014, DE-ATK-0053
- `T1059.001` Command and Scripting Interpreter: PowerShell: DE-ATK-0012, DE-ATK-0013, DE-ATK-0036
- `T1087` Account Discovery: DE-ATK-0002, DE-ATK-0048
- `T1114.002` Email Collection: Remote Email Collection: DE-ATK-0057, DE-ATK-0064
- `T1490` Inhibit System Recovery: DE-ATK-0065, DE-ATK-0067
- `T1505.003` Server Software Component: Web Shell: DE-ATK-0005, DE-ATK-0026
