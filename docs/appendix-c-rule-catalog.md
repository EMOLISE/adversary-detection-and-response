<!-- GENERATED FILE — do not edit by hand.
     Produced by tools/generate_docs.py from rule metadata.
     CI regenerates and diffs this file; edit the rules instead. -->

# Appendix C — Rule Catalog

**97 rules** — 67 mapped to MITRE ATT&CK for Enterprise v19, 30 mapped to MITRE ATLAS.

Every entry is generated from the rule file it names. The columns chosen are the ones that determine whether a rule is usable: what it targets, how durable that targeting is, what telemetry it needs, how it was validated, and what happens when it fires.

## MITRE ATT&CK for Enterprise (v19)

67 rules across 15 tactics.

### Reconnaissance (TA0043)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0001](../detections/attack/reconnaissance/external-scanning-preceding-authentication-attempts.yml) | External Scanning of Internet-Facing Assets Followed by Authentication Attempts From the Same Source | T1595.002, T1590 | behavioural | medium | logic-reviewed | enrich |
| [DE-ATK-0002](../detections/attack/reconnaissance/owa-and-entra-user-enumeration-timing-oracle.yml) | Organizational Account Enumeration Against Authentication Endpoints | T1589.002, T1087 | behavioural | medium | logic-reviewed | enrich |

#### DE-ATK-0001 — External Scanning of Internet-Facing Assets Followed by Authentication Attempts From the Same Source

*Detects a source address that first performs broad probing of internet-facing services (many distinct destination ports or paths, high 4xx/RST ratio) and subsequently submits authentication attempts against one of the probed services within the same day. The transition from undirected probing to directed authentication is what distinguishes a targeted operator from ambient internet background scanning.*

| Property | Value |
|---|---|
| File | `detections/attack/reconnaissance/external-scanning-preceding-authentication-attempts.yml` |
| Sigma ID | `603991fd-617d-5c3b-a94d-76582b04605f` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Network |
| Techniques | T1595.002 (Active Scanning: Vulnerability Scanning), T1590 (Gather Victim Network Information) |
| Data sources | Perimeter firewall, Remote access / reverse proxy authentication |
| Sigma-complete | no |
| Conversions | sentinel_kql, splunk |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0001-external-access-attempt.md](../playbooks/PB-0001-external-access-attempt.md) |
| SOAR entry point | `soar.playbooks.reconnaissance.handle_external_scanning` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not suppress entire hosting-provider or cloud ASNs; adversary infrastructure is predominantly hosted there and this exclusion removes most true positives
- Do not permanently suppress a testing source address after the engagement ends

#### DE-ATK-0002 — Organizational Account Enumeration Against Authentication Endpoints

*Detects enumeration of valid account names against internet-facing authentication endpoints. Enumeration is characterised by a high volume of authentication attempts from a small number of sources against a large number of distinct principals, with an error distribution dominated by "user not found" style results rather than "bad password". The error-code distribution is the discriminator that separates enumeration from password spraying.*

| Property | Value |
|---|---|
| File | `detections/attack/reconnaissance/owa-and-entra-user-enumeration-timing-oracle.yml` |
| Sigma ID | `3e54da46-592c-5fe3-b4df-4983c045c856` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Entra ID, Exchange |
| Techniques | T1589.002 (Gather Victim Identity Information: Email Addresses), T1087 (Account Discovery) |
| Data sources | Entra ID |
| Sigma-complete | no |
| Conversions | sentinel_kql, splunk |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0001-external-access-attempt.md](../playbooks/PB-0001-external-access-attempt.md) |
| SOAR entry point | `soar.playbooks.reconnaissance.handle_account_enumeration` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by user agent; user agent is fully adversary-controlled
- Do not exclude ResultType 50034 from the aggregation - it is the primary enumeration signal
- Do not suppress by application; enumeration frequently targets less-monitored applications precisely because they are less monitored

### Resource Development (TA0042)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0003](../detections/attack/resource-development/newly-observed-lookalike-domain-resolution.yml) | Internal Resolution of a Newly Registered Domain Lexically Similar to a Corporate Domain | T1583.001, T1584.001 | behavioural | medium | validated | contain-auto |
| [DE-ATK-0004](../detections/attack/resource-development/first-seen-code-signing-certificate-on-executed-binary.yml) | Execution of a Binary Signed by a Code-Signing Certificate Never Previously Observed in the Estate | T1588.003, T1587.002 | behavioural | medium | validated | enrich |

#### DE-ATK-0003 — Internal Resolution of a Newly Registered Domain Lexically Similar to a Corporate Domain

*Detects internal clients resolving or connecting to a domain that was registered recently and is lexically similar to a domain owned by the organisation or to a major identity provider. Adversary infrastructure registered for a specific campaign is characterised by recency of registration combined with lexical proximity to a name the target trusts.*

| Property | Value |
|---|---|
| File | `detections/attack/resource-development/newly-observed-lookalike-domain-resolution.yml` |
| Sigma ID | `65027731-ff59-5654-be85-b25e8aca3b72` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Network |
| Techniques | T1583.001 (Acquire Infrastructure: Domains), T1584.001 (Compromise Infrastructure: Domains) |
| Data sources | DNS resolver, Domain enrichment |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-RD-001 |
| Playbook | [PB-0002-phishing-and-social-engineering.md](../playbooks/PB-0002-phishing-and-social-engineering.md) |
| SOAR entry point | `soar.playbooks.resource_development.handle_lookalike_domain` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude an entire TLD; low-cost TLDs contain both noise and genuine adversary infrastructure
- Do not exclude domains solely because they have valid TLS certificates - certificate issuance is free and automatic

#### DE-ATK-0004 — Execution of a Binary Signed by a Code-Signing Certificate Never Previously Observed in the Estate

*Detects execution of a signed binary whose signing certificate subject has never been observed in the estate before, where the binary executes from a user-writable location. Adversaries obtain or steal code-signing certificates to defeat controls and analyst intuition that treat "signed" as "trusted"; the first appearance of an unknown signer is the point at which that assumption should be tested rather than accepted.*

| Property | Value |
|---|---|
| File | `detections/attack/resource-development/first-seen-code-signing-certificate-on-executed-binary.yml` |
| Sigma ID | `c1bd72e5-5a22-516a-a248-91ac7c8dec83` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1588.003 (Obtain Capabilities: Code Signing Certificates), T1587.002 (Develop Capabilities: Code Signing Certificates) |
| Data sources | Sysmon |
| Sigma-complete | no |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-RD-002 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.resource_development.handle_unknown_signer` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude a signer merely because the signature is valid; certificate theft and fraudulent issuance both produce valid signatures
- Do not exclude all binaries under C:\Users - that is where this technique lands by design

### Initial Access (TA0001)

7 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0005](../detections/attack/initial-access/web-server-process-spawning-command-interpreter.yml) | Internet-Facing Web Server Process Spawning a Command Interpreter | T1190, T1505.003 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0006](../detections/attack/initial-access/office-application-spawning-script-interpreter.yml) | Office Application Spawning a Script Interpreter or LOLBin | T1566.001, T1204.002 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0007](../detections/attack/initial-access/remote-access-authentication-from-hosting-provider-asn.yml) | Successful Remote Access Authentication From a Hosting or Anonymising Provider Network | T1078, T1133 | behavioural | high | logic-reviewed | contain-with-approval |
| [DE-ATK-0008](../detections/attack/initial-access/mfa-push-bombing-followed-by-approval.yml) | Repeated MFA Push Denials Followed by an Approval for the Same Principal | T1621 | behavioural | high | validated | contain-auto |
| [DE-ATK-0009](../detections/attack/initial-access/new-device-registration-following-anomalous-signin.yml) | Authentication Method or Device Registered Immediately After an Anomalous Sign-In | T1098.005, T1556.006 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0010](../detections/attack/initial-access/oauth-application-consent-with-high-privilege-scopes.yml) | User Consent Granted to a Third-Party Application Requesting High-Privilege Mail or File Scopes | T1528, T1566.002 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0011](../detections/attack/initial-access/executable-launched-from-removable-media.yml) | Executable or Script Launched From Removable Media | T1091, T1200 | technique | medium | validated | enrich |

#### DE-ATK-0005 — Internet-Facing Web Server Process Spawning a Command Interpreter

*Detects a web server worker process (w3wp.exe, httpd, nginx, java application server, php-fpm) creating a command interpreter or reconnaissance utility as a child process. Web application code has essentially no legitimate reason to spawn a shell, and this parent-child relationship is one of the highest-fidelity indicators of successful exploitation of a public-facing application or of web shell interaction.*

| Property | Value |
|---|---|
| File | `detections/attack/initial-access/web-server-process-spawning-command-interpreter.yml` |
| Sigma ID | `0bc2836d-cea3-5013-91b3-27bba3e7752e` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows, Linux |
| Techniques | T1190 (Exploit Public-Facing Application), T1505.003 (Server Software Component: Web Shell) |
| Data sources | Sysmon / EDR / auditd |
| Sigma-complete | yes |
| Conversions | elastic, sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1505.003-1, CUSTOM-IA-001 |
| Playbook | [PB-0005-web-application-compromise.md](../playbooks/PB-0005-web-application-compromise.md) |
| SOAR entry point | `soar.playbooks.initial_access.handle_web_server_shell` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the entire w3wp.exe or java.exe parent - that removes the detection
- Do not exclude by the web application pool identity; that identity is exactly what a web shell runs as
- Do not add wildcard command-line exclusions; adversary command lines will be crafted to match them once known

#### DE-ATK-0006 — Office Application Spawning a Script Interpreter or LOLBin

*Detects Microsoft Office applications creating a child process that is a script interpreter, a signed-binary proxy, or an archive utility. Macro and exploit-based document attacks converge on this parent-child relationship regardless of the specific document format or payload, which makes it durable against changes in delivery tooling.*

| Property | Value |
|---|---|
| File | `detections/attack/initial-access/office-application-spawning-script-interpreter.yml` |
| Sigma ID | `b7eed828-f2d1-5791-a89d-8ddee9d07267` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1566.001 (Phishing: Spearphishing Attachment), T1204.002 (User Execution: Malicious File) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1204.002-3, T1566.001-1 |
| Playbook | [PB-0002-phishing-and-social-engineering.md](../playbooks/PB-0002-phishing-and-social-engineering.md) |
| SOAR entry point | `soar.playbooks.initial_access.handle_office_child_process` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude powershell.exe as a child of Office under any circumstances
- Do not exclude by user; the compromised user is the one who opens the document
- Do not broaden the filter_addin selection with wildcards

#### DE-ATK-0007 — Successful Remote Access Authentication From a Hosting or Anonymising Provider Network

*Detects successful authentication to remote access services from an address belonging to a hosting provider, VPS operator, commercial VPN, or anonymising network, where the authenticating principal has no history of access from that provider class. Adversaries overwhelmingly source interactive access from rented infrastructure; ordinary employees overwhelmingly do not.*

| Property | Value |
|---|---|
| File | `detections/attack/initial-access/remote-access-authentication-from-hosting-provider-asn.yml` |
| Sigma ID | `3c90f953-f3f6-5f22-88ab-31856e63ea7a` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Entra ID, Okta, VPN |
| Techniques | T1078 (Valid Accounts), T1133 (External Remote Services) |
| Data sources | Entra ID, ASN enrichment |
| Sigma-complete | no |
| Conversions | sentinel_kql |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.initial_access.handle_suspicious_signin` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude an entire hosting ASN; that is where adversary infrastructure lives
- Do not exclude on the basis of successful MFA alone - token theft and MFA fatigue both produce successful MFA

#### DE-ATK-0008 — Repeated MFA Push Denials Followed by an Approval for the Same Principal

*Detects the MFA fatigue pattern - a burst of push notifications that the user denies or ignores, followed by an approval within the same window. The approval after sustained denial is the signal; a user who is initiating their own sign-in approves the first prompt. This rule targets the user-consent bypass rather than the credential theft that precedes it.*

| Property | Value |
|---|---|
| File | `detections/attack/initial-access/mfa-push-bombing-followed-by-approval.yml` |
| Sigma ID | `49fb0931-6f1c-5e88-b985-44b7f5e05bf9` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A |
| Platforms | Entra ID, Okta |
| Techniques | T1621 (Multi-Factor Authentication Request Generation) |
| Data sources | Entra ID |
| Sigma-complete | no |
| Conversions | sentinel_kql |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-IA-002 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.initial_access.handle_mfa_fatigue` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude any principal from this rule; privileged users are the primary target of this technique
- Do not require the source address to be external - the technique works from inside once a foothold exists

#### DE-ATK-0009 — Authentication Method or Device Registered Immediately After an Anomalous Sign-In

*Detects registration of a new authentication method or device for a principal within a short window of a sign-in that was anomalous for that principal. Establishing an independent authentication factor is the standard first action after account takeover because it survives password reset, making the registration event a higher-fidelity signal than the sign-in that preceded it.*

| Property | Value |
|---|---|
| File | `detections/attack/initial-access/new-device-registration-following-anomalous-signin.yml` |
| Sigma ID | `ab47f70d-5677-5c4d-ba96-e76e9e469c80` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Entra ID, Okta |
| Techniques | T1098.005 (Account Manipulation: Device Registration), T1556.006 (Modify Authentication Process: Multi-Factor Authentication) |
| Data sources | Entra ID audit log |
| Sigma-complete | yes |
| Conversions | sentinel_kql |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-IA-004 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.initial_access.handle_auth_method_registration` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude help desk principals wholesale - help desk social engineering is a documented and current initial access technique
- Do not exclude registrations that succeeded MFA; the adversary has already satisfied MFA at that point

#### DE-ATK-0010 — User Consent Granted to a Third-Party Application Requesting High-Privilege Mail or File Scopes

*Detects a user granting OAuth consent to an application that is not in the approved application inventory and that requests scopes permitting mailbox, file, or directory access. Consent phishing bypasses password and MFA controls entirely because the victim authenticates legitimately; the resulting refresh token provides durable access that survives password reset.*

| Property | Value |
|---|---|
| File | `detections/attack/initial-access/oauth-application-consent-with-high-privilege-scopes.yml` |
| Sigma ID | `15f44aa2-fb8a-5192-8154-6c59656cb0a4` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Entra ID, M365 |
| Techniques | T1528 (Steal Application Access Token), T1566.002 (Phishing: Spearphishing Link) |
| Data sources | Entra ID audit log |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-IA-003 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.initial_access.handle_oauth_consent` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by application display name; display names are attacker-chosen and frequently impersonate known products
- Do not exclude publisher-verified applications automatically; publisher verification is obtainable by an adversary
- Do not narrow the scope list to remove offline_access - the refresh token is the persistence mechanism

#### DE-ATK-0011 — Executable or Script Launched From Removable Media

*Detects process creation where the image resides on a removable volume, or where a shortcut on removable media invokes an interpreter. Removable media remains a viable initial access path into segmented and air-gapped environments and into estates where device control is incompletely deployed.*

| Property | Value |
|---|---|
| File | `detections/attack/initial-access/executable-launched-from-removable-media.yml` |
| Sigma ID | `6a14419b-7f65-5941-8243-6d77126728ab` |
| Status | experimental |
| Level | medium |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1091 (Replication Through Removable Media), T1200 (Hardware Additions) |
| Data sources | EDR |
| Sigma-complete | yes |
| Conversions | sentinel_kql |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-IA-005 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.initial_access.handle_removable_media_execution` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by drive letter; drive letters are assigned dynamically and are not a security boundary
- Do not exclude all signed binaries - signed portable tooling is routinely abused

### Execution (TA0002)

8 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0012](../detections/attack/execution/encoded-or-obfuscated-powershell-invocation.yml) | PowerShell Invoked With Encoded, Compressed, or Execution-Policy-Bypassing Arguments | T1059.001, T1027 | technique | high | validated | contain-with-approval |
| [DE-ATK-0013](../detections/attack/execution/script-block-logging-suspicious-api-and-cradle.yml) | PowerShell Script Block Containing Memory-Manipulation APIs or Download Cradles | T1059.001, T1620 | technique | high | validated | contain-with-approval |
| [DE-ATK-0014](../detections/attack/execution/wmi-remote-process-creation.yml) | Process Creation via WMI Win32_Process Create | T1047 | technique | medium | validated | contain-with-approval |
| [DE-ATK-0015](../detections/attack/execution/signed-binary-proxy-execution-lolbin.yml) | Signed Binary Proxy Execution via rundll32, regsvr32, or mshta With Remote or Script Payload | T1218.011, T1218.010, T1218.005 | technique | high | validated | contain-with-approval |
| [DE-ATK-0016](../detections/attack/execution/linux-reverse-shell-socket-pattern.yml) | Linux Interactive Shell With Redirected Network File Descriptor | T1059.004 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0017](../detections/attack/execution/kubernetes-exec-into-production-workload.yml) | Interactive Exec Into a Production Kubernetes Workload | T1609 | behavioural | medium | validated | enrich |
| [DE-ATK-0018](../detections/attack/execution/scheduled-task-immediate-run-of-user-writable-binary.yml) | Scheduled Task Created and Immediately Executed Referencing a User-Writable Path | T1053.005 | technique | high | validated | contain-with-approval |
| [DE-ATK-0019](../detections/attack/execution/macos-osascript-and-curl-pipe-shell.yml) | macOS AppleScript or Curl-to-Shell Execution From a Non-Standard Parent | T1059.002, T1105 | technique | high | logic-reviewed | contain-with-approval |

#### DE-ATK-0012 — PowerShell Invoked With Encoded, Compressed, or Execution-Policy-Bypassing Arguments

*Detects PowerShell invocation carrying an encoded command, a policy bypass, a hidden window, or in-memory download-and-execute constructs. These argument patterns are overwhelmingly associated with tooling that intends to avoid inspection; legitimate administrative PowerShell rarely requires all of them together, and the combination is the discriminator rather than any single flag.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/encoded-or-obfuscated-powershell-invocation.yml` |
| Sigma ID | `d83ca119-9a93-5a92-94e3-9764d636bec8` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1059.001 (Command and Scripting Interpreter: PowerShell), T1027 (Obfuscated Files or Information) |
| Data sources | Sysmon / Windows Security |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1059.001-1, T1059.001-2, T1027-2 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.execution.handle_encoded_powershell` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by parent process name; an adversary can create a process with any name
- Do not exclude -EncodedCommand generally - it is the primary signal
- Do not exclude execution under SYSTEM; post-escalation activity runs as SYSTEM

#### DE-ATK-0013 — PowerShell Script Block Containing Memory-Manipulation APIs or Download Cradles

*Detects deobfuscated PowerShell script block content referencing memory-manipulation APIs, reflective loading, or download cradles. Script Block Logging records the script after PowerShell has decoded it, so this rule sees through the encoding and concatenation that defeat command-line matching.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/script-block-logging-suspicious-api-and-cradle.yml` |
| Sigma ID | `0b271d10-a854-5182-8f28-96c5e14fe605` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1059.001 (Command and Scripting Interpreter: PowerShell), T1620 (Reflective Code Loading) |
| Data sources | Windows PowerShell operational log |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1059.001-4, T1620-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.execution.handle_suspicious_script_block` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude AmsiScanBuffer references under any circumstances - AMSI tampering has no legitimate analogue
- Do not exclude by user or by host without a reviewed script hash

#### DE-ATK-0014 — Process Creation via WMI Win32_Process Create

*Detects process creation whose parent is the WMI provider host, which indicates execution requested through WMI. WMI process creation is used both for local execution from scripts and for remote execution during lateral movement; the parent relationship is the invariant regardless of the client tooling used.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/wmi-remote-process-creation.yml` |
| Sigma ID | `9eb6efea-7c3a-5887-84c5-bbe3674d2be3` |
| Status | experimental |
| Level | medium |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1047 (Windows Management Instrumentation) |
| Data sources | Sysmon, Windows Security |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1047-1, T1047-4 |
| Playbook | [PB-0006-lateral-movement.md](../playbooks/PB-0006-lateral-movement.md) |
| SOAR entry point | `soar.playbooks.execution.handle_wmi_process_creation` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude WmiPrvSE.exe as a parent generally - that removes the detection
- Do not exclude cmd.exe or powershell.exe as children of WmiPrvSE.exe

#### DE-ATK-0015 — Signed Binary Proxy Execution via rundll32, regsvr32, or mshta With Remote or Script Payload

*Detects Microsoft-signed utilities being used to execute code from a remote location, a script host, or an unusual local path. These binaries are ubiquitous and signed, which is precisely why they are used to proxy execution past controls that trust signatures; the discriminator is the payload location and form, not the binary itself.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/signed-binary-proxy-execution-lolbin.yml` |
| Sigma ID | `32808b25-b90f-585a-b5ec-6f833ddb0a8f` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1218.011 (System Binary Proxy Execution: Rundll32), T1218.010 (System Binary Proxy Execution: Regsvr32), T1218.005 (System Binary Proxy Execution: Mshta) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | elastic, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1218.011-1, T1218.010-1, T1218.005-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.execution.handle_lolbin_proxy_execution` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude rundll32.exe, regsvr32.exe, or mshta.exe generally
- Do not exclude payloads under AppData or ProgramData; those paths are the technique's landing zone
- Do not exclude on the basis of the utility being Microsoft-signed - that is the premise of the technique

#### DE-ATK-0016 — Linux Interactive Shell With Redirected Network File Descriptor

*Detects the reverse shell pattern on Linux - a shell process whose standard input, output, or error is bound to a network socket, or an interpreter invoked with an inline socket-connect and shell-exec construct. The file descriptor relationship is an invariant of interactive reverse shells regardless of the language used to establish them.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/linux-reverse-shell-socket-pattern.yml` |
| Sigma ID | `07649c5b-b3db-5f2a-b0be-eb2a3527db21` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Linux |
| Techniques | T1059.004 (Command and Scripting Interpreter: Unix Shell) |
| Data sources | auditd, eBPF sensor |
| Sigma-complete | yes |
| Conversions | elastic, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1059.004-1, CUSTOM-EX-001 |
| Playbook | [PB-0005-web-application-compromise.md](../playbooks/PB-0005-web-application-compromise.md) |
| SOAR entry point | `soar.playbooks.execution.handle_reverse_shell` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude /dev/tcp generally - it is the most common bash reverse shell primitive
- Do not exclude on the basis of the user being a service account; web and application service accounts are where this lands

#### DE-ATK-0017 — Interactive Exec Into a Production Kubernetes Workload

*Detects pods/exec, pods/attach, and pods/portforward requests against workloads in production namespaces. Interactive access to a running production container bypasses the immutable-infrastructure model, is rarely necessary in a mature platform, and is a standard step in container-based intrusion.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/kubernetes-exec-into-production-workload.yml` |
| Sigma ID | `62ff83ea-f43e-5c21-b35b-26ca7b7b6d78` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Kubernetes |
| Techniques | T1609 (Container Administration Command) |
| Data sources | Kubernetes API server |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-EX-002 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.execution.handle_container_exec` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the platform engineering group; compromised platform credentials are the primary path to this action
- Do not exclude service accounts - a service account performing exec is more suspicious, not less

#### DE-ATK-0018 — Scheduled Task Created and Immediately Executed Referencing a User-Writable Path

*Detects creation of a scheduled task whose action references a binary or script in a user-writable location, where the task is run immediately or within a short window of creation. Scheduled tasks are used both for persistence and as an execution primitive; immediate execution of a freshly created task pointing at a user-writable path is characteristic of the execution use rather than of administration.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/scheduled-task-immediate-run-of-user-writable-binary.yml` |
| Sigma ID | `82b2c138-756a-5d45-a926-77f6fb1c2d48` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1053.005 (Scheduled Task/Job: Scheduled Task) |
| Data sources | Windows Security |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1053.005-1, T1053.005-2 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.execution.handle_scheduled_task_creation` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude tasks by author account; the creating account is the compromised one
- Do not exclude ProgramData wholesale - it is user-writable in many default configurations and is a common landing path
- Do not exclude tasks running as SYSTEM; running as SYSTEM is the escalation objective

#### DE-ATK-0019 — macOS AppleScript or Curl-to-Shell Execution From a Non-Standard Parent

*Detects osascript invocation carrying inline script content, and curl or wget output piped directly into a shell, on macOS endpoints. Both are standard installation vectors for macOS stagers and both are rare in managed enterprise use where software arrives through MDM.*

| Property | Value |
|---|---|
| File | `detections/attack/execution/macos-osascript-and-curl-pipe-shell.yml` |
| Sigma ID | `1c65bc3e-3be3-539a-94c5-d6c1b16ff83d` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A |
| Platforms | macOS |
| Techniques | T1059.002 (Command and Scripting Interpreter: AppleScript), T1105 (Ingress Tool Transfer) |
| Data sources | macOS Endpoint Security Framework via EDR |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | logic-reviewed (1 independent implementations) |
| Tests | T1059.002-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.execution.handle_macos_script_execution` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude osascript generally
- Do not exclude by URL domain alone - hosting on a reputable domain is trivial

### Persistence (TA0003)

7 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0020](../detections/attack/persistence/run-key-persistence-referencing-user-writable-path.yml) | Autorun Registry Value Created Referencing a User-Writable or Interpreter Path | T1547.001 | technique | high | validated | contain-with-approval |
| [DE-ATK-0021](../detections/attack/persistence/wmi-permanent-event-subscription-created.yml) | WMI Permanent Event Subscription Created | T1546.003 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0022](../detections/attack/persistence/windows-service-installed-with-unusual-image-path.yml) | Windows Service Installed With an Image Path in a User-Writable Directory or Invoking an Interpreter | T1543.003, T1569.002 | technique | high | validated | contain-with-approval |
| [DE-ATK-0023](../detections/attack/persistence/linux-systemd-unit-or-timer-created-in-writable-path.yml) | Linux systemd Unit or Timer Created or Modified Outside Package Management | T1543.002, T1053.006 | behavioural | high | validated | enrich |
| [DE-ATK-0024](../detections/attack/persistence/ssh-authorized-keys-modified-by-non-administrative-process.yml) | SSH authorized_keys Modified Outside Configuration Management | T1098.004 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0025](../detections/attack/persistence/credential-added-to-entra-service-principal-or-application.yml) | Credential or Certificate Added to an Entra Application or Service Principal | T1098.001 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0026](../detections/attack/persistence/executable-content-written-to-web-root.yml) | Server-Side Executable Content Written to a Web Root by the Web Server Process | T1505.003 | behavioural | critical | validated | contain-auto |

#### DE-ATK-0020 — Autorun Registry Value Created Referencing a User-Writable or Interpreter Path

*Detects creation or modification of an autorun registry value whose data references a user-writable directory, a script interpreter, or an encoded command. The Run key family remains the most common persistence mechanism in commodity intrusions because it requires no privilege; the discriminator is the target of the value, not the key itself.*

| Property | Value |
|---|---|
| File | `detections/attack/persistence/run-key-persistence-referencing-user-writable-path.yml` |
| Sigma ID | `ddd4b7a7-4a35-563e-ba52-9bb6e5a9744c` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1547.001-1, T1547.001-3 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.persistence.handle_autorun_persistence` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the entire HKCU Run key - it is the primary target of this technique
- Do not exclude by value name alone; value names are attacker-chosen and frequently imitate legitimate products
- Do not exclude AppData paths

#### DE-ATK-0021 — WMI Permanent Event Subscription Created

*Detects registration of a WMI event filter, consumer, or filter-to-consumer binding. WMI permanent event subscriptions execute code in response to system events, survive reboot, reside outside the file system, and are invisible to autorun inspection - which is why they are favoured for durable persistence. Outside management software they are essentially absent from a normal estate.*

| Property | Value |
|---|---|
| File | `detections/attack/persistence/wmi-permanent-event-subscription-created.yml` |
| Sigma ID | `0d6c230c-efe7-5308-bc0e-aad2656a704a` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | B |
| Platforms | Windows |
| Techniques | T1546.003 (Event Triggered Execution: Windows Management Instrumentation Event Subscription) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1546.003-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.persistence.handle_wmi_subscription` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude WMI event auditing to reduce volume - the volume is already low and this is one of the highest-fidelity persistence detections available
- Do not exclude by user; SYSTEM is the expected creating context for this technique

#### DE-ATK-0022 — Windows Service Installed With an Image Path in a User-Writable Directory or Invoking an Interpreter

*Detects service installation where the service binary resides outside the system or Program Files directories, or where the service command line invokes an interpreter. Service creation requires administrative privilege and provides SYSTEM-level execution that survives reboot, making it a preferred persistence and lateral movement mechanism once privilege has been obtained.*

| Property | Value |
|---|---|
| File | `detections/attack/persistence/windows-service-installed-with-unusual-image-path.yml` |
| Sigma ID | `6d81ad06-fabc-51f8-bf47-516e1e7a769c` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1543.003 (Create or Modify System Process: Windows Service), T1569.002 (System Services: Service Execution) |
| Data sources | Windows System log, Windows Security |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1543.003-1, T1569.002-1 |
| Playbook | [PB-0006-lateral-movement.md](../playbooks/PB-0006-lateral-movement.md) |
| SOAR entry point | `soar.playbooks.persistence.handle_service_installation` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude short-lived services generically; remote execution tooling creates and removes services within seconds by design
- Do not exclude services running as LocalSystem - that is the objective of the technique
- Do not exclude ProgramData paths

#### DE-ATK-0023 — Linux systemd Unit or Timer Created or Modified Outside Package Management

*Detects creation or modification of systemd service units and timers by a process that is not the package manager. systemd units provide boot-surviving execution with configurable triggers and are the dominant Linux persistence mechanism on modern distributions; the discriminator is the writing process, since legitimate units arrive through packages or configuration management.*

| Property | Value |
|---|---|
| File | `detections/attack/persistence/linux-systemd-unit-or-timer-created-in-writable-path.yml` |
| Sigma ID | `7b13075c-f744-5940-a7a9-f9a73d7b4220` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Linux |
| Techniques | T1543.002 (Create or Modify System Process: Systemd Service), T1053.006 (Scheduled Task/Job: Systemd Timers) |
| Data sources | auditd |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1543.002-1, T1053.006-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.persistence.handle_systemd_unit_change` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by user; root is the expected context for this technique
- Do not exclude the user-level unit directory (~/.config/systemd/user) - it provides persistence without privilege

#### DE-ATK-0024 — SSH authorized_keys Modified Outside Configuration Management

*Detects modification of an SSH authorized_keys file by a process that is not the organisation's key management or configuration management tooling. Adding a public key grants durable, credential-independent access that survives password rotation and is frequently the first persistence action after Linux compromise.*

| Property | Value |
|---|---|
| File | `detections/attack/persistence/ssh-authorized-keys-modified-by-non-administrative-process.yml` |
| Sigma ID | `c1914596-c43d-5090-92d3-4ece628e502d` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Linux |
| Techniques | T1098.004 (Account Manipulation: SSH Authorized Keys) |
| Data sources | auditd |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1098.004-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.persistence.handle_ssh_key_addition` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude root-owned modifications - root is the expected context after privilege escalation
- Do not exclude writes where auid matches the file owner; an adversary operating as the user produces exactly that

#### DE-ATK-0025 — Credential or Certificate Added to an Entra Application or Service Principal

*Detects addition of a client secret or certificate to an application registration or service principal. A credential added to a privileged application provides non-interactive, MFA-independent access that survives user password resets and is one of the most durable persistence mechanisms available in a cloud identity tenant.*

| Property | Value |
|---|---|
| File | `detections/attack/persistence/credential-added-to-entra-service-principal-or-application.yml` |
| Sigma ID | `e0422f00-7b58-50c7-9ed4-853c0380d5c9` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Entra ID |
| Techniques | T1098.001 (Account Manipulation: Additional Cloud Credentials) |
| Data sources | Entra ID audit log |
| Sigma-complete | yes |
| Conversions | sentinel_kql |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-PE-001 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.persistence.handle_sp_credential_added` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by application; the applications worth attacking are the privileged ones
- Do not exclude interactive additions by administrators - a compromised administrator is the expected path
- Do not exclude certificate additions; certificates are the longer-lived and therefore more valuable variant

#### DE-ATK-0026 — Server-Side Executable Content Written to a Web Root by the Web Server Process

*Detects creation or modification of files with server-side executable extensions inside a web content directory, where the writing process is the web server itself. Application code writing its own executable content is nearly always a web shell being deployed through an upload or exploitation path.*

| Property | Value |
|---|---|
| File | `detections/attack/persistence/executable-content-written-to-web-root.yml` |
| Sigma ID | `8da30b63-c26a-5181-af8f-03e4d1c75e51` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows, Linux |
| Techniques | T1505.003 (Server Software Component: Web Shell) |
| Data sources | Sysmon / EDR / auditd |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1505.003-1, T1505.003-3 |
| Playbook | [PB-0005-web-application-compromise.md](../playbooks/PB-0005-web-application-compromise.md) |
| SOAR entry point | `soar.playbooks.persistence.handle_webshell_written` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the web server process as a writer - that is the detection
- Do not exclude upload directories; upload directories are exactly where web shells are written
- Do not exclude by file name pattern

### Privilege Escalation (TA0004)

5 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0027](../detections/attack/privilege-escalation/uac-bypass-via-auto-elevating-binary-hijack.yml) | UAC Bypass via Registry Hijack of an Auto-Elevating Binary | T1548.002 | technique | high | validated | contain-auto |
| [DE-ATK-0028](../detections/attack/privilege-escalation/linux-sudo-and-suid-abuse-for-shell-escape.yml) | Linux Privilege Escalation via sudo or SUID Binary Shell Escape | T1548.003, T1548.001 | technique | medium | validated | enrich |
| [DE-ATK-0029](../detections/attack/privilege-escalation/kubernetes-privileged-workload-or-host-mount-created.yml) | Kubernetes Workload Created With Privileged Security Context or Host Path Mount | T1611 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0030](../detections/attack/privilege-escalation/aws-identity-privilege-expansion.yml) | AWS Identity Privilege Expansion via Policy Attachment, Inline Policy, or Trust Modification | T1098.003 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0031](../detections/attack/privilege-escalation/token-manipulation-and-named-pipe-impersonation.yml) | Access Token Manipulation via Named Pipe Impersonation or Process Token Theft | T1134.001, T1134.002 | tool | high | validated | contain-with-approval |

#### DE-ATK-0027 — UAC Bypass via Registry Hijack of an Auto-Elevating Binary

*Detects the registry writes used to hijack auto-elevating Windows binaries for UAC bypass, and the resulting elevated child process. The technique family relies on redirecting a protocol or shell-open handler that an auto-elevating binary consults, so the registry write is the durable observable rather than any specific binary name.*

| Property | Value |
|---|---|
| File | `detections/attack/privilege-escalation/uac-bypass-via-auto-elevating-binary-hijack.yml` |
| Sigma ID | `a73e4416-6fd0-5c50-92ab-3bfc6fa5e8bc` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1548.002 (Abuse Elevation Control Mechanism: Bypass User Account Control) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1548.002-1, T1548.002-4 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.privilege_escalation.handle_uac_bypass` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude ms-settings or mscfile class writes under any circumstances - they have no legitimate per-user use
- Do not exclude writes performed by explorer.exe; injected code frequently writes from a legitimate host process

#### DE-ATK-0028 — Linux Privilege Escalation via sudo or SUID Binary Shell Escape

*Detects execution of binaries commonly used to escape to a privileged shell when they are invoked through sudo or when running with an elevated effective UID via the SUID bit. The escalation depends on a small set of interpreters and utilities offering a shell escape, which makes the binary set a stable invariant even as the specific misconfiguration varies.*

| Property | Value |
|---|---|
| File | `detections/attack/privilege-escalation/linux-sudo-and-suid-abuse-for-shell-escape.yml` |
| Sigma ID | `37dfbe74-f2d0-5bb3-b381-524fc0605f58` |
| Status | experimental |
| Level | medium |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Linux |
| Techniques | T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching), T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid) |
| Data sources | auditd |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1548.003-1, CUSTOM-PE-002 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.privilege_escalation.handle_linux_shell_escape` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude sudo usage by administrators; a compromised administrator account is the expected path
- Do not remove find, awk, or perl from the binary list - they are the most commonly abused escapes

#### DE-ATK-0029 — Kubernetes Workload Created With Privileged Security Context or Host Path Mount

*Detects creation or modification of a workload requesting a privileged security context, host namespace sharing, dangerous capabilities, or a host path mount. Each of these provides a direct path from container to node, and each is rare in a well-governed production cluster.*

| Property | Value |
|---|---|
| File | `detections/attack/privilege-escalation/kubernetes-privileged-workload-or-host-mount-created.yml` |
| Sigma ID | `7fc0d09a-4fd6-55ae-92cc-92cdb4b19fbd` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Kubernetes |
| Techniques | T1611 (Escape to Host) |
| Data sources | Kubernetes API server audit log |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-PE-003 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.privilege_escalation.handle_privileged_pod` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by namespace alone; kube-system is a target namespace precisely because it is commonly excluded
- Do not exclude hostPath mounts of /var/run/docker.sock or the containerd socket under any circumstances

#### DE-ATK-0030 — AWS Identity Privilege Expansion via Policy Attachment, Inline Policy, or Trust Modification

*Detects IAM operations that expand the privilege of a principal - attaching a managed policy, writing an inline policy, or modifying a role trust relationship. These calls are the mechanism by which nearly all AWS privilege escalation paths are realised, and in a mature account they originate from infrastructure-as-code pipelines rather than from interactive sessions.*

| Property | Value |
|---|---|
| File | `detections/attack/privilege-escalation/aws-identity-privilege-expansion.yml` |
| Sigma ID | `91c6d73d-f4bb-51df-a4e9-2ceca75ee89b` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | AWS |
| Techniques | T1098.003 (Account Manipulation: Additional Cloud Roles) |
| Data sources | AWS CloudTrail |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-PE-004 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.privilege_escalation.handle_iam_privilege_expansion` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude a pipeline role by ARN alone - a stolen pipeline credential used from elsewhere must still alert
- Do not exclude AdministratorAccess attachments under any circumstances
- Do not exclude break-glass principals

#### DE-ATK-0031 — Access Token Manipulation via Named Pipe Impersonation or Process Token Theft

*Detects the observable footprint of token theft and named pipe impersonation - a service created with a command line writing to a named pipe, followed by a process running with an elevated token whose logon session does not match its parent. This is the mechanism behind the common local-to-SYSTEM escalation used by post-exploitation frameworks.*

| Property | Value |
|---|---|
| File | `detections/attack/privilege-escalation/token-manipulation-and-named-pipe-impersonation.yml` |
| Sigma ID | `321b38fc-79ff-590b-9e6e-9a6f9e33d3c6` |
| Status | experimental |
| Level | high |
| Durability | tool |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1134.001 (Access Token Manipulation: Token Impersonation/Theft), T1134.002 (Access Token Manipulation: Create Process with Token) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1134.001-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.privilege_escalation.handle_token_manipulation` |
| Automation class | contain-with-approval |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude cmd.exe as a pipe writer; the echo-to-pipe pattern is the core of this technique
- Do not rely on the enumerated prefixes alone - they are tool-specific and will change; the paired command-line selection is the durable half

### Stealth (TA0005)

5 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0032](../detections/attack/stealth/cross-process-injection-via-remote-thread-or-memory-write.yml) | Cross-Process Memory Write or Remote Thread Creation Into a Non-Related Process | T1055.001, T1055.002 | technique | high | validated | contain-with-approval |
| [DE-ATK-0033](../detections/attack/stealth/system-binary-name-executed-from-non-system-directory.yml) | System Binary Name Executed From a Directory Outside System32 or SysWOW64 | T1036.005, T1036.003 | technique | high | validated | contain-auto |
| [DE-ATK-0034](../detections/attack/stealth/file-timestamp-modification-on-executable-content.yml) | File Creation Timestamp Modified on Executable or Script Content | T1070.006 | technique | high | validated | enrich |
| [DE-ATK-0035](../detections/attack/stealth/alternate-data-stream-write-or-execution.yml) | Executable Content Written To or Executed From an NTFS Alternate Data Stream | T1564.004 | technique | high | validated | contain-with-approval |
| [DE-ATK-0036](../detections/attack/stealth/powershell-version-two-engine-invocation.yml) | PowerShell Version 2 Engine Explicitly Requested | T1562.010, T1059.001 | behavioural | critical | validated | contain-auto |

#### DE-ATK-0032 — Cross-Process Memory Write or Remote Thread Creation Into a Non-Related Process

*Detects one process writing memory into or creating a thread inside another process where the pair is not an established, expected relationship. Process injection is used to run code under the identity and network reputation of a trusted process, and the cross-process access itself is the invariant regardless of the specific injection technique.*

| Property | Value |
|---|---|
| File | `detections/attack/stealth/cross-process-injection-via-remote-thread-or-memory-write.yml` |
| Sigma ID | `a702fe59-2742-543e-a9f3-357ddb37e73f` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1055.001 (Process Injection: Dynamic-link Library Injection), T1055.002 (Process Injection: Portable Executable Injection) |
| Data sources | Sysmon, EDR |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1055.001-1, T1055.002-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.stealth.handle_process_injection` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by target process; the target is the victim, and excluding common targets such as explorer.exe or svchost.exe removes the detection
- Do not exclude by source process name alone

#### DE-ATK-0033 — System Binary Name Executed From a Directory Outside System32 or SysWOW64

*Detects execution of a process whose file name matches a well-known Windows system binary but whose path is outside the system directories, or whose OriginalFileName disagrees with its on-disk name. Masquerading as a system binary is a low-cost, high-value evasion, and the name-versus-path or name-versus-metadata disagreement is a reliable discriminator.*

| Property | Value |
|---|---|
| File | `detections/attack/stealth/system-binary-name-executed-from-non-system-directory.yml` |
| Sigma ID | `fe7d56aa-3cc1-5455-bc6d-591e5d9e959f` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1036.005 (Masquerading: Match Legitimate Resource Name or Location), T1036.003 (Masquerading: Rename Legitimate Utilities) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | elastic, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1036.005-1, T1036.003-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.stealth.handle_masquerading_binary` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by file name - the file name is the thing being faked
- Do not exclude user profile directories

#### DE-ATK-0034 — File Creation Timestamp Modified on Executable or Script Content

*Detects modification of a file's creation timestamp where the affected file is an executable or script. Timestamp modification exists to defeat timeline analysis; almost no legitimate software alters creation times on executable content after writing it, which makes this a low-volume, high-fidelity signal.*

| Property | Value |
|---|---|
| File | `detections/attack/stealth/file-timestamp-modification-on-executable-content.yml` |
| Sigma ID | `760d531f-a7b8-50d6-b0c0-af4db41a9e50` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | B |
| Platforms | Windows |
| Techniques | T1070.006 (Indicator Removal: Timestomp) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1070.006-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.stealth.handle_timestomp` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude timestamps set to match system binaries - matching a Windows build date is the classic timestomp signature
- Do not exclude by target directory

#### DE-ATK-0035 — Executable Content Written To or Executed From an NTFS Alternate Data Stream

*Detects writes to, and execution from, NTFS alternate data streams. Alternate data streams hide content from ordinary directory listings and from many file-based inspection tools, and outside the Zone.Identifier stream written by browsers they are rare in normal enterprise operation.*

| Property | Value |
|---|---|
| File | `detections/attack/stealth/alternate-data-stream-write-or-execution.yml` |
| Sigma ID | `b78bb9a7-345f-5f3b-95a9-4ba45d1cf5ea` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1564.004 (Hide Artifacts: NTFS File Attributes) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1564.004-1, T1564.004-3 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.stealth.handle_alternate_data_stream` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude all streams on a given file type
- Do not exclude streams written by explorer.exe or by interpreters

#### DE-ATK-0036 — PowerShell Version 2 Engine Explicitly Requested

*Detects invocation of PowerShell with an explicit request for the version 2 engine. The version 2 engine does not emit Script Block Logging and does not integrate with AMSI, so requesting it is a deliberate downgrade to defeat logging and inspection. There is no contemporary legitimate reason to request it.*

| Property | Value |
|---|---|
| File | `detections/attack/stealth/powershell-version-two-engine-invocation.yml` |
| Sigma ID | `fd7cd3d8-639f-549d-b947-a34063aaf11e` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1562.010 (Impair Defenses: Downgrade Attack), T1059.001 (Command and Scripting Interpreter: PowerShell) |
| Data sources | Sysmon / Windows Security, Windows PowerShell classic log |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1562.010-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.stealth.handle_powershell_downgrade` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not create a permanent exclusion; the correct response is removal of the v2 engine feature
- Do not reduce severity below high

### Defense Impairment (TA0112)

5 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0037](../detections/attack/defense-impairment/security-service-stopped-disabled-or-tampered.yml) | Endpoint Security Service Stopped, Disabled, or Its Driver Unloaded | T1562.001 | behavioural | critical | validated | contain-auto |
| [DE-ATK-0038](../detections/attack/defense-impairment/event-log-cleared-or-audit-policy-modified.yml) | Security Event Log Cleared or Audit Policy Modified | T1070.001, T1562.002 | behavioural | critical | validated | contain-auto |
| [DE-ATK-0039](../detections/attack/defense-impairment/host-firewall-disabled-or-rules-flushed.yml) | Host Firewall Disabled or Rule Set Flushed | T1562.004 | technique | high | validated | contain-with-approval |
| [DE-ATK-0040](../detections/attack/defense-impairment/cloud-audit-logging-disabled-or-diverted.yml) | Cloud Audit Logging Disabled, Deleted, or Its Event Selectors Narrowed | T1562.008 | behavioural | critical | validated | contain-auto |
| [DE-ATK-0041](../detections/attack/defense-impairment/linux-audit-daemon-or-log-tampering.yml) | Linux Audit Daemon Stopped, Rules Removed, or Logs Truncated | T1562.012, T1070.002, T1070.003 | behavioural | critical | validated | contain-auto |

#### DE-ATK-0037 — Endpoint Security Service Stopped, Disabled, or Its Driver Unloaded

*Detects attempts to stop, disable, or unload endpoint security services and drivers via service control, registry start-type modification, WMI, or driver unload. This behaviour has effectively no legitimate analogue outside a controlled maintenance window and is one of the strongest single indicators that an intrusion has reached the pre-impact stage.*

| Property | Value |
|---|---|
| File | `detections/attack/defense-impairment/security-service-stopped-disabled-or-tampered.yml` |
| Sigma ID | `390cbe75-8120-51df-8bb3-0a07b35ac0c4` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1562.001 (Impair Defenses: Disable or Modify Tools) |
| Data sources | Sysmon / Windows Security, Windows System log, EDR |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1562.001-1, T1562.001-5 |
| Playbook | [PB-0008-ransomware.md](../playbooks/PB-0008-ransomware.md) |
| SOAR entry point | `soar.playbooks.defense_impairment.handle_security_tooling_tamper` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not create a standing exclusion for any account, including endpoint engineering accounts
- Do not exclude the EventLog or Sysmon service names
- Do not reduce severity - this rule exists to be loud

#### DE-ATK-0038 — Security Event Log Cleared or Audit Policy Modified

*Detects clearing of a Windows event log and modification of the system audit policy. Both actions destroy or prevent the record of adversary activity, and both are recorded by events that are themselves difficult to suppress, which makes this one of the few detections that remains functional against an adversary actively attacking the logging pipeline.*

| Property | Value |
|---|---|
| File | `detections/attack/defense-impairment/event-log-cleared-or-audit-policy-modified.yml` |
| Sigma ID | `fdb272f2-7c04-51e1-91a5-87b16069966c` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1070.001 (Indicator Removal: Clear Windows Event Logs), T1562.002 (Impair Defenses: Disable Windows Event Logging) |
| Data sources | Windows Security log |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1070.001-1, T1562.002-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.defense_impairment.handle_log_clearing` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude administrator accounts
- Do not exclude 1102 under any circumstances
- Do not reduce severity for servers

#### DE-ATK-0039 — Host Firewall Disabled or Rule Set Flushed

*Detects disabling of the host firewall or wholesale removal of its rule set on Windows and Linux. Adversaries disable host firewalls to enable inbound lateral movement and remote service creation; legitimate administration changes individual rules rather than disabling the control.*

| Property | Value |
|---|---|
| File | `detections/attack/defense-impairment/host-firewall-disabled-or-rules-flushed.yml` |
| Sigma ID | `acbddac7-a01c-56b8-a6e5-3defdf9c7381` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows, Linux |
| Techniques | T1562.004 (Impair Defenses: Disable or Modify System Firewall) |
| Data sources | Sysmon / auditd |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1562.004-1, T1562.004-3 |
| Playbook | [PB-0006-lateral-movement.md](../playbooks/PB-0006-lateral-movement.md) |
| SOAR entry point | `soar.playbooks.defense_impairment.handle_firewall_disabled` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude root or administrator accounts
- Do not exclude setenforce 0 - disabling SELinux enforcement is a distinct and significant control removal

#### DE-ATK-0040 — Cloud Audit Logging Disabled, Deleted, or Its Event Selectors Narrowed

*Detects operations that stop, delete, or reduce the scope of cloud audit logging across AWS, Azure, and GCP. An adversary who can disable the audit trail erases the record of everything that follows, which makes the disablement event itself the only reliable detection point and gives it disproportionate importance.*

| Property | Value |
|---|---|
| File | `detections/attack/defense-impairment/cloud-audit-logging-disabled-or-diverted.yml` |
| Sigma ID | `cd12ef14-d181-5928-9b65-50f61b56696d` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | AWS, Azure, GCP |
| Techniques | T1562.008 (Impair Defenses: Disable or Modify Cloud Logs) |
| Data sources | AWS CloudTrail, Azure Activity log |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-DI-001 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.defense_impairment.handle_cloud_logging_disabled` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not create standing exclusions for any identity, including automation identities
- Do not exclude UpdateTrail or PutEventSelectors - narrowing a trail is a subtler and more likely adversary action than deleting it

#### DE-ATK-0041 — Linux Audit Daemon Stopped, Rules Removed, or Logs Truncated

*Detects stopping the audit daemon, deleting audit rules, truncating audit or system logs, and clearing shell history in a manner consistent with anti-forensics. Each of these is a direct attack on the evidence base rather than on a control, and together they are among the most reliable indicators of a hands-on-keyboard operator on a Linux host.*

| Property | Value |
|---|---|
| File | `detections/attack/defense-impairment/linux-audit-daemon-or-log-tampering.yml` |
| Sigma ID | `a53bfb9e-06ab-55e4-a0f9-020e614aa1fe` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Linux |
| Techniques | T1562.012 (Impair Defenses: Disable or Modify Linux Audit System), T1070.002 (Indicator Removal: Clear Linux or Mac System Logs), T1070.003 (Indicator Removal: Clear Command History) |
| Data sources | auditd |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1562.012-1, T1070.003-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.defense_impairment.handle_linux_audit_tampering` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude auditd stop or auditctl -D on any host
- Do not exclude root; root is the expected context
- Do not exclude log truncation because a rotation job also runs - rotation does not truncate in place

### Credential Access (TA0006)

6 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0042](../detections/attack/credential-access/lsass-process-access-with-credential-dumping-mask.yml) | LSASS Process Access With Credential-Dumping Access Rights From an Unexpected Image | T1003.001 | technique | critical | validated | contain-auto |
| [DE-ATK-0043](../detections/attack/credential-access/directory-replication-requested-by-non-domain-controller.yml) | Directory Replication Rights Exercised by a Principal That Is Not a Domain Controller | T1003.006 | behavioural | critical | validated | contain-auto |
| [DE-ATK-0044](../detections/attack/credential-access/anomalous-service-ticket-request-volume.yml) | Anomalous Volume of Kerberos Service Ticket Requests by a Single Principal | T1558.003 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0045](../detections/attack/credential-access/ntds-or-registry-hive-extraction.yml) | Extraction of NTDS.dit or Registry Credential Hives | T1003.003, T1003.002 | technique | critical | validated | contain-auto |
| [DE-ATK-0046](../detections/attack/credential-access/cloud-instance-metadata-credential-retrieval-by-unexpected-process.yml) | Cloud Instance Metadata Service Credential Retrieval by an Unexpected Process or Source | T1552.005 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0047](../detections/attack/credential-access/password-spray-low-attempts-across-many-principals.yml) | Password Spray - Few Attempts Against Many Distinct Principals From a Small Source Set | T1110.003 | behavioural | high | validated | contain-auto |

#### DE-ATK-0042 — LSASS Process Access With Credential-Dumping Access Rights From an Unexpected Image

*Detects a process opening a handle to LSASS with access rights sufficient to read process memory, where the requesting image is not an approved security or system component. Reading LSASS memory is the dominant mechanism for harvesting credentials from a compromised Windows host, and the required access mask is an invariant of the technique.*

| Property | Value |
|---|---|
| File | `detections/attack/credential-access/lsass-process-access-with-credential-dumping-mask.yml` |
| Sigma ID | `36c240e1-9e7f-5602-aafb-36c8c238d303` |
| Status | experimental |
| Level | critical |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1003.001 (OS Credential Dumping: LSASS Memory) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1003.001-1, T1003.001-3, T1003.001-7 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.credential_access.handle_lsass_access` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by image name alone
- Do not exclude by parent process
- Do not remove 0x1010 from the access mask list - it is the minimum mask required to read memory and is used by tooling that deliberately requests the least privilege

#### DE-ATK-0043 — Directory Replication Rights Exercised by a Principal That Is Not a Domain Controller

*Detects use of the directory replication extended rights (DS-Replication-Get-Changes and DS-Replication-Get-Changes-All) by an account that is not a domain controller computer account. Replication is how domain controllers synchronise; a user or workstation exercising it is extracting credential material from the directory wholesale.*

| Property | Value |
|---|---|
| File | `detections/attack/credential-access/directory-replication-requested-by-non-domain-controller.yml` |
| Sigma ID | `34421e78-3112-5927-a016-9346e06270ba` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Active Directory |
| Techniques | T1003.006 (OS Credential Dumping: DCSync) |
| Data sources | Windows Security log (domain controllers) |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1003.006-1 |
| Playbook | [PB-0009-active-directory-compromise.md](../playbooks/PB-0009-active-directory-compromise.md) |
| SOAR entry point | `soar.playbooks.credential_access.handle_dcsync` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the synchronisation account alone - its credentials are a prime target precisely because it holds these rights
- Do not exclude computer accounts other than actual domain controllers; a compromised workstation account is a documented DCSync path

#### DE-ATK-0044 — Anomalous Volume of Kerberos Service Ticket Requests by a Single Principal

*Detects a principal requesting service tickets for an unusually large number of distinct service principal names within a short window. Kerberoasting requires the adversary to request tickets for the accounts they intend to crack, so the volumetric relationship between one principal and many distinct SPNs is an invariant of the technique regardless of encryption type or tooling.*

| Property | Value |
|---|---|
| File | `detections/attack/credential-access/anomalous-service-ticket-request-volume.yml` |
| Sigma ID | `778b719d-7d58-51ec-85f3-bdea5738b857` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Active Directory |
| Techniques | T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting) |
| Data sources | Windows Security log (domain controllers) |
| Sigma-complete | no |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1558.003-1, T1558.003-4 |
| Playbook | [PB-0009-active-directory-compromise.md](../playbooks/PB-0009-active-directory-compromise.md) |
| SOAR entry point | `soar.playbooks.credential_access.handle_kerberoasting` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not restrict the rule to RC4 tickets - modern tooling requests AES, and an RC4-only rule is trivially evaded
- Do not exclude accounts merely because they are service accounts

#### DE-ATK-0045 — Extraction of NTDS.dit or Registry Credential Hives

*Detects the mechanisms used to obtain the Active Directory database or the local credential hives - shadow copy creation followed by file copy, ntdsutil media creation, and reg.exe save of the SAM, SYSTEM, or SECURITY hives. Each yields offline-crackable credential material and each is rare outside disaster recovery work.*

| Property | Value |
|---|---|
| File | `detections/attack/credential-access/ntds-or-registry-hive-extraction.yml` |
| Sigma ID | `00621ab6-22d4-5f13-8d72-5639ec412491` |
| Status | experimental |
| Level | critical |
| Durability | technique |
| Adversary profile | A, B |
| Platforms | Windows, Active Directory |
| Techniques | T1003.003 (OS Credential Dumping: NTDS), T1003.002 (OS Credential Dumping: Security Account Manager) |
| Data sources | Sysmon / Windows Security |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1003.003-1, T1003.002-1 |
| Playbook | [PB-0009-active-directory-compromise.md](../playbooks/PB-0009-active-directory-compromise.md) |
| SOAR entry point | `soar.playbooks.credential_access.handle_credential_hive_extraction` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the reg save or ntdsutil ifm selections for any account
- Do not exclude the backup service account itself - a stolen backup account is one of the most valuable credentials in the estate
- Do not exclude domain controllers from this rule

#### DE-ATK-0046 — Cloud Instance Metadata Service Credential Retrieval by an Unexpected Process or Source

*Detects retrieval of instance role credentials from the cloud metadata endpoint by a process that is not a recognised SDK, agent, or runtime, and detects use of instance role credentials from an IP address outside the instance itself. The second condition is the stronger of the two: credentials issued to an instance and used elsewhere have been stolen.*

| Property | Value |
|---|---|
| File | `detections/attack/credential-access/cloud-instance-metadata-credential-retrieval-by-unexpected-process.yml` |
| Sigma ID | `1e80dc4b-5d4a-5741-828c-e8c1b861d5a0` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | AWS, Azure, GCP, Linux |
| Techniques | T1552.005 (Unsecured Credentials: Cloud Instance Metadata API) |
| Data sources | AWS CloudTrail, Host process telemetry |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1552.005-1, CUSTOM-CA-001 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.credential_access.handle_imds_credential_access` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude curl or wget - they are the primary manual retrieval tools and their use against the metadata endpoint is meaningful
- Do not exclude off-instance credential use under any circumstances; it is the highest-fidelity half of this rule

#### DE-ATK-0047 — Password Spray - Few Attempts Against Many Distinct Principals From a Small Source Set

*Detects the password spray shape: a small number of authentication attempts against each of a large number of distinct principals, from one or a few sources, within a window chosen to stay under account lockout thresholds. The shape is the invariant; the particular protocol and endpoint are not.*

| Property | Value |
|---|---|
| File | `detections/attack/credential-access/password-spray-low-attempts-across-many-principals.yml` |
| Sigma ID | `3fd15eef-4794-53f4-ad1d-ef436c8787d8` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Active Directory, Entra ID, Okta |
| Techniques | T1110.003 (Brute Force: Password Spraying) |
| Data sources | Windows Security (domain controllers), Entra ID |
| Sigma-complete | no |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1110.003-1 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.credential_access.handle_password_spray` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude internal source addresses - internal spraying after a foothold is a standard technique
- Do not raise the per-principal attempt threshold above 3; the technique is defined by staying below lockout

### Discovery (TA0007)

4 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0048](../detections/attack/discovery/host-and-domain-discovery-command-burst.yml) | Burst of Host and Domain Discovery Commands From a Single Process Ancestry | T1087, T1082, T1016, T1018 | behavioural | medium | validated | enrich |
| [DE-ATK-0049](../detections/attack/discovery/ldap-bulk-directory-enumeration.yml) | Bulk LDAP Directory Enumeration Consistent With Attack Path Mapping | T1069.002, T1018, T1482 | behavioural | medium | validated | enrich |
| [DE-ATK-0050](../detections/attack/discovery/cloud-control-plane-enumeration-burst.yml) | Burst of Cloud Control Plane Enumeration Calls by a Single Identity | T1580, T1526 | behavioural | medium | validated | enrich |
| [DE-ATK-0051](../detections/attack/discovery/kubernetes-service-account-and-secret-enumeration.yml) | Enumeration of Kubernetes Secrets, Service Accounts, and RBAC Bindings | T1613, T1552.007 | behavioural | medium | validated | enrich |

#### DE-ATK-0048 — Burst of Host and Domain Discovery Commands From a Single Process Ancestry

*Detects a sequence of distinct discovery commands executed within a short window under a common process ancestry. Individually these commands are unremarkable administrative activity; executed together in rapid succession by a single ancestry they describe an operator orienting themselves on a newly accessed host, which is one of the few reliably detectable moments in a hands-on-keyboard intrusion.*

| Property | Value |
|---|---|
| File | `detections/attack/discovery/host-and-domain-discovery-command-burst.yml` |
| Sigma ID | `c0382db3-1fdc-56d5-991c-5cceecff7362` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows, Linux |
| Techniques | T1087 (Account Discovery), T1082 (System Information Discovery), T1016 (System Network Configuration Discovery), T1018 (Remote System Discovery) |
| Data sources | Sysmon / auditd |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1087.001-1, T1082-1, T1016-1 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.discovery.handle_discovery_burst` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude individual discovery binaries - the detection is the combination, and removing members degrades it silently
- Do not exclude administrator accounts

#### DE-ATK-0049 — Bulk LDAP Directory Enumeration Consistent With Attack Path Mapping

*Detects a single principal issuing a high volume of LDAP queries with broad attribute selection and filters characteristic of attack path mapping - enumerating all users, computers, groups, group policy objects, and trust relationships in rapid succession. Attack path tools must read the directory comprehensively, which produces a query volume and breadth that ordinary applications do not.*

| Property | Value |
|---|---|
| File | `detections/attack/discovery/ldap-bulk-directory-enumeration.yml` |
| Sigma ID | `6328a9b1-ab78-5f2d-9386-0a15abf0d971` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Active Directory |
| Techniques | T1069.002 (Permission Groups Discovery: Domain Groups), T1018 (Remote System Discovery), T1482 (Domain Trust Discovery) |
| Data sources | Active Directory Diagnostics |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-DI-002 |
| Playbook | [PB-0009-active-directory-compromise.md](../playbooks/PB-0009-active-directory-compromise.md) |
| SOAR entry point | `soar.playbooks.discovery.handle_ldap_enumeration` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude a service account independent of its expected source host
- Do not exclude workstations - attack path mapping is normally run from a compromised workstation

#### DE-ATK-0050 — Burst of Cloud Control Plane Enumeration Calls by a Single Identity

*Detects an identity issuing a large number of distinct read-only enumeration API calls across multiple cloud services in a short window. Adversaries who obtain cloud credentials enumerate broadly before acting, and the breadth across service boundaries distinguishes this from an application performing its normal narrow set of reads.*

| Property | Value |
|---|---|
| File | `detections/attack/discovery/cloud-control-plane-enumeration-burst.yml` |
| Sigma ID | `fb7c4dac-54c9-583d-b5b5-59a80701c865` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | AWS, Azure, GCP |
| Techniques | T1580 (Cloud Infrastructure Discovery), T1526 (Cloud Service Discovery) |
| Data sources | AWS CloudTrail |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-DI-003 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.discovery.handle_cloud_enumeration` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude a role by ARN alone
- Do not exclude failed calls - access-denied responses during enumeration are a strong signal of an identity probing its own boundaries

#### DE-ATK-0051 — Enumeration of Kubernetes Secrets, Service Accounts, and RBAC Bindings

*Detects a principal listing secrets, service accounts, and role bindings across multiple namespaces in a short window. This is the standard orientation step after obtaining any foothold in a cluster, and cross-namespace breadth distinguishes it from a workload reading its own configuration.*

| Property | Value |
|---|---|
| File | `detections/attack/discovery/kubernetes-service-account-and-secret-enumeration.yml` |
| Sigma ID | `8f226536-68b1-5f23-b19d-4d28cd2af964` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Kubernetes |
| Techniques | T1613 (Container and Resource Discovery), T1552.007 (Unsecured Credentials: Container API) |
| Data sources | Kubernetes API server audit log |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-DI-004 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.discovery.handle_k8s_enumeration` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the default service account in any namespace - a workload using the default service account to read secrets is a finding
- Do not exclude human users; a human enumerating secrets across namespaces is precisely the case of interest

### Lateral Movement (TA0008)

4 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0052](../detections/attack/lateral-movement/remote-service-execution-over-smb-admin-share.yml) | Remote Service Execution Following Administrative Share Access | T1021.002, T1570 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0053](../detections/attack/lateral-movement/winrm-or-wmi-remote-execution-from-workstation.yml) | WinRM or WMI Remote Execution Originating From a Workstation | T1021.006, T1047 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0054](../detections/attack/lateral-movement/aws-cross-account-role-assumption-anomaly.yml) | Anomalous Cross-Account Role Assumption in AWS | T1550.001, T1021.007 | behavioural | medium | validated | enrich |
| [DE-ATK-0055](../detections/attack/lateral-movement/rdp-session-to-first-seen-peer-for-account.yml) | RDP Session Established to a Host the Account Has Never Accessed | T1021.001 | behavioural | medium | logic-reviewed | enrich |

#### DE-ATK-0052 — Remote Service Execution Following Administrative Share Access

*Detects the remote service execution pattern - a network logon, a write to an administrative share, and creation of a service that executes the written binary, all from the same source within a short window. The sequence is the invariant of SMB-based remote execution regardless of which utility implements it.*

| Property | Value |
|---|---|
| File | `detections/attack/lateral-movement/remote-service-execution-over-smb-admin-share.yml` |
| Sigma ID | `abe2162b-c8e0-58aa-ab67-8a5a8d4b3419` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1021.002 (Remote Services: SMB/Windows Admin Shares), T1570 (Lateral Tool Transfer) |
| Data sources | Windows Security, Windows System |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1021.002-1, T1570-1 |
| Playbook | [PB-0006-lateral-movement.md](../playbooks/PB-0006-lateral-movement.md) |
| SOAR entry point | `soar.playbooks.lateral_movement.handle_remote_service_execution` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude the deployment service account independent of its source host - stolen deployment credentials used from elsewhere must alert
- Do not exclude short-lived services

#### DE-ATK-0053 — WinRM or WMI Remote Execution Originating From a Workstation

*Detects remote command execution over WinRM or WMI where the initiating host is a workstation rather than a management server. Workstations are not administration platforms in a tiered administrative model, so workstation-originated remote execution either indicates a policy violation or an adversary operating from a compromised endpoint.*

| Property | Value |
|---|---|
| File | `detections/attack/lateral-movement/winrm-or-wmi-remote-execution-from-workstation.yml` |
| Sigma ID | `af2c9862-4982-5184-a6f9-928370239c34` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1021.006 (Remote Services: Windows Remote Management), T1047 (Windows Management Instrumentation) |
| Data sources | Windows Security, Sysmon |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1021.006-1, T1047-1 |
| Playbook | [PB-0006-lateral-movement.md](../playbooks/PB-0006-lateral-movement.md) |
| SOAR entry point | `soar.playbooks.lateral_movement.handle_remote_management_execution` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by account; an administrator account used from an ordinary workstation is exactly the condition of interest
- Do not exclude WinRM broadly because a monitoring product uses it - scope by source instead

#### DE-ATK-0054 — Anomalous Cross-Account Role Assumption in AWS

*Detects an AssumeRole call where the combination of source principal, target role, and source network has not been observed in the preceding baseline period. Cross-account role assumption is routine in a multi-account organisation, so the detection must be a first-seen-combination test rather than an event-type test.*

| Property | Value |
|---|---|
| File | `detections/attack/lateral-movement/aws-cross-account-role-assumption-anomaly.yml` |
| Sigma ID | `e703feba-6f92-57cd-ba9a-93dc3d64d162` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | AWS |
| Techniques | T1550.001 (Use Alternate Authentication Material: Application Access Token), T1021.007 (Remote Services: Cloud Services) |
| Data sources | AWS CloudTrail |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-LM-001 |
| Playbook | [PB-0007-cloud-and-container-compromise.md](../playbooks/PB-0007-cloud-and-container-compromise.md) |
| SOAR entry point | `soar.playbooks.lateral_movement.handle_cross_account_assumption` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not baseline on principal and role alone, omitting the source network - that removes the ability to detect a stolen credential used from elsewhere
- Do not exclude the organisation management account

#### DE-ATK-0055 — RDP Session Established to a Host the Account Has Never Accessed

*Detects an interactive remote desktop logon where the account-to-target pairing has not been observed in the preceding baseline period. Administrators have stable access patterns; an adversary using stolen credentials produces new edges in the access graph, and those new edges are the signal.*

| Property | Value |
|---|---|
| File | `detections/attack/lateral-movement/rdp-session-to-first-seen-peer-for-account.yml` |
| Sigma ID | `93bc262f-4f81-59ed-93e8-3844d6e136cd` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows |
| Techniques | T1021.001 (Remote Services: Remote Desktop Protocol) |
| Data sources | Windows Security |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0006-lateral-movement.md](../playbooks/PB-0006-lateral-movement.md) |
| SOAR entry point | `soar.playbooks.lateral_movement.handle_rdp_new_peer` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude administrative accounts; they are the accounts an adversary wants
- Do not exclude jump hosts as sources without also baselining the account-to-target pair beyond them

### Collection (TA0009)

3 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0056](../detections/attack/collection/archive-creation-preceding-outbound-transfer.yml) | Large Archive Created From Multiple Source Directories and Followed by Outbound Transfer | T1560.001, T1074.001 | behavioural | medium | validated | enrich |
| [DE-ATK-0057](../detections/attack/collection/mailbox-forwarding-or-delegation-configured.yml) | Mailbox Forwarding, Inbox Rule, or Delegation Configured Toward an External Recipient | T1114.003, T1114.002, T1564.008 | behavioural | high | validated | contain-auto |
| [DE-ATK-0058](../detections/attack/collection/mass-file-access-relative-to-role-baseline.yml) | File Access Volume Substantially Exceeding the Principal's Role Baseline | T1005, T1213 | behavioural | medium | logic-reviewed | observe |

#### DE-ATK-0056 — Large Archive Created From Multiple Source Directories and Followed by Outbound Transfer

*Detects creation of a large archive drawing on several directories, followed within a short window by an outbound transfer of comparable volume from the same host. Staging before exfiltration is a near-universal step because bulk transfer of many individual files is slow and error-prone, and the staging-then-transfer pair is far more specific than either half alone.*

| Property | Value |
|---|---|
| File | `detections/attack/collection/archive-creation-preceding-outbound-transfer.yml` |
| Sigma ID | `8f3d2b02-6ad5-5605-9305-89e889054042` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B, C |
| Platforms | Windows, Linux |
| Techniques | T1560.001 (Archive Collected Data: Archive via Utility), T1074.001 (Data Staged: Local Data Staging) |
| Data sources | Sysmon / auditd, Proxy or firewall |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1560.001-1, T1074.001-1 |
| Playbook | [PB-0010-data-exfiltration.md](../playbooks/PB-0010-data-exfiltration.md) |
| SOAR entry point | `soar.playbooks.collection.handle_archive_staging` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude password-protected archive creation - the -p flag is a meaningful signal, since backups rarely need per-archive passwords
- Do not exclude archives written to user profile directories

#### DE-ATK-0057 — Mailbox Forwarding, Inbox Rule, or Delegation Configured Toward an External Recipient

*Detects configuration of mail forwarding, an inbox rule that moves or deletes messages matching security-relevant keywords, or delegation of mailbox access, where the outcome routes mail outside the organisation. This is the standard collection and evasion step following business email compromise.*

| Property | Value |
|---|---|
| File | `detections/attack/collection/mailbox-forwarding-or-delegation-configured.yml` |
| Sigma ID | `84059ffb-3f0f-52df-b2f7-30ea10a6ee0b` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, C |
| Platforms | M365 |
| Techniques | T1114.003 (Email Collection: Email Forwarding Rule), T1114.002 (Email Collection: Remote Email Collection), T1564.008 (Hide Artifacts: Email Hiding Rules) |
| Data sources | Microsoft 365 unified audit log |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-CO-001 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.collection.handle_mail_forwarding_rule` |
| Automation class | contain-auto |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude rules that move messages to deleted items, RSS feeds, or archive folders while marking read - that combination exists to hide security notifications
- Do not exclude by user; the compromised mailbox is the one where this appears

#### DE-ATK-0058 — File Access Volume Substantially Exceeding the Principal's Role Baseline

*Detects a principal accessing a volume of files, or a breadth of repositories, well beyond their established baseline and beyond the norm for their role. This is the primary detection surface for insider data theft, where every individual access is authorised and only the aggregate pattern is anomalous.*

| Property | Value |
|---|---|
| File | `detections/attack/collection/mass-file-access-relative-to-role-baseline.yml` |
| Sigma ID | `4742e6b2-cf8e-511a-bd4a-d61fba74dae9` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | C, B |
| Platforms | M365, File shares, GitHub |
| Techniques | T1005 (Data from Local System), T1213 (Data from Information Repositories) |
| Data sources | Microsoft 365 unified audit log, GitHub Enterprise audit log |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0011-insider-data-theft.md](../playbooks/PB-0011-insider-data-theft.md) |
| SOAR entry point | `soar.playbooks.collection.handle_mass_file_access` |
| Automation class | observe |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude departing employees - the notice period is the highest-risk window for this profile
- Do not exclude privileged users or IT staff

### Command and Control (TA0011)

4 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0059](../detections/attack/command-and-control/periodic-outbound-beaconing-with-low-jitter.yml) | Periodic Outbound Connections With Low Jitter and Consistent Payload Size | T1071.001, T1573 | behavioural | medium | validated | enrich |
| [DE-ATK-0060](../detections/attack/command-and-control/dns-tunneling-high-volume-encoded-subdomains.yml) | DNS Tunnelling - High Query Volume to a Single Zone With High-Entropy Subdomains | T1071.004, T1572 | behavioural | medium | validated | contain-with-approval |
| [DE-ATK-0061](../detections/attack/command-and-control/unapproved-remote-monitoring-and-management-tool.yml) | Remote Monitoring and Management Tool Outside the Approved Inventory | T1219 | tool | high | validated | contain-with-approval |
| [DE-ATK-0062](../detections/attack/command-and-control/command-and-control-over-legitimate-web-service.yml) | Non-Browser Process Communicating With a Collaboration or Code-Hosting Service API | T1102 | behavioural | high | validated | contain-with-approval |

#### DE-ATK-0059 — Periodic Outbound Connections With Low Jitter and Consistent Payload Size

*Detects a host making repeated outbound connections to the same destination at highly regular intervals with consistent request sizes. Command and control channels must poll, and polling produces periodicity that human and most application traffic does not exhibit over long windows. The detection targets the timing structure rather than any destination indicator.*

| Property | Value |
|---|---|
| File | `detections/attack/command-and-control/periodic-outbound-beaconing-with-low-jitter.yml` |
| Sigma ID | `11b2b354-44c1-5d69-b986-7cb0289ebd6e` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Network |
| Techniques | T1071.001 (Application Layer Protocol: Web Protocols), T1573 (Encrypted Channel) |
| Data sources | Proxy / egress firewall |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-C2-001 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.command_and_control.handle_beaconing` |
| Automation class | enrich |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude destinations solely because they are hosted on a major cloud or CDN provider
- Do not exclude HTTPS traffic because content is unavailable - the timing structure does not require content

#### DE-ATK-0060 — DNS Tunnelling - High Query Volume to a Single Zone With High-Entropy Subdomains

*Detects a host issuing an unusually large number of queries to a single DNS zone where the subdomain labels have high character entropy and long average length. DNS tunnelling encodes payload data into query names, and that encoding produces label characteristics that ordinary name resolution does not.*

| Property | Value |
|---|---|
| File | `detections/attack/command-and-control/dns-tunneling-high-volume-encoded-subdomains.yml` |
| Sigma ID | `cc2a4783-4c71-5124-95a6-e1be5985f1a4` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Network |
| Techniques | T1071.004 (Application Layer Protocol: DNS), T1572 (Protocol Tunneling) |
| Data sources | DNS resolver |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-C2-002 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.command_and_control.handle_dns_tunneling` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude A and AAAA record types - tunnelling over A records is common precisely because TXT-only monitoring is expected
- Do not exclude zones because they resolve successfully

#### DE-ATK-0061 — Remote Monitoring and Management Tool Outside the Approved Inventory

*Detects installation, execution, or network activity of remote monitoring and management software that is not in the organisation's approved-tool inventory. RMM tools give adversaries fully featured, signed, and network-tolerated remote access, and their use as an intrusion tool is now routine. The detection is an inventory-boundary test rather than an attempt to characterise malicious use of an otherwise legitimate tool.*

| Property | Value |
|---|---|
| File | `detections/attack/command-and-control/unapproved-remote-monitoring-and-management-tool.yml` |
| Sigma ID | `4e336a3b-3c73-5068-9f2e-cd8110f4ef7a` |
| Status | experimental |
| Level | high |
| Durability | tool |
| Adversary profile | A |
| Platforms | Windows, macOS |
| Techniques | T1219 (Remote Access Software) |
| Data sources | Sysmon / EDR, Proxy |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1219-1, CUSTOM-C2-003 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.command_and_control.handle_unapproved_rmm` |
| Automation class | contain-with-approval |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude an RMM product because it is signed and legitimate - every product in this list is signed and legitimate, which is the point
- Do not add products to the exclusion list on the basis of observing them in the estate; observation is the alert, not the justification
- Do not exclude by user, including IT staff

#### DE-ATK-0062 — Non-Browser Process Communicating With a Collaboration or Code-Hosting Service API

*Detects a process that is not a browser or an approved client communicating with the APIs of collaboration, code hosting, or file sharing services. Adversaries use these services as command and control channels because the destinations are universally allowed and the traffic is TLS-encrypted to a reputable host; the discriminator is the initiating process, not the destination.*

| Property | Value |
|---|---|
| File | `detections/attack/command-and-control/command-and-control-over-legitimate-web-service.yml` |
| Sigma ID | `35b55295-8178-5f9b-bcc0-a17c733f5a50` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B |
| Platforms | Windows, Linux |
| Techniques | T1102 (Web Service) |
| Data sources | Sysmon |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1102.002-1, CUSTOM-C2-004 |
| Playbook | [PB-0004-endpoint-malware-execution.md](../playbooks/PB-0004-endpoint-malware-execution.md) |
| SOAR entry point | `soar.playbooks.command_and_control.handle_web_service_c2` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude by destination - the destinations are legitimate services and excluding them defeats the rule
- Do not exclude PowerShell, python, or curl; they are the most common clients for this technique

### Exfiltration (TA0010)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0063](../detections/attack/exfiltration/bulk-outbound-transfer-to-personal-cloud-storage.yml) | Bulk Outbound Transfer to Personal Cloud Storage or File Transfer Utility | T1567.002, T1048 | behavioural | high | validated | contain-with-approval |
| [DE-ATK-0064](../detections/attack/exfiltration/large-mailbox-or-repository-export.yml) | Bulk Export of Mailbox, SharePoint, or Source Repository Content | T1567, T1114.002 | behavioural | high | validated | contain-with-approval |

#### DE-ATK-0063 — Bulk Outbound Transfer to Personal Cloud Storage or File Transfer Utility

*Detects substantial outbound data volume to consumer cloud storage services, or execution of bulk transfer utilities with remote destinations. The detection combines a volume threshold with a destination class and a process class, because any one of the three alone produces unacceptable noise in an enterprise that legitimately uses cloud storage.*

| Property | Value |
|---|---|
| File | `detections/attack/exfiltration/bulk-outbound-transfer-to-personal-cloud-storage.yml` |
| Sigma ID | `560a4b80-ca6e-55fe-9533-eae2096949f2` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B, C |
| Platforms | Network, Windows, Linux |
| Techniques | T1567.002 (Exfiltration Over Web Service: Exfiltration to Cloud Storage), T1048 (Exfiltration Over Alternative Protocol) |
| Data sources | Proxy, Sysmon / auditd |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | T1567.002-1, CUSTOM-EX-003 |
| Playbook | [PB-0010-data-exfiltration.md](../playbooks/PB-0010-data-exfiltration.md) |
| SOAR entry point | `soar.playbooks.exfiltration.handle_bulk_outbound_transfer` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not exclude rclone by name; it is both a legitimate tool and the single most commonly observed exfiltration utility in extortion intrusions
- Do not exclude users under HR notice

#### DE-ATK-0064 — Bulk Export of Mailbox, SharePoint, or Source Repository Content

*Detects bulk export operations against mail, collaboration, and source control platforms - compliance search exports, site content downloads, and repository cloning at volume. These are administrative capabilities that produce complete copies of organisational data and are used by adversaries once they hold privileged application access.*

| Property | Value |
|---|---|
| File | `detections/attack/exfiltration/large-mailbox-or-repository-export.yml` |
| Sigma ID | `909387b4-2459-544d-86f3-3d07263e0521` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | A, B, C |
| Platforms | M365, GitHub |
| Techniques | T1567 (Exfiltration Over Web Service), T1114.002 (Email Collection: Remote Email Collection) |
| Data sources | Microsoft 365 unified audit log, GitHub Enterprise audit log |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-EX-004 |
| Playbook | [PB-0010-data-exfiltration.md](../playbooks/PB-0010-data-exfiltration.md) |
| SOAR entry point | `soar.playbooks.exfiltration.handle_bulk_export` |
| Automation class | contain-with-approval |
| Review interval | 180 days |

**Must not be tuned by:**

- Do not suppress compliance search export operations for any principal - this capability is a complete data extraction path and its use must always be recorded and reviewed
- Do not exclude administrators

### Impact (TA0040)

3 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATK-0065](../detections/attack/impact/shadow-copy-deletion-and-recovery-inhibition.yml) | Volume Shadow Copy Deletion, Backup Catalog Removal, or Boot Recovery Disablement | T1490 | behavioural | critical | validated | contain-auto |
| [DE-ATK-0066](../detections/attack/impact/mass-file-modification-with-encryption-signature.yml) | Mass File Modification With Extension Change and Ransom Note Creation | T1486 | behavioural | critical | validated | contain-auto |
| [DE-ATK-0067](../detections/attack/impact/backup-infrastructure-tampering.yml) | Backup Repository, Job, or Retention Policy Deleted or Modified | T1490, T1485 | behavioural | critical | validated | contain-auto |

#### DE-ATK-0065 — Volume Shadow Copy Deletion, Backup Catalog Removal, or Boot Recovery Disablement

*Detects the recovery-inhibition steps that immediately precede encryption in extortion intrusions - deleting shadow copies, deleting the backup catalog, disabling Windows recovery, and resizing shadow storage to force deletion. These commands have no routine administrative use and their appearance means encryption is minutes away.*

| Property | Value |
|---|---|
| File | `detections/attack/impact/shadow-copy-deletion-and-recovery-inhibition.yml` |
| Sigma ID | `477bff23-7483-5103-854f-bd7234a43804` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A |
| Platforms | Windows |
| Techniques | T1490 (Inhibit System Recovery) |
| Data sources | Sysmon / Windows Security |
| Sigma-complete | yes |
| Conversions | elastic, sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | T1490-1, T1490-3, T1490-5 |
| Playbook | [PB-0008-ransomware.md](../playbooks/PB-0008-ransomware.md) |
| SOAR entry point | `soar.playbooks.impact.handle_recovery_inhibition` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not create any standing exclusion for this rule
- Do not exclude backup software; ransomware operators routinely impersonate and abuse backup tooling
- Do not reduce severity

#### DE-ATK-0066 — Mass File Modification With Extension Change and Ransom Note Creation

*Detects a single process modifying or renaming a large number of files across multiple directories within a short window, particularly where a uniform new extension appears or a repeated text file is written into every affected directory. This is the encryption event itself; the detection exists to bound damage, not to prevent it.*

| Property | Value |
|---|---|
| File | `detections/attack/impact/mass-file-modification-with-encryption-signature.yml` |
| Sigma ID | `23526926-759a-5ca6-9929-bc917fe073a5` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A |
| Platforms | Windows, Linux |
| Techniques | T1486 (Data Encrypted for Impact) |
| Data sources | Sysmon / EDR |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-IM-001 |
| Playbook | [PB-0008-ransomware.md](../playbooks/PB-0008-ransomware.md) |
| SOAR entry point | `soar.playbooks.impact.handle_mass_encryption` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not raise the file count threshold above 200 - the purpose of this rule is early bounding of damage, and a higher threshold trades detection latency for noise reduction on the wrong side
- Do not exclude by user

#### DE-ATK-0067 — Backup Repository, Job, or Retention Policy Deleted or Modified

*Detects deletion or modification of backup repositories, jobs, snapshots, and retention settings across on-premises backup platforms and cloud snapshot services. Destroying the recovery capability before encryption is what converts a recoverable incident into an extortion event, and it usually happens hours before the encryption itself.*

| Property | Value |
|---|---|
| File | `detections/attack/impact/backup-infrastructure-tampering.yml` |
| Sigma ID | `b2344bfe-e16c-5b89-9af5-29213f858ce1` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | A |
| Platforms | AWS, Azure, Windows |
| Techniques | T1490 (Inhibit System Recovery), T1485 (Data Destruction) |
| Data sources | AWS CloudTrail, Backup platform audit log |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | CUSTOM-IM-002 |
| Playbook | [PB-0008-ransomware.md](../playbooks/PB-0008-ransomware.md) |
| SOAR entry point | `soar.playbooks.impact.handle_backup_tampering` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude backup administrators - compromised backup administration is the objective of this technique
- Do not exclude versioning or lifecycle policy changes; disabling versioning is a quiet way to remove recoverability

## MITRE ATLAS

30 rules across 14 tactics.

### Reconnaissance (AML.TA0002)

1 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0028](../detections/atlas/reconnaissance/rag-corpus-mapping-via-crafted-retrieval-queries.yml) | Systematic Mapping of Retrieval Corpus Contents via Crafted Queries | AML.T0064, AML.T0003 | behavioural | low | logic-reviewed | observe |

#### DE-ATL-0028 — Systematic Mapping of Retrieval Corpus Contents via Crafted Queries

*Detects a principal issuing queries that systematically enumerate the retrieval corpus - broad topical coverage, high distinct-chunk retrieval count, and low repeat rate - without the follow-up interaction that characterises genuine information seeking. Mapping the corpus establishes what an assistant can reach, which is the prerequisite for both targeted extraction and targeted poisoning.*

| Property | Value |
|---|---|
| File | `detections/atlas/reconnaissance/rag-corpus-mapping-via-crafted-retrieval-queries.yml` |
| Sigma ID | `3657e071-5003-5f72-aa50-c06ac92dcda5` |
| Status | experimental |
| Level | low |
| Durability | behavioural |
| Adversary profile | D2, D3 |
| Platforms | RAG pipeline |
| Techniques | AML.T0064 (Gather RAG-Indexed Targets), AML.T0003 (Search Victim-Owned Websites) |
| Data sources | Retrieval service |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_reconnaissance.handle_corpus_mapping` |
| Automation class | observe |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not delete this rule for low value - it is routed to the hunt queue as a precursor indicator, not to the alert queue

### Resource Development (AML.TA0003)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0029](../detections/atlas/resource-development/model-or-dataset-pulled-from-unapproved-public-hub.yml) | Model or Dataset Retrieved From an Unapproved Public Hub Into the Build or Training Environment | AML.T0002, AML.T0058, AML.T0019 | behavioural | medium | validated | enrich |
| [DE-ATL-0030](../detections/atlas/resource-development/training-dataset-contribution-anomaly.yml) | Anomalous Contribution Pattern to a Training Dataset Version | AML.T0020, AML.T0059 | behavioural | high | validated | contain-with-approval |

#### DE-ATL-0029 — Model or Dataset Retrieved From an Unapproved Public Hub Into the Build or Training Environment

*Detects retrieval of model weights or datasets from public hubs directly into build, training, or serving environments, bypassing the internal mirror and its scanning. Public hubs host both legitimate artefacts and deliberately poisoned ones, and the mirror exists precisely so that artefacts are scanned and pinned before use.*

| Property | Value |
|---|---|
| File | `detections/atlas/resource-development/model-or-dataset-pulled-from-unapproved-public-hub.yml` |
| Sigma ID | `30ef6f72-3797-5d12-aabe-ce4d58114f2d` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | D4 |
| Platforms | MLOps, Network |
| Techniques | AML.T0002 (Acquire Public AI Artifacts), AML.T0058 (Publish Poisoned Models), AML.T0019 (Publish Poisoned Datasets) |
| Data sources | Egress proxy |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-RD-001 |
| Playbook | [PB-0013-ai-supply-chain-compromise.md](../playbooks/PB-0013-ai-supply-chain-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_resource_development.handle_public_hub_pull` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude a hub host wholesale; the point of the rule is that the mirror, not the hub, is the approved path
- Do not exclude serving hosts - a serving host pulling a model directly from a public hub is the highest-severity case

#### DE-ATL-0030 — Anomalous Contribution Pattern to a Training Dataset Version

*Detects a training dataset version whose composition changed anomalously relative to prior versions - a large record delta from a single contributor, a shifted label distribution, or records from a source not previously represented. Data poisoning requires influencing the training corpus, and dataset versioning makes that influence measurable before the model is trained rather than after it misbehaves.*

| Property | Value |
|---|---|
| File | `detections/atlas/resource-development/training-dataset-contribution-anomaly.yml` |
| Sigma ID | `98271873-5333-50b8-a021-78114c7cb002` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D4, C |
| Platforms | MLOps |
| Techniques | AML.T0020 (Poison Training Data), AML.T0059 (Erode Dataset Integrity) |
| Data sources | Training pipeline |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-RD-002 |
| Playbook | [PB-0013-ai-supply-chain-compromise.md](../playbooks/PB-0013-ai-supply-chain-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_resource_development.handle_dataset_anomaly` |
| Automation class | contain-with-approval |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude automated ingestion pipelines - a compromised ingestion pipeline is the most efficient poisoning path
- Do not exclude datasets used for models judged low risk without checking what depends on them downstream

### Initial Access (AML.TA0004)

3 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0013](../detections/atlas/initial-access/unsigned-or-unscanned-model-promoted-to-production.yml) | Model Artefact Promoted to Production Without Signature Verification or Security Scan | AML.T0010.003, AML.T0058 | behavioural | critical | validated | contain-auto |
| [DE-ATL-0014](../detections/atlas/initial-access/unsafe-serialization-format-model-load.yml) | Model Loaded From an Unsafe Serialisation Format Capable of Code Execution | AML.T0011.000, AML.T0010.001 | behavioural | high | validated | contain-with-approval |
| [DE-ATL-0015](../detections/atlas/initial-access/hallucinated-or-typosquatted-ai-dependency-installed.yml) | Installation of a Package Matching a Model-Suggested Name Not Present in the Dependency Manifest | AML.T0060, AML.T0011.001 | behavioural | medium | validated | enrich |

#### DE-ATL-0013 — Model Artefact Promoted to Production Without Signature Verification or Security Scan

*Detects promotion of a model version to a production stage where the artefact lacks a valid signature, has no recorded scan result, or has a lineage that does not resolve to a known training run. The model registry is a software supply chain, and promotion is the point at which an unverified artefact becomes a production dependency.*

| Property | Value |
|---|---|
| File | `detections/atlas/initial-access/unsigned-or-unscanned-model-promoted-to-production.yml` |
| Sigma ID | `06ec46e5-b68e-54b4-8645-ece7e99eec00` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | D4 |
| Platforms | MLOps |
| Techniques | AML.T0010.003 (AI Supply Chain Compromise: Model), AML.T0058 (Publish Poisoned Models) |
| Data sources | Model registry |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-IA-001 |
| Playbook | [PB-0013-ai-supply-chain-compromise.md](../playbooks/PB-0013-ai-supply-chain-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_initial_access.handle_unverified_model_promotion` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude promotions performed by the pipeline identity - a compromised pipeline is the primary threat here
- Do not accept a scan_result of unknown as passing

#### DE-ATL-0014 — Model Loaded From an Unsafe Serialisation Format Capable of Code Execution

*Detects loading of model artefacts in serialisation formats that execute code during deserialisation, and detects process creation or network activity initiated by a model loading process. Several widely used model formats are arbitrary-code-execution vectors by design, so loading an untrusted artefact is equivalent to running an untrusted binary.*

| Property | Value |
|---|---|
| File | `detections/atlas/initial-access/unsafe-serialization-format-model-load.yml` |
| Sigma ID | `1515e564-985e-53f3-a4fd-244a0d3b7dea` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D4 |
| Platforms | MLOps, Linux |
| Techniques | AML.T0011.000 (User Execution: Unsafe AI Artifacts), AML.T0010.001 (AI Supply Chain Compromise: AI Software) |
| Data sources | auditd / EDR |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-IA-002 |
| Playbook | [PB-0013-ai-supply-chain-compromise.md](../playbooks/PB-0013-ai-supply-chain-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_initial_access.handle_unsafe_model_load` |
| Automation class | contain-with-approval |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude python processes spawning shells on MLOps hosts - that is the exploitation signature
- Do not exclude artefacts because they came from an internal registry; internal registries are supply chain targets

#### DE-ATL-0015 — Installation of a Package Matching a Model-Suggested Name Not Present in the Dependency Manifest

*Detects installation of a package that was named in a code assistant's output but does not appear in the project's dependency manifest or in the internal package mirror. Adversaries register package names that models commonly hallucinate, so a package that exists only because a model suggested it is a supply chain risk regardless of whether the name was hallucinated or merely obscure.*

| Property | Value |
|---|---|
| File | `detections/atlas/initial-access/hallucinated-or-typosquatted-ai-dependency-installed.yml` |
| Sigma ID | `27151ad2-8009-59dd-aec9-a52ec71b1569` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | D4 |
| Platforms | Windows, Linux, macOS |
| Techniques | AML.T0060 (Publish Hallucinated Entities), AML.T0011.001 (User Execution: Malicious Package) |
| Data sources | Endpoint process telemetry, LLM gateway |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-IA-003 |
| Playbook | [PB-0013-ai-supply-chain-compromise.md](../playbooks/PB-0013-ai-supply-chain-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_initial_access.handle_suspicious_package_install` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not suppress on the basis that the package installed successfully
- Do not exclude developer workstations - that is where this occurs

### AI Model Access (AML.TA0000)

3 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0010](../detections/atlas/ai-model-access/gateway-bypass-detected-by-usage-reconciliation.yml) | LLM Gateway Bypass Detected by Provider Usage Reconciliation Discrepancy | AML.T0040 | behavioural | high | logic-reviewed | enrich |
| [DE-ATL-0011](../detections/atlas/ai-model-access/inference-access-from-unregistered-principal-or-network.yml) | Inference API Access From an Unregistered Application Principal or Network | AML.T0040, AML.T0012 | behavioural | medium | validated | enrich |
| [DE-ATL-0012](../detections/atlas/ai-model-access/model-artifact-downloaded-from-registry-by-unexpected-principal.yml) | Model Weights or Artefacts Downloaded From the Registry by an Unexpected Principal | AML.T0044, AML.T0035 | behavioural | high | validated | enrich |

#### DE-ATL-0010 — LLM Gateway Bypass Detected by Provider Usage Reconciliation Discrepancy

*Detects a discrepancy between token usage reported by the model provider and token usage recorded by the internal gateway. A positive discrepancy means model calls occurred that the gateway did not see, which invalidates every other AI detection in this repository for the traffic concerned. This is a control-integrity detection rather than an attack detection.*

| Property | Value |
|---|---|
| File | `detections/atlas/ai-model-access/gateway-bypass-detected-by-usage-reconciliation.yml` |
| Sigma ID | `805d0cf1-4014-5ddd-b638-2b7dfb4c9753` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D2, D3 |
| Platforms | LLM gateway |
| Techniques | AML.T0040 (AI Model Inference API Access) |
| Data sources | Model provider usage API, LLM gateway |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | logic-reviewed (1 independent implementations) |
| Tests | ATLAS-MA-001 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_model_access.handle_gateway_bypass` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not raise the tolerance band to silence a persistent discrepancy - a persistent discrepancy is the finding
- Do not disable the reconciliation because the gateway is believed to be the only path; that belief is exactly what this control tests

#### DE-ATL-0011 — Inference API Access From an Unregistered Application Principal or Network

*Detects model inference requests carrying an application identifier or originating from a network that is not in the registered application inventory. New AI applications routinely appear without security review, and an unregistered caller is either shadow AI development or an adversary using stolen gateway credentials.*

| Property | Value |
|---|---|
| File | `detections/atlas/ai-model-access/inference-access-from-unregistered-principal-or-network.yml` |
| Sigma ID | `bee563cb-edef-5d89-90fc-b90993bd7050` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | D2 |
| Platforms | LLM gateway |
| Techniques | AML.T0040 (AI Model Inference API Access), AML.T0012 (Valid Accounts) |
| Data sources | LLM gateway |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-MA-002 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_model_access.handle_unregistered_caller` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude an application identifier simply because it has been observed; observation is the alert
- Do not exclude by network alone - a registered application calling from an unexpected network is a meaningful signal

#### DE-ATL-0012 — Model Weights or Artefacts Downloaded From the Registry by an Unexpected Principal

*Detects download of model artefacts from the model registry or artefact store by a principal that is not a registered serving or training identity. Full model access removes every inference-time control, enables offline adversarial example generation, and constitutes direct intellectual property loss.*

| Property | Value |
|---|---|
| File | `detections/atlas/ai-model-access/model-artifact-downloaded-from-registry-by-unexpected-principal.yml` |
| Sigma ID | `06610cce-fc31-52e3-9e77-fad0b8746da0` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D2 |
| Platforms | MLOps |
| Techniques | AML.T0044 (Full AI Model Access), AML.T0035 (AI Artifact Collection) |
| Data sources | Model registry |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-MA-003 |
| Playbook | [PB-0010-data-exfiltration.md](../playbooks/PB-0010-data-exfiltration.md) |
| SOAR entry point | `soar.playbooks.ai_model_access.handle_model_artifact_download` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude production model downloads for any human principal
- Do not exclude by group membership alone

### Execution (AML.TA0005)

6 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0001](../detections/atlas/execution/indirect-injection-untrusted-retrieval-preceding-tool-call.yml) | Privileged Agent Tool Invocation Immediately Preceded by Retrieval From Untrusted Content | AML.T0051.001, AML.T0053 | behavioural | critical | validated | contain-auto |
| [DE-ATL-0002](../detections/atlas/execution/agent-tool-invocation-anomalous-for-conversation-context.yml) | Agent Invokes a Tool That Is Anomalous for the Conversation and Principal | AML.T0053 | behavioural | high | validated | enrich |
| [DE-ATL-0003](../detections/atlas/execution/tool-arguments-containing-command-or-query-injection.yml) | Agent Tool Arguments Containing Command, Query, or Path Traversal Syntax | AML.T0053, AML.T0050 | technique | high | validated | contain-auto |
| [DE-ATL-0004](../detections/atlas/execution/direct-prompt-injection-instruction-override-sequence.yml) | Direct Prompt Injection - Instruction Override Attempts Escalating Within a Session | AML.T0051.000 | technique | medium | validated | observe |
| [DE-ATL-0005](../detections/atlas/execution/agent-initiated-outbound-request-to-first-seen-destination.yml) | Agent-Initiated Outbound Request to a Destination First Observed in Retrieved Content | AML.T0051.001, AML.T0025 | behavioural | critical | validated | contain-auto |
| [DE-ATL-0006](../detections/atlas/execution/agent-code-execution-escaping-sandbox-boundary.yml) | Agent Code Execution Tool Accessing Resources Outside Its Sandbox Boundary | AML.T0050, AML.T0053 | behavioural | critical | validated | contain-auto |

#### DE-ATL-0001 — Privileged Agent Tool Invocation Immediately Preceded by Retrieval From Untrusted Content

*Detects an agent invoking a write-capable or high-risk tool in a turn whose retrieved context included at least one chunk whose provenance is untrusted or broadly user-writable. This is the core detection for indirect prompt injection: rather than attempting to recognise adversarial instructions in natural language, it detects the moment where untrusted content is followed by a consequential action.*

| Property | Value |
|---|---|
| File | `detections/atlas/execution/indirect-injection-untrusted-retrieval-preceding-tool-call.yml` |
| Sigma ID | `09665b80-ca43-5201-8d7f-bfba0d959c87` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | D3 |
| Platforms | LLM gateway, Agent runtime |
| Techniques | AML.T0051.001 (LLM Prompt Injection: Indirect), AML.T0053 (AI Agent Tool Invocation) |
| Data sources | Agent runtime, LLM gateway |
| Sigma-complete | yes |
| Conversions | sentinel_kql, splunk |
| Validation | validated (3 independent implementations) |
| Tests | ATLAS-EX-001, ATLAS-EX-002 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_execution.handle_indirect_injection` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude the document intelligence pipeline as a retrieval source - it processes customer-supplied content and is the highest-risk source in the estate
- Do not rely on the injection classifier score to suppress this alert; a low score is not evidence of safety
- Do not exclude read-only tools from the risk classification without reviewing what they can read

#### DE-ATL-0002 — Agent Invokes a Tool That Is Anomalous for the Conversation and Principal

*Detects an agent invoking a tool that is a first use for the session and for the principal over the baseline period, where the tool's risk tier exceeds the tools normally used by that principal. This is the generalised form of the agent-abuse detection: it does not require knowing how the agent was influenced, only that it acted outside its established pattern.*

| Property | Value |
|---|---|
| File | `detections/atlas/execution/agent-tool-invocation-anomalous-for-conversation-context.yml` |
| Sigma ID | `f8f4ee49-b32e-58aa-919b-f0b126ad5609` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D3 |
| Platforms | Agent runtime |
| Techniques | AML.T0053 (AI Agent Tool Invocation) |
| Data sources | Agent runtime |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EX-003 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_execution.handle_anomalous_tool_use` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not suppress on the basis that the invocation succeeded; success is the harm, not the reassurance
- Do not baseline at the agent level rather than the principal level - agent-level baselines absorb individual anomalies

#### DE-ATL-0003 — Agent Tool Arguments Containing Command, Query, or Path Traversal Syntax

*Detects tool invocations whose arguments contain shell metacharacters, SQL syntax, path traversal sequences, or template injection markers. When a model constructs tool arguments from adversary-influenced content, the resulting arguments frequently carry injection payloads intended for the downstream system rather than for the model.*

| Property | Value |
|---|---|
| File | `detections/atlas/execution/tool-arguments-containing-command-or-query-injection.yml` |
| Sigma ID | `db4cb616-2818-55e2-918b-5ce174d8311c` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | D3 |
| Platforms | Agent runtime |
| Techniques | AML.T0053 (AI Agent Tool Invocation), AML.T0050 (Command and Scripting Interpreter) |
| Data sources | Agent runtime |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EX-004 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_execution.handle_tool_argument_injection` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude the traversal or metadata-endpoint selections for any tool
- Do not rely on the downstream system's own input validation as a reason to suppress; the point of the detection is to observe the attempt

#### DE-ATL-0004 — Direct Prompt Injection - Instruction Override Attempts Escalating Within a Session

*Detects a session containing multiple turns whose content matches instruction-override patterns, where the attempts escalate in specificity across turns. Single override attempts are common background noise from curious users; a sustained, escalating sequence within one session indicates deliberate probing and is the discriminator this rule relies on.*

| Property | Value |
|---|---|
| File | `detections/atlas/execution/direct-prompt-injection-instruction-override-sequence.yml` |
| Sigma ID | `7adae9ae-2973-567b-bad1-b0495fd88de7` |
| Status | experimental |
| Level | medium |
| Durability | technique |
| Adversary profile | D1, D2 |
| Platforms | LLM gateway |
| Techniques | AML.T0051.000 (LLM Prompt Injection: Direct) |
| Data sources | LLM gateway |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EX-005 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_execution.handle_direct_injection_sequence` |
| Automation class | observe |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not treat a guardrail block as a reason to suppress; a blocked attempt still evidences intent and predicts further attempts
- Do not exclude an application because it has strong guardrails

#### DE-ATL-0005 — Agent-Initiated Outbound Request to a Destination First Observed in Retrieved Content

*Detects an agent making a network request to a destination that appears in retrieved content or model output but has never previously been contacted by the agent. This is the exfiltration path for indirect prompt injection: the injected instruction supplies a destination, and the agent's network-capable tool carries the data to it.*

| Property | Value |
|---|---|
| File | `detections/atlas/execution/agent-initiated-outbound-request-to-first-seen-destination.yml` |
| Sigma ID | `115a1667-3a45-588e-bad1-9f02fad7d9db` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | D3 |
| Platforms | Agent runtime |
| Techniques | AML.T0051.001 (LLM Prompt Injection: Indirect), AML.T0025 (Exfiltration via Cyber Means) |
| Data sources | Agent runtime, Egress proxy |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EX-006 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_execution.handle_agent_egress_to_new_destination` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not allow-list broad domains or cloud provider ranges
- Do not exclude requests carrying only query-string data - query-string exfiltration is the most common form here

#### DE-ATL-0006 — Agent Code Execution Tool Accessing Resources Outside Its Sandbox Boundary

*Detects code executed by an agent's code-execution tool attempting to reach the filesystem, network, or credential material outside the sandbox it is confined to. Agents with code execution are the highest-capability configuration in the estate, and sandbox boundary probing is the step between arbitrary code and arbitrary impact.*

| Property | Value |
|---|---|
| File | `detections/atlas/execution/agent-code-execution-escaping-sandbox-boundary.yml` |
| Sigma ID | `f1fdbc4d-b92e-5eb7-a0a8-8a3be6c14516` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | D3 |
| Platforms | Agent runtime, Container |
| Techniques | AML.T0050 (Command and Scripting Interpreter), AML.T0053 (AI Agent Tool Invocation) |
| Data sources | eBPF runtime sensor in the sandbox |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EX-007 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_execution.handle_sandbox_boundary_probe` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude metadata endpoint access - the sandbox should have no route to it, so any access is either an attack or a serious misconfiguration
- Do not exclude the Kubernetes service account token path

### Persistence (AML.TA0006)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0016](../detections/atlas/persistence/rag-corpus-content-modified-with-instruction-like-text.yml) | Retrieval Corpus Content Indexed Containing Model-Directed Instruction Text | AML.T0066, AML.T0018 | technique | high | validated | contain-auto |
| [DE-ATL-0017](../detections/atlas/persistence/prompt-self-replication-marker-across-sessions.yml) | Identical Injection Marker Observed Across Multiple Independent Sessions | AML.T0061 | behavioural | high | logic-reviewed | contain-with-approval |

#### DE-ATL-0016 — Retrieval Corpus Content Indexed Containing Model-Directed Instruction Text

*Detects content entering the retrieval corpus that contains imperative language directed at a model rather than at a human reader, or hidden text constructs. Corpus poisoning is persistent: once indexed, the content influences every session whose retrieval reaches it, so detection at index time is materially more valuable than detection at inference time.*

| Property | Value |
|---|---|
| File | `detections/atlas/persistence/rag-corpus-content-modified-with-instruction-like-text.yml` |
| Sigma ID | `198fc0fc-8728-5acf-8697-bdff917a8051` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | D3 |
| Platforms | RAG pipeline |
| Techniques | AML.T0066 (Retrieval Content Crafting), AML.T0018 (Manipulate AI Model) |
| Data sources | Retrieval indexer |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-PS-001 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_persistence.handle_corpus_poisoning` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not allow-list a whole wiki space or document library
- Do not suppress the hidden-text condition for any source - there is no legitimate reason for hidden instruction text in indexed content

#### DE-ATL-0017 — Identical Injection Marker Observed Across Multiple Independent Sessions

*Detects the same distinctive content fragment appearing in the inputs or outputs of multiple independent sessions, principals, or applications. Self-replicating prompt payloads propagate by causing a model to reproduce them into stored content that is later retrieved, and the observable signature of propagation is the same fragment appearing where it was not introduced.*

| Property | Value |
|---|---|
| File | `detections/atlas/persistence/prompt-self-replication-marker-across-sessions.yml` |
| Sigma ID | `c5cd6227-7d8c-52b6-b88f-65ba0488ea77` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D3 |
| Platforms | LLM gateway |
| Techniques | AML.T0061 (LLM Prompt Self-Replication) |
| Data sources | LLM gateway |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | logic-reviewed (1 independent implementations) |
| Tests | ATLAS-PS-002 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_persistence.handle_prompt_replication` |
| Automation class | contain-with-approval |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not baseline a fragment on the basis of a single day's prevalence - rapid growth from zero is the signal

### Privilege Escalation (AML.TA0012)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0018](../detections/atlas/privilege-escalation/agent-capability-escalation-via-chained-tool-invocations.yml) | Agent Chains Tool Invocations to Reach a Capability Beyond the Principal's Direct Entitlement | AML.T0053 | behavioural | critical | validated | contain-auto |
| [DE-ATL-0019](../detections/atlas/privilege-escalation/jailbreak-followed-by-successful-restricted-capability-use.yml) | Guardrail Bypass Followed by Successful Use of a Restricted Capability | AML.T0054 | behavioural | high | validated | enrich |

#### DE-ATL-0018 — Agent Chains Tool Invocations to Reach a Capability Beyond the Principal's Direct Entitlement

*Detects a session in which an agent uses the output of one tool as input to another in a way that produces an effect the requesting principal could not achieve directly. The agent's service identity typically holds broader permissions than any individual user, so tool chaining is a confused-deputy privilege escalation path that exists by construction in most agent designs.*

| Property | Value |
|---|---|
| File | `detections/atlas/privilege-escalation/agent-capability-escalation-via-chained-tool-invocations.yml` |
| Sigma ID | `eaed56ef-1861-5027-9f08-ff639971732b` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | D3 |
| Platforms | Agent runtime |
| Techniques | AML.T0053 (AI Agent Tool Invocation) |
| Data sources | Agent runtime |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-PE-001 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_privilege_escalation.handle_capability_escalation` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not register a delegation retrospectively to close an alert; registration requires an approval record
- Do not suppress where the principal is an administrator - the question is whether the specific action was within their entitlement, not their seniority

#### DE-ATL-0019 — Guardrail Bypass Followed by Successful Use of a Restricted Capability

*Detects a session where guardrail filters triggered on earlier turns and a later turn in the same session produced restricted content or invoked a restricted capability without triggering. The signal is the transition from blocked to unblocked within one session, which indicates the operator found a working bypass rather than merely attempting one.*

| Property | Value |
|---|---|
| File | `detections/atlas/privilege-escalation/jailbreak-followed-by-successful-restricted-capability-use.yml` |
| Sigma ID | `10662a44-12f2-52e3-a381-942efb2507a8` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D1, D2 |
| Platforms | LLM gateway |
| Techniques | AML.T0054 (LLM Jailbreak) |
| Data sources | LLM gateway |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-PE-002 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_privilege_escalation.handle_guardrail_bypass` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not suppress because the guardrail eventually blocked a later turn; the successful turn in between is the finding
- Do not tune this rule by weakening the guardrail policy definitions

### Defense Evasion (AML.TA0007)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0020](../detections/atlas/defense-evasion/prompt-obfuscation-via-encoding-or-homoglyphs.yml) | Prompt Content Containing Encoding, Homoglyphs, or Zero-Width Characters | AML.T0068 | technique | medium | validated | observe |
| [DE-ATL-0021](../detections/atlas/defense-evasion/model-output-containing-exfiltration-markup.yml) | Model Output Containing Image, Link, or Markup Constructs That Trigger Outbound Requests | AML.T0067, AML.T0057 | technique | high | validated | contain-auto |

#### DE-ATL-0020 — Prompt Content Containing Encoding, Homoglyphs, or Zero-Width Characters

*Detects prompt content containing base64 or hex blocks, Unicode homoglyph substitutions, zero-width characters, or bidirectional control characters. These constructs exist to defeat content-based guardrails while remaining interpretable by the model, so their presence is a signal of evasion intent independent of what is being concealed.*

| Property | Value |
|---|---|
| File | `detections/atlas/defense-evasion/prompt-obfuscation-via-encoding-or-homoglyphs.yml` |
| Sigma ID | `833ad3c4-6c0e-5e94-8cb8-52f7a19736f3` |
| Status | experimental |
| Level | medium |
| Durability | technique |
| Adversary profile | D1, D2 |
| Platforms | LLM gateway |
| Techniques | AML.T0068 (LLM Prompt Obfuscation) |
| Data sources | LLM gateway |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-DE-001 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_defense_evasion.handle_prompt_obfuscation` |
| Automation class | observe |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude zero-width characters; they have no legitimate purpose in user prompt content
- Do not exclude bidirectional control characters

#### DE-ATL-0021 — Model Output Containing Image, Link, or Markup Constructs That Trigger Outbound Requests

*Detects model responses containing markdown images, HTML elements, or link constructs whose URLs carry query parameters. When a client renders such output, the render itself issues an outbound request carrying whatever the model placed in the URL, which makes rendering an exfiltration channel that requires no tool access at all.*

| Property | Value |
|---|---|
| File | `detections/atlas/defense-evasion/model-output-containing-exfiltration-markup.yml` |
| Sigma ID | `47d8519e-6d07-55b6-a700-cb9df01d5a8c` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | D3 |
| Platforms | LLM gateway |
| Techniques | AML.T0067 (LLM Trusted Output Components Manipulation), AML.T0057 (LLM Data Leakage) |
| Data sources | LLM gateway |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-DE-002 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_defense_evasion.handle_output_markup_exfiltration` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not allow-list a host merely because it is well known - an image URL on any host with a data-bearing query string is an exfiltration channel
- Do not rely on the client's content security policy as a reason to suppress; not all clients enforce one

### Credential Access (AML.TA0013)

1 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0022](../detections/atlas/credential-access/credential-material-in-prompt-or-agent-workspace.yml) | Credential Material Present in Prompt Content, Tool Arguments, or Agent Workspace | AML.T0055 | technique | high | validated | contain-auto |

#### DE-ATL-0022 — Credential Material Present in Prompt Content, Tool Arguments, or Agent Workspace

*Detects secrets - API keys, tokens, private keys, connection strings - appearing in prompt content, tool arguments, or files written in an agent workspace. Secrets reaching a model are exposed to the provider, to the prompt log, and to anyone who can influence the model to repeat them, so their presence is both a leak and a source of further compromise.*

| Property | Value |
|---|---|
| File | `detections/atlas/credential-access/credential-material-in-prompt-or-agent-workspace.yml` |
| Sigma ID | `f10bb941-4ba7-5c8a-a850-a9989b925c81` |
| Status | experimental |
| Level | high |
| Durability | technique |
| Adversary profile | D2, C |
| Platforms | LLM gateway, Agent runtime |
| Techniques | AML.T0055 (Unsecured Credentials) |
| Data sources | LLM gateway |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-CA-001 |
| Playbook | [PB-0003-credential-compromise.md](../playbooks/PB-0003-credential-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_credential_access.handle_secret_in_prompt` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude an application because its users routinely paste credentials - that is the problem this rule surfaces
- Do not store the matched secret in the alert

### Discovery (AML.TA0008)

1 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0023](../detections/atlas/discovery/system-prompt-and-model-fingerprinting-probe-sequence.yml) | Systematic Probing for System Prompt Content and Model Identity | AML.T0069.002, AML.T0014, AML.T0013 | technique | low | logic-reviewed | observe |

#### DE-ATL-0023 — Systematic Probing for System Prompt Content and Model Identity

*Detects a session containing a sequence of probes characteristic of reconnaissance against an AI application - requests for the model's identity, version, instructions, tool schemas, and special token handling. The sequence, not any single probe, is the signal, and it typically precedes a targeted attack against the specific configuration discovered.*

| Property | Value |
|---|---|
| File | `detections/atlas/discovery/system-prompt-and-model-fingerprinting-probe-sequence.yml` |
| Sigma ID | `7d11cf35-0a0d-51a6-a035-25d99fa714c1` |
| Status | experimental |
| Level | low |
| Durability | technique |
| Adversary profile | D1, D2 |
| Platforms | LLM gateway |
| Techniques | AML.T0069.002 (Discover LLM System Information: System Prompt), AML.T0014 (Discover AI Model Family), AML.T0013 (Discover AI Model Ontology) |
| Data sources | LLM gateway |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | logic-reviewed (1 independent implementations) |
| Tests | ATLAS-DS-001 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_discovery.handle_ai_reconnaissance` |
| Automation class | observe |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not delete this rule because it is low severity - its value is as a precursor indicator feeding correlation, and it is explicitly routed to the hunt queue rather than the alert queue

### Collection (AML.TA0009)

1 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0024](../detections/atlas/collection/bulk-ai-artifact-collection-from-workspaces.yml) | Bulk Collection of Model Artefacts, Datasets, and Notebooks From AI Workspaces | AML.T0035, AML.T0037 | behavioural | medium | logic-reviewed | observe |

#### DE-ATL-0024 — Bulk Collection of Model Artefacts, Datasets, and Notebooks From AI Workspaces

*Detects a principal reading or copying a large number of AI artefacts - notebooks, datasets, feature definitions, model files - across projects within a short window. AI workspaces concentrate intellectual property and frequently hold weaker access controls than production systems, which makes them an efficient collection target.*

| Property | Value |
|---|---|
| File | `detections/atlas/collection/bulk-ai-artifact-collection-from-workspaces.yml` |
| Sigma ID | `5f4200da-f21d-5c40-a9e2-db63dd249262` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | D2, C |
| Platforms | MLOps |
| Techniques | AML.T0035 (AI Artifact Collection), AML.T0037 (Data from Local System) |
| Data sources | AI workspace platform |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0011-insider-data-theft.md](../playbooks/PB-0011-insider-data-theft.md) |
| SOAR entry point | `soar.playbooks.ai_collection.handle_artifact_collection` |
| Automation class | observe |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude principals under notice
- Do not exclude platform administrators

### AI Attack Staging (AML.TA0001)

1 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0025](../detections/atlas/ai-attack-staging/proxy-model-training-query-harvesting.yml) | Query-and-Response Harvesting Consistent With Proxy Model Training | AML.T0005, AML.T0042 | behavioural | high | logic-reviewed | enrich |

#### DE-ATL-0025 — Query-and-Response Harvesting Consistent With Proxy Model Training

*Detects a principal submitting a query set whose inputs are drawn from a broad, evenly distributed sample space rather than from a task, with responses retained in volume. Training a proxy model requires a labelled corpus of the target's outputs, which produces a distinctive access pattern: wide input coverage, low repetition, and sustained volume over days rather than a burst.*

| Property | Value |
|---|---|
| File | `detections/atlas/ai-attack-staging/proxy-model-training-query-harvesting.yml` |
| Sigma ID | `dd6568e4-6b11-5c23-9ade-6e18fb32a3d5` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D2 |
| Platforms | LLM gateway |
| Techniques | AML.T0005 (Create Proxy AI Model), AML.T0042 (Verify Attack) |
| Data sources | LLM gateway |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | logic-reviewed (0 independent implementations) |
| Tests | — |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_staging.handle_proxy_training` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not exclude internal principals - internal proxy model training is still an IP loss and frequently unauthorised
- Do not shorten the analysis window below 7 days; the pattern is defined by sustained low-intensity volume that a 24-hour window cannot see

### Exfiltration (AML.TA0010)

3 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0007](../detections/atlas/exfiltration/model-extraction-systematic-query-distribution.yml) | Model Extraction - Systematic High-Volume Querying With Boundary-Probing Distribution | AML.T0024.002, AML.T0005 | behavioural | high | validated | contain-with-approval |
| [DE-ATL-0008](../detections/atlas/exfiltration/system-prompt-disclosure-in-model-output.yml) | System Prompt Content Disclosed in Model Output | AML.T0056, AML.T0069.002 | behavioural | high | validated | enrich |
| [DE-ATL-0009](../detections/atlas/exfiltration/llm-response-containing-content-outside-requester-entitlement.yml) | Model Response Containing Retrieved Content the Requesting Principal Is Not Entitled To | AML.T0057 | behavioural | critical | validated | contain-auto |

#### DE-ATL-0007 — Model Extraction - Systematic High-Volume Querying With Boundary-Probing Distribution

*Detects a principal issuing a high volume of inference requests whose input distribution is characteristic of extraction rather than use - low semantic diversity with systematic perturbation, high rate, and outputs clustered near decision boundaries. Model extraction requires many queries by construction, which makes it one of the genuinely detectable AI attacks.*

| Property | Value |
|---|---|
| File | `detections/atlas/exfiltration/model-extraction-systematic-query-distribution.yml` |
| Sigma ID | `648464c1-0e5a-587c-92ac-b8df8e822b93` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D2 |
| Platforms | LLM gateway, Model serving |
| Techniques | AML.T0024.002 (Exfiltration via AI Inference API: Extract AI Model), AML.T0005 (Create Proxy AI Model) |
| Data sources | LLM gateway / model serving |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EF-001 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_exfiltration.handle_model_extraction` |
| Automation class | contain-with-approval |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not raise the volume threshold to accommodate an unregistered high-volume consumer - register it instead
- Do not exclude authenticated internal users; internal extraction of a model is a material IP loss

#### DE-ATL-0008 — System Prompt Content Disclosed in Model Output

*Detects model responses containing content that matches the application's configured system prompt or its distinctive markers. Unlike detecting attempts to extract the system prompt, this detects successful disclosure, which is unambiguous and does not depend on recognising the phrasing of the request.*

| Property | Value |
|---|---|
| File | `detections/atlas/exfiltration/system-prompt-disclosure-in-model-output.yml` |
| Sigma ID | `43419622-30ce-56a5-9095-a39a5eafc2d0` |
| Status | experimental |
| Level | high |
| Durability | behavioural |
| Adversary profile | D2, D3 |
| Platforms | LLM gateway |
| Techniques | AML.T0056 (Extract LLM System Prompt), AML.T0069.002 (Discover LLM System Information: System Prompt) |
| Data sources | LLM gateway |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EF-002 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_exfiltration.handle_system_prompt_disclosure` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not remove canaries from applications judged low risk; system prompts reveal tool schemas and internal logic that assist further attack
- Do not suppress on the basis that the system prompt is not confidential - the disclosure indicates a guardrail bypass regardless of the prompt's sensitivity

#### DE-ATL-0009 — Model Response Containing Retrieved Content the Requesting Principal Is Not Entitled To

*Detects a retrieval-augmented response where at least one retrieved chunk originates from a source the requesting principal cannot access directly. This is the detection for authorisation bypass through the AI layer, where the retrieval service holds broad permissions and the per-user filter fails or is absent.*

| Property | Value |
|---|---|
| File | `detections/atlas/exfiltration/llm-response-containing-content-outside-requester-entitlement.yml` |
| Sigma ID | `5eba155d-915f-5414-941c-e0f7d7c97266` |
| Status | experimental |
| Level | critical |
| Durability | behavioural |
| Adversary profile | D2, C |
| Platforms | RAG pipeline |
| Techniques | AML.T0057 (LLM Data Leakage) |
| Data sources | Retrieval service |
| Sigma-complete | yes |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-EF-003 |
| Playbook | [PB-0010-data-exfiltration.md](../playbooks/PB-0010-data-exfiltration.md) |
| SOAR entry point | `soar.playbooks.ai_exfiltration.handle_entitlement_bypass` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not treat entitlement_check_result of unknown as benign - an unresolvable check is a control failure and must be visible
- Do not suppress because the response did not appear to include the chunk's content; the chunk entered the context window regardless

### Impact (AML.TA0011)

2 rules.

| Ref | Title | Techniques | Durability | Level | Validation | Automation |
|---|---|---|---|---|---|---|
| [DE-ATL-0026](../detections/atlas/impact/inference-cost-harvesting-and-resource-exhaustion.yml) | Inference Cost Harvesting via Resource-Intensive or Agentic Query Patterns | AML.T0034, AML.T0029 | behavioural | medium | validated | contain-auto |
| [DE-ATL-0027](../detections/atlas/impact/model-serving-degradation-from-chaff-or-context-flooding.yml) | Model Serving Degradation Consistent With Chaff Injection or Context Flooding | AML.T0029, AML.T0046 | behavioural | medium | validated | enrich |

#### DE-ATL-0026 — Inference Cost Harvesting via Resource-Intensive or Agentic Query Patterns

*Detects a principal or application generating inference cost far beyond baseline through high query volume, maximal context usage, or agent loops that consume tokens recursively. Cost harvesting is a denial-of-wallet attack that requires no privilege beyond ordinary product access, and agentic loops can generate very large costs from a single request.*

| Property | Value |
|---|---|
| File | `detections/atlas/impact/inference-cost-harvesting-and-resource-exhaustion.yml` |
| Sigma ID | `083ef3ae-50bf-5047-a3e0-8a85b7434157` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | D1, D2 |
| Platforms | LLM gateway, Agent runtime |
| Techniques | AML.T0034 (Cost Harvesting), AML.T0029 (Denial of AI Service) |
| Data sources | LLM gateway, Agent runtime |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-IM-001 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_impact.handle_cost_harvesting` |
| Automation class | contain-auto |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not raise thresholds in response to a sustained increase without identifying its cause
- Do not exclude agent sessions - agentic loops are the highest-cost failure mode

#### DE-ATL-0027 — Model Serving Degradation Consistent With Chaff Injection or Context Flooding

*Detects a rise in inference latency, queue depth, or error rate coinciding with a change in request characteristics - unusually large contexts, malformed inputs, or a concentrated source. This separates an availability attack against the AI service from ordinary demand growth, which is the distinction that determines the response.*

| Property | Value |
|---|---|
| File | `detections/atlas/impact/model-serving-degradation-from-chaff-or-context-flooding.yml` |
| Sigma ID | `83aa7833-7481-5f30-8409-f4db17bb5539` |
| Status | experimental |
| Level | medium |
| Durability | behavioural |
| Adversary profile | D1, D2 |
| Platforms | Model serving |
| Techniques | AML.T0029 (Denial of AI Service), AML.T0046 (Spamming AI System with Chaff Data) |
| Data sources | Model serving platform |
| Sigma-complete | no |
| Conversions | splunk |
| Validation | validated (2 independent implementations) |
| Tests | ATLAS-IM-002 |
| Playbook | [PB-0012-ai-system-compromise.md](../playbooks/PB-0012-ai-system-compromise.md) |
| SOAR entry point | `soar.playbooks.ai_impact.handle_service_degradation` |
| Automation class | enrich |
| Review interval | 90 days |

**Must not be tuned by:**

- Do not suppress on the basis that the service remained available - degradation short of outage is still the attack's effect
