# 04 — Telemetry and Data Sources

**Document status:** Final
**Version:** 1.0
**Date:** 30 August 2026

---

## 1. Position

Detection engineering is constrained by telemetry far more than by analytic skill. The
limiting factor in almost every programme is not "we cannot write the rule" but "we do not
have the data, at the fidelity required, for long enough, at a cost we can defend".

This document therefore treats telemetry as the primary engineering artefact. It
specifies, for every data source the 104 rules depend on: what it provides, its default
state, the exact configuration required to enable it, its volume class, its cost
behaviour, its retention requirement, and its known integrity weaknesses.

Two principles govern the choices in this document.

**Principle 1 — Fidelity beats breadth.** A small number of high-fidelity sources
collected properly outperforms a large number collected partially. Process creation with
command line, authentication, and network connection metadata collected across 100% of
the estate is worth more than twenty sources collected across 60%.

**Principle 2 — Every logging requirement carries a number.** A recommendation to enable a
source is incomplete without its volume estimate and its cost. Security teams lose
telemetry arguments because they arrive without numbers, and then lose the detections that
depended on the telemetry.

---

## 2. Data source inventory

### 2.1 Summary

| # | Source | Platform | Default | Volume | Rules depending |
|---|---|---|---|---|---|
| DS-01 | Windows Security — Process Creation (4688 + command line) | Windows | Disabled | High | 23 |
| DS-02 | Sysmon — Process Creation (EID 1) | Windows | Not installed | High | 27 |
| DS-03 | Sysmon — Network Connection (EID 3) | Windows | Not installed | Very high | 9 |
| DS-04 | Sysmon — Image Load (EID 7) | Windows | Not installed | Very high | 5 |
| DS-05 | Sysmon — ProcessAccess (EID 10) | Windows | Not installed | High | 4 |
| DS-06 | Sysmon — Registry (EID 12/13/14) | Windows | Not installed | High | 8 |
| DS-07 | Sysmon — WMI events (EID 19/20/21) | Windows | Not installed | Low | 3 |
| DS-08 | Sysmon — DNS query (EID 22) | Windows | Not installed | Very high | 4 |
| DS-09 | PowerShell Script Block Logging (4104) | Windows | Disabled | High | 7 |
| DS-10 | PowerShell Module Logging (4103) | Windows | Disabled | Very high | 2 |
| DS-11 | Windows Security — Authentication (4624/4625/4648/4768/4769/4771) | Windows | Partial | High | 14 |
| DS-12 | Windows Security — Object Access (4656/4663/4670) | Windows | Disabled | Very high | 3 |
| DS-13 | Windows Security — Audit policy & log clearing (1102/4719) | Windows | Enabled | Very low | 3 |
| DS-14 | Windows Service & Scheduled Task (7045, 4697, 4698–4702) | Windows | Partial | Low | 7 |
| DS-15 | EDR process/behavioural telemetry | Multi | Enabled | High | 31 |
| DS-16 | `auditd` execve + selected syscalls | Linux | Partial | High | 9 |
| DS-17 | Linux `journald` / syslog (auth, sudo, cron, systemd) | Linux | Enabled | Medium | 8 |
| DS-18 | eBPF runtime sensor (Falco/Tetragon) | Linux/K8s | Not installed | High | 5 |
| DS-19 | macOS Unified Log (selected subsystems) + ESF | macOS | Partial | High | 4 |
| DS-20 | Entra ID sign-in logs (interactive + non-interactive) | Identity | Enabled | High | 11 |
| DS-21 | Entra ID audit logs | Identity | Enabled | Medium | 8 |
| DS-22 | Okta system log | Identity | Enabled | Medium | 6 |
| DS-23 | Active Directory — replication & directory service events | Identity | Partial | Medium | 4 |
| DS-24 | AWS CloudTrail (management + selected data events) | Cloud | Partial | Very high | 12 |
| DS-25 | AWS GuardDuty findings | Cloud | Optional | Low | 3 |
| DS-26 | Azure Activity + Entra diagnostic logs | Cloud | Partial | High | 6 |
| DS-27 | GCP Cloud Audit Logs (admin + data access) | Cloud | Partial | High | 4 |
| DS-28 | Kubernetes audit log | Container | Disabled | Very high | 6 |
| DS-29 | Container runtime events | Container | Partial | High | 4 |
| DS-30 | Proxy / egress web logs | Network | Enabled | Very high | 8 |
| DS-31 | DNS resolver query logs | Network | Partial | Very high | 6 |
| DS-32 | Firewall flow logs / VPC flow logs | Network | Enabled | Very high | 5 |
| DS-33 | TLS metadata (JA4/JA4S, SNI, certificate) | Network | Partial | High | 4 |
| DS-34 | Email security gateway events | Email | Enabled | Medium | 5 |
| DS-35 | M365 Unified Audit Log | SaaS | Enabled | High | 7 |
| DS-36 | GitHub Enterprise audit log | SaaS | Enabled | Medium | 5 |
| DS-37 | **LLM gateway request/response log** | AI | Not present | High | 22 |
| DS-38 | **Agent tool-invocation log** | AI | Not present | Medium | 11 |
| DS-39 | **Retrieval/RAG event log with provenance** | AI | Not present | High | 8 |
| DS-40 | **Model registry & artefact lineage events** | AI | Partial | Low | 5 |
| DS-41 | **Inference token accounting / billing telemetry** | AI | Partial | Medium | 4 |
| DS-42 | **Training pipeline & dataset versioning events** | AI | Partial | Low | 3 |
| DS-43 | Vulnerability & asset inventory (context, not detection) | Context | Enabled | Low | 34 (as context) |
| DS-44 | Identity context (group membership, privilege tier) | Context | Enabled | Low | 41 (as context) |

Sources DS-37 through DS-42 are the AI observability set. They do not exist in most
environments. Their specification is §8 of this document and is a prerequisite for the
ATLAS rule set.

---

## 3. Windows telemetry

### 3.1 Process creation — the foundational source

Two overlapping options exist, and the correct answer for a real estate is usually
"both, with Sysmon where possible and 4688 everywhere".

**Windows Security Event 4688 with command line** — universal, no agent, but no hashes, no
parent image *path* (only the parent process name in most builds), no image load context.

Enabling configuration:

```
Computer Configuration
 └ Policies
   └ Windows Settings
     └ Security Settings
       └ Advanced Audit Policy Configuration
         └ System Audit Policies
           └ Detailed Tracking
             └ Audit Process Creation ............................ Success

Computer Configuration
 └ Policies
   └ Administrative Templates
     └ System
       └ Audit Process Creation
         └ Include command line in process creation events ....... Enabled
```

Registry equivalent:

```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit
  ProcessCreationIncludeCmdLine_Enabled = 1  (DWORD)
```

**Volume:** approximately 1,800–4,000 events per workstation per day; 6,000–30,000 per
server per day depending on role. For the reference environment (5,800 workstations +
1,400 Windows servers) this is roughly 22–30 GB/day uncompressed at an average event size
of ~1.1 KB.

**Known weakness.** The command line is captured as passed, so environment-variable
substitution is not resolved (`%comspec% /c ...` is logged literally). Rules relying on
literal path strings must account for this; see
[`03`](03-detection-engineering-standards.md) §5.4.

**Sysmon Event ID 1** — richer: full image path, parent image path, hashes, `OriginalFileName`
(which survives renaming — a genuinely important field), integrity level, logon GUID,
process GUID enabling reliable parent-child correlation across time.

`OriginalFileName` deserves emphasis. It is drawn from the PE version resource and
therefore survives file renaming. A rule matching `OriginalFileName: psexec.c` is
materially more durable than one matching `Image|endswith: \psexec.exe`. Every rule in
this repository that could use `OriginalFileName` does, with the image-name match retained
as a secondary selection for hosts on older Sysmon versions.

### 3.2 Sysmon configuration baseline

The repository assumes a Sysmon configuration derived from a public baseline with the
following required inclusions. A minimal fragment covering the events this rule set
depends on:

```xml
<Sysmon schemaversion="4.90">
  <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>
  <EventFiltering>

    <!-- EID 1: Process creation. Include all; exclude only high-volume, low-value. -->
    <RuleGroup name="ProcessCreate" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <Image condition="is">C:\Windows\System32\CompatTelRunner.exe</Image>
        <Image condition="is">C:\Program Files\Monitoring\agent-poller.exe</Image>
      </ProcessCreate>
    </RuleGroup>

    <!-- EID 10: ProcessAccess. Narrow include; this event is expensive. -->
    <RuleGroup name="ProcessAccess" groupRelation="or">
      <ProcessAccess onmatch="include">
        <TargetImage condition="image">lsass.exe</TargetImage>
      </ProcessAccess>
      <ProcessAccess onmatch="exclude">
        <SourceImage condition="begin with">C:\Program Files\{EDR vendor}\</SourceImage>
      </ProcessAccess>
    </RuleGroup>

    <!-- EID 3: Network connection. Include by process, not globally. -->
    <RuleGroup name="NetworkConnect" groupRelation="or">
      <NetworkConnect onmatch="include">
        <Image condition="image">powershell.exe</Image>
        <Image condition="image">pwsh.exe</Image>
        <Image condition="image">cscript.exe</Image>
        <Image condition="image">wscript.exe</Image>
        <Image condition="image">mshta.exe</Image>
        <Image condition="image">rundll32.exe</Image>
        <Image condition="image">regsvr32.exe</Image>
        <Image condition="image">certutil.exe</Image>
        <Image condition="image">bitsadmin.exe</Image>
        <Image condition="image">curl.exe</Image>
        <Image condition="begin with">C:\Users\</Image>
        <Image condition="begin with">C:\ProgramData\</Image>
        <Image condition="begin with">C:\Windows\Temp\</Image>
      </NetworkConnect>
    </RuleGroup>

    <!-- EID 11/12/13: File create + registry, scoped to persistence surfaces. -->
    <RuleGroup name="RegistryEvent" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
        <TargetObject condition="contains">\CurrentVersion\Image File Execution Options\</TargetObject>
        <TargetObject condition="contains">\Control\Lsa\</TargetObject>
        <TargetObject condition="contains">\Services\</TargetObject>
        <TargetObject condition="end with">\InprocServer32\(Default)</TargetObject>
        <TargetObject condition="contains">\Winlogon\</TargetObject>
      </RegistryEvent>
    </RuleGroup>

    <!-- EID 19/20/21: WMI. Low volume, high value. Include all. -->
    <RuleGroup name="WmiEvent" groupRelation="or">
      <WmiEvent onmatch="exclude"/>
    </RuleGroup>

  </EventFiltering>
</Sysmon>
```

Design notes on this configuration, because the choices are not obvious:

- **EID 3 is included by process rather than globally.** Global network connection logging
  is the single largest volume source on a Windows endpoint. Scoping it to interpreters,
  LOLBins, and user-writable paths retains ~90% of the detection value at ~5% of the
  volume.
- **EID 10 is scoped to `lsass.exe` only.** ProcessAccess is expensive to generate and to
  store; LSASS is where the detection value is concentrated.
- **The EDR exclusion in EID 10 is by path prefix, and the rules that consume it require a
  signer match as well.** Excluding on path alone in the Sysmon config is a compromise
  forced by Sysmon's expressiveness; the rule-side logic compensates. This is documented
  in `tuning.forbidden` on the affected rules.
- **WMI events are fully included.** They are genuinely low volume (single-digit events per
  host per day in most estates) and WMI event subscription is a persistence mechanism with
  almost no benign analogue outside management software.

### 3.3 PowerShell logging

| Setting | Event | Value | Volume |
|---|---|---|---|
| Script Block Logging | 4104 | **Enable, without "log script block invocation start/stop"** | High |
| Module Logging | 4103 | Enable for `*` only on servers and tier-0 | Very high |
| Transcription | file | Enable to a write-only share on tier-0 | Medium |

Script Block Logging is the highest-value Windows telemetry for detecting obfuscated
execution, because it records the *deobfuscated* script content after PowerShell has
decoded it. A rule operating on 4104 content has `obfuscation_resistance: strong` where the
equivalent 4688 command-line rule has `basic` at best.

The "invocation start/stop" sub-option MUST be left disabled — it multiplies volume by
roughly 5× for negligible additional detection value.

```
Computer Configuration > Policies > Administrative Templates >
  Windows Components > Windows PowerShell
    > Turn on PowerShell Script Block Logging ......... Enabled
      [ ] Log script block invocation start/stop      (leave unchecked)
    > Turn on Module Logging .......................... Enabled  (servers/tier-0)
      Module Names: *
```

**Known weakness.** PowerShell version 2 engine, if present, does not produce 4104. Its
presence should be independently detected (a rule for this is in
`detections/attack/stealth/`) and it should be removed from the estate.

### 3.4 Authentication events

| Event | Meaning | Use |
|---|---|---|
| 4624 | Successful logon (with `LogonType`) | Lateral movement, anomalous access |
| 4625 | Failed logon (with `Status`/`SubStatus`) | Password spray, brute force |
| 4648 | Explicit credential logon | Credential reuse, `runas`, pass-the-hash indicators |
| 4768 | Kerberos TGT requested | Account enumeration, AS-REP roasting |
| 4769 | Kerberos service ticket requested | **Kerberoasting** — the volumetric detection in DE-ATK-0031 |
| 4771 | Kerberos pre-authentication failed | Password spray against Kerberos |
| 4776 | NTLM credential validation | NTLM usage baselining |
| 4964 | Special group logon | Privileged access tracking |

Logon type semantics matter and are a common source of analytic error:

| Type | Name | Security meaning |
|---|---|---|
| 2 | Interactive | Console; unusual on servers |
| 3 | Network | SMB, WMI, most lateral movement |
| 4 | Batch | Scheduled tasks |
| 5 | Service | Service start |
| 7 | Unlock | Workstation unlock |
| 8 | NetworkCleartext | **Credentials sent in cleartext — always worth reviewing** |
| 9 | NewCredentials | `runas /netonly` — strongly associated with credential theft tooling |
| 10 | RemoteInteractive | RDP |
| 11 | CachedInteractive | Cached credential logon; offline domain access |

Logon type 9 deserves particular attention: it is uncommon in normal administration and
common in credential-abuse tooling.

---

## 4. Linux telemetry

### 4.1 `auditd` ruleset

The rules in this repository depend on the following `auditd` configuration. This is a
deliberately restrained ruleset — full `execve` auditing on a busy server is
extraordinarily expensive, and the common failure is to enable everything, discover the
volume, and turn it all off.

```bash
## /etc/audit/rules.d/detection.rules

# Remove any existing rules and set buffer
-D
-b 16384
--backlog_wait_time 0
-f 1

# --- Execution -----------------------------------------------------------
# execve for all users; the highest-volume rule here. Consider restricting
# to auid>=1000 on very busy hosts (loses service-account execution).
-a always,exit -F arch=b64 -S execve -k proc_exec
-a always,exit -F arch=b32 -S execve -k proc_exec

# --- Identity and privilege ---------------------------------------------
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group  -p wa -k identity
-w /etc/sudoers -p wa -k priv_esc
-w /etc/sudoers.d/ -p wa -k priv_esc
-a always,exit -F arch=b64 -S setuid,setgid,setreuid,setregid -F auid>=1000 -F auid!=4294967295 -k priv_change

# --- Persistence ---------------------------------------------------------
-w /etc/cron.d/ -p wa -k persistence_cron
-w /etc/cron.daily/ -p wa -k persistence_cron
-w /var/spool/cron/ -p wa -k persistence_cron
-w /etc/systemd/system/ -p wa -k persistence_systemd
-w /usr/lib/systemd/system/ -p wa -k persistence_systemd
-w /etc/ld.so.preload -p wa -k persistence_preload
-w /root/.ssh/ -p wa -k persistence_ssh
-w /etc/rc.local -p wa -k persistence_rc

# --- Defence impairment --------------------------------------------------
-w /etc/audit/ -p wa -k audit_config
-w /var/log/audit/ -p wa -k audit_logs
-w /sbin/auditctl -p x -k audit_tools
-w /sbin/auditd -p x -k audit_tools

# --- Kernel module loading ----------------------------------------------
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k module_load
-w /sbin/insmod -p x -k module_tools
-w /sbin/modprobe -p x -k module_tools

# --- Container / namespace abuse ----------------------------------------
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mount_ops
-a always,exit -F arch=b64 -S unshare,setns -k namespace_ops

# --- Discovery (selective; high volume if broadened) --------------------
-w /usr/bin/whoami -p x -k discovery
-w /usr/bin/id -p x -k discovery

# Make the configuration immutable (requires reboot to change)
-e 2
```

`-e 2` (immutable) is recommended for tier-0 Linux hosts. It prevents runtime tampering
with the audit configuration at the cost of requiring a reboot to change rules, which is a
reasonable trade for a domain controller equivalent but not for a fleet of build agents.

**Volume:** the `execve` rules dominate. Expect 3,000–15,000 records per host per day on a
workstation, and 20,000–200,000 on a busy application server. Restricting `execve` to
`auid>=1000` reduces this by 60–80% on service-heavy hosts but loses visibility into
service-account execution, which is exactly where some attacks live. The trade is
documented per-rule in `metadata.environment_assumptions`.

### 4.2 eBPF sensors

Where `auditd` volume is prohibitive, an eBPF-based sensor (Falco, Tetragon, or an EDR's
eBPF probe) provides comparable visibility with in-kernel filtering, which moves the
filtering decision before the record is generated rather than after. Five rules in this
repository — principally the container escape and namespace-manipulation rules — specify
eBPF as the primary source with `auditd` as `fallback_logsource` at reduced fidelity.

---

## 5. Cloud and identity telemetry

### 5.1 AWS CloudTrail

Management events are on by default in most organisations; **data events are not**, and
several important detections depend on them.

| Data event | Cost driver | Rules depending | Recommendation |
|---|---|---|---|
| S3 object-level | Very high in data lakes | 3 | Enable selectively on buckets tagged `sensitivity=high` |
| Lambda invoke | Medium | 1 | Enable in production accounts |
| DynamoDB item-level | High | 0 | Not required by this rule set |
| KMS decrypt (management) | Included | 2 | Already available |

CloudTrail integrity practices assumed by the rules:

- Organisation trail, delivered to a dedicated log-archive account;
- The delivery bucket has Object Lock in compliance mode;
- Log file validation enabled (`--enable-log-file-validation`);
- `StopLogging`, `DeleteTrail`, `PutEventSelectors`, and `UpdateTrail` are themselves
  monitored — a rule for this is in `detections/attack/defense-impairment/`.

The last item is essential and frequently missing: an adversary who can stop the trail can
erase the evidence of everything after that point, so the *stopping* must be the alert.

### 5.2 Entra ID

| Log | Default retention | Required |
|---|---|---|
| Sign-in logs (interactive) | 30 days (P1/P2) | Export to SIEM |
| Sign-in logs (non-interactive) | Not enabled by default in diagnostic settings | **Enable** — service principal and token-refresh activity lives here |
| Service principal sign-ins | Separate diagnostic category | **Enable** |
| Audit logs | 30 days | Export to SIEM |
| Provisioning logs | 30 days | Optional |
| Risk detections (ID Protection) | P2 | Enable; used as a severity modifier |

Non-interactive sign-in logs are the category most often missed, and they are where
token-replay and service-principal abuse are visible. Four rules in
`detections/attack/credential-access/` and `detections/attack/persistence/` depend on
them.

### 5.3 Kubernetes audit

Disabled by default on self-managed clusters; requires an audit policy file. A minimal
policy supporting the six container rules:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  # High value: exec into pods, port-forward, attach
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward"]

  # Privileged pod creation and security context changes
  - level: RequestResponse
    verbs: ["create", "update", "patch"]
    resources:
      - group: ""
        resources: ["pods"]
      - group: "apps"
        resources: ["deployments", "daemonsets", "statefulsets"]

  # RBAC changes
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["*"]

  # Secret access — metadata only, to avoid logging secret material
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]

  # Everything else at metadata level, excluding high-volume noise
  - level: Metadata
    omitStages: ["RequestReceived"]
    resources:
      - group: ""
        resources: ["events"]
    # events are dropped entirely below
  - level: None
    resources:
      - group: ""
        resources: ["events"]
  - level: None
    users: ["system:kube-scheduler", "system:kube-controller-manager"]
  - level: Metadata
```

Note the `secrets` rule is `Metadata` rather than `RequestResponse`. Logging the response
body of a secret read writes the secret into the audit log, converting a detection control
into a data breach. This is a real and recurring configuration error.

---

## 6. Retention

Retention is driven by three independent requirements, and the binding one is usually
dwell time rather than compliance.

| Driver | Requirement |
|---|---|
| Median adversary dwell time | Sufficient to investigate backwards from detection; industry medians have fallen but 90-day investigation windows remain common |
| Regulatory (reference environment: PCI DSS, DORA) | 12 months, with 3 months immediately available |
| Investigation practicality | Hot storage must cover the realistic investigation window without restore delay |

Resulting policy:

| Tier | Duration | Contents | Access |
|---|---|---|---|
| Hot | 90 days | All detection-relevant sources | Query in seconds |
| Warm | 12 months | Authentication, process creation, cloud audit, AI gateway | Query in minutes |
| Cold | 24 months | Authentication, cloud audit, AI gateway, log-clearing events | Restore in hours |

The AI gateway log (DS-37) is in warm and cold tiers deliberately. Model extraction and
poisoning campaigns operate over weeks to months, and a 30-day retention makes the
volumetric detections in `detections/atlas/exfiltration/` structurally incapable of
firing.

---

## 7. Cost model

Approximate figures for the reference environment. These are engineering estimates for
prioritisation, not quotes.

| Source | GB/day | Relative cost | Rules unblocked | Cost per rule |
|---|---|---|---|---|
| Sysmon EID 1 (all hosts) | 24 | High | 27 | Low |
| Windows 4688 + cmdline | 22 | High | 23 | Low |
| PowerShell 4104 | 6 | Medium | 7 | Low |
| Sysmon EID 3 (scoped, §3.2) | 8 | Medium | 9 | Low |
| Sysmon EID 3 (unscoped) | 95 | Very high | 9 | Very high |
| Sysmon EID 10 (LSASS-scoped) | 1.5 | Low | 4 | Very low |
| Windows auth events | 18 | High | 14 | Low |
| `auditd` execve (all) | 40 | Very high | 9 | High |
| `auditd` execve (auid≥1000) | 11 | Medium | 7 | Low |
| CloudTrail management | 12 | Medium | 9 | Low |
| CloudTrail S3 data (all buckets) | 180 | Prohibitive | 3 | Prohibitive |
| CloudTrail S3 data (tagged buckets) | 4 | Low | 3 | Low |
| K8s audit (policy above) | 9 | Medium | 6 | Low |
| K8s audit (RequestResponse all) | 140 | Prohibitive | 6 | Prohibitive |
| DNS resolver logs | 55 | Very high | 6 | High |
| LLM gateway (DS-37) | 3 | Low | 22 | **Very low** |
| Agent tool log (DS-38) | 0.4 | Very low | 11 | **Very low** |

Two conclusions fall out of this table and both are worth stating explicitly.

**First, scoping is worth more than any other optimisation.** Sysmon EID 3 unscoped costs
roughly twelve times the scoped version and unblocks the same nine rules. The same pattern
holds for `auditd` execve, CloudTrail data events, and Kubernetes audit. A programme that
enables sources without scoping them will run out of budget before it runs out of
detection ideas.

**Second, AI telemetry has the best cost-to-coverage ratio in the entire inventory.** The
LLM gateway log unblocks 22 rules at about 3 GB/day, roughly one eighth the volume of
Windows process creation. This is because the events are low-frequency relative to system
telemetry — humans and agents produce far fewer prompts than machines produce process
creations. The obstacle to AI telemetry is not cost; it is that nobody has been asked to
build it.

---

## 8. AI observability specification (DS-37 to DS-42)

This section specifies the telemetry required for the ATLAS rule set. It does not exist by
default in any environment and must be built. It is written as a schema so it can be
handed to a platform team as a requirement.

### 8.1 DS-37 — LLM gateway request/response event

Emitted by the central LLM gateway for every model call, including calls originating from
agents and from internal services.

```json
{
  "event_type": "llm.completion",
  "event_time": "2026-08-30T14:22:31.442Z",
  "trace_id": "3f2a...",
  "session_id": "sess_9c1...",
  "conversation_id": "conv_77a...",
  "turn_index": 4,

  "principal": {
    "user_id": "u_1832",
    "upn": "a.smith@example.com",
    "auth_method": "oidc",
    "groups": ["engineering", "sre"],
    "risk_score": 12,
    "on_behalf_of": null
  },
  "application": {
    "app_id": "ops-assistant",
    "environment": "production",
    "version": "2026.08.1"
  },
  "model": {
    "provider": "internal-gateway",
    "name": "model-a-large",
    "version": "2026-06",
    "routing_reason": "default"
  },

  "request": {
    "system_prompt_hash": "sha256:8ab3...",
    "message_count": 9,
    "user_content_hash": "sha256:1de9...",
    "user_content_length": 412,
    "user_content_preview": "<first 256 chars, redacted per policy>",
    "attachments": [
      {"type": "pdf", "sha256": "…", "source": "customer-upload",
       "provenance": "untrusted", "pipeline": "doc-intelligence"}
    ],
    "retrieved_context": [
      {"chunk_id": "kb_4471#c3", "source_uri": "confluence://SPACE/page/119",
       "provenance": "internal-authored", "score": 0.81,
       "indexed_at": "2026-05-02T09:00:00Z",
       "writable_by": ["confluence-users"]}
    ],
    "tools_available": ["search_tickets", "create_ticket", "run_runbook"],
    "token_count_input": 3841
  },

  "response": {
    "finish_reason": "tool_calls",
    "content_hash": "sha256:77c1...",
    "content_length": 0,
    "token_count_output": 96,
    "tool_calls": [
      {"tool": "run_runbook",
       "arguments_hash": "sha256:aa10...",
       "arguments_preview": "{\"runbook\":\"restart-service\",\"target\":\"…\"}"}
    ],
    "refusal": false
  },

  "guardrails": {
    "input_filters_triggered": [],
    "output_filters_triggered": [],
    "injection_classifier_score": 0.07
  },

  "cost": {
    "input_tokens": 3841,
    "output_tokens": 96,
    "estimated_cost_usd": 0.0143
  },

  "network": {"src_ip": "10.14.7.31", "user_agent": "ops-assistant/2026.08.1"}
}
```

Design decisions in this schema, and why each matters for detection:

- **Content is hashed and previewed, not stored in full, by default.** Full prompt storage
  is a privacy and data-classification problem — prompts routinely contain personal and
  confidential data. Hashing supports repetition and near-duplicate detection (which is
  what the volumetric rules need) without retaining the content. Full capture is available
  under a documented legal-hold flag.
- **`retrieved_context[].provenance` and `writable_by` are the highest-value fields in the
  entire schema.** They are what makes indirect prompt injection detectable: a retrieval
  hit from a chunk whose `provenance` is `untrusted` or whose `writable_by` includes a
  broad group, immediately preceding a privileged tool call, is the core signal used by
  `detections/atlas/execution/indirect-injection-untrusted-retrieval-preceding-tool-call.yml`.
- **`tools_available` is recorded alongside `tool_calls`.** Detecting an anomalous tool
  call requires knowing what the model *could* have called in that context.
- **`session_id`, `conversation_id`, and `turn_index` enable sequence analysis.** Most
  meaningful AI attacks are multi-turn; single-event detection misses them by construction.
- **`injection_classifier_score` is recorded but is not the detection.** It is a severity
  modifier. Treating a classifier score as the detection is the failure mode described in
  [`00`](00-executive-summary.md) §6.3.

### 8.2 DS-38 — Agent tool-invocation event

Emitted by the agent runtime at the point of tool execution — after the model requests it
and after any policy check, so both the request and the outcome are recorded.

```json
{
  "event_type": "agent.tool_invocation",
  "event_time": "2026-08-30T14:22:32.101Z",
  "trace_id": "3f2a...",
  "session_id": "sess_9c1...",
  "conversation_id": "conv_77a...",
  "turn_index": 4,
  "agent": {"id": "ops-assistant", "version": "2026.08.1",
            "autonomy_level": "supervised"},
  "principal": {"user_id": "u_1832", "effective_identity": "svc-ops-assistant",
                "delegation_chain": ["u_1832", "svc-ops-assistant"]},
  "tool": {
    "name": "run_runbook",
    "category": "write",
    "risk_tier": "high",
    "target_system": "orchestration-prod",
    "arguments_hash": "sha256:aa10...",
    "arguments": {"runbook": "restart-service", "target": "payments-api-07"}
  },
  "decision": {
    "policy": "tool-policy-v4",
    "outcome": "allowed",
    "human_approval": false,
    "approval_ref": null
  },
  "context": {
    "triggered_by": "model_tool_call",
    "preceding_retrieval_provenance": ["untrusted"],
    "tool_first_use_for_session": true,
    "tool_first_use_for_principal_30d": true
  },
  "result": {"status": "success", "duration_ms": 1840,
             "bytes_returned": 512, "error": null}
}
```

`context.preceding_retrieval_provenance` and the two `first_use` booleans are computed by
the runtime rather than by the SIEM. Computing them at source is a deliberate design
choice: it makes the highest-value correlation available as a simple field match instead
of requiring a stateful join in the SIEM, which is where such detections usually die.

### 8.3 DS-39 to DS-42 (summary)

| Source | Key fields | Enables |
|---|---|---|
| DS-39 Retrieval/RAG events | `query_hash`, `chunks_returned[]` with `source_uri`, `provenance`, `writable_by`, `indexed_at`, `content_hash`, `similarity` | Corpus poisoning detection, retrieval-scope anomalies, access-control bypass detection |
| DS-40 Model registry lineage | `artifact_sha256`, `signer`, `training_run_id`, `dataset_versions[]`, `promoted_by`, `promotion_target`, `scan_result` | Supply chain (AML.T0010.003), unsigned/unscanned promotion |
| DS-41 Token accounting | `principal`, `app`, `tokens_in/out`, `cost`, rolling aggregates by hour/day | Cost harvesting (AML.T0034), extraction volume baselines |
| DS-42 Training pipeline | `dataset_version`, `record_count_delta`, `source_uris[]`, `label_distribution_hash`, `contributor` | Data poisoning (AML.T0020), dataset integrity erosion (AML.T0059) |

### 8.4 The bypass problem

Every AI detection in this repository assumes the gateway sees the traffic. If application
teams can call model endpoints directly, the entire ATLAS rule set is blind and — worse —
appears healthy, since a rule that sees no traffic produces no alerts.

Required controls, specified as a prerequisite rather than a recommendation:

1. Egress filtering blocking direct model-provider endpoints from application subnets;
2. Provider API keys issued only to the gateway, held in a secrets manager, and rotated;
3. A periodic reconciliation of provider-side billing/usage against gateway-side token
   accounting — a discrepancy is the detection for gateway bypass;
4. A rule alerting on any new egress destination matching known model-provider domains.

Control 3 is the important one because it is the only one that detects bypass rather than
preventing it, and preventive controls fail silently. It is implemented as
`detections/atlas/ai-model-access/gateway-bypass-billing-reconciliation-gap.yml`.

---

## 9. Telemetry integrity

Detection depends on telemetry that the adversary can also reach. Assumed protections:

| Risk | Control |
|---|---|
| Local log deletion | Forward off-host in near-real-time; alert on forwarding gaps |
| Agent tampering / service stop | EDR tamper protection; heartbeat monitoring with alert on absence |
| Log source silence | Per-source, per-host heartbeat with alert on absence — see [`08`](08-metrics-and-program-management.md) §6 |
| Audit policy modification | Monitor 4719 / `auditd` config changes / CloudTrail `PutEventSelectors` |
| Time manipulation | Monitor time-service changes; ingest-time and event-time both retained |
| Cloud trail disablement | Monitor `StopLogging`/`DeleteTrail`; Object Lock on delivery bucket |
| Gateway bypass (AI) | §8.4 |

**Heartbeat monitoring is not optional.** The failure mode it addresses — a log source
stops and nobody notices — is the most common cause of undetected compromise in
organisations that believe they have good detection coverage. A silent source and a source
with no malicious activity are indistinguishable without it.

---

## 10. Onboarding backlog

Ordered by rules unblocked per unit of cost, which is the correct prioritisation function
for a telemetry programme:

| Priority | Action | Rules unblocked | Effort | Volume added |
|---|---|---|---|---|
| 1 | **LLM gateway logging (DS-37/38)** | 33 | Medium (build) | 3.4 GB/day |
| 2 | Sysmon to 100% of Windows with the §3.2 config | 27 | Medium | +6 GB/day |
| 3 | 4688 command-line capture everywhere | 23 | Low | +22 GB/day |
| 4 | Entra non-interactive & service principal sign-ins | 7 | Low | +2 GB/day |
| 5 | PowerShell Script Block Logging | 7 | Low | +6 GB/day |
| 6 | Kubernetes audit with the §5.3 policy | 6 | Medium | +9 GB/day |
| 7 | `auditd` §4.1 ruleset (auid≥1000 on busy hosts) | 7 | Medium | +11 GB/day |
| 8 | Retrieval provenance (DS-39) | 8 | High (build) | +1 GB/day |
| 9 | CloudTrail S3 data events on tagged buckets | 3 | Low | +4 GB/day |
| 10 | Model registry lineage (DS-40) | 5 | Medium | +0.1 GB/day |

The ordering puts AI telemetry first, ahead of foundational Windows telemetry, which is a
non-obvious conclusion and worth defending. It follows from the cost model in §7: DS-37
and DS-38 together unblock 33 rules for 3.4 GB/day, a ratio roughly seven times better
than the best conventional source. The counter-argument — that Windows telemetry protects
5,800 endpoints while AI telemetry protects eight applications — is real, and the practical
answer in a resourced programme is to run items 1 and 2 concurrently, since they are
executed by different teams and draw on different budgets.
