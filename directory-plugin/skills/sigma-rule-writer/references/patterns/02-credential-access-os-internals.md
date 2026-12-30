# Pattern 2 -- Credential access via OS internals

**MITRE coverage**: T1003 (OS Credential Dumping), T1003.001
(LSASS memory), T1003.002 (SAM registry hive), T1110 (Brute Force),
T1555 (Credentials from Password Stores), T1621 (Multi-Factor
Authentication Request Generation).

Detection type: `process_access`, `process_creation` and the Windows
Security log.

## What it detects

Adversary access to credential material at the OS-internals layer:
LSASS memory access, SAM registry hive extraction, Kerberos
ticket-granting service requests, MFA prompt bursts and high-volume
authentication failure patterns.

## Canonical detection shape

A Sigma rule has exactly one `logsource`, so each log source below is its own
rule. The documents are separated by `---`.

```yaml
# LSASS handle access -- Sysmon ProcessAccess (event 10, off by default)
logsource:
  category: process_access
  product: windows
detection:
  selection_lsass:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
    - '0x1010'
    - '0x1410'
    - '0x1438'
  filter_defender:
    SourceImage|endswith: '\MsMpEng.exe'
  condition: selection_lsass and not filter_defender
---
# Saving the registry hives that hold credentials
logsource:
  category: process_creation
  product: windows
detection:
  selection_reg_save:
    Image|endswith: '\reg.exe'
    CommandLine|contains: ' save '
  selection_hive:
    CommandLine|contains:
    - 'hklm\sam'
    - 'hklm\security'
    - 'hklm\system'
  condition: all of selection_*
---
# Failed logons -- Windows Security log
logsource:
  product: windows
  service: security
detection:
  selection_brute_force:
    EventID: 4625
    LogonType: [2, 3, 10]
  condition: selection_brute_force
```

## Why it works

- LSASS handle access selection catches the canonical mimikatz /
  comsvcs.dll / built-in MiniDump flow. The three `GrantedAccess`
  values (`0x1010` / `0x1410` / `0x1438`) cover the documented
  process-access masks an attacker needs to dump LSASS memory.
- Hive save selection catches `reg save` of the SAM, SECURITY and SYSTEM
  hives, the input that offline tools such as `secretsdump.py` read.
- Brute force selection catches credential stuffing via the
  EventID 4625 (failed logon) + LogonType filter (interactive, network
  and remote interactive). Turn the single events into an alert with an
  `event_count` correlation, for example more than 10 in 10 minutes per
  source address.
- Filter excludes a named security product. Exclude only the AV/EDR
  binaries you run, and do not exclude dumping utilities such as
  `procdump.exe`: attackers use them for exactly this.

## False positives

- Endpoint security agents: AV/EDR products legitimately access
  LSASS for memory scanning. Whitelist signed AV binaries by hash.
- Hive exports: administrators and backup scripts also run `reg save`.
  Filter by the parent process of the known job.
- Password reset workflows: high failed-logon counts can come
  from misconfigured service accounts hitting password rotation.
  Tune by the source address or an exact account list; a name prefix such
  as `svc_` would also hide a stolen or newly created account.

## Reference rules from corpus

- [`credential_access/template_t1003_os_credential_dumping_lsass_access_mimikatz.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1003_os_credential_dumping_lsass_access_mimikatz.yml)
- [`credential_access/template_t1110_brute_force_high_volume_failed_logons.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1110_brute_force_high_volume_failed_logons.yml)
- [`credential_access/template_t1555_credentials_from_password_stores_browser_cred_files.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1555_credentials_from_password_stores_browser_cred_files.yml)
- [`credential_access/template_t1621_mfa_request_generation_prompt_burst.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1621_mfa_request_generation_prompt_burst.yml)
- [`credential_access/observed_shared_t1110_failed_logon_burst_per_source.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/observed_shared_t1110_failed_logon_burst_per_source.yml)

## Specialisations

- Kerberoasting (T1558.003): pivot to TGS request volume + SPN
  enumeration -- `EventID 4769` filtered by `TicketEncryptionType 0x17`.
- MFA prompt bombing (T1621): count failed MFA requests per account
  in the identity provider's sign-in log (Entra ID `ResultType 500121`);
  Windows object-permission events do not record prompts.
- Browser password store extraction (T1555 sub-variant): replace
  LSASS selection with browser credential store file access --
  `\Google\Chrome\User Data\*\Login Data`, `\Mozilla\Firefox\Profiles\
  *\logins.json`, etc.

## Severity guidance

LSASS / SAM access patterns are almost always **high** or **critical**
-- they are post-compromise credential-pivot signals with high
fidelity. Brute force is typically **medium** unless the volume
threshold is exceeded (then **high**).
