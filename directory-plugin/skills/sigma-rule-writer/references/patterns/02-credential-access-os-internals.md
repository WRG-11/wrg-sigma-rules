# Pattern 2 -- Credential access via OS internals

MITRE coverage: T1003.001 (LSASS Memory), T1003.002 (Security Account
Manager), T1110 (Brute Force).

Detection type: `process_access`, `process_creation` and the Windows Security
log.

## What it detects

Three ways to get at Windows credentials: reading the memory of `lsass.exe`,
saving the registry hives that hold password hashes, and guessing passwords.

## Canonical detection shape

A Sigma rule has exactly one `logsource`, so each log source below is its own
rule. The documents are separated by `---`. The last two belong together: the
correlation counts what the rule before it finds.

```yaml
# LSASS memory opened -- Sysmon ProcessAccess (event 10)
logsource:
  category: process_access
  product: windows
detection:
  selection_lsass:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
    - '0x1010'
    - '0x1438'
    - '0x143a'
  condition: selection_lsass
---
# Registry hives with credentials saved to a file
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
# One failed logon -- Windows Security log
title: Failed Logon (Base)
name: failed_logon_base
logsource:
  product: windows
  service: security
detection:
  selection_failed_logon:
    EventID: 4625
    LogonType: [2, 3, 10]
  condition: selection_failed_logon
---
# More than ten of them from one address in ten minutes
title: Burst of Failed Logons
correlation:
  type: event_count
  rules:
  - failed_logon_base
  group-by:
  - IpAddress
  timespan: 10m
  condition:
    gt: 10
```

## Why it works

- A program must open `lsass.exe` before it can read its memory, and Sysmon
  event 10 records the access it was given.
- `reg save` writes a hive to a file that can be read on another computer.
- Windows writes event 4625 for a failed logon. Types 2, 3 and 10 are
  interactive, network and remote desktop.

## What it misses

- LSASS opened with other access values, for example `0x1fffff` or `0x1410`.
  Adding them finds more tools and can also match more ordinary programs.
- Hives written with the long name `HKEY_LOCAL_MACHINE`, or copied without
  `reg.exe`.
- Password spraying that tries each account only a few times. Count the
  accounts instead of the failures: see the T1110.003 rule below.

## False positives

- Antivirus, EDR and crash-dump programs open `lsass.exe`. Leave out the full
  path of the one you run, not only its file name: an attacker can use the same
  name. Do not leave out dump tools such as `procdump.exe`.
- Administrators and backup scripts run `reg save`. Leave out the exact command
  of the known job.
- A service with an old password retries on every run, and a VPN gateway puts
  many users behind one address.

## Reference rules from corpus

- [`credential_access/template_t1003_001_lsass_memory_single_open_narrow_access.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1003_001_lsass_memory_single_open_narrow_access.yml)
- [`credential_access/template_t1003_os_credential_dumping_lsass_access_mimikatz.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1003_os_credential_dumping_lsass_access_mimikatz.yml)
- [`credential_access/template_t1110_brute_force_high_volume_failed_logons.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1110_brute_force_high_volume_failed_logons.yml)
- [`credential_access/template_t1110_003_password_spraying_distinct_account_count.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1110_003_password_spraying_distinct_account_count.yml)

## Specialisations

- Kerberoasting (T1558.003): event 4769 with `TicketEncryptionType` `0x17`. See
  [`credential_access/template_t1558_003_rc4_service_ticket_request.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1558_003_rc4_service_ticket_request.yml).
- MFA prompt bombing (T1621): count failed MFA requests per account in the
  sign-in log of the identity provider (Entra ID `ResultType` 500121). See
  [`credential_access/template_t1621_mfa_request_generation_prompt_burst.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1621_mfa_request_generation_prompt_burst.yml).
- Browser passwords (T1555.003): look for the browser's credential file on a
  command line. See
  [`credential_access/template_t1555_credentials_from_password_stores_browser_cred_files.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1555_credentials_from_password_stores_browser_cred_files.yml).

## Severity guidance

- LSASS opened with one of the three values: `high`, after the security
  programs you run are left out.
- Hives saved with `reg save`: `high` where no backup job does it, otherwise
  `medium`.
- Burst of failed logons: `medium`. One failed logon is not an alert.
