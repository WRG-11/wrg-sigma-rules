# JDownloader, Play and Threat-Intelligence Lookup Rules: what they can tell you

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_unknown_supply_chain_2026_05_t1036_005](../../resources/examples/stealth/observed_unknown_supply_chain_2026_05_t1036_005.yml) | `ee545b17-b3cb-5a2b-855a-4e42ffbc15a7` | high | T1036.005 |
| [observed_play_t1021_002](../../resources/examples/lateral_movement/observed_play_t1021_002.yml) | `ae84d470-e68f-5cf2-85f2-475f8d18a8ba` | high | T1021.002 |
| [template_t1681_threat_intel_lookup_dns](../../resources/examples/reconnaissance/template_t1681_threat_intel_lookup_dns.yml) | `e794c455-fa53-5332-8cc3-8c8ad888b563` | low | T1681 |
| [template_t1036_005_masquerading_match_legitimate_name_anomalous_path](../../resources/examples/stealth/template_t1036_005_masquerading_match_legitimate_name_anomalous_path.yml) | `7f460b66-5960-575e-8c4d-8be90a222317` | medium | T1036.005 |
<!-- /NOTE-RULES -->

Until 2026-12-26 all three rules matched generic behavior that their reports do not describe.
The first two now match something their report names. The third names no actor any more. The
generic logic of all three is still in the `template_*` rule for each technique.

## What each rule actually detects

JDownloader site compromise, T1036.005. BleepingComputer looked at the changed Linux
installer of May 2026. It installs `systemd-exec` in `/usr/bin`, copies its main payload to
`/root/.local/share/.pkg` and writes `/etc/profile.d/systemd.sh`. The rule matches a write to
any of these three paths. It does not cover the Windows installer: the report describes a
Python remote access tool there and gives two server names, but no file names.

The earlier logic, Windows system program names outside the Windows folders, is in
`template_t1036_005_masquerading_match_legitimate_name_anomalous_path.yml`. It judges six of
the names by file name as well, because a copy may carry no `OriginalFileName`. It skips
`C:\Windows\WinSxS\`, so a fake system process started there is missed, and it expects
Windows in `C:\Windows`. That condition matched nothing in clean logs of two machines, a
Windows 11 client and a Windows Server 2022 domain controller (2,187,202 events). In those
logs `svchost.exe` started 366 times, `csrss.exe` 6 times and the other four names 3 times
each, so the result says little about anything but `svchost.exe`. Of the 192 attack
recordings in the SigmaHQ repository it matched one, a fake `svchost.exe`.

Play ransomware, T1021.002. CISA advisory AA23-352A lists the SHA-256 of a custom Play build
of `psexesvc`, the service program PsExec copies to a remote computer. The rule matches that
hash in process logs. It needs SHA-256 logging and catches that one build only: a new build
has another hash, and the rule stays silent. The earlier rule
counted opens of administrative shares, which the advisory does not mention.

Threat-intelligence lookup, T1681. The rule matches DNS queries for malware-analysis sites
from a program that is not a browser. It used to carry an APT45 tag. The report cited for it
says APT45 sent an AI model thousands of prompts to analyse CVEs; it does not mention
these sites or any DNS activity, so the tag and the link are gone. Since 2027-01-01 the file has a `template_` name.

Neither of the first two rules has been tried on a recorded attack.

## Operational handling

1. JDownloader and Play: treat a hit as a likely compromise. Check the file and its hash first.
2. Threat-intelligence lookup: expect hits from security tools and research scripts. A hit
   points to no actor. List your own tools before alerting.
3. No hit proves nothing. The first two rules know one build each.

---

*Detection content from WinstonRedGuard (WRG-11). Sources: [BleepingComputer: JDownloader site hacked](https://www.bleepingcomputer.com/news/security/jdownloader-site-hacked-to-replace-installers-with-python-rat-malware/),
[CISA AA23-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-352a),
[MITRE ATT&CK: SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
and [MITRE ATT&CK: Obtain Capabilities](https://attack.mitre.org/techniques/T1588/).*
