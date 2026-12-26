<!--
Companion detection note for three Osiris Sigma rules:
- resources/examples/credential_access/observed_osiris_t1003_001.yml
- resources/examples/defense_impairment/observed_osiris_t1685.yml
- resources/examples/exfiltration/observed_osiris_t1567_002.yml
Source: https://www.security.com/threat-intelligence/new-ransomware-osiris
-->

# Three tools from the Osiris intrusion

Symantec and Carbon Black described an intrusion that ended with the Osiris ransomware. Each rule covers one tool from that report.

| Technique | Signal | Log source |
|---|---|---|
| T1003.001 | A Mimikatz build named `kaz.exe`, or its SHA-256 | process creation |
| T1685 | The Poortry driver `multia.sys`, or its SHA-256 | driver load |
| T1567.002 | `rclone.exe` connecting to a `wasabisys.com` host | network connection |

## Known limitations

- The first two rules know one file name and one hash each. They miss the same tool rebuilt under another name.
- The T1567.002 rule misses a renamed `rclone.exe`. Backup jobs that use Rclone with Wasabi match it, so its level is medium.
- `kaz.exe` was also used in Inc ransomware attacks. A hit does not name the attacker.
- The sample events are written from the report, not captured.
