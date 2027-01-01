# Three tools from the Osiris intrusion

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_osiris_t1003_001](../../resources/examples/credential_access/observed_osiris_t1003_001.yml) | `af296c29-87e1-5333-9c27-6035dbbb2ebf` | high | T1003.001 |
| [observed_osiris_t1685](../../resources/examples/defense_impairment/observed_osiris_t1685.yml) | `7d1abfb6-be99-5c82-89f8-799e73e7f206` | high | T1685 |
| [observed_osiris_t1567_002](../../resources/examples/exfiltration/observed_osiris_t1567_002.yml) | `3b0456b6-b334-5227-8ff4-476b246f52ca` | medium | T1567.002 |
<!-- /NOTE-RULES -->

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

Source: [Symantec and Carbon Black -- Osiris](https://www.security.com/threat-intelligence/new-ransomware-osiris).
