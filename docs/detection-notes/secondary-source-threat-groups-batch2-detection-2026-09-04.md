# Four Generic Rules: Shadow Copy Deletion, Remote Logons, Public RDP and Web Shells

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete](../../resources/examples/impact/template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete.yml) | `977c50e2-39a8-5ea9-bc63-693dd6bc7f9d` | medium | T1490 |
| [template_t1078_valid_accounts_anomalous_remote_interactive_logon](../../resources/examples/initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon.yml) | `fc76de4b-2390-51e2-9139-9de3120d8e1e` | low | T1078 |
| [template_t1133_external_remote_services_anomalous_logontype_10](../../resources/examples/initial_access/template_t1133_external_remote_services_anomalous_logontype_10.yml) | `119fe7d2-73b3-5033-a2af-a62e482e5f9f` | medium | T1133 |
| [template_t1190_exploit_public_facing_application_webshell_spawn](../../resources/examples/initial_access/template_t1190_exploit_public_facing_application_webshell_spawn.yml) | `9cb873bb-dc6c-5c79-9fdc-0bd6e2cd32be` | high | T1190 |
<!-- /NOTE-RULES -->

All four rules match behaviour that many attackers and some administrators share. None of them points to an actor.

## What each rule looks for

**1. Shadow copies or backups deleted, or System Restore turned off (T1490, `medium`).** See [the first note of this series](secondary-source-threat-groups-batch1-detection-2026-09-04.md) for the commands.

**2. Network or RDP logon (T1078, `low`).** Event 4624 or 4625 with `LogonType` 3 or 10. Two things are left out: computer accounts with a source address, and the local anonymous logon. Everything else matches, so this is a list of logons to filter, not an alarm.

**3. RDP logon from a public address (T1133, `medium`).** Event 4624 with `LogonType` 10 whose `IpAddress` is outside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and 127.0.0.0/8. Events without an address (`-`) are left out.

**4. Web server process that starts a shell (T1190, `high`).** The parent is `w3wp.exe`, `httpd.exe`, `nginx.exe`, `php-cgi.exe` or `tomcat7.exe` to `tomcat11.exe`; the child is `cmd.exe`, `powershell.exe`, `pwsh.exe`, `bash.exe` or `sh.exe`. A Tomcat started from a batch file runs as `java.exe` and is missed.

## Ordinary use that matches

- **1:** backup software and machine build scripts.
- **2:** nearly every administrator and service account.
- **3:** staff and vendors who connect over RDP without a VPN.
- **4:** web applications that call a command-line tool, for example to make a PDF, and release scripts that run under the web server account.

In the clean Windows recordings this project uses, none of the four matched (6,410,875 events from seven machines, counted on 2027-01-01; see [rule-evidence.json](../rule-evidence.json)). Those machines are not busy servers, so expect matches for rule 2.

## What to do with a hit

1. **Shadow copies:** check for a backup job, then for mass file writes on the same host.
2. **Logon:** do not act on one event. Look for the same account on several hosts. The [burst rule](t1078-logon-anomaly-cluster-detection-2026-09-04.md) counts logons per account.
3. **Public RDP:** compare the address with your VPN gateways and vendor addresses. If RDP should not be reachable from the internet, close it whatever the alert shows.
4. **Web shell:** look at the command the shell ran and at new files in the web folder, then find the request that started it.

## Where the rules came from

They were written after posts and reports about Stormous, AuditTeam, Blackwater and KillSec. Those sources do not describe the matched behaviour as specific to the group, so the rules carry no group tag.

---

*Detection content from WinstonRedGuard (WRG-11). References: [ransomware.live: Stormous](https://www.ransomware.live/group/stormous), [ransomware.live: AuditTeam](https://www.ransomware.live/group/AuditTeam), [galaxywarden: Blackwater/Shenzhen Gongjin breach](https://www.galaxywarden.com/blog/breach/shenzhen-gongjin-electronics-blackwater-2026-04), [halcyon.ai: KillSec](https://www.halcyon.ai/threat-group/killsec).*
