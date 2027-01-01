# Office Starting a Shell, Old-Plugin Downloads, RDP Logons and the SharePoint Flaw CVE-2026-58644

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_sharepoint_cve_2026_58644_w3wp_shell_spawn_t1190](../../resources/examples/initial_access/observed_sharepoint_cve_2026_58644_w3wp_shell_spawn_t1190.yml) | `11888dcb-4313-53f4-9b1e-2d5a6c61b0d2` | high | T1190, T1059.001 |
| [template_t1566_001_spearphishing_attachment_office_app_child_process](../../resources/examples/initial_access/template_t1566_001_spearphishing_attachment_office_app_child_process.yml) | `602cd161-37b8-53c9-81a2-57f5cdf60413` | medium | T1566.001 |
| [template_t1189_drive_by_compromise_legacy_plugin_ua_payload_fetch](../../resources/examples/initial_access/template_t1189_drive_by_compromise_legacy_plugin_ua_payload_fetch.yml) | `d293170d-5043-5fbe-a080-4351ae3131e0` | medium | T1189 |
| [template_t1021_001_remote_services_rdp_eventid_4624_logontype_10](../../resources/examples/lateral_movement/template_t1021_001_remote_services_rdp_eventid_4624_logontype_10.yml) | `846ef798-a33a-5857-a3c8-5fff979b3b90` | low | T1021.001 |
<!-- /NOTE-RULES -->

Patch SharePoint first: CVE-2026-58644 is exploited, and CISA listed it on 2026-07-16 with a deadline of three days for US federal agencies. One rule covers what happens after that flaw is used. The other three rules are generic and do not point to an actor.

## What each rule looks for

**1. SharePoint worker process that starts a shell (T1190, `high`).** The parent is `w3wp.exe`, and one of these is true:

- the child is `cmd.exe`, `powershell.exe`, `pwsh.exe`, `cscript.exe` or `wscript.exe`;
- the command line contains `-EncodedCommand`, `-enc ` or `-ec `.

The flaw runs the attacker's data inside `w3wp.exe`, so a child process is what it leaves behind. The cited sources print no process record; the rule follows from how the flaw works. A hit shows a shell under IIS, not this CVE. The rule has [its own note](sharepoint-cve-2026-58644-w3wp-shell-spawn-detection-2026-09-04.md).

**2. Office program that starts a shell (T1566.001, `medium`).** `winword.exe`, `excel.exe`, `powerpnt.exe` or `outlook.exe` starts `cmd.exe`, `powershell.exe`, `wscript.exe` or `mshta.exe`.

**3. Download with an old Java, Flash or Silverlight user agent (T1189, `medium`).** The user agent contains `Java/1.`, `Java/6`, `Java/7`, `Shockwave Flash` or `Silverlight`, and the path ends in `.exe`, `.jar`, `.hta`, `.js` or `.vbs`. The proxy must record the user agent, and it must decrypt HTTPS to see it there.

**4. RDP logon (T1021.001, `low`).** Every event 4624 with `LogonType` 10.

## Ordinary use that matches

- **1:** SharePoint administration scripts and web parts that start a shell, and monitoring agents. The rule used to include the compiler `csc.exe`; it was removed on 2027-01-01, because ASP.NET starts it on healthy servers.
- **2:** macro templates of your own that run a script.
- **3:** an old internal Java application that downloads its updates.
- **4:** every administrator who works over RDP.

In the clean Windows recordings this project uses, rules 1, 2 and 4 did not match (6,410,875 events from seven machines, counted on 2027-01-01). The recordings hold no proxy log, so rule 3 is not measured. See [rule-evidence.json](../rule-evidence.json).

## What to do

1. Install Microsoft's update for CVE-2026-58644, then replace the IIS machine keys. Attackers steal them and can come back with them after the update.
2. Block macros in files from the internet, so that a hit on rule 2 is rare.
3. Remove old Java, Flash and Silverlight versions. Their user agents should not appear in your proxy log at all.
4. Filter the RDP rule by known administrators and jump hosts before you alert on it.

## Where the generic rules came from

They were written after reports about INC Ransom (2), Interlock (3) and Anubis (4). The sources were read again in December 2026 and do not describe the matched step: no Office attachment for INC Ransom, no old plugin for Interlock, which tricks visitors into running a PowerShell command, and no RDP for Anubis. Trend Micro does describe spear phishing mail for Anubis, without a process record.

---

*Detection content from WinstonRedGuard (WRG-11). References: [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [Rapid7: CVE-2026-58644](https://www.rapid7.com/blog/post/etr-cve-2026-58644-microsoft-sharepoint-server-unauthenticated-remote-code-execution-vulnerability-exploited-in-the-wild/), [BleepingComputer: INC Ransom](https://www.bleepingcomputer.com/news/security/inc-ransom-threatens-to-leak-3tb-of-nhs-scotland-stolen-data/), [BleepingComputer: Interlock ClickFix](https://www.bleepingcomputer.com/news/security/interlock-ransomware-gang-pushes-fake-it-tools-in-clickfix-attacks/), [TrendMicro: Anubis ransomware](https://www.trendmicro.com/en_us/research/25/f/anubis-a-closer-look-at-an-emerging-ransomware.html).*
