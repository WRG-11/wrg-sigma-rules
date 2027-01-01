<!--
Companion detection note covering FOUR unrelated Sigma rules -- three ransomware/RaaS groups plus one
actively-exploited CVE, each with its own independent vendor/CISA sourcing:
- resources/examples/initial_access/template_t1566_001_spearphishing_attachment_office_app_child_process.yml
- resources/examples/initial_access/template_t1189_drive_by_compromise_legacy_plugin_ua_payload_fetch.yml
- resources/examples/lateral_movement/template_t1021_001_remote_services_rdp_eventid_4624_logontype_10.yml
- resources/examples/initial_access/observed_sharepoint_cve_2026_58644_w3wp_shell_spawn_t1190.yml
Sources: BleepingComputer + Microsoft Security blog (INC Ransom) / BleepingComputer (Interlock) /
BleepingComputer + TrendMicro (Anubis) / CISA KEV + Microsoft's own advisory + Rapid7 (SharePoint CVE-2026-58644).
Detection/defense only, no exploit/PoC reproduced beyond what the sources already published.
-->

# Four more threats: Office programs that start a shell, fake IT tools from Interlock, email attachments from Anubis, and an exploited SharePoint zero-day

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1021_001_remote_services_rdp_eventid_4624_logontype_10`
> - `template_t1189_drive_by_compromise_legacy_plugin_ua_payload_fetch`
> - `template_t1566_001_spearphishing_attachment_office_app_child_process`

Four independently-sourced threats — three ransomware operations and one CVSS-9.8 actively-exploited-as-zero-day SharePoint vulnerability — each targeting a different stage of the intrusion chain (phishing delivery, drive-by payload fetch, lateral movement, remote code execution).

## What each threat actually does

1. INC Ransom (BleepingComputer + Microsoft Security blog, targeting healthcare). A double-extortion ransomware operation Microsoft's own advisory ties to healthcare-sector targeting (NHS Scotland among the publicly reported victims per BleepingComputer). MITRE records phishing as one of its ways in, but neither MITRE nor the pages cited here describe an email attachment, so the T1566.001 rule no longer carries the INC Ransom tag (removed on 2026-12-26). An earlier version of this note described macro-enabled Office documents; no source says that. The rule keeps its file name and id. Its remaining tag is Anubis: Trend Micro describes spear phishing emails with malicious attachments or links.

2. Interlock (BleepingComputer, ClickFix fake-IT-tool lures). A fake verification page, one of them posing as the Advanced IP Scanner site, tells the visitor to run a PowerShell command that downloads the payload. The article does not mention Java, Flash or Silverlight. This rule matches those legacy-plugin User-Agent strings as a generic drive-by pattern; it does not detect the ClickFix step and carries no actor tag.

3. Anubis ransomware (BleepingComputer + TrendMicro, wiper-equipped). An emerging ransomware operation TrendMicro's research (cited in this rule's references) profiles as adding a WIPER capability that destroys files beyond recovery even after a ransom payment, a distinct risk profile from ransomware operations that merely encrypt (the affected files are unrecoverable regardless of payment, mapped separately to T1486 in this rule's own tags). The RDP logon rule no longer carries the Anubis tag (removed on 2026-12-25): neither source mentions RDP or any other lateral movement. An earlier version of this note said both did.

**4. SharePoint Server CVE-2026-58644 (CISA KEV + Microsoft's own advisory + Rapid7, CVSS 9.8).** A real, actively-exploited-as-a-zero-day on-premises SharePoint Server deserialization RCE, confirmed by Microsoft's own advisory and added to CISA's KEV catalog 2026-07-16 with a 3-day remediation deadline for federal agencies — signaling active, urgent exploitation at disclosure time. Post-exploitation activity documented in Microsoft's and CISA's advisories includes IIS machine-key theft and malware deployment. Verification discipline worth noting: this rule's own description explicitly flags that secondary sources DISAGREE on the exact vulnerable endpoint path and webshell filenames — several match the well-known 2025 "ToolShell" SharePoint chain and may be conflated with it rather than confirmed for this specific CVE — and those specifics are deliberately NOT encoded in the detection logic. What IS independently corroborated, and is also simply how this CVE class mechanically works (the deserialization payload executes inside the IIS worker process), is `w3wp.exe` spawning a shell or script-interpreter child, particularly PowerShell with an encoded/obfuscated command flag — a legitimate SharePoint worker process has no normal reason to do either.

## The detection signals

- #1 (process_creation logsource): an Office application (`winword.exe`, `excel.exe`, `powerpnt.exe`, `outlook.exe`) spawning a shell/script-interpreter child (`cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe`) - the classic macro-enabled-document-shells-out pattern.
- #2 (proxy logsource): a request carrying a legacy-plugin User-Agent string (`Java/1.`, `Java/6`, `Java/7`, `Shockwave Flash`, `Silverlight`) AND fetching a payload-shaped URI (`.exe`, `.jar`, `.hta`, `.js`, `.vbs`) - the combination is the discriminator, since either condition alone is common browsing noise.
- #3 (Windows security logsource): `EventID: 4624` + `LogonType: 10` (any successful interactive/RDP logon). Deliberately broad. Since 2026-09-30 it is the same rule as Akira's (`template_t1021_001_remote_services_rdp_eventid_4624_logontype_10.yml`, see companion batch1 note), but without the Anubis tag since 2026-12-25.
- #4 (process_creation logsource): `w3wp.exe` as parent spawning a shell/interpreter child, OR `w3wp.exe` as parent with a command line containing an encoded-PowerShell flag (`-EncodedCommand`, `-enc `, `-ec `) - either condition alone is sufficient.

## Known limitations (per rule)

#1 cannot distinguish this from a signed, macro-enabled internal business template that legitimately shells out to a script for document automation - a real source of noise in environments that still use VBA-based automation workflows.

#2 assumes the log source captures User-Agent strings at the proxy layer; a legacy internal application still running an outdated runtime that legitimately downloads a signed installer or script during a scheduled update is the documented false-positive class - narrow but not impossible in environments with legacy dependencies.

#3 flags every interactive RDP logon, not just malicious ones - same limitation and same mitigation path as this corpus's Akira rule (correlate with account/host context, see companion batch1 note for the same discussion).

#4 deliberately does NOT encode the specific vulnerable endpoint path or webshell filenames some secondary sources report, because this rule's own sourcing found those details unconfirmed/possibly conflated with a prior, different SharePoint exploit chain - a real limitation is that this rule therefore cannot distinguish CVE-2026-58644 exploitation specifically from any other exploitation chain that also reaches code execution through the IIS worker process (including the 2025 ToolShell chain this rule's own description warns may be conflated in other write-ups). SharePoint farm administration scripts or approved third-party web parts that legitimately shell out from the IIS worker process are a documented, if rare, false-positive class - confirm against a known baseline before dismissing a hit as benign, and EDR agents injecting monitoring child processes under IIS worker processes are a similar source of noise.

## What to do right now

1. #4 is the most urgent item in this note: CVE-2026-58644 was added to CISA KEV with a 3-day remediation deadline - patch per Microsoft's advisory immediately if not already applied, independent of whether this rule has fired, since KEV listing means opportunistic scanning against this CVE should be assumed ongoing.
2. #1: if your org still relies on macro-enabled Office automation, verify a signing/allowlist policy exists to distinguish legitimate templates from phishing payloads - this is the root tuning question for reducing #1's noise.
3. #2: audit for browsers/endpoints still running legacy Java/Flash/Silverlight runtimes independent of whether this rule fires; their mere presence is an exposure worth closing.
4. #3's general lesson (shared with Akira in the companion note): if RDP-based lateral movement is a real risk in your environment, invest in the account/host correlation layer both this rule and the Akira rule's own documentation say is the actual fix, not just the single-event signal either rule currently provides.
5. Deploy all four detection rules against the log sources each requires.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of three ransomware operations and one actively-exploited CVE. References: [BleepingComputer: INC Ransom](https://www.bleepingcomputer.com/news/security/inc-ransom-threatens-to-leak-3tb-of-nhs-scotland-stolen-data/), [Microsoft Security: INC ransomware targeting healthcare](https://www.microsoft.com/en-us/security/blog/2024/10/22/microsoft-threat-intelligence-healthcare-ransomware-report-highlights-need-for-collective-industry-action/), [BleepingComputer: Interlock ClickFix](https://www.bleepingcomputer.com/news/security/interlock-ransomware-gang-pushes-fake-it-tools-in-clickfix-attacks/), [BleepingComputer: Anubis wiper](https://www.bleepingcomputer.com/news/security/anubis-ransomware-adds-wiper-to-destroy-files-beyond-recovery/), [TrendMicro: Anubis ransomware](https://www.trendmicro.com/en_us/research/25/f/anubis-a-closer-look-at-an-emerging-ransomware.html), [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [Rapid7: CVE-2026-58644](https://www.rapid7.com/blog/post/etr-cve-2026-58644-microsoft-sharepoint-server-unauthenticated-remote-code-execution-vulnerability-exploited-in-the-wild/).*
