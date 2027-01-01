# Web Shells and Remote Logons: Three Generic Rules from Ransomware Advisories

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1190_exploit_public_facing_application_webshell_spawn](../../resources/examples/initial_access/template_t1190_exploit_public_facing_application_webshell_spawn.yml) | `9cb873bb-dc6c-5c79-9fdc-0bd6e2cd32be` | high | T1190 |
| [template_t1021_001_remote_services_rdp_eventid_4624_logontype_10](../../resources/examples/lateral_movement/template_t1021_001_remote_services_rdp_eventid_4624_logontype_10.yml) | `846ef798-a33a-5857-a3c8-5fff979b3b90` | low | T1021.001 |
| [template_t1078_valid_accounts_anomalous_remote_interactive_logon](../../resources/examples/initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon.yml) | `fc76de4b-2390-51e2-9139-9de3120d8e1e` | low | T1078 |
<!-- /NOTE-RULES -->

These three rules match steps that several ransomware groups share: a web server that starts a shell, and a remote logon. They were written after advisories about Cl0p, Play, Akira and RansomHouse, but a hit does not point to one of them.

## What the advisories describe

- **Cl0p** (CISA AA23-158A, Mandiant) used a zero-day in MOVEit Transfer, CVE-2023-34362, in 2023 and installed a web shell named `LEMURLOOT`.
- **Play** (CISA AA23-352A) gets in through exploited public-facing applications, among them FortiOS and Microsoft Exchange, and through valid accounts. By May 2025 the FBI knew of about 900 affected organisations.
- **Akira** (CISA AA24-109A, Cisco Talos) uses ordinary RDP to move through a network.
- **RansomHouse** (Unit 42) calls itself a "professional mediator". The cited article covers its encryption tool.
- **Rhysida** (CISA AA23-319A) logs in to VPN access points with stolen accounts. The advisory describes no exploited application, so the web shell rule does not stand for it.

## What each rule looks for

**1. Web server process that starts a shell (T1190, `high`).** The parent is `w3wp.exe`, `httpd.exe`, `nginx.exe`, `php-cgi.exe` or `tomcat7.exe` to `tomcat11.exe`; the child is `cmd.exe`, `powershell.exe`, `pwsh.exe`, `bash.exe` or `sh.exe`. Windows only. A Tomcat started from a batch file runs as `java.exe` and is missed. The rule sees the shell, not the exploit that led to it.

**2. RDP logon (T1021.001, `low`).** Every event 4624 with `LogonType` 10.

**3. Network or RDP logon (T1078, `low`).** Event 4624 or 4625 with `LogonType` 3 or 10. Computer accounts with a source address and the local anonymous logon are left out. Accounts whose names start with `svc_` or `admin_` are not, because a stolen account with such a name looks the same.

## Ordinary use that matches

- **1:** web applications that call a command-line tool, and release scripts that run under the web server account.
- **2 and 3:** every administrator who works over RDP, and scheduled service logons. Filter by jump host, source address or an exact account list before you alert on them.

In the clean Windows recordings this project uses, none of the three matched (6,410,875 events from seven machines, counted on 2027-01-01; see [rule-evidence.json](../rule-evidence.json)). Those machines are not busy servers.

## What to do

1. Deploy the web shell rule as an alert. After a hit, read the command the shell ran and look for new files in the web folder.
2. Use the two logon rules as a source for searches and counts. The [burst rule](t1078-logon-anomaly-cluster-detection-2026-09-04.md) counts logons per account.
3. Read the advisories for each group's own hashes, addresses and exploited flaws. These rules do not contain them.

---

*Detection content from WinstonRedGuard (WRG-11).*

References:

- [CISA AA23-158A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a)
- [Mandiant: MOVEit zero-day data theft](https://www.mandiant.com/resources/blog/zero-day-moveit-data-theft)
- [CISA AA23-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-352a)
- [FBI IC3 CSA 231218](https://www.ic3.gov/CSA/2023/231218.pdf)
- [CISA AA23-319A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-319a)
- [CISA AA24-109A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a)
- [Cisco Talos: Akira ransomware](https://blog.talosintelligence.com/akira-ransomware-continues-to-evolve/)
- [Unit42: RansomHouse encryption upgrade](https://unit42.paloaltonetworks.com/ransomhouse-encryption-upgrade/)
