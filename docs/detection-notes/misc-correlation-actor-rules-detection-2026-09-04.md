# Four Burst Rules: Document Archiving, Wiki Scraping, Script-Host Web Traffic and Public RDP

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1005_archive_or_powershell_on_user_documents_burst](../../resources/examples/collection/template_t1005_archive_or_powershell_on_user_documents_burst.yml) | `d956c59b-b168-5b1e-98bc-cd695e4c2383` | medium | T1005 |
| [template_t1213_002_sharepoint_or_confluence_request_burst](../../resources/examples/collection/template_t1213_002_sharepoint_or_confluence_request_burst.yml) | `50949fc1-d03a-53e8-9a10-5a92039c911c` | medium | T1213.001, T1213.002 |
| [template_t1071_001_script_host_repeated_web_connections](../../resources/examples/command_and_control/template_t1071_001_script_host_repeated_web_connections.yml) | `2ed4ce19-84bc-5e84-988d-e2d2111aff26` | medium | T1071.001 |
| [template_t1133_rdp_logon_burst_from_public_address](../../resources/examples/initial_access/template_t1133_rdp_logon_burst_from_public_address.yml) | `5d7806e0-1c0b-5ed9-831f-fa6c140e4f01` | medium | T1133 |
<!-- /NOTE-RULES -->

Each of these rules counts an event that is ordinary on its own and alerts when it repeats. All four are generic, all four are `medium`, and none of them points to an actor.

## What each rule looks for

| Rule | Event | Alert |
|---|---|---|
| Documents (T1005) | `7z.exe`, `rar.exe`, `winrar.exe` or `powershell.exe` with a user folder (`\Users\`, `\Documents\`, `\Desktop\`) or a `.pst`, `.docx`, `.xlsx` or `.pdf` name on the command line | more than 5 in 10 minutes for one `Image` |
| Wiki (T1213.001, T1213.002) | a web request answered with 200 or 206 whose path contains `/_api/`, `/sites/`, `/wiki/` or `/confluence/` | more than 10 in 10 minutes for one client (`c-ip`) and one `cs-uri-stem` |
| Web traffic (T1071.001) | `powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe` or `rundll32.exe` connects to port 80, 443, 8080 or 8443 | more than 30 in 30 minutes for one `Computer` and one `DestinationHostname` |
| RDP (T1133) | a successful logon 4624 of type 10 from an address outside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and 127.0.0.0/8 | more than 5 in 10 minutes for one `IpAddress` |

## What the counts do not tell you

- **Documents:** the count is per program, not per host. Six hosts that each start PowerShell once on a user folder can raise the alert.
- **Wiki:** the count is per client and page. A scraper that reads each page once does not raise it. Behind a load balancer all visitors can share one `c-ip`.
- **Web traffic:** the count is per computer and destination.
- **RDP:** the rule counts successful logons only. Failed ones are counted by the failed-logon rule in [another note](credential-access-correlation-quartet-detection-2026-09-04.md).

## Ordinary use that matches

- **Documents:** scheduled backup and archive jobs.
- **Wiki:** a page that reloads itself, such as a dashboard.
- **Web traffic:** remote management tools, update checks and deployment scripts.
- **RDP:** staff who connect from home without a VPN.

In the clean Windows recordings this project uses, the documents, web traffic and RDP rules did not match (6,410,875 events from seven machines, counted on 2027-01-01). Those recordings hold no web server log, so the wiki rule is not measured. See [rule-evidence.json](../rule-evidence.json).

## What to do with a hit

1. For the documents rule, group the events behind the alert by host and user first. The rule does not do it.
2. Exclude the backup, management and remote-access systems you know by exact path, account or address.
3. Set the thresholds from your own logs. The numbers above are starting values, not measured limits.

## Where the rules came from

They were written in September 2026 after reports about Medusa (documents), ShinyHunters (wiki), ShadowByt3$, Shai-Hulud and TeamPCP (web traffic) and SafePay (RDP). The detections are generic, so the group tags were removed.

---

*Detection content from WinstonRedGuard (WRG-11).*

References:

- [CISA AA25-071A (Medusa)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a)
- [FBI IC3 CSA 250312 (Medusa)](https://www.ic3.gov/CSA/2025/250312.pdf)
- [FBI PSA I-051526-PSA (ShinyHunters)](https://www.ic3.gov/PSA/2026/PSA260515)
- [Bitdefender: SafePay Ransomware Attacks TTPs](https://www.bitdefender.com/en-us/blog/businessinsights/safepay-ransomware-attacks-ttps)
- [Check Point: SafePay Ransomware](https://www.checkpoint.com/cyber-hub/threat-prevention/ransomware/safepay-ransomware/)
