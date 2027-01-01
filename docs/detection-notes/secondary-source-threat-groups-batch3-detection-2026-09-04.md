# Remote Logons, Web Shells and Unsigned Programs from Download Folders

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1078_valid_accounts_anomalous_remote_interactive_logon](../../resources/examples/initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon.yml) | `fc76de4b-2390-51e2-9139-9de3120d8e1e` | low | T1078 |
| [template_t1190_exploit_public_facing_application_webshell_spawn](../../resources/examples/initial_access/template_t1190_exploit_public_facing_application_webshell_spawn.yml) | `9cb873bb-dc6c-5c79-9fdc-0bd6e2cd32be` | high | T1190 |
| [template_t1204_002_unsigned_executable_from_download_folder](../../resources/examples/execution/template_t1204_002_unsigned_executable_from_download_folder.yml) | `002bd902-f6ee-54dc-9693-235badec6aaf` | low | T1204.002 |
<!-- /NOTE-RULES -->

The first two rules are explained in [the second note of this series](secondary-source-threat-groups-batch2-detection-2026-09-04.md). This note adds the third one and says which reports led to all three. None of them points to an actor.

## What the third rule looks for

**Unsigned program or library loaded from Temp, Downloads or Installers (T1204.002, `low`).**

- **Event:** a library load (`image_load`, Windows) whose `ImageLoaded` lies under `\AppData\Local\Temp\`, `\Downloads\` or `\Installers\` and ends in `.exe` or `.dll`.
- **Left out:** files with `Signed: true`, and files in the unpack folders of common installers, unless a Windows program loads them.
- **Needs:** Sysmon event 7. The default Sysmon configuration does not collect it.

An `.msi` file is not covered. An attacker who starts a program from a folder named like an installer's unpack folder is missed.

## Ordinary use that matches

Installers, developer tools and any unsigned program a user downloads. In the clean Windows recordings this project uses, the rule matched 230 times in 6,410,875 events from seven machines, counted on 2027-01-01 (see [rule-evidence.json](../rule-evidence.json)). Treat it as a hunting query.

## What to do with a hit

1. Look up the file hash and where the file came from.
2. Check what the program did next: network connections, new start-up entries, child processes.
3. Exclude the unsigned tools you know by exact path and hash.

## Where the rules came from

- **Remote logons:** reports about LAPSUS$ and the Vodafone Portugal attack of February 2022. Security Boulevard says that LAPSUS$ claimed the attack on Telegram; The Portugal News reported on the same day that it had not.
- **Web shells:** reports about NightSpire and Nova. Xcitium lists valid accounts, phishing and remote services as Nova's ways in, not an exploited application.
- **Unsigned programs:** Dataminr briefs about Xpl0itrs, which describe leak-site claims that are not confirmed by a second source.

None of these sources describes a detail that only the named group uses, so the rules carry no group tag.

---

*Detection content from WinstonRedGuard (WRG-11). References: [MITRE ATT&CK: LAPSUS$ (G1004)](https://attack.mitre.org/groups/G1004/), [BleepingComputer: Vodafone Portugal](https://www.bleepingcomputer.com/news/security/vodafone-portugal-4g-and-5g-services-down-after-cyberattack/), [Security Boulevard: LAPSUS$ claim](https://securityboulevard.com/2022/03/all-about-lapsus-what-we-know-about-the-extortionist-group/), [socradar: NightSpire](https://socradar.io/blog/dark-web-profile-nightspire-ransomware/), [Xcitium: Nova/RALord](https://threatlabsnews.xcitium.com/blog/from-ralord-to-nova-how-this-raas-gang-is-wreaking-havoc-worldwide/), [Dataminr: Xpl0itrs leak-site launch](https://www.dataminr.com/resources/intel-brief/xpl0itrs-leak-site-launch/).*
