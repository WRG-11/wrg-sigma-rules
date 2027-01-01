# Three Burst Rules for Credential Theft: LSASS Memory, Failed Logons and Printer Pages

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1003_001_lsass_memory_repeated_opens](../../resources/examples/credential_access/template_t1003_001_lsass_memory_repeated_opens.yml) | `009c0389-99c6-5961-a32e-1a7448f41128` | medium | T1003.001 |
| [template_t1110_brute_force_high_volume_failed_logons](../../resources/examples/credential_access/template_t1110_brute_force_high_volume_failed_logons.yml) | `7db69aef-0d9d-5fc3-882e-3e683d7320bf` | medium | T1110 |
| [template_t1552_printer_credential_page_burst](../../resources/examples/credential_access/template_t1552_printer_credential_page_burst.yml) | `364580e5-b172-5928-8970-f43b3adb9cac` | medium | T1552 |
<!-- /NOTE-RULES -->

Each rule counts an event that can be ordinary on its own and alerts when it repeats. All three are generic, all three are `medium`, and none of them points to an actor.

## What each rule looks for

**1. One process opens LSASS again and again (T1003.001).** LSASS is the Windows process that holds logon secrets.

- **Event:** Sysmon event 10 with a `TargetImage` ending in `\lsass.exe` and `GrantedAccess` `0x1010`, `0x1410` or `0x1438`. `C:\Windows\System32\MRT.exe` and `C:\Windows\System32\wbem\WmiPrvSE.exe` are left out.
- **Alert:** more than 5 in 5 minutes for one `SourceImage`.
- **Needs:** a Sysmon configuration that records access to LSASS. The default one does not.

**2. Many failed logons from one address (T1110).**

- **Event:** Windows Security event 4625 with `LogonType` 2, 3 or 10.
- **Alert:** more than 10 in 10 minutes for one `IpAddress`.

**3. A printer page that holds credentials or settings, requested again and again (T1552).**

- **Event:** a `POST` to the Kyocera address book, `/ws/km-wsdl/setting/address_book`, or any request to a Lexmark or Dell settings page under `/cgi-bin/dynamic/config/`. Requests with a browser user agent are left out for the settings pages only, because an administrator opens those in a browser. The Kyocera address returns stored SMB and FTP credentials without a login on models with CVE-2022-1026.
- **Alert:** 6 in 10 minutes for one `cs-uri-stem`.
- **Needs:** a proxy or gateway that sees traffic to printers and records the user agent.

## What they miss

- **LSASS:** a tool that opens LSASS once. Five recorded credential dumps did exactly that and did not match. Other access masks are missed too.
- **Failed logons:** guessing that is slow or spread over many addresses.
- **Printer pages:** printers that are reached directly on the local network, and a settings-page script that sends a browser user agent.

## Ordinary use that matches

- **LSASS:** security products and diagnostic tools. Exclude the ones you know by full path.
- **Failed logons:** a user who changed a password while several devices still hold the old one, and many users behind one VPN or NAT address.
- **Printer pages:** inventory tools, and several clients together, because the count is per page and not per client or printer.

In the clean Windows recordings this project uses, the LSASS rule matched once and the failed-logon rule did not match (6,410,875 events from seven machines, counted on 2027-01-01). The recordings hold no proxy log, so the printer rule is not measured. See [rule-evidence.json](../rule-evidence.json).

## What to do with a hit

1. **LSASS:** identify the program in `SourceImage`. If nobody knows it, treat the credentials used on that host as stolen.
2. **Failed logons:** check whether the address is your own VPN or NAT. If it is not, block it, and look for a successful logon from the same address.
3. **Printer pages:** find the client, then close the page. A printer that gives out stored credentials without a login is a problem with or without an attacker.

## Where the rules came from

They were written after reports about DragonForce (LSASS), LAPSUS$, The Gentlemen and ShinyHunters (failed logons), and Shai-Hulud and the `tj-actions/changed-files` compromise (printer pages). The detections are generic, so the group tags were removed.

---

*Detection content from WinstonRedGuard (WRG-11). References: [Trend Micro: DragonForce Ransomware Spotlight](https://www.trendmicro.com/vinfo/us/security/news/ransomware-spotlight/ransomware-spotlight-dragonforce), [Check Point Research: Thus Spoke The Gentlemen](https://research.checkpoint.com/2026/thus-spoke-the-gentlemen/), [FBI PSA I-051526-PSA (ShinyHunters)](https://www.ic3.gov/PSA/2026/PSA260515).*
