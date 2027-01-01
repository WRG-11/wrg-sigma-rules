<!--
Companion detection note covering FIVE unrelated ransomware/RaaS-group Sigma rules, each sourced from
a CISA #StopRansomware advisory (or equivalent CISA KEV listing) plus independent vendor corroboration:
- resources/examples/initial_access/template_t1190_exploit_public_facing_application_webshell_spawn.yml
- resources/examples/lateral_movement/template_t1021_001_remote_services_rdp_eventid_4624_logontype_10.yml
- resources/examples/initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon.yml
Advisory sources: CISA AA23-158A (Cl0p/MOVEit) + Mandiant / CISA AA23-352A (Play) + FBI IC3 CSA
231218 / CISA AA23-319A (Rhysida) / CISA AA24-109A (Akira) + Cisco Talos + FBI IC3 CSA 240418 /
Unit42-Palo Alto (RansomHouse).
Detection/defense only, no exploit/PoC reproduced beyond what the advisories already published.
-->

# Five CISA-Advisory Ransomware Groups: Two Shared Detection Shapes Across Five Different Actors

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1021_001_remote_services_rdp_eventid_4624_logontype_10`
> - `template_t1078_valid_accounts_anomalous_remote_interactive_logon`
> - `template_t1190_exploit_public_facing_application_webshell_spawn`

This note covers five distinct ransomware/RaaS operations. Each has its own CISA #StopRansomware advisory or KEV listing plus independent vendor corroboration (Mandiant, Cisco Talos, FBI IC3, Unit42). The detection logic is much less distinct. Three of the five actors (Cl0p, Play, Rhysida) had files with the exact same `detection:` block, and two more (Akira, RansomHouse) build on the same underlying RDP-logon signal. The repetition reflects recurring, group-agnostic TTPs: a web shell started by IIS or another webserver, and RDP-based lateral movement. Unrelated actors converge on them independently. Several CISA advisories cited below call them common tradecraft, not any one group's signature.

## What each group actually does (per the cited advisory)

1. Cl0p (CISA AA23-158A + Mandiant). Best known for the 2023 MOVEit Transfer mass-exploitation campaign, a zero-day SQL injection chain (CVE-2023-34362). It let Cl0p deploy a web shell (`LEMURLOOT`) directly into the compromised MOVEit web application and exfiltrate data from hundreds of victim organizations in a matter of days. It is one of the largest single-vulnerability mass-exploitation events in recent ransomware history. This rule's detection logic targets the resulting web-shell-spawns-a-shell pattern generically, not the MOVEit-specific exploit chain itself.

2. Play (CISA AA23-352A + FBI IC3 CSA 231218). A double-extortion RaaS operation the FBI/CISA jointly attributed to 300+ breached organizations worldwide as of the advisory (Krispy Kreme among the publicly reported victims per BleepingComputer). Gains initial access predominantly via exploited public-facing applications (including FortiOS/FortiProxy and Microsoft Exchange vulnerabilities named in the advisory) and valid accounts, then deploys web shells for follow-on access before ransomware deployment.

3. Rhysida (CISA AA23-319A). A ransomware-as-a-service operation CISA's advisory attributes to opportunistic targeting of education, healthcare, manufacturing, IT and government sectors - notably including an attack on the British Library. Gains initial access via external-facing remote services and phishing: actors log in to VPN access points with stolen valid accounts. The advisory does not describe an exploited public-facing application, so the shared T1190 rule no longer carries the Rhysida tag (removed on 2026-12-26). An earlier version of this note said it did.

4. Akira (CISA AA24-109A + Cisco Talos + FBI IC3 CSA 240418). One of the most active RaaS operations tracked through 2024-2026. It was behind a wave of intrusions via a since-patched Cisco ASA/VPN zero-day, per BleepingComputer's reporting cited in this rule's references. The advisory's broader lesson is that Akira affiliates use standard RDP for lateral movement once inside a network, not an exotic technique. The rule targets exactly that, not the initial-access vulnerability of the moment.

5. RansomHouse (Unit42/Palo Alto + Fortiguard). RansomHouse markets itself as a "professional mediator" between victims and their own security failures, not as a traditional RaaS brand. Unit42's writeup (cited in this rule's references) covers an encryption-scheme upgrade in RansomHouse's toolkit. Initial access commonly involves valid or reused credentials, not a specific exploited CVE. That is why this rule, unlike the other four in this note, targets any successful or failed logon and not a webshell pattern.

## The shared detection shapes

- Cl0p and Play (one shared rule since 2026-09-30, `template_t1190_exploit_public_facing_application_webshell_spawn.yml`, with KillSec and NightSpire): a process attributed to a webserver/app-server parent (`w3wp.exe`, `httpd.exe`, `nginx.exe`) spawns a shell/interpreter child (`cmd.exe`, `powershell.exe`, `bash`, `sh`). This is the generic "web shell got a shell" pattern that can follow an exploited web application. It does not depend on which CVE or exposed application the attacker used.
- Akira (`template_t1021_001_remote_services_rdp_eventid_4624_logontype_10.yml`; the Anubis tag was removed on 2026-12-25, see the separate Anubis note): `EventID: 4624` + `LogonType: 10` (interactive/RDP logon). It flags any successful RDP logon. That is deliberately broad, since the advisory's point is that Akira uses ordinary RDP, not a specific malicious binary.
- RansomHouse (`template_t1078_valid_accounts_anomalous_remote_interactive_logon.yml`; the AuditTeam tag was removed on 2026-12-25): `EventID: 4624 or 4625` (successful OR failed logon) with `LogonType: 3 or 10` (network or RDP), for every account except computer accounts with a source address and the local anonymous logon. Exclusions for `svc_`- and `admin_`-prefixed account names were removed on 2026-12-22: a stolen account with such a name looks exactly like the excluded event.

## Known limitations (per rule)

Cl0p/Play (shared): a legitimate patch-management or vulnerability-scanning tool may spawn a shell on a web-server host during an authorized remediation window. That is expected, documented noise for both. The rule cannot tell it from actual exploitation without a maintenance-window calendar or a known-tool allowlist. The rule does not encode the group-specific initial-access vector (MOVEit's exact CVE for Cl0p, the specific exposed applications named in Play's advisory). It detects the later stage where a web server starts a shell. A hit therefore points to "this generic TTP," not to one of these named groups, unless there is additional corroboration.

Akira: flags every interactive RDP logon, not just malicious ones. This is intentionally broad, because in the advisory's own framing the technique itself is the signal, not a specific tool. Check account and host context before escalating.

RansomHouse: a single event cannot separate one legitimate logon from credential reuse across hosts, so the rule also fires on authorized administrator RDP sessions. The correlation rule for this family counts logons per account and does not require distinct hosts.

## What to do right now

1. All five: none of these rules require a patch, because they detect post-compromise TTPs and not a specific exploited vulnerability. To supplement them, review the cited CISA advisories directly for each group's own IOC list (file hashes, C2 infrastructure, specific exploited CVEs).
2. For the Cl0p/Play shared shape: if your environment already tracks planned patch/maintenance windows, correlate hits against that calendar before triage; this is the single highest-value tuning step for the shared rule.
3. For the Akira/RansomHouse RDP-based signal: expect planned administrator sessions to match. Tune by known jump hosts, source addresses or an exact account list; the rules exclude no account by name prefix.
4. Deploy all five detection rules against process-creation (Cl0p/Play) or Windows security-event (Akira/RansomHouse) log sources as available.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of five CISA-advisory-documented ransomware operations.*

References:

- [CISA AA23-158A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a)
- [Mandiant: MOVEit zero-day data theft](https://www.mandiant.com/resources/blog/zero-day-moveit-data-theft)
- [CISA AA23-352A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-352a)
- [FBI IC3 CSA 231218](https://www.ic3.gov/CSA/2023/231218.pdf)
- [CISA AA23-319A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-319a)
- [CISA AA24-109A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a)
- [Cisco Talos: Akira ransomware](https://blog.talosintelligence.com/akira-ransomware-continues-to-evolve/)
- [Unit42: RansomHouse encryption upgrade](https://unit42.paloaltonetworks.com/ransomhouse-encryption-upgrade/)
