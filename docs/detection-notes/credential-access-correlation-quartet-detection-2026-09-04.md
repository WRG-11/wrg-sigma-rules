<!--
Companion detection note covering three Sigma correlation rules for six unrelated named actors; two
of the rules are shared (merged 2026-09-30 from single-actor files with identical logic):
- resources/examples/credential_access/template_t1003_os_credential_dumping_lsass_access_mimikatz.yml
- resources/examples/credential_access/template_t1552_printer_credential_page_burst.yml
- resources/examples/credential_access/template_t1110_brute_force_high_volume_failed_logons.yml
All three are Sigma correlation pairs (a base event-match rule + a `type: event_count`
correlation document).
Detection/defense only, no exploit/PoC reproduced.
-->

# Credential-Access Correlation Rules for Six Actors: LSASS Dumping, Failed-Logon Bursts, and Printer-Credential Harvesting

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1003_os_credential_dumping_lsass_access_mimikatz`
> - `template_t1110_brute_force_high_volume_failed_logons`
> - `template_t1552_printer_credential_page_burst`

Correlation-rule-pair detections for six named actors, covering three distinct credential-access mechanisms: LSASS dumping (one actor), failed-logon bursts (three actors, one rule) and printer-credential harvesting (two actors). The Gentlemen and ShinyHunters, and Shai-Hulud and "Unknown", each had byte-identical rules and since 2026-09-30 share one rule per pair.

## What each rule actually detects

1. DragonForce: LSASS memory-access burst (T1003, `process_access`). Base match: a process opening `lsass.exe` with one of three specific `GrantedAccess` masks (`0x1010`, `0x1410`, `0x1438`), access rights consistent with reading LSASS's in-memory credential material, the same technique behind Mimikatz-style credential dumping. Correlation: the SAME `SourceImage` performing more than 5 such accesses within 5 minutes; a single LSASS read can be a legitimate EDR/AV agent or authorized diagnostic tool; a burst from one process is not. DragonForce itself is a well-documented ransomware-as-a-service "cartel" (Barracuda MSP + Trend Micro + Sophos), with a specific citation to the 2025 Co-op and M&S (Marks & Spencer) UK retail breaches.

2. LAPSUS$ (tag removed), 3. The Gentlemen, and 5. ShinyHunters: one failed-logon burst rule (T1110). `template_t1110_brute_force_high_volume_failed_logons.yml` matches `EventID 4625` with `LogonType` 2, 3 or 10 and fires when the same `IpAddress` produces 11 or more failures within 10 minutes (`gte: 11`, `service: security`). LAPSUS$ had a separate file with the same logic under `category: authentication`; that is not a Sigma log source, so it was merged into the shared rule. The LAPSUS$ tag was removed on 2026-12-26: the sources describe bought and stolen credentials, not password guessing; The Gentlemen is a newer ransomware operator (Check Point's research writeup, plus a SystemBC C2 server takedown revealing 1,570 victims) tied to a 2026 Romanian energy-sector breach; ShinyHunters is tied to the AT&T (73M customers), Snowflake-adjacent and Instructure breaches and is the subject of a DOJ criminal charge plus an FBI PSA (I-051526-PSA, 2026-05-15).

**4. Shai-Hulud (npm worm) and 6. Unknown (tj-actions/reviewdog GHA Supply-chain 2025-03) — printer/scanner administrative-credential harvesting (T1552, `proxy`).** The two rules were byte-identical and since 2026-09-30 are one rule, `template_t1552_printer_credential_page_burst.yml`, distinct from this corpus's other Shai-Hulud rules (see `nx-shai-hulud-npm-worm-cluster-detection-2026-09-04.md`): base match is a proxy request whose URI stem hits a printer/scanner administrative-credential endpoint (`/addrbook`, `/kmaddrbook`, `/cgi-bin/dynamic`, `/getPassword`, `/network/smb`, `/getSMBCredentials`, `/scanner/credentials`) — these are real, documented multifunction-printer/scanner API paths that expose stored SMB/network credentials when reached without authentication, EXCLUDING requests carrying an ordinary browser user-agent (so a human clicking through a printer's admin web UI doesn't fire this — the exclusion targets automated/scripted access specifically). Correlation: the same `cs-uri-stem` hit 6+ times within 10 minutes. This is a genuinely narrow, distinctive signature — unlike the identical-across-actors clusters, this one actually encodes a specific technique (harvesting credentials cached on networked printer/scanner devices, a real and somewhat under-appreciated credential-access vector) rather than a generic placeholder. The "Unknown" actor (added 2026-09-04) shares its identity with two other techniques already in this corpus (T1078 and T1567 — see this corpus's T1078-logon-anomaly note and the exfil-host-burst note) and is sourced from Unit42, Wiz, CISA, and StepSecurity covering the March 2025 `tj-actions/changed-files` GitHub Action supply-chain compromise (CVE-2025-30066).

## Known limitations (per rule)

**DragonForce (T1003)** cannot distinguish a malicious LSASS dump from legitimate EDR/AV or authorized ProcDump/Windows-Error-Reporting activity generating the same access-mask pattern — its own falsepositives field names this explicitly; an environment running security tooling that legitimately reads LSASS memory repeatedly needs a process-image allowlist before this rule is deployable without excessive noise.

The Gentlemen/ShinyHunters (T1110) both risk false positives from a user whose cached credentials retry from multiple devices simultaneously after a password change, or from shared egress infrastructure (VPN concentrator, NAT gateway) aggregating many distinct users' failed logons behind one source IP: the rule's falsepositives section name these scenarios explicitly. None of the actor labels can be told apart by this logic, or from any other brute-force attempt: the actor label on a hit reflects only which corpus entry happened to cite this generic technique first, not evidence the SPECIFIC named actor is responsible.

**Shai-Hulud's and the "Unknown" actor's printer-credential rules** need a proxy log source that actually captures internal traffic to printer/scanner management interfaces, which many environments don't route through a monitored proxy at all (multifunction devices are often reached directly on the LAN). Even where it does apply, the user-agent-based browser exclusion is easily defeated by an attacker who simply sets a browser-shaped user-agent string on their scripted request.

## What to do with a hit

1. DragonForce (T1003): treat as a strong credential-theft-in-progress signal once your own EDR/security-tooling processes are excluded; LSASS access-burst from an unrecognized process is high-confidence malicious.
2. The Gentlemen/ShinyHunters (T1110): standard brute-force response; verify against shared-egress/VPN infrastructure before escalating, then rate-limit or block the source; this signature generalizes far beyond any one named actor, so treat a hit as "a brute-force burst occurred," not attribution to a specific group.
3. Shai-Hulud/"Unknown" (T1552): if any networked printer/scanner/MFP in your environment exposes one of the listed admin API paths without authentication, this is a real, fixable exposure independent of whether either specific campaign is present; verify and lock down printer/scanner admin interfaces as a standing hardening item, not just a detection target.
4. Deploy the three rules against the log sources each requires (process_access; Windows `security` logon events for T1110; proxy).

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection across six named-actor credential-access techniques. References: [Barracuda: DragonForce Ransomware Cartel](https://blog.barracuda.com/2025/06/09/dragonforce-ransomware-cartel-vs--everybody), [Trend Micro: DragonForce Ransomware Spotlight](https://www.trendmicro.com/vinfo/us/security/news/ransomware-spotlight/ransomware-spotlight-dragonforce), [MITRE ATT&CK: LAPSUS$ (G1004)](https://attack.mitre.org/groups/G1004/), [Check Point Research: Thus Spoke The Gentlemen](https://research.checkpoint.com/2026/thus-spoke-the-gentlemen/), [The Hacker News: SystemBC C2 server reveals 1,570 victims](https://thehackernews.com/2026/04/systembc-c2-server-reveals-1570-victims.html), [StepSecurity: binding.gyp npm supply chain attack](https://www.stepsecurity.io/blog/binding-gyp-npm-supply-chain-attack-spreads-like-worm), [FBI PSA I-051526-PSA (ShinyHunters)](https://www.ic3.gov/PSA/2026/PSA260515), [Unit42: GitHub Actions supply chain attack](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/), [Wiz: tj-actions/changed-files supply chain attack](https://www.wiz.io/blog/github-action-tj-actions-changed-files-supply-chain-attack-cve-2025-30066).*
