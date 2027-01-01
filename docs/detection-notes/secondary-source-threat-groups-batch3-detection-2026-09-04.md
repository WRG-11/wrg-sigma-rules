<!--
Companion detection note covering four unrelated Sigma rules that named an actor, the third of three
such notes. Same caveat as in the first two: these are
templated actor-attributed rules built on generic technique detections and secondary/aggregator
sourcing, not vendor-confirmed CVE chains. LAPSUS$ is the one partial exception -- it is
linked to a real 2022 incident (Vodafone Portugal), although that link rests on the group's own
reported Telegram claim rather than on an investigation.
- resources/examples/initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon.yml
- resources/examples/initial_access/template_t1190_exploit_public_facing_application_webshell_spawn.yml
- resources/examples/initial_access/template_t1195_supply_chain_compromise_untrusted_installer_execution.yml
Detection/defense only, no exploit/PoC involved.
-->

# Four More Named-Actor Signatures: LAPSUS$'s Anomalous Logon, NightSpire's and Nova's Webshell Spawn, Xpl0itrs's Unsigned Execution

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1078_valid_accounts_anomalous_remote_interactive_logon`
> - `template_t1190_exploit_public_facing_application_webshell_spawn`
> - `template_t1195_supply_chain_compromise_untrusted_installer_execution`

The last four rules attributed to actors from secondary sources. The first two notes of this series (`secondary-source-threat-groups-batch1-detection-2026-09-04.md` and `secondary-source-threat-groups-batch2-detection-2026-09-04.md`) explain what such an attribution is worth.

## What each rule actually detects

1. LAPSUS$: the shared remote-logon rule (T1078), with a real named incident behind the tag. LAPSUS$ is a MITRE-catalogued group (`G1004`); its references include the 2022 Vodafone Portugal cyberattack (BleepingComputer). The link to LAPSUS$ is weaker than the incident itself: Security Boulevard reports that LAPSUS$ admitted responsibility on its Telegram channel on 24 February 2022, while The Portugal News reported the same day that the group had not yet claimed the attack, so treat the attribution as an actor self-claim. LAPSUS$ had its own file with the same selection under `category: authentication`, which is not a Sigma log source; it is now a tag on `template_t1078_valid_accounts_anomalous_remote_interactive_logon.yml`. That rule matches every network or RDP logon, so it is `level: low`.

2 and 3. NightSpire and Nova (T1190) use the same detection logic as KillSec. KillSec's rule (second note) and these two had the exact same `detection:` block, and since 2026-09-30 they are one rule, `template_t1190_exploit_public_facing_application_webshell_spawn.yml`, with Cl0p and Play as well: a shell process (`cmd.exe`/`powershell.exe`/`bash`/`sh`) spawned from a webserver worker process (`w3wp.exe`/`httpd.exe`/`nginx.exe`). NightSpire is documented (socradar, Picus Security, Barracuda) as an active 2026 ransomware group; Nova is documented (Xcitium, Cyjax) as a rebrand of the earlier RALord RaaS operation. The Nova tag was removed on 2026-12-26: Xcitium lists valid accounts, phishing and external remote services as its ways in, not an exploited application. Nothing in the detection LOGIC distinguishes one actor from another; before the merge the only differences between their files were the `tags:` actor label and the `falsepositives:` prose, not the detection mechanism.

**4. Xpl0itrs — unsigned executable/installer run from a staging directory (T1195, supply chain).** Xpl0itrs is sourced entirely from Dataminr intel briefs (three of them) documenting leak-site claims against Spotify, OpenAI, Treasury, Trustpilot, and RapidFort — claimed breaches, not independently confirmed by a second source in the material available. The detection logic (an unsigned `.exe`/`.msi`/`.dll` run from a Temp/Downloads/Installers path) is a reasonable generic supply-chain/unsigned-payload heuristic, unconnected to any Xpl0itrs-specific technical indicator.

## The detection signals

- #1 (windows/security): `EventID` 4624 or 4625 with `LogonType` 3 or 10, for every account except computer accounts with a source address and the local anonymous logon.
- #2, #3 (process_creation): identical; `ParentImage` ending in a webserver worker binary, `Image` ending in a shell binary.
- #4 (process_creation): `Image` under a Temp/Downloads/Installers path, ending in `.exe`/`.msi`/`.dll`, excluding anything with `Signed: true`.

## Known limitations (per rule)

#1 is one event per logon: a single-event precision narrow standing in for the correlation rule the actor's actual multi-host-credential-reuse signature requires (the comments in the rule file say so). LAPSUS$'s stronger sourcing (a real confirmed incident) does not change the detection logic's limitation: it changes only how much weight to put on the ACTOR label when a hit does occur.

**#2, #3** cannot distinguish a legitimate WAF/APM/monitoring agent's diagnostic shell, or scheduled maintenance scripts, from actual webshell exploitation — same limitation documented for KillSec in the second note. Because THREE actor-labeled rules in this corpus share this identical pattern byte-for-byte, treat the actor attribution on any hit as essentially unsupported by the rule's own logic; the entry vector that let a process reach the webserver worker is where real actor-specific evidence would live, not the webshell-spawn signal itself.

**#4** rests entirely on unconfirmed leak-site claims (per Dataminr's own framing as "claims," not confirmed breaches) — treat both the Xpl0itrs attribution AND the underlying incidents themselves as unverified. The detection logic itself (unsigned execution from a staging path) is sound as a generic heuristic but will fire on any IT-sanctioned unsigned internal tool or portable app.

## What to do with a hit

1. **#1**: search for the same account authenticating from multiple hosts in the surrounding window — same guidance as for AuditTeam in the second note; LAPSUS$'s better-documented history makes this worth prioritizing slightly higher if other indicators align (rapid privilege escalation, MFA-reset activity, social-engineering-flavored help-desk contact).
2. **#2, #3**: investigate the entry vector, not just the webshell-spawn event — this is where evidence distinguishing NightSpire, Nova, KillSec, or an unrelated fourth actor would actually surface.
3. **#4**: verify against your own file reputation/hash tooling before treating a hit as meaningful; do not treat the underlying Xpl0itrs claims as confirmed incidents without independent corroboration.
4. Deploy all four detection rules against the log sources each requires; as with the rules in the first two notes, expect a higher baseline false-positive rate than this corpus's CVE-based rules and treat actor attribution as a hypothesis, not a conclusion.

---

*Detection content from WinstonRedGuard (WRG-11). Generic-technique detections associated with named threat actors via secondary/aggregator sourcing (LAPSUS$ partially excepted — confirmed 2022 incident, attributed by actor self-claim). References: [MITRE ATT&CK: LAPSUS$ (G1004)](https://attack.mitre.org/groups/G1004/), [BleepingComputer: Vodafone Portugal](https://www.bleepingcomputer.com/news/security/vodafone-portugal-4g-and-5g-services-down-after-cyberattack/), [Security Boulevard: LAPSUS$ claim](https://securityboulevard.com/2022/03/all-about-lapsus-what-we-know-about-the-extortionist-group/), [socradar: NightSpire](https://socradar.io/blog/dark-web-profile-nightspire-ransomware/), [Xcitium: Nova/RALord](https://threatlabsnews.xcitium.com/blog/from-ralord-to-nova-how-this-raas-gang-is-wreaking-havoc-worldwide/), [Dataminr: Xpl0itrs leak-site launch](https://www.dataminr.com/resources/intel-brief/xpl0itrs-leak-site-launch/).*
