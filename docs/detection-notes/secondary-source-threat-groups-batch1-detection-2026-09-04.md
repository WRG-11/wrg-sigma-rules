<!--
Companion detection note covering FOUR unrelated named-actor Sigma rules, grouped for authoring
efficiency. Unlike this corpus's CVE/vendor-disclosure rules, these are templated "breach intel
signature" entries: a named threat actor mapped to ONE generic MITRE technique, sourced primarily
from secondary/aggregator threat-intel sites (socradar, ransomware.live, cyberpress) rather than
CISA/first-party-vendor advisories -- the source-quality difference from this corpus's primary-sourced CVE
notes is deliberately called out below, not glossed over.
- resources/examples/execution/observed_crpxo_t1204_002.yml
- resources/examples/impact/template_t1657_financial_theft_extortion_crypto_mixer_payout.yml
- resources/examples/impact/template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete.yml
- resources/examples/impact/template_t1491_defacement_web_root_content_modification.yml
Detection/defense only, no exploit/PoC involved -- these are generic technique detections
associated with named actors via breach-catalog attribution, not actor-specific TTP research.
-->

# One actor-specific rule and three generic ones: CRPxO's script folder, Coinbase Cartel's mixer egress, Dire Wolf's shadow-copy wipe, and a web-root write rule

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete`
> - `template_t1491_defacement_web_root_content_modification`
> - `template_t1657_financial_theft_extortion_crypto_mixer_payout`

Four Sigma rules. Since 2026-12-26 the CRPxO rule matches a folder name that a vendor report describes. The other three detect a generic technique (egress to mixer infrastructure, shadow-copy deletion, web-root file writes). Coinbase Cartel and Dire Wolf are attached to theirs through a breach catalog, not through behavior that only they show, and the fourth names no actor.

## What each rule actually detects

1. CRPxO - a script started from the `sys32data` folder (T1204.002). Aryaka describes the chain: a ZIP file with an OnlyFans lure holds a shortcut, the shortcut creates `%APPDATA%\sys32data`, saves `loader.vbs` there and runs it with `wscript`. The later Python stages use the same folder. The rule matches `wscript` or Python with that folder in the command line. Until 2026-12-26 it matched any downloaded program started by a browser; that logic is still in the T1204 template.

2. Coinbase Cartel - network egress to known cryptocurrency mixer/exchange infrastructure (T1657). Coinbase Cartel is documented (Bitdefender, Fortiguard, socradar, Infostealers.com) as an extortion group whose initial access chain runs through infostealer-harvested credentials, with a claimed 100+-company spree. The rule's actual detection logic is a static domain allowlist of known mixer/no-KYC-exchange infrastructure (Tornado Cash, Blender.io, ChipMixer, Wasabi Wallet and others) - this is the same "known-bad infrastructure" detection shape as this corpus's OFAC-sanctioned-address rules, generalized from a single address to a domain list, and is not specific to Coinbase Cartel's own operations at all; any actor or legitimate researcher reaching the same infrastructure fires identically.

3. Dire Wolf: Volume Shadow Copy deletion via the standard three tools (T1490). Dire Wolf is a newer ransomware group (CSOonline reports a Singapore government alert naming it as targeting global tech/manufacturing firms specifically). The detection logic is the textbook `vssadmin`/`wmic`/`wbadmin` shadow-copy-deletion command pattern used by essentially every ransomware family for at least a decade. This is a near-universal ransomware-impact signature, not evidence specific to Dire Wolf. Since 2026-09-30 it is part of a shared rule (`template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete.yml`).

4. Web-root file writes outside the legitimate webserver process (T1491, defacement). This rule's SOLE incident source is a single X.com/Twitter post from a dark-web-monitoring account, the weakest sourcing basis of the four rules in this note. The detection logic (a write to a common web-root path ending in a server-executable extension, excluding writes attributed to the webserver process itself) is a reasonable generic defacement-detection pattern, but the post reports a claimed website hack and data leak by Nullsec Nigeria and does not mention defacement. The rule therefore carries no actor tag.

## The detection signals

- #1 (process_creation): `Image` ending in `wscript.exe`, `python.exe` or `pythonw.exe` with `\sys32data\` in the command line.
- #2 (network_connection): `DestinationHostname` containing any of a ~14-entry mixer/exchange domain list.
- #3 (process_creation): `vssadmin.exe`/`wmic.exe`/`wbadmin.exe` with a command line containing `delete shadows`, `shadowcopy delete`, or `delete catalog`. Since 2026-12-27 the shared rule also matches `reg add` commands that turn System Restore off. That part comes from this corpus's T1490 template, not from the Dire Wolf sources.
- #4 (file_event): `TargetFilename` under a common web-root path ending in a server page extension, EXCLUDING writes attributed to `w3wp.exe`/`httpd.exe`/`nginx.exe` themselves.

## Known limitations (per rule — read together, they share one root cause)

Rules #2 to #4 share the same structural limitation: the detection pattern is generic. A hit on any of them is evidence that the GENERIC technique occurred. It is not, by itself, evidence that Coinbase Cartel or Dire Wolf is responsible. Dozens of unrelated actors (and, in #3's case, essentially every modern ransomware family) produce the identical observable pattern. Treat a hit as "this generic technique fired," and use the corpus's own actor tagging as a hypothesis to investigate, not a conclusion the rule itself proves.

#1 knows one folder name, so a build that uses another one is missed. It has not been tried on a recorded infection.

#2 will also fire on legitimate blockchain-research, compliance or OFAC-screening traffic reaching the same mixer infrastructure - same caveat as this corpus's dedicated sanctioned-address rules (see `ofac-sanctioned-crypto-addresses-lazarus-lockbit-detection-2026-09-04.md`).

#3 is a well-known, heavily-documented pattern; legitimate backup/DR software and IT admins performing scheduled shadow-copy cleanup are a real and common source of noise. Correlate with other impact-stage indicators (mass file rename/encryption, ransom-note drops) before escalating on this alone.

#4 rests on a single social-media post as its entire evidentiary basis. This is the weakest-sourced rule in this batch. A hit does not point to any actor; the detection logic is generic.

## What to do with a hit

1. Do not treat actor attribution from rules #2 and #3 as confirmed: each detects a generic technique associated with a named group via secondary reporting, not a unique fingerprint.
2. #1: look at the files in `sys32data` and at the startup entries of that user. Aryaka describes a Run value named `WindowsHealthMonitor` and a `System32.vbs` file in the Startup folder.
3. #2: cross-check the destination against your own compliance/research-tooling inventory before treating as an incident.
4. #3: correlate with other ransomware-impact-stage signals; do not escalate on shadow-copy deletion alone without corroborating activity.
5. #4: given the single-source basis, treat a hit primarily as "unexpected web-root write outside the webserver process", a real signal worth investigating on its own technical merits.
6. Deploy all four detection rules against the log sources each requires; expect a higher baseline false-positive rate than this corpus's CVE-based rules, since none of these key on a vendor-confirmed, patch-verifiable indicator.

---

*Detection content from WinstonRedGuard (WRG-11). One actor-specific detection and generic-technique detections associated with named threat actors via secondary/aggregator sourcing. Read alongside this corpus's higher-confidence, vendor/CISA-sourced rules, not as equivalent to them. References: [Aryaka: crpx0 ransomware](https://www.aryaka.com/blog/crpx0-ransomware-multi-stage-attack/), [Bitdefender: Coinbase Cartel](https://businessinsights.bitdefender.com/coinbase-cartel-ransomware-group-extortion-tactics), [CSOonline: Dire Wolf](https://www.csoonline.com/article/4042182/singapore-issues-critical-alert-on-dire-wolf-ransomware-targeting-global-tech-and-manufacturing-firms.html), [X.com/DarkWebInformer status (Nullsec Nigeria)](https://x.com/DarkWebInformer/status/2053566951088103805).*
