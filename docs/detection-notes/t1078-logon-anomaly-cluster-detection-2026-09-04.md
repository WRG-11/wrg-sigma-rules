<!--
Companion detection note covering ONE shared Sigma rule: a burst of network or RDP
logons for one account. It was added on 2026-09-04 as three single-actor files with identical
logic, and merged into one rule on 2026-09-30 (its `related` field lists their ids):
- resources/examples/initial_access/template_t1078_remote_logon_burst_per_account.yml
The rule is a Sigma correlation pair (a base event-match rule + a `type: event_count`
correlation document).
Detection/defense only, no exploit/PoC reproduced.
-->

# One Shared Signature, Three Actors: Logon Burst for One Account

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1078_remote_logon_burst_per_account`

Like the T1567, T1486, T1110 and T1071 rules covered in other notes here, this rule replaced single-actor files with the same `detection:` block. There were three.

## The shared detection logic

Base rule (`security` service logsource): `EventID` 4624 (successful logon) or 4625 (failed logon) with `LogonType` 3 (network) or 10 (RemoteInteractive/RDP), for every account except computer accounts with a source address and the local anonymous logon.

**Correlation rule**: the alert fires when the SAME `TargetUserName` produces 4+ of these events within a **15-minute window**. It counts logons. It does not check how many hosts they reach.

## What the filter leaves out

- **Computer accounts with a source address.** Computers log on to each other all the time. A computer logon without a source address stays in, because it cannot be told from a service account.
- **The local anonymous logon.** Windows records it on its own host at start-up.

No account is excluded by its name. Earlier versions left out names that start with `svc_` or `admin_`. Those exclusions were removed on 2026-12-22, because a stolen account with such a name looks exactly like the excluded event.

## Per-actor attribution

- **ShinyHunters** (also covered for a different technique, T1110, in this corpus's `credential-access-correlation-quartet-detection-2026-09-04.md`) — one of this corpus's most consequential extortion actors: AT&T (73M customers), Snowflake-adjacent, and Instructure breaches, a named DOJ federal criminal charge, and FBI PSA I-051526-PSA (2026-05-15).
- **TeamPCP/UNC6780** (also covered for T1071 in `misc-correlation-actor-rules-detection-2026-09-04.md`, and for T1195 in this corpus's vendor-CVE singles note) — this corpus's most heavily-cited actor by reference count, tied to the Megalodon mass GitHub Actions supply-chain attack (5,561+ repositories) and the Mini Shai-Hulud npm worm resurgence.
- **Unknown (tj-actions/reviewdog GHA Supply-chain 2025-03)** (also covered for T1552 and T1567 in this corpus's sibling notes) — the well-documented March 2025 `tj-actions/changed-files` GitHub Action supply-chain compromise (CVE-2025-30066), sourced from Unit42, Wiz, CISA, and StepSecurity — one of the best-documented CI/CD supply-chain incidents in this corpus despite the "unknown" actor label.

## Known limitations

**The rule does not see hosts.** It groups by `TargetUserName` alone. Many logons of one account on one server and logons of a stolen account on many servers look the same to it. An administrator who works through several servers, or a monitoring tool that logs on to many hosts, can pass four logons in 15 minutes.

**A stolen computer account is missed**, because the filter leaves out computer accounts with a source address.

Service accounts are not filtered, so their ordinary scheduled logons can pass the threshold.

**A hit does not point to an actor.** The rule cites no incident and carries no actor tag. The actors above only tell why the three older files were written.

## What to do with a hit

1. Treat any hit as "one account authenticated (or failed to) an unusual number of times within 15 minutes": investigate the account's actual activity across hosts before assuming compromise; this could be legitimate but unusual behavior (an admin doing a multi-server maintenance sweep) as easily as credential reuse.
2. List the service accounts and source hosts you expect before deploying, and tune on that exact list rather than on a name prefix.
3. If your correlation engine supports it, extend this rule's grouping to include host/`ComputerName` diversity (not just `TargetUserName` volume) to tell one account on many hosts from one busy account.
4. Deploy the rule once against `security`-service Windows logon telemetry (EventID 4624/4625).

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of a generic logon burst. References: [FBI PSA I-051526-PSA (ShinyHunters)](https://www.ic3.gov/PSA/2026/PSA260515), [StepSecurity: Megalodon mass GitHub Actions secret exfiltration](https://www.stepsecurity.io/blog/megalodon-mass-github-actions-secret-exfiltration-across-5-500-public-repositories), [Unit42: GitHub Actions supply chain attack](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/), [Wiz: tj-actions/changed-files supply chain attack](https://www.wiz.io/blog/github-action-tj-actions-changed-files-supply-chain-attack-cve-2025-30066), [CISA: tj-actions/changed-files compromise alert](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction).*
