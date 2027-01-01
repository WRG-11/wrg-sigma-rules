# Burst of Network or RDP Logons for One Account (T1078)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1078_remote_logon_burst_per_account](../../resources/examples/initial_access/template_t1078_remote_logon_burst_per_account.yml) | `7f5c87e2-ae14-56fd-b6f9-dd0c449f9a45` | low | T1078 |
<!-- /NOTE-RULES -->

The rule alerts when one account has four network or RDP logons within 15 minutes, successful or failed. Ordinary service accounts and administrators pass that number, so the level is `low`: use it to look up an account, not as an alarm.

## What it looks for

- **Event:** Windows Security event 4624 (logon) or 4625 (failed logon) with `LogonType` 3 (network) or 10 (RDP).
- **Alert:** at least four of them for the same `TargetUserName` within 15 minutes.

## What the filter leaves out

- **Computer accounts with a source address.** Computers log on to each other all the time. A computer logon without a source address stays in.
- **The local anonymous logon.** Windows records it on its own host at start-up.

No account is left out because of its name. Exclusions for names that start with `svc_` or `admin_` were removed on 2026-12-22, because a stolen account with such a name looks exactly the same.

## What it misses

- **Hosts.** The rule counts logons, not machines. Four logons on one server and one logon on each of four servers look the same.
- **A stolen computer account**, because of the filter above.

## Ordinary use that matches

A service account that logs on over the network on a schedule, an administrator who works through several servers, and a monitoring tool. In the clean Windows recordings this project uses, the rule did not match (6,410,875 events from seven machines, counted on 2027-01-01; see [rule-evidence.json](../rule-evidence.json)). A busy domain controller is a different case and is not measured.

## What to do with a hit

1. List the hosts and source addresses behind the logons. One account on many hosts is worth more attention than one busy account.
2. Exclude known service accounts and source addresses by exact value, not by a name prefix.
3. If your SIEM can count distinct values, count distinct hosts per account as well.

## Where the rule came from

Until 2026-09-30 this was three files, written after reports about ShinyHunters, TeamPCP and the `tj-actions/changed-files` compromise of March 2025, with the same detection. They became one rule that cites no incident.

---

*Detection content from WinstonRedGuard (WRG-11). MITRE ATT&CK: [T1078](https://attack.mitre.org/techniques/T1078/).*
