# Repeated Connections to One File-Sharing Host (T1567)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1567_file_sharing_host_burst](../../resources/examples/exfiltration/template_t1567_file_sharing_host_burst.yml) | `df462490-a067-56de-8e9c-33e8e23001a4` | low | T1567, T1567.002 |
<!-- /NOTE-RULES -->

The rule alerts when your Windows hosts connect four times in ten minutes to one of five file-sharing services. It shows connections, not an upload, and it does not point to an actor.

## What it looks for

- **Event:** a network connection (`network_connection`, Windows) whose `DestinationHostname` is `mega.nz`, `anonfiles.com`, `transfer.sh`, `send.bitwarden.com`, `file.io` or a subdomain of one of them.
- **Alert:** at least four such connections from one `Computer` to the same `DestinationHostname` within 10 minutes. The level is `low`.

The count is per computer and destination name. Four computers that each connect once to `mega.nz` do not raise the alert.

## What it misses

- Any other upload service. The list has five names.
- A slow upload, or one large file over a single connection.
- A log without `DestinationHostname`. In the clean Windows recordings this project uses, that field was never filled, so the number of false alerts there could not be measured (see [rule-evidence.json](../rule-evidence.json)).

## Ordinary use that matches

Folder syncs to a personal Mega account, a developer who sends a build through `transfer.sh`, and staff who use Bitwarden Send.

## What to do with a hit

1. Find the hosts and the process behind the connections. The alert groups by destination, so there may be more than one host.
2. Check how much data left, in proxy or flow logs. The rule does not see it.
3. Remove the services your organisation approves, and add the ones it does not.

## Where the rule came from

Until 2026-09-30 this was fourteen files, one for each of fourteen named groups, with the same detection. They became one rule. The group tags were removed after the sources were read again: most of them report stolen data or a leak-site post and name no upload service.

---

*Detection content from WinstonRedGuard (WRG-11). MITRE ATT&CK: [T1567](https://attack.mitre.org/techniques/T1567/).*
