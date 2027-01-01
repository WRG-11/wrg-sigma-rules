# Pattern 4 -- C2 beaconing network signal

MITRE coverage: T1071.001 (Web Protocols), T1071.004 (DNS).

Detection type: `network_connection` and `dns_query`.

## What it detects

A program on your computer that keeps calling out: a script host that connects
to one web address again and again, or a process that puts data into long DNS
names.

## Canonical detection shape

A Sigma rule has exactly one `logsource`, so each log source below is its own
rule. The documents are separated by `---`. Each base event is followed by the
correlation that counts it.

```yaml
# A script host using a web port -- Sysmon NetworkConnect (event 3, off by default)
title: Script Host Web Connection (Base)
name: script_host_web_base
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationPort:
    - 80
    - 443
    - 8080
    - 8443
    Image|endswith:
    - '\powershell.exe'
    - '\wscript.exe'
    - '\mshta.exe'
    - '\rundll32.exe'
  condition: selection
---
# More than 30 connections from one computer to one host in 30 minutes
title: Script Host Making Repeated Web Connections
correlation:
  type: event_count
  rules:
  - script_host_web_base
  group-by:
  - Computer
  - DestinationHostname
  timespan: 30m
  condition:
    gt: 30
---
# A very long first DNS label -- Sysmon DnsQuery (event 22)
title: Long DNS Label (Base)
name: long_dns_label_base
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName|re: '^[A-Za-z0-9]{32,}\.'
  condition: selection
---
# More than 200 different long names from one process in 5 minutes
title: Many Long Unique DNS Names from One Process
correlation:
  type: value_count
  rules:
  - long_dns_label_base
  group-by:
  - Computer
  - Image
  timespan: 5m
  condition:
    field: QueryName
    gt: 200
```

## Why it works

- One connection from PowerShell proves nothing, so the first correlation counts
  many to the same host.
- DNS tunnelling writes data into the name itself. That gives many different
  names with long first labels. The second correlation counts different names,
  not queries.

## What it misses

- The rhythm. These correlations count events in a window; they do not measure
  that the events come at equal intervals.
- A slow beacon that stays under the count.
- A beacon from a program that is not in the list, or that hides inside a
  browser.
- DNS over HTTPS sent by the program itself, which leaves no DNS event.
- Long names with a hyphen or an underscore in the first label.

## False positives

- Software deployment and license checks that use PowerShell over port 443.
- Monitoring, telemetry and content networks that look up many generated names.

Leave out the full path of the program together with the host name it calls.

## Reference rules from corpus

- [`command_and_control/template_t1071_001_script_host_repeated_web_connections.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/command_and_control/template_t1071_001_script_host_repeated_web_connections.yml)
- [`command_and_control/template_t1071_004_dns_tunneling_exfil_high_volume_unique_subdomain.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/command_and_control/template_t1071_004_dns_tunneling_exfil_high_volume_unique_subdomain.yml)

## Specialisations

- A server named in a report: match its name in `dns_query` or `proxy` instead
  of counting.
- Files sent to a sharing site (T1567): see
  [`exfiltration/template_t1567_exfiltration_over_web_service_mega_anonfiles_host.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/exfiltration/template_t1567_exfiltration_over_web_service_mega_anonfiles_host.yml).

## Severity guidance

- A base event alone: `informational`.
- A burst: `medium`. Deployment and monitoring tools make bursts too.
- A server named in a report: `high`, as long as nobody else uses the address.
