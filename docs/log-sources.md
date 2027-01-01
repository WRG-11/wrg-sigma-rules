# Which log each rule needs

A rule can only match if the log it reads exists. This page lists every log the rules read, whether
the product writes it after a plain installation, and what to turn on if it does not.

"Written by default" means: the product is installed, its logging settings are untouched, and there
is no Sysmon and no EDR. The answers come from vendor documentation read on 2026-12-24. They were not
tried on a machine, and they do not say whether a log reaches your SIEM.

<!-- LOGSOURCE-SUMMARY -->
A stock installation writes the log for 117 of the 389 rules. 29 of those read a field the default format leaves out, so 88 rules can match without a change. 238 need a setting or an agent, and 34 read records that have no standard log.
<!-- /LOGSOURCE-SUMMARY -->

<!-- LOGSOURCES -->
| Log | Rules | Written by default | What to turn on |
|---|---|---|---|
| Web server access log | 61 | yes | Nothing for 37 rules. The other 24 read a request body, a header or a request size that the `combined` format leaves out ([nginx](https://nginx.org/en/docs/http/ngx_http_log_module.html)) |
| Proxy log | 13 | yes | Nothing for 8 rules. The other 5 read a user agent, a referrer, a body or a response header that Squid's own format leaves out ([Squid](http://www.squid-cache.org/Doc/config/logformat/)) |
| Windows Security log | 12 | yes | Nothing ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)) |
| Windows System and Defender logs | 2 | yes | Nothing ([Microsoft](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)) |
| Entra ID sign-in and audit logs | 18 | yes | Nothing. The free edition keeps 7 days ([Microsoft](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention)) |
| Microsoft 365, Azure activity and AWS CloudTrail | 7 | yes | Nothing. Small-business Microsoft 365 plans may have auditing off ([Microsoft 365](https://learn.microsoft.com/en-us/purview/audit-log-enable-disable), [Azure](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log), [AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)) |
| Cloudflare security events | 1 | yes | Nothing. The free plan keeps a sample ([Cloudflare](https://developers.cloudflare.com/waf/analytics/security-events/)) |
| The application's own log | 3 | yes | Nothing, according to the note in each rule |
| Windows process creation | 84 | no | Process creation auditing (event 4688) with the command line. 4 of these rules read a field that only Sysmon or an EDR records ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)) |
| Windows file, registry, network, DNS, driver, library and process-access events | 75 | no | Sysmon with a configuration that records these events. Network and library events are off by default ([Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)) |
| Windows share access and Kerberos ticket events | 2 | no | The audit subcategories for events 5140 and 4769 ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)) |
| Linux process, file, network and DNS events | 37 | no | Audit rules, or an agent that records these events ([audit.rules](https://man7.org/linux/man-pages/man7/audit.rules.7.html)) |
| macOS process events | 4 | no | An agent that records process starts. We found no vendor page for the default |
| Endpoint events on any platform, and file reads | 9 | no | Sysmon, audit rules or an EDR, by platform. File reads need an EDR or file auditing |
| Open WebUI audit log | 11 | no | `AUDIT_LOG_LEVEL`, which is `NONE` by default. Chat paths may also need to be included ([Open WebUI](https://docs.openwebui.com/reference/env-configuration)) |
| Request logs of other applications and databases | 12 | no | The request or query log of that product, named in each rule |
| GitHub audit, Microsoft Graph activity and firewall logs | 4 | no | GitHub Enterprise Cloud for the audit API, a diagnostic setting and Entra ID P1 for Graph, connection logging on the firewall ([GitHub](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization), [Graph](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview)) |
| No standard log | 34 | no standard log | You supply the records. These rules read custom application events, source code, email, blockchain or CI data |
<!-- /LOGSOURCES -->

`python scripts/logsource_table.py` writes the counts and the table from the rule files. A test fails
when they are out of date.

For Open WebUI, and for rules that read a request body or header, [Logs and field
names](application-log-fields.md) has the log settings and the field mapping.
