# WRG Sigma Rules

[![tests](https://github.com/WRG-11/wrg-sigma-rules/actions/workflows/tests.yml/badge.svg)](https://github.com/WRG-11/wrg-sigma-rules/actions/workflows/tests.yml)
[![release](https://img.shields.io/github/v/release/WRG-11/wrg-sigma-rules)](https://github.com/WRG-11/wrg-sigma-rules/releases)
[![last commit](https://img.shields.io/github/last-commit/WRG-11/wrg-sigma-rules)](https://github.com/WRG-11/wrg-sigma-rules/commits/main)
[![sigma rules](https://img.shields.io/badge/sigma__rules-389-1f6feb)](resources/examples/INDEX.json)
[![license](https://img.shields.io/github/license/WRG-11/wrg-sigma-rules)](LICENSE)
[![python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](requirements.txt)

<!-- METRIC:sigma_rule_count -->389<!-- /METRIC:sigma_rule_count --> Sigma rules for ransomware and threat-actor
activity and for vulnerabilities in AI/LLM applications and MCP servers,
plus an MCP server that drafts, checks and converts Sigma rules.

For detection engineers and incident responders. Rules are starting points to tune; none
is marked stable yet.

- To look up a product or CVE, open [`docs/rules-by-product.md`](docs/rules-by-product.md), for
  example Open WebUI, Flowise, vLLM or Ollama.
- To look up an attack on an AI application, agent or MCP server, open
  [`docs/ai-attack-index.md`](docs/ai-attack-index.md). It also says where a rule is missing.
- To take the files, copy [`rules/`](rules/). It holds 388 files: the 389 in
  [`resources/examples/`](resources/examples/) minus 1 template that repeats the detection of an
  `observed_*` rule. There are <!-- METRIC:tactic_category_count -->16<!-- /METRIC:tactic_category_count --> directories, mostly one per ATT&CK tactic.
- To see what you must log, read [Which log each rule needs](#which-log-each-rule-needs).

[Zircolite's rule packages](https://github.com/wagga40/Zircolite-Rules-v2) already include the
Windows rules from this repository.

## Try the rules on Windows event logs

With [Hayabusa](https://github.com/Yamato-Security/hayabusa/releases) unpacked, run this in its folder:

```bash
git clone https://github.com/WRG-11/wrg-sigma-rules.git
./hayabusa dfir-timeline -d <folder with .evtx files> -r wrg-sigma-rules/rules -w -A -a -m medium -o results.csv
```

The program's file name includes its version. We ran 4.6.1 on 129 log files from a clean Windows 7
machine: 130,028 events, 13 detections.

- `-m medium` also turns off correlation rules that count low events. Drop it to load them and the
  low rules; the same logs then give 217 detections.
- Keep `-A -a`. Without them Hayabusa scanned no log file and reported zero detections.
- Hayabusa does not read a rule's `logsource`, so check the `Channel` column. One of the 13 was a
  Defender rule that matched a HomeGroup event.
- Process rules need Sysmon logs here. Their field names do not match Security event 4688.
- Hayabusa rejects one rule because of a wildcard inside a name.

## The MCP server

It runs under Claude Code, Codex, Cursor and any MCP-capable client.

- `draft_rule` turns a natural-language description into a Sigma YAML scaffold.
- `validate_rule` checks a rule against pySigma plus a best-practice linter.
- `convert_rule` compiles a rule to a Splunk, Elastic, OpenSearch or Kibana query.

This rule looks for a
[renamed copy of Rclone](resources/examples/stealth/observed_silent_ransom_group_t1036_003_renamed_rclone.yml):

```yaml
detection:
  selection_original_name:
    OriginalFileName: 'rclone.exe'
  filter_expected_name:
    Image|endswith: '\rclone.exe'
  condition: selection_original_name and not filter_expected_name
```

`convert_rule` turns it into this for Splunk, and then for Elasticsearch:

```
OriginalFileName="rclone.exe" NOT Image="*\\rclone.exe"
OriginalFileName:rclone.exe AND (NOT Image:*\\rclone.exe)
```

### Install

```bash
git clone https://github.com/WRG-11/wrg-sigma-rules.git
cd wrg-sigma-rules
pip install -r requirements.txt
claude plugin marketplace add .
claude plugin install wrg-sigma-rules@wrg-11
```

That installs the server as a Claude Code plugin. Codex, Cursor and other MCP clients
take the same server; [`docs/install.md`](docs/install.md) has the steps for each and the
notes on which interpreter runs it. Captured output from the tools is in
[`DEMO.md`](DEMO.md).

### Skills

There are three Claude Code skills: `sigma-rule-writer`, `sigma-rule-reviewer` and
`threat-coverage-gap-analyzer`. The Codex package carries its own variants of them.

### Conversion

Conversion runs on pySigma 2.x and targets Splunk SPL, Elastic and Kibana Lucene,
Elastic ES|QL and EQL, OpenSearch Lucene and PPL, plus a `wazuh` target that
reuses the Elasticsearch Lucene backend and says so in its warnings. The
Lucene-family targets cannot express Sigma correlation rules, so `convert_rule`
reports the
<!-- METRIC:correlation_rule_count -->29<!-- /METRIC:correlation_rule_count -->
correlation rules in the corpus as a capability gap and names the backends that
can convert them (`esql` and `eql` are the Elastic route).

Correlation conversions say where the query stops meaning the rule. Valid syntax
is not the same rule: measured on the pinned backends, `opensearch-ppl` drops the
time window of every count correlation, and `eql` has no form for `value_count`
or unordered `temporal` correlations. Each correlation result carries
`correlation_semantics`, the deviations the converter checks for (dropped or
fixed window, unenforced order); see
[Demo 5](DEMO.md#demo-5----correlation-rules-and-where-they-cannot-go).

## The corpus

Every rule lives under `resources/examples/<tactic>/`: one directory per MITRE ATT&CK
Enterprise tactic (v19 names) plus `code_review` for source-code review rules. Each rule
is one of two kinds:

- `template_*`: a canonical detection shape to adapt to your own environment.
- `observed_*`: derived from a specific, cited source: an incident or campaign
  report, or a published vulnerability advisory. A rule based on an advisory does
  not mean the flaw was seen exploited; its description says which one it is.
  `CONTRIBUTING.md` sets the bar these must clear.

The rules hold 388 different detections: 1 `observed_*` rule uses the same logic as a
`template_*` rule. A hit on a `template_*` rule does not say which actor is responsible.

[`resources/examples/INDEX.json`](resources/examples/INDEX.json) enumerates every
rule, and the `wrg-sigma://coverage/mitre-attack-matrix` resource computes the
technique-by-tactic breakdown from the corpus at read time. Some rules add a
prose write-up under [`docs/detection-notes/`](docs/detection-notes/).
[`docs/atlas-mapping.md`](docs/atlas-mapping.md) lists the rules that match a MITRE ATLAS
technique for attacks on AI systems.

### Rule status

This corpus uses Sigma's `status:` field literally rather than aspirationally:

| `status:` | Count | Meaning here |
|---|---|---|
| `test` | <!-- METRIC:status_test_count -->28<!-- /METRIC:status_test_count --> | Rules with a sample that matches an event from a recorded log. CI requires that sample, or the log example in the source, for every one. It shows that the log really has these fields and values, not how often the rule is wrong |
| `experimental` | <!-- METRIC:status_experimental_count -->361<!-- /METRIC:status_experimental_count --> | Both `template_*` and `observed_*` rules; new ones need a sidecar sample, older ones may sit in a tracked exception baseline |
| `stable` | <!-- METRIC:status_stable_count -->0<!-- /METRIC:status_stable_count --> | Unused, deliberately |

The recorded samples are short excerpts from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)
(MIT, Copyright (c) 2021 Open Threat Research Forge), [CAM-LDS](https://doi.org/10.5281/zenodo.18861762)
by M. Landauer et al. (CC BY 4.0; log lines split into fields), the
[Nextron EVTX baseline](https://github.com/NextronSystems/evtx-baseline) (Apache-2.0) and the
regression data of [SigmaHQ](https://github.com/SigmaHQ/sigma). Each sample names its source in `origin_ref`.

`stable` in the Sigma specification means a rule runs in production and is well
tested. Nothing here has earned that, so nothing claims it. Treat every rule as a
starting point to bind to your own logsource and tune; each rule's
`falsepositives:` block names the benign activity to expect first.

### Which log each rule needs

"Stock installation" is our own definition: the product is installed, its logging
settings are untouched, and there is no Sysmon and no EDR. The table follows vendor
documentation read on 2026-12-24. None of it was tried on a machine, and it does not
say whether a log reaches your SIEM.

<!-- LOGSOURCES -->
A stock installation writes the log for 117 of the 389 rules. 29 of those read a field the default format leaves out, so 88 rules can match without a change. 238 need a setting or an agent, and 34 read records that have no standard log.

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
| Windows process creation | 85 | no | Process creation auditing (event 4688) with the command line. 4 of these rules read a field that only Sysmon or an EDR records ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)) |
| Windows file, registry, network, DNS, driver, library and process-access events | 75 | no | Sysmon with a configuration that records these events. Network and library events are off by default ([Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)) |
| Windows share access and Kerberos ticket events | 2 | no | The audit subcategories for events 5140 and 4769 ([Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)) |
| Linux process, file, network and DNS events | 37 | no | Audit rules, or an agent that records these events ([audit.rules](https://man7.org/linux/man-pages/man7/audit.rules.7.html)) |
| macOS process events | 3 | no | An agent that records process starts. We found no vendor page for the default |
| Endpoint events on any platform, and file reads | 9 | no | Sysmon, audit rules or an EDR, by platform. File reads need an EDR or file auditing |
| Open WebUI audit log | 11 | no | `AUDIT_LOG_LEVEL`, which is `NONE` by default. Chat paths may also need to be included ([Open WebUI](https://docs.openwebui.com/reference/env-configuration)) |
| Request logs of other applications and databases | 12 | no | The request or query log of that product, named in each rule |
| GitHub audit, Microsoft Graph activity and firewall logs | 4 | no | GitHub Enterprise Cloud for the audit API, a diagnostic setting and Entra ID P1 for Graph, connection logging on the firewall ([GitHub](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization), [Graph](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview)) |
| No standard log | 34 | no standard log | You supply the records. These rules read custom application events, source code, email, blockchain or CI data |
<!-- /LOGSOURCES -->

`python scripts/logsource_table.py` writes this table from the rule files, and a test
fails when a count changes.

For Open WebUI, and for rules that read a request body or header, [Logs and field
names](docs/application-log-fields.md) has the log settings and the field mapping.

### Resources

- `wrg-sigma://patterns/canonical-5` and `wrg-sigma://patterns/canonical-5/{01..05}`:
  canonical detection-pattern definitions.
- `wrg-sigma://coverage/mitre-attack-matrix`: an ATT&CK coverage rollup computed
  from the corpus at read time. Its `Rules-content SHA-256` identifies the
  exact corpus bytes behind a count, so installed and checkout runtimes can be
  compared without treating different releases as measurement drift.

## Quality and testing

- <!-- METRIC:test_module_count -->62<!-- /METRIC:test_module_count --> Python test
  modules cover rule validation and tool-integration smoke tests.
- pySigma 2.x compatibility is verified against the Splunk, Elasticsearch and
  OpenSearch backend packages.
- CI runs the full suite on Ubuntu and Windows on every push to `main` and every
  pull request against it, and on macOS once a week.
- The Docker CI smoke exchange compares the container coverage resource's
  corpus fingerprint with the checked-out corpus, so an otherwise healthy
  image cannot silently serve stale rule data.
- README counts are stamped from ground truth: a test runs the same check as
  `python readme_stamp.py --check` and fails CI on any drift, so the numbers here cannot silently go stale.
- `python scripts/runtime_identity.py --runtime-root <runtime-path>
  --expect-same-as .` compares an installed Codex runtime with this checkout
  without modifying either.

### Evidence-review audits

These local reports make review queues and conversion boundaries visible. They
are advisory: none promotes a rule, proves an actor attribution, or replaces
reading the cited source.
[`docs/evidence-review-audits.md`](docs/evidence-review-audits.md) lists the
commands and describes each report, its `--json` output and what its numbers
do and do not establish.

## Help and contributing

Questions, false positives and rule ideas go to the
[issue tracker](https://github.com/WRG-11/wrg-sigma-rules/issues). Report a vulnerability
privately, as [`SECURITY.md`](SECURITY.md) describes.

Contributions are welcome. Add YAML under `resources/examples/<tactic>/` with an
ATT&CK mapping in `tags:` (for example `attack.t1071`), the `observed_*` or
`template_*` prefix, and a passing `validate_rule`. Corpus CI rejects broad empty
matches, unsafe regex, unroutable logsource blocks, draft scaffolding and
deprecated aggregation-pipe syntax.

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before submitting an `observed_*` rule.
It says how a rule has to match its cited source.

## Scope

The MCP server runs locally. It does not deploy detections, collect telemetry or
claim that a generated rule is production-ready.

Out of scope:

- A hosted multi-tenant MCP service or remote telemetry collection.
- Automatic deployment or activation of generated detections.
- Marking generic public rules `stable` without production evidence.
- Growing the corpus with uncited, duplicate or merely plausible detections.

## License

MIT; see [`LICENSE`](LICENSE). One license covers both the tooling (`server.py`,
`tools/`, `scripts/`) and the corpus (`resources/`). That is a deliberate choice
for frictionless reuse by SOC teams adapting a rule into their own tooling, over
the attribution-preserving split that some Sigma corpora use.

Runtime dependencies bring in LGPL-2.1/3.0 packages (pySigma and its backends)
alongside MIT, BSD and Apache ones. Importing an LGPL library does not make this
repo's own code LGPL. The `dependency-licenses` CI job carries the re-derivable
list.

## Related projects

- [mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab): a vulnerable-by-design MCP
  server for practising object-level authorization bugs, with Semgrep rules that look for them
- [osint-trust-envelope](https://github.com/WRG-11/osint-trust-envelope): a Python library that limits
  how confident an OSINT result is allowed to look, by source type
- [devguard-scan](https://github.com/WRG-11/devguard-scan): a secret scanner for the browser, the
  command line and CI
- [ai-security-toolkit](https://github.com/WRG-11/ai-security-toolkit): a prompt injection detector, an
  LLM scanner and an LLM firewall in standard-library Python, with two vulnerable labs
- [desktop-automation-mcp](https://github.com/WRG-11/desktop-automation-mcp): an MCP server that
  operates only the Windows application windows named in a policy file
