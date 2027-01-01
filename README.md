# WRG Sigma Rules

[![tests](https://github.com/WRG-11/wrg-sigma-rules/actions/workflows/tests.yml/badge.svg)](https://github.com/WRG-11/wrg-sigma-rules/actions/workflows/tests.yml)
[![release](https://img.shields.io/github/v/release/WRG-11/wrg-sigma-rules)](https://github.com/WRG-11/wrg-sigma-rules/releases)
[![sigma rules](https://img.shields.io/badge/sigma__rules-389-1f6feb)](resources/examples/INDEX.json)
[![license](https://img.shields.io/github/license/WRG-11/wrg-sigma-rules)](LICENSE)

<!-- METRIC:sigma_rule_count -->389<!-- /METRIC:sigma_rule_count --> Sigma rules for attacks on AI
applications and MCP servers, for ransomware, and for known threat groups. An MCP server in the same
repository drafts, checks and converts Sigma rules.

The rules are starting points for detection engineers. Read a rule and try it on your own logs before
you turn it on. What was tested, and what was not, is [listed below](#what-was-tested).

## Find a rule

| You have | Open |
|---|---|
| A product or a CVE, such as Open WebUI, Flowise, vLLM or Ollama | [Rules by product](docs/rules-by-product.md) |
| An attack on an AI application, agent or MCP server | [AI attack index](docs/ai-attack-index.md), which also says where a rule is missing |
| A MITRE ATLAS technique | [ATLAS mapping](docs/atlas-mapping.md) |
| A tactic, or you want all files | [`rules/`](rules/), <!-- METRIC:tactic_category_count -->16<!-- /METRIC:tactic_category_count --> directories, mostly one per ATT&CK tactic |
| What we know about one rule | [Evidence for each rule](docs/rule-evidence.md): source, sample, false alerts and log, with the gaps |
| Rule metadata for a script | [`INDEX.json`](resources/examples/INDEX.json) |

## Use the rules

Convert a rule with [sigma-cli](https://github.com/SigmaHQ/sigma-cli). This example writes a Splunk
search for Sysmon data:

```bash
git clone https://github.com/WRG-11/wrg-sigma-rules.git
cd wrg-sigma-rules
sigma convert -t splunk -p sysmon -p splunk_windows rules/stealth/observed_silent_ransom_group_t1036_003_renamed_rclone.yml
```

```
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 OriginalFileName="rclone.exe" NOT Image="*\\rclone.exe"
```

Keep the pipelines (`-p`). Without them the query has no log source or event ID and searches every
event.

To scan Windows event log files, use a tool that reads a rule's `logsource`.
[Zircolite's rule packages](https://github.com/wagga40/Zircolite-Rules-v2) already include our Windows
and Linux rules. Hayabusa does not read `logsource`, so do not point it at `rules/` directly: version
4.6.1 ran our rules on other events too, and that caused 7,680 of 8,103 detections on the clean logs
described below. Hayabusa's authors have a
[converter](https://github.com/Yamato-Security/sigma-to-hayabusa-converter) for this. We have not tried
it on these rules.

### Turn on the log first

<!-- LOGSOURCE-SUMMARY -->
A stock installation writes the log for 117 of the 389 rules. 29 of those read a field the default format leaves out, so 88 rules can match without a change. 238 need a setting or an agent, and 34 read records that have no standard log.
<!-- /LOGSOURCE-SUMMARY -->

[Which log each rule needs](docs/log-sources.md) has the full table and the setting to change.

## What was tested

| Question | Answer |
|---|---|
| Does each rule match an event it should? | A test checks every rule that has a sample event. 383 of the 389 rules have one |
| Do the `observed_*` rules say what their source says? | 263 of the 264 were compared with the text of a source they cite, and the errors found were corrected. This was not a human review. The [records](docs/source-reviews/) say what each source supports |
| Was the matching event recorded in a real log? | For 34 rules. For 6 more, the cited source prints the command or request. The other samples were written by hand or do not say where they come from |
| Do the Flowise and Open WebUI rules match what those programs log? | We sent harmless test requests to Flowise 3.0.13 and Open WebUI v0.9.5 on our own machine. 43 of the 47 rules were tried, and 42 matched every line they should. The [log settings](docs/application-log-fields.md) matter: by default some of these lines are not written |
| How noisy are the rules on clean Windows machines? | 423 detections from 17 rules, all `low` or `medium`, in the logs of seven machines. 136 other rules stayed silent, and 236 could not be measured there. 230 detections come from one rule about unsigned programs in Temp, Downloads and Installers folders |
| How noisy are they on Linux, web server, proxy, cloud or application logs? | Not measured. We have no clean recordings of these |
| Were the queries run in Splunk, Elastic or another SIEM? | No |
| Did a rule catch an attack in production? | We know of no case |

The clean logs are the seven machines of the [Nextron EVTX
baseline](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) v0.8.5, scanned on
2027-01-02. Two programs gave the same 423 detections: our own evaluator, and Hayabusa 4.6.1 after we
removed detections on the wrong event type.

### Rule status

| `status` | Rules | What it means here |
|---|---|---|
| `test` | <!-- METRIC:status_test_count -->31<!-- /METRIC:status_test_count --> | The rule matches an event from a recorded log. That shows the log has these fields and values, not how often the rule is wrong |
| `experimental` | <!-- METRIC:status_experimental_count -->358<!-- /METRIC:status_experimental_count --> | Everything else |
| `stable` | <!-- METRIC:status_stable_count -->0<!-- /METRIC:status_stable_count --> | Not used. In Sigma it means the rule runs in production, and we have no proof of that |

## How the rules are organized

There are two kinds of rules. The file name says which one you are reading.

- `observed_*` rules come from one cited source: an incident report, a campaign report or a
  vulnerability advisory. An advisory does not mean that anyone was attacked. The rule's description
  says which kind of source it has.
- `template_*` rules describe a common technique. Adapt them to your environment. A match does not
  tell you who the attacker is.

You edit rules in [`resources/examples/`](resources/examples/). `rules/` is the copy to use, and it
holds 388 files: the 389 in [`resources/examples/`](resources/examples/) minus 1 template that repeats
the detection of an `observed_*` rule. The rules hold 388 different detections: 1 `observed_*` rule
uses the same logic as a `template_*` rule.

Where a rule skips a known program, it checks the full path if that program has one. If it can only check
the name, its description says so.

Some rules have a longer explanation in [`docs/detection-notes/`](docs/detection-notes/).

## The MCP server

The server gives an MCP client, such as Claude Code, Codex or Cursor, three tools:

- `draft_rule` makes a rule outline from a description in plain language.
- `validate_rule` checks a rule with pySigma and with our own style checks.
- `convert_rule` turns a rule into a query for Splunk, Elastic, Kibana or OpenSearch.

For example, this is the detection of a rule for a
[renamed copy of Rclone](resources/examples/stealth/observed_silent_ransom_group_t1036_003_renamed_rclone.yml):

```yaml
detection:
  selection_original_name:
    OriginalFileName: 'rclone.exe'
  filter_expected_name:
    Image|endswith: '\rclone.exe'
  condition: selection_original_name and not filter_expected_name
```

`convert_rule` without a pipeline returns this for Splunk, then for Elasticsearch:

```
OriginalFileName="rclone.exe" NOT Image="*\\rclone.exe"
OriginalFileName:rclone.exe AND (NOT Image:*\\rclone.exe)
```

### Install

You need Python 3.12 or later. For Claude Code:

```bash
git clone https://github.com/WRG-11/wrg-sigma-rules.git
cd wrg-sigma-rules
pip install -r requirements.txt
claude plugin marketplace add ./
claude plugin install wrg-sigma-rules@wrg-11
```

The plugin also installs three skills: `sigma-rule-writer`, `sigma-rule-reviewer` and
`threat-coverage-gap-analyzer`. [`docs/install.md`](docs/install.md) has the steps for Codex, Cursor
and other clients. [`DEMO.md`](DEMO.md) shows output from each tool.

The server runs on your computer. It does not deploy rules or collect logs.

### Limits of the conversion

- <!-- METRIC:correlation_rule_count -->29<!-- /METRIC:correlation_rule_count --> rules are correlation
  rules, which count or order several events. Lucene queries cannot express them, so Elastic and Kibana
  need ES|QL or EQL, and OpenSearch needs PPL.
- A converted correlation can mean less than the rule. OpenSearch PPL drops the time window of every
  counting rule, and EQL cannot express two of the four correlation types used here. `convert_rule`
  lists such differences in its result; [Demo 5](DEMO.md#demo-5----correlation-rules-and-where-they-cannot-go)
  shows one.
- The `wazuh` target returns an Elasticsearch query with a warning. There is no separate Wazuh backend.

## Help and contributing

Report a false positive, a missed attack or a question in the
[issue tracker](https://github.com/WRG-11/wrg-sigma-rules/issues). Report a vulnerability privately, as
[`SECURITY.md`](SECURITY.md) describes.

To add or change a rule, read [`CONTRIBUTING.md`](CONTRIBUTING.md) first. New rules need a cited source
or a clear technique, an ATT&CK tag and a sample event. We do not accept rules that are only plausible.

The maintainers' reports on sources, duplicates and conversions are described in
[evidence-review audits](docs/evidence-review-audits.md).

## License and credits

The rules and the code are under the [MIT license](LICENSE). pySigma and its backends, which the server
uses, have LGPL licenses.

Recorded sample events come from these projects. Each sample names its source in `origin_ref`.

- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), MIT, Copyright (c) 2021 Open
  Threat Research Forge
- [CAM-LDS](https://doi.org/10.5281/zenodo.18861762) by M. Landauer et al., CC BY 4.0; log lines split
  into fields
- [Nextron EVTX baseline](https://github.com/NextronSystems/evtx-baseline), Apache-2.0
- [Splunk attack_data](https://github.com/splunk/attack_data), Apache-2.0
- the regression data of [SigmaHQ](https://github.com/SigmaHQ/sigma)

Related: [mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab) is a deliberately vulnerable MCP
server for practising some of the attacks these rules look for.
