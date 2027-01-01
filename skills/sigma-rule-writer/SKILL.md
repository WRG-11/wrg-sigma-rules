---
name: sigma-rule-writer
description: Guided sigma detection rule writing from a natural language threat description. Use when the user asks to write a sigma rule, SIEM detection rule, EDR alert logic, or any "detect when X happens" question. Asks clarifying questions (logsource, MITRE ATT&CK TTP, level), drafts YAML via mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__draft_rule, validates via mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__validate_rule, and offers backend conversion.
user-invocable: true
allowed-tools:
  - Read
  - Write
  - Bash(ls *)
  - mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__draft_rule
  - mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__validate_rule
  - mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__convert_rule
---

# Sigma Rule Writer

Guides a SOC analyst, threat-intel responder, or bug-bounty hunter through
writing a validated Sigma detection rule from a plain-English threat
description. The result is a starting point to tune against your own
telemetry, not a production-ready rule.

Trigger when the user says any of:

- "write a sigma rule for X"
- "I need a detection for X"
- "how do I detect X in my SIEM"
- "draft an EDR alert for X"
- "convert this CVE / blog post into a rule"

## Workflow

### Step 1 -- Clarify intent (only ask what is missing)

Collect these inputs before drafting. Ask in plain language; do not dump a
form on the user.

- **Threat behavior** -- what action triggers? (process exec, file write,
  registry mutation, network conn, auth event, cloud API call)
- **Logsource** -- what telemetry sees this? (Windows event log + channel,
  Sysmon EventID, EDR provider, Linux auditd, cloud audit log, network IDS)
- **Platform** -- Windows / Linux / macOS / network / cloud (AWS / Azure /
  GCP / SaaS)
- **MITRE ATT&CK TTP** -- technique ID if known (e.g. T1059.001 PowerShell);
  ask only if the user has not already cited one. The technique must describe
  the event the rule matches, not what the actor does in general
- **Level** -- low / medium / high / critical (default: medium if absent)
  -- the level says what a match proves, not how severe the flaw is: high or
  critical for a trace that normal use does not leave, medium for a rare or
  administrative action, low when an ordinary user action matches too
- **References** -- CVE ID, blog post URL, incident report, prior rule (if
  any). Used in the rule's `references:` block.

Skip questions the user already answered. Inferring from context is fine;
asking the same thing twice is not.

### Step 2 -- Draft via `mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__draft_rule`

Pass the collected inputs as a structured payload. The tool returns a YAML
scaffold conforming to the sigma spec (https://github.com/SigmaHQ/sigma-specification).

The scaffold holds `REPLACE_ME` values. For a starting detection, read the
closest shape in `wrg-sigma://patterns/canonical-5` (encoded command lines,
credential access, trusted system programs, C2 traffic, package installs).

Write a title that says what the rule finds, at most 110 characters, without a
technique number. In a filter use the full path of a program, not its file name
alone: an attacker can use the same name.

Show the YAML to the user. Highlight the `detection:` block specifically and
explain the selection / filter / condition logic in 1-2 sentences.

### Step 3 -- Validate via `mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__validate_rule`

Run validation immediately on the drafted YAML. Surface ALL warnings to the
user, not just errors:

- pySigma parser errors (hard fail)
- best-practices linter warnings, including:
  - `falsepositives_empty` / `falsepositives_placeholder` -- the block is
    missing, or filled only with placeholder text. The drafter deliberately
    emits a `TODO --` placeholder here; replacing it is Step 3 work, not
    something to defer
  - `draft_scaffold_left_in` -- a `REPLACE_ME` value survived from the
    scaffold, so the rule matches the literal placeholder string
  - `condition_default` -- the bare `condition: selection` the scaffold
    produced, which usually means no filter has been thought through yet
  - `references_empty`, `mitre_tag_missing`, `deprecated_pipe_condition`

If validation fails, offer to revise. Do not silently accept warnings.

For a base-rule + correlation-rule pair, the linter judges the correlation
document (the one that alerts), so put `falsepositives:` and `references:`
there rather than on the informational base rule.

### Step 4 -- Offer conversion (opt-in)

Ask whether the user wants the rule converted to their SIEM query language.
Pass the target as `target=`:

- `splunk` -- Splunk SPL
- `elastic` / `elasticsearch` / `kibana` -- Lucene query syntax
- `opensearch` -- OpenSearch Lucene; `opensearch-ppl` -- Piped Processing
  Language (a different language, not an alias)
- `wazuh` -- routed through the Lucene backend, with a caveat in `warnings`

**Apply a processing pipeline for windows/sysmon rules.** Sigma logsource is
abstract taxonomy; without a pipeline the emitted query keeps the field names
but drops the event selection, so a `process_creation` rule matches events of
every type that carries those fields. Pass
`config={"pipeline": "sysmon"}` for Sysmon events, or `windows-audit` when
process events come from the Security log. A list also works. `windows` alone
does not select the event type of a `process_creation` rule. The difference is
visible: only the Splunk query with the `sysmon` pipeline carries `EventID=1`. For Open WebUI rules on its audit log, pass
`config={"pipeline": "open-webui"}`: the log has no `Message` field.

**Correlation rules do not convert on every target.** The Lucene-family
backends (elastic, kibana, wazuh, opensearch) cannot express them and return
`kind: backend_capability_gap`. That is a backend limit, not a defect in the
rule -- do not "fix" the rule in response. Use a target the envelope's `hint`
names (`splunk`, `esql`, `eql`, `opensearch-ppl`; for `value_count` and
`temporal`, not `eql`; for `temporal_ordered`, only `splunk` or `eql`).

**A converted correlation is not automatically the same rule.** Read
`correlation_semantics` in the result before showing the query, and tell the
user about every entry -- a `window_dropped` or `cannot_fire_same_logsource`
query looks fine and alerts on the wrong thing, or never.

Show converted output side-by-side with source sigma YAML.

### Step 5 -- Save the rule (opt-in)

If the user wants the rule saved, ask for a target path. Default suggestion:

```
detections/sigma/<platform>/<ttp-id>_<short-slug>.yml
```

Use `Write` tool with the validated YAML content.

For a public corpus contribution, do not save a generated scaffold as an
`observed_*` rule. That label requires the cited source to establish
attribution, platform, and telemetry manifestation as defined in
`CONTRIBUTING.md`. The source is an incident or campaign report or a published
vulnerability advisory, and the description says which. Without those three
matches, keep the artifact user-local
or label it a generic template candidate; do not invent a source, incident,
or telemetry claim to make it publishable.

## Output discipline

- **Sigma spec compliant** YAML -- pySigma parses without error
- **MITRE ATT&CK tag** -- an `attack.txxxx` entry for each technique the matched
  event shows. If no real technique fits, leave the tag out and tell the user;
  the linter then reports `mitre_tag_missing`
- **References included** -- CVE / blog / incident URL in `references:` block;
  empty `references:` is a smell
- **Falsepositives populated with a real scenario** -- name the benign thing
  that produces this same telemetry (which backup agent, which deployment
  tool, which admin workflow). "Unknown", "N/A" and the drafter's `TODO --`
  placeholder are NOT acceptable: they read as a completed field, so the rule
  ships looking finished while giving the analyst triaging the alert nothing
  to tune on. `validate_rule` reports these as `falsepositives_placeholder`.
  If the rule genuinely has a narrow false-positive surface, one honest entry
  beats three invented ones
- **LLM-safe redaction** -- never leak operator-internal infra: no internal
  hostnames, no internal IP ranges, no employee identifiers; placeholders
  like `<internal-domain>` if the user pastes context that includes them

## Anti-patterns (do not do)

- Drafting without validating (skip Step 3)
- Inventing TTP IDs (always cite a real `Txxxx` or omit the tag)
- Treating a validated generated scaffold as evidence for an `observed_*`
  public contribution
- Wrapping in code comments instead of producing a parseable YAML document
- Adding closure cues ("Hope this helps!", "Let me know if...") -- operator
  drives next step

## Live example

See [`DEMO.md`](../../DEMO.md) (Demo 1-3) for real, captured `validate_rule`
and `convert_rule` output against a corpus rule -- what a passing validation
and a Splunk/Elasticsearch conversion actually look like.
