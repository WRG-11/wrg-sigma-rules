---
name: sigma-rule-reviewer
description: Review an existing sigma rule for spec compliance, detection quality, and improvement opportunities. Use when the user pastes a sigma YAML rule, asks "is this rule any good", asks for a code review on a detection, or wants to harden a rule against false positives. Runs pySigma validation, best-practices linter, and produces a structured findings report with concrete fix suggestions.
user-invocable: true
allowed-tools:
  - Read
  - Bash(ls *)
  - mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__validate_rule
  - mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__convert_rule
---

# Sigma Rule Reviewer

Reviews a sigma rule the user already has, produces a structured findings
report, and offers concrete revisions. Companion to `sigma-rule-writer`
(which drafts new rules from scratch).

Trigger when the user does any of:

- Pastes a YAML sigma rule and asks for feedback
- Says "review this detection"
- Says "audit this sigma rule"
- Asks "why is this rule noisy" or "how do I cut false positives"
- Asks to convert an existing rule to another backend (delegate to
  `sigma-rule-writer` Step 4 if user only wants conversion)

## Workflow

### Step 1 -- Accept input

Accept the rule via any of:

- Pasted YAML in the conversation
- File path (use `Read` tool to load)
- Directory path (use `Bash(ls *)` to enumerate + ask which rule)

Echo the rule back to the user verbatim before review. This confirms what
will be reviewed and surfaces any paste-mangling issues (e.g. tab vs space
indentation drift).

### Step 2 -- Validate via `mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__validate_rule`

Run validation and sort the result into three buckets:

- **Errors (hard fail)** -- `schema_errors` and `pysigma_errors`: a required
  field is missing or wrong, or pySigma cannot parse the rule
- **Warnings** -- `linter_warnings`: the rule loads but has quality issues
- **Notes** -- your own observations; the tool does not return any

If `pysigma_available` is false, the parser did not run. Say so in the report.

Two warnings deserve more than a one-line mention in the report, because both
describe a rule that looks finished and is not:

- `falsepositives_placeholder` -- the block is populated with text that says
  nothing tunable ("Unknown", "N/A", a `TODO --` line, boilerplate about
  reviewing before deployment). Do not report this as cosmetic. Ask what
  benign process, path or schedule produces the same telemetry the rule keys
  on, and write that instead.
- `draft_scaffold_left_in` -- a `REPLACE_ME` value survived from the drafting
  scaffold, so the rule matches that literal string and detects nothing.

For a base-rule + correlation-rule pair, the linter judges the correlation
document. `falsepositives:` and `references:` belong there, not on the
informational base rule -- do not report their absence from the base half as
a finding.

The linter cannot judge these. Read the rule for them yourself:

- **Level** -- what does a match prove? `high` or `critical` is for a trace that
  normal use does not leave, `medium` for a rare or administrative action,
  `low` when an ordinary user action matches too.
- **Filters** -- a filter on a file name alone (`Image|endswith: '\tool.exe'`)
  also hides an attacker's program with that name. Use the full path.
- **Fields** -- every field in the detection must exist in the named log source.
- **ATT&CK tag** -- it must describe the event the rule matches, not what the
  actor does in general. Use the sub-technique when one fits.
- **Title** -- it says what the rule finds, without a technique number.

### Step 3 -- Produce structured findings report

Output format (markdown):

```markdown
## Sigma Rule Review: <rule-title>

### Summary
- Status: [PASS / WARN / FAIL]
- Errors: N
- Warnings: M
- Notes: K

### Errors (must fix to ship)
1. [Line X] <description> -- Fix: <concrete suggestion>
...

### Warnings (recommended to fix)
1. [Line X] <description> -- Fix: <concrete suggestion>
...

### Notes
- <observation 1>
...

### Detection logic walkthrough
<1-3 sentence plain-English explanation of what this rule actually detects,
what telemetry it relies on, and one realistic false positive scenario>

### Improvement opportunities
1. <concrete improvement with before/after YAML snippet if useful>
...
```

Do not skip the **Detection logic walkthrough**. It shows the user whether the
rule finds what they think it finds.

### Step 4 -- Offer revisions (opt-in)

If errors or actionable warnings exist, offer to produce a revised version:

- Show side-by-side diff (or unified diff for long rules)
- Annotate each change with the warning it addresses
- Re-run `mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__validate_rule` on the revised version to confirm
  the issue is closed

### Step 5 -- Optional backend conversion

If the user asks for SIEM-specific output, use `mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__convert_rule`
to convert to Splunk, Elastic/Kibana (Lucene, `esql` or `eql`), OpenSearch
(Lucene or `opensearch-ppl`) or Wazuh. Always relay the `warnings` array rather
than only the query.

Three things to get right here:

- For a windows/sysmon rule, pass `config={"pipeline": "sysmon"}`, or
  `windows-audit` when the events come from the Security log. Without a
  processing pipeline the query keeps the field names but drops the event
  selection, so it matches events of every type carrying those fields. The
  response echoes `pipelines_applied`; an empty list on a windows rule means
  the query is broader than the rule intends.
- If the response comes back with `kind: backend_capability_gap`, the rule is
  fine and the backend simply cannot express it -- correlation rules on any
  Lucene-family target (elastic, kibana, wazuh, opensearch). Do not open a
  finding against the rule. Point the user at the targets in the envelope's
  `hint`.
- A converted correlation rule carries `correlation_semantics`. Relay every
  entry: it names where the query stops meaning the rule (for example
  `window_dropped`: "more than 10 in 10 minutes" became "more than 10 in the
  whole search range"; `cannot_fire_same_logsource`: the query can never
  alert). These are findings about the conversion, not the rule.

Conversion and validation are syntax evidence only. They do not establish
semantic equivalence in a deployed SIEM, field mappings, data availability,
or production readiness; label those items unverified unless the operator
supplies environment-specific evidence.

## Output discipline

- **Honest severity** -- do not soften "FAIL" to "WARN" to make the user feel
  better; rule quality is a security control
- **Cite line numbers** -- every finding references a specific line in the
  source rule
- **Concrete fixes** -- never say "consider improving X" without showing
  what "improved X" looks like
- **LLM-safe redaction** -- if the rule contains internal-looking identifiers
  (hostnames, user names, internal CIDRs), flag as a Note (potential leakage)
  but do not transmit them outside the review output

## Anti-patterns (do not do)

- Rewriting the entire rule without showing the original (loss of operator
  decision authority)
- Marking a rule PASS when warnings exist
- Treating parser success or backend conversion as deployed semantic evidence
- Ignoring an empty `falsepositives:` block
- Adding closure cues ("Hope this is helpful!") -- operator drives next step

## Live example

See [`DEMO.md`](../../DEMO.md) for captured output: `validate_rule` (Demo 1),
a query with and without a pipeline (Demo 4), and a correlation rule on a
backend that cannot express it (Demo 5).
