# WRG Sigma Rules

Three skills for people who write detections in [Sigma](https://github.com/SigmaHQ/sigma), the
open rule format for log events.

| Skill | What it does |
|---|---|
| `sigma-rule-writer` | Turns a description of an attack into a Sigma rule and checks it against a list of common mistakes. |
| `sigma-rule-reviewer` | Reviews a rule you already have: errors, noise, and what a match really proves. |
| `threat-coverage-gap-analyzer` | Reads a folder of Sigma rules and reports which ATT&CK techniques they cover. |

## Try it

- "Write a Sigma rule for a renamed copy of rclone that uploads files from a Windows server."
- "Review the rule in `detections/lsass_access.yml`. Why is it noisy?"
- "Which ATT&CK techniques do the rules in `detections/` cover?"

## What it does not do

- It has no parser. The skills read a rule against a checklist, and say so in the result. To parse
  or convert a rule, use [sigma-cli](https://github.com/SigmaHQ/sigma-cli) or the full version below.
- It does not deploy a rule. Test every rule on your own logs first.

## Data

The plugin is text files. It has no server and no script, and it does not connect to anything or
keep your data. Claude reads the rules you point it to, like any other file in your session.

## The full version

The [GitHub repository](https://github.com/WRG-11/wrg-sigma-rules) has the rules themselves and a
local MCP server that drafts, validates and converts rules with pySigma. Its
[install page](https://github.com/WRG-11/wrg-sigma-rules/blob/main/docs/install.md) has the steps.
Both versions have the same name, so install one of them.

Versions of this plugin before 3.0.0 included that server. From 3.0.0 on, the server is only in the
full version.

## Help

- Questions and wrong results: [open an issue](https://github.com/WRG-11/wrg-sigma-rules/issues).
- Security problems: [report privately](https://github.com/WRG-11/wrg-sigma-rules/security/advisories/new).

MIT license.
