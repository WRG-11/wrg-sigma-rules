---
name: sigma-rule-writer
description: Write a Sigma detection rule from a plain-language description of an attack. Use when the user asks for a Sigma rule, a SIEM or EDR detection, or "how do I detect X", or wants a CVE or an incident report turned into a rule.
user-invocable: true
allowed-tools:
  - Read
  - Grep
  - Glob
---

# Sigma rule writer

The result is a starting point that the user tunes on their own logs, not a production rule.

This plugin has no parser. Never say that a rule was validated or converted here; say which checks
you read it against.

## 1. Collect what is missing

Ask only for what the user has not said and you cannot infer:

- **Behavior**: what happens (process start, file write, registry change, connection, sign-in, API call).
- **Log source**: which log sees it, and whether the user collects that log.
- **Technique**: the ATT&CK ID, if the user knows it.
- **Source**: the CVE, report or incident behind the request.

If the request names a product or a CVE, search
[rules-by-product.md](references/rules-by-product.md) first. When a public rule exists, show its
link and ask whether the user wants to start from it.

## 2. Choose the closest pattern

Read the one that fits. If none fits, write the rule without one.

| The rule looks at | Pattern |
|---|---|
| an encoded or hidden command line | [01](references/patterns/01-command-line-encoded-payload.md) |
| access to memory, credentials or sign-ins | [02](references/patterns/02-credential-access-os-internals.md) |
| a trusted system program used for an attack | [03](references/patterns/03-lolbin-abuse.md) |
| DNS, HTTP or TLS traffic | [04](references/patterns/04-c2-beaconing-network-signal.md) |
| a package install or a dependency | [05](references/patterns/05-supply-chain-compromise.md) |

## 3. Write the rule

Follow the [Sigma specification](https://github.com/SigmaHQ/sigma-specification). Then explain the
selection, the filter and the condition in one or two sentences.

- `level` says what a match proves, not how severe the flaw is: `high` or `critical` for a trace
  that normal use does not leave, `medium` for a rare or administrative action, `low` when an
  ordinary user action matches too.
- `falsepositives` names the harmless thing that leaves the same trace: which backup agent, which
  deployment tool. "Unknown" is not an entry.
- `tags` has a real ATT&CK technique, or none. Do not invent an ID.
- `references` has the source the user gave or one you have read. Do not invent a link.
- `date` is today's date and `id` is a new UUID.
- Leave out internal host names, addresses and user names that the user pasted.

## 4. Check it

Read the rule against [checks.md](references/checks.md). Fix every error. Tell the user about each
warning that stays and why.

Then offer the commands that parse and convert the rule with sigma-cli, if the user has it:

```
sigma check rule.yml
sigma convert -t splunk -p sysmon rule.yml
```

A Windows or Sysmon rule needs a pipeline such as `-p sysmon`. Without it the query keeps the field
names and drops the event type. If the user asks you to write the query by hand, mark it as
hand-written and not tested.

## 5. Save it, if the user wants

Ask for a path. A good default is `detections/sigma/<platform>/<technique>_<short-name>.yml`.
