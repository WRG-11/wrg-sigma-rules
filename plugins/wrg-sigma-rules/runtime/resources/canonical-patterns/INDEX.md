# WRG Canonical Sigma Detection Patterns

Five starting shapes for a new Sigma rule. Pick the one that looks at the same
log as your rule, copy its YAML, and replace the values with yours.

Each page says what the shape finds, what it misses, which ordinary activity
matches it too, and which rules of this corpus use it.

## Pattern overview

| # | Pattern | ATT&CK techniques | Log source |
|---|---|---|---|
| 1 | [Command-line encoded payload](./01-command-line-encoded-payload.md) | T1027.010, T1059.001, T1059.004 | process_creation |
| 2 | [Credential access via OS internals](./02-credential-access-os-internals.md) | T1003.001, T1003.002, T1110 | process_access, process_creation, Windows Security log |
| 3 | [Living-off-the-land binary abuse](./03-lolbin-abuse.md) | T1218 family, T1105, T1140 | process_creation |
| 4 | [C2 beaconing network signal](./04-c2-beaconing-network-signal.md) | T1071.001, T1071.004 | network_connection, dns_query |
| 5 | [Cross-platform supply chain compromise](./05-supply-chain-compromise.md) | T1195.001, T1059.004 | process_creation |

## Pattern selection heuristic

Ask what the rule looks at:

1. An **encoded payload on a command line**: Pattern 1.
2. **LSASS memory, registry hives or sign-ins**: Pattern 2.
3. A **trusted system program** with unusual arguments: Pattern 3.
4. **Network connections or DNS queries** of a program: Pattern 4.
5. A program started by a **package install**: Pattern 5.

If two fit, start from the log you already collect. If none fits, write the
rule without a pattern.

## URI access

The MCP server returns these pages at:

- `wrg-sigma://patterns/canonical-5`: this page
- `wrg-sigma://patterns/canonical-5/<pattern_id>`: one pattern, `01` to `05`

The code is in `tools/resources/canonical_patterns_resource.py`.

## Before you use a shape

The shapes are short on purpose. The rules named on each page carry more
spellings and filters. For those rules, `docs/rule-evidence.md` in the
repository lists whether a recorded log backs them and how often they fired on
normal Windows logs. The shapes themselves were not measured.
