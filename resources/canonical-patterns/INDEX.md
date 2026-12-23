# WRG Canonical Sigma Detection Patterns

Five canonical detection-pattern shapes distilled from the rule corpus.
Each pattern captures a recurring detection shape that recurs across
multiple actors and incidents -- they are the "design patterns" of
sigma rule writing.

Use these patterns when:

- Writing a new sigma rule from a NL incident description (start
  from the closest pattern shape, then specialise).
- Reviewing an existing rule for canonical correctness (does it match
  one of these shapes?).
- Performing MITRE ATT&CK coverage gap analysis (each pattern maps
  to a tactic cluster).

## Pattern overview

| # | Pattern | MITRE coverage | Detection type |
|---|---|---|---|
| 1 | [Command-line encoded payload](./01-command-line-encoded-payload.md) | T1027, T1059.001 | process_creation |
| 2 | [Credential access via OS internals](./02-credential-access-os-internals.md) | T1003.001, T1003.002, T1110 | process_access + process_creation + security |
| 3 | [Living-off-the-land binary abuse](./03-lolbin-abuse.md) | T1218 family, T1059, T1218.011 | process_creation |
| 4 | [C2 beaconing network signal](./04-c2-beaconing-network-signal.md) | T1071, T1071.001, T1572 | network_connection + dns_query + proxy |
| 5 | [Cross-platform supply chain compromise](./05-supply-chain-compromise.md) | T1195 family, T1583 family | image_load + process_creation |

## Why 5 patterns

5 is the curated middle ground. <=3 patterns oversimplify (you lose
the distinct shapes that warrant separate rule scaffolding); >=7
patterns over-fragment (rule writers cannot remember the catalog
without referencing it every time).

## Pattern selection heuristic

When asked to draft a rule for a new technique, ask:

1. Does the rule fire on a **command-line string match**? -> Pattern 1.
2. Does the rule fire on **OS internals access** (memory, registry,
   auth subsystem)? -> Pattern 2.
3. Does the rule fire on **trusted-binary abuse** (cert, msbuild,
   regsvr32, rundll32)? -> Pattern 3.
4. Does the rule fire on **network telemetry** (DNS, HTTP, TLS SNI)?
   -> Pattern 4.
5. Does the rule fire on **supply chain pivot** (install-time event,
   foreign dependency, third-party path)? -> Pattern 5.

If the rule fires across multiple categories, pick the **primary
selection** category (the rule's main observable) and add the
secondary as a correlation filter.

## URI access

These canonical patterns are exposed via the plugin's MCP resource
layer at:

- `wrg-sigma://patterns/canonical-5` -- INDEX.md (this file)
- `wrg-sigma://patterns/canonical-5/<pattern_id>` -- Individual
  pattern markdown (`01` through `05`)

See `tools/resources/canonical_patterns_resource.py` for the URI resource implementation.

## Source

The patterns were distilled from the rules this corpus started with: the
technique templates, the observed ALPHV/BlackCat, LAPSUS$, LockBit and
Nullsec Nigeria rules, the two OFAC-sanctioned crypto-address rules
(Lazarus, LockBit) and the code-review rules. The current corpus is listed
in `resources/examples/INDEX.json`.

## License

MIT (matches plugin license).
