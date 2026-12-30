---
name: threat-coverage-gap-analyzer
description: Report which ATT&CK techniques a folder of Sigma rules covers and which are missing from a list the user supplies. Use when the user asks "what do my rules cover", "what am I missing", or for an ATT&CK coverage report.
user-invocable: true
allowed-tools:
  - Read
  - Grep
  - Glob
---

# Coverage gap analyzer

## 1. Find the rules

Ask for the folder. List its `.yml` and `.yaml` files with Glob, and collect the technique tags with
Grep: `attack\.t[0-9]{4}(\.[0-9]{3})?`, ignoring case.

Tell the user how many files you found, how many have a technique tag, and name the ones that have
none. A file you could not read is "not read", not "no coverage".

To see whether a public rule exists for a product or a CVE, search
[rules-by-product.md](../sigma-rule-writer/references/rules-by-product.md).

## 2. Count

For each technique, count the rules and note their log sources. Keep a sub-technique (T1059.001)
apart from its parent (T1059). A tag shows what the author claimed: open a few rules and check that
the detection fits the tag before you call a technique covered.

## 3. Compare, only with a list the user gives

A gap needs something to compare with: a named ATT&CK release, a cited actor profile or an incident
report. Record its source, version and scope.

With no such list, report what the rules cover and write "gaps: not assessed". Do not estimate the
total number of techniques, and do not work out an actor's techniques from its name.

## 4. Report

```markdown
## Coverage: <folder>

- Rules: N read, N with a technique tag, N without, N not read
- Techniques covered: N
- Compared with: <source, version, scope> or "not supplied"

| Technique | Rules | Log sources |
|---|---|---|

### Candidates to look into
1. **<ID and name>**: in <the supplied list>, no rule here. <Why it matters to this user.>
   Needed log: <log source>.
```

- List five to ten candidates, not every missing technique.
- Leave out techniques whose log the user does not collect, and say that you did.
- Leave out the candidates section when nothing was compared.

A candidate is a research lead, not a rule. If the user picks one, continue with the
`sigma-rule-writer` skill.
