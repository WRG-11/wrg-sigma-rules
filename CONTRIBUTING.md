# Contributing rules to this corpus

Sigma rule contributions are welcome. The technical bar is easy to state and
easy to check. The sourcing bar is the one that actually decides whether a
rule belongs here, and it is stricter than "the YAML validates".

## Why the sourcing bar exists

This project submitted three rules upstream to
[SigmaHQ/sigma](https://github.com/SigmaHQ/sigma). All three closed without
merging:

| PR | Closed | What went wrong |
|---|---|---|
| [#6039](https://github.com/SigmaHQ/sigma/pull/6039) | 2026-06-25 | The telemetry the rule needed was not established to exist in the cited source |
| [#6053](https://github.com/SigmaHQ/sigma/pull/6053) | 2026-06-11 | Detection logic was developed against synthetic logs, not a real capture |
| [#6087](https://github.com/SigmaHQ/sigma/pull/6087) | 2026-06-30 | The cited report did not attribute the described activity to the named actor, and the one documented instance ran on a different platform than the rule targeted |

Each rule was YAML-valid, pySigma-clean, and looked professional. None of
that was the problem. The problem was the distance between what the cited
source actually said and what the rule claimed it said — and in every case
that distance survived review right up until someone read the source
sentence by sentence.

#6087 is the instructive one. It carried a real IOC
(`generativelanguage.googleapis.com`) taken from a real threat-intel report.
The IOC being genuine did not make the rule grounded: the attribution around
it, the platform it ran on, and the way it would manifest in telemetry were
each unsupported by the cited document. A true fact inside an unsupported
frame is still an unsupported rule.

## The three matches

Before writing detection logic for an `observed_*` rule, open the cited
source and establish all three. If you cannot, the rule is not ready — and
neither "it is probably true" nor "the technique is well known" substitutes
for any of them.

**1. Attribution.** Does the source attribute *this activity* to *this
actor or campaign*, or, for an advisory, to *this flaw in this product*? A
report that discusses an actor and separately discusses a malware family does
not thereby connect them. Quote the sentence that makes the link. If you are quoting two sentences and inferring the
link between them, you are inferring, not citing.

**2. Platform.** Does the documented activity run on the platform your
logsource targets? A behaviour observed on Android does not justify a
`product: windows` rule, however similar the network signature looks.
Match `logsource` to the platform the source actually describes.

**3. Manifestation.** Does the source document how the activity appears in
the telemetry you are matching on? "The malware contacts a Google API" does
not establish "a DNS query for that host originates from a scripting host".
The second is a claim about observable telemetry; if the source does not
make it, you are designing the artifact rather than detecting it.

## Checklist

Rules that make claims about the world:

- [ ] Cited source is a specific document, linked in `references:` — not a
      vendor blog summarising another blog
- [ ] Attribution match established (quote the sentence); for an advisory, the
      product and the flaw
- [ ] Platform match established (`logsource` matches the documented platform)
- [ ] Manifestation match established (the telemetry claim is in the source)
- [ ] Detection logic developed against a real capture, not a synthetic log
      you wrote to match the rule you already had in mind
- [ ] `falsepositives:` names concrete benign scenarios, not "unknown"

Every rule:

- [ ] Filed under `resources/examples/<tactic>/`
- [ ] `observed_*` prefix for rules built from a specific, cited source,
      `template_*` for canonical pattern templates: the prefix is a claim
      about provenance, so do not label a generic pattern `observed_`
- [ ] The description of an `observed_*` rule says whether the source is an
      incident or campaign report or a vulnerability advisory. Do not imply
      that a flaw was exploited when the source does not say so
- [ ] If the corpus already has a rule with the same `logsource`,
      `detection:` and `correlation:` for another actor, add your actor's
      `wrg.observed.actor.*` tag and references to that rule instead of
      a new file. CI rejects a second file with the same logic, including
      one that only writes `gt: N` for `gte: N+1`
- [ ] A `status: test` rule has at least one matching entry in its
      `.sample.json` with an `origin`: `capture` (taken from a recorded log) or
      `documented` (fields copied from the log example in the source). Both also
      need `origin_ref`, the address of the source or the name of the log
      package; do not add the log itself. Entries you wrote by hand say
      `synthetic`; a rule with only those stays `experimental`
- [ ] Every new or changed entry in a `.sample.json` has an `origin`, also for an experimental rule. CI
      rejects one without it; `UNLABELLED_SAMPLE_BASELINE.json` lists the older ones and only gets shorter
- [ ] ATT&CK technique in `tags:` (e.g. `attack.t1071`); the coverage
      resource ignores rules without one
- [ ] The title says what the rule finds, as `Subject - What Happens` or only the second half: at most
      110 characters, capitals as in a headline, no technique number (that is a tag) and no `Template`.
      The base event of a correlation ends with `(Base)`. Write program names the way the program does.
      This follows the
      [SigmaHQ title conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-title-convention.md)
      (`tests/test_rule_titles_and_author.py`)
- [ ] `author` is one name. Use the name you want to be credited with and add it to `AUTHORS` in that
      test. What the rule is built from goes into the description and `references`, not into `author`
- [ ] A changed title, detection, level or log source gets today's date in `modified`
- [ ] Passes `validate_rule` (pySigma round-trip + linter)
- [ ] Every selected field exists in the declared log source. A `proxy`,
      `webserver` or `file_access` rule that needs more names the field in
      `logsource.definition` (`tests/test_logsource_fields.py`)
- [ ] Tags use the Sigma spelling (`attack.credential-access`, `cve.2026-1234`)
      and the last document has a `level`
      (`tests/test_sigma_spec_conformance.py`)
- [ ] `python scripts/regenerate_index.py` run so `resources/examples/INDEX.json`
      lists the rule, and `python readme_stamp.py` run so the README counts match
- [ ] `python scripts/logsource_table.py` run so the README and `docs/log-sources.md` count
      the change; a new source, event ID or field goes into `scripts/logsource_defaults.yml`
- [ ] `python scripts/product_table.py` run so `docs/rules-by-product.md` lists the rule;
      a new product goes into `scripts/products.yml`
- [ ] `python scripts/ai_attack_table.py` run so `docs/ai-attack-index.md` is current; a rule
      about an AI application goes under its attack in `scripts/ai_attacks.yml`
- [ ] `python scripts/rule_evidence.py` run so `docs/rule-evidence.md` and its JSON file are current.
      A new rule shows "not measured" and a changed detection "measured on an older version"; that
      is correct, so leave `scripts/clean_windows_counts.json` alone. Only when a rule file is
      removed, delete its id there
- [ ] `python scripts/detection_note_rules.py` run so the notes in `docs/detection-notes/` show the
      current name, level and techniques of the rule
- [ ] `python scripts/upgrade_page.py` run so `docs/upgrade-from-2.1.0.md` lists the change
- [ ] `python scripts/sync_codex_runtime.py` run so the Codex package and `rules/`
      carry the same corpus (CI fails when they differ)
- [ ] `python -m pytest -q` green

## Rules that do not claim to be observed

A `template_*` rule describes a canonical detection shape rather than a
specific source, so the three matches do not apply to it in the same way.
The corresponding honesty requirement is the label itself: if a rule was
built from a generic technique description, it is a template, and calling it
`observed_` misrepresents where it came from. Three rules in this corpus were
relabelled `template_` for exactly that reason.

## Victim organisations are not named

Rules, detection notes, samples and pull request text do not name an
organisation that was the victim of an incident, unless that organisation is
also the vendor of the affected product and the name is needed to say what the
rule detects. Cite the report; leave out who was hit. A leak-site record link
carries the victim's name inside the address, so it is not allowed either
(`tests/test_no_victim_record_links.py` checks that one). The rest is checked
in review.

## Updating a dependency

`requirements.txt` holds the supported ranges. The container image installs the
exact hashed versions in `requirements-lock.txt`, so after changing a range
(or to pick up a fix) regenerate the lock and commit both:

```
uv pip compile requirements.txt --universal --python-version 3.13 --generate-hashes --no-annotate -o requirements-lock.txt
```

## Keeping the generated copies in sync

`plugins/wrg-sigma-rules/runtime/` is a copy of `server.py`, `requirements.txt`,
`.claude-plugin/`, `tools/` and `resources/`. After changing any of them, run
`python scripts/sync_codex_runtime.py`; `python scripts/sync_codex_runtime.py
--check` verifies the copy without rewriting it, and CI fails when the two
differ. The Codex manifest may add a local build suffix to its version, but its
release base must match `.claude-plugin/plugin.json`.

`rules/` is generated by the same command and holds the rule files of
`resources/examples/`, without a template that repeats an `observed_*` rule. Edit the rule there, not in `rules/`: the command stops
and names the file when a rule was written into `rules/` by hand.

`directory-plugin/` is the text-only plugin for the Claude plugin directory. Its license, patterns,
product table and the reviewer's checklist are copies: after changing their source, run
`python scripts/directory_plugin.py`. Its manifest, README, icon, skills and
`skills/sigma-rule-writer/references/checks.md` are edited in place. It must stay free of scripts,
servers and tools other than Read, Grep, Glob and LS; `tests/test_directory_plugin.py` holds those
limits. Raise the version in its manifest when its text changes.

## Removing a rule

People find a deployed rule again by its `id`. When a released rule is merged or
replaced, list its old id under `related` in the rule that took over. When nothing
takes over, add the id, the date and the reason to `docs/retired-rule-ids.json`
(`tests/test_retired_rule_ids.py` compares the corpus with the last release).

## On volume

More rules is not the goal. A corpus grows in value through rules that
someone can trace back to a source and trust; it loses value through rules
that look plausible and cite nothing checkable. If a submission cannot clear
the bar above, the correct outcome is not to lower the bar.
