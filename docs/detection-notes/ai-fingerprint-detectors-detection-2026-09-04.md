# AI-fingerprint rules: nine signs to check in code review

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_ai_fingerprint_ai_prose](../../resources/examples/code_review/template_ai_fingerprint_ai_prose.yml) | `c84b8abd-c7e6-50bf-b227-20b88ae60224` | low | T1588.007 |
| [template_ai_fingerprint_ai_provenance](../../resources/examples/code_review/template_ai_fingerprint_ai_provenance.yml) | `0249ba8a-1724-5477-9ad5-376ee017adad` | low | T1588.007 |
| [observed_ai_fingerprint_ansi_color_class](../../resources/examples/code_review/observed_ai_fingerprint_ansi_color_class.yml) | `bafcf74a-952a-5b9f-85cd-fab0ef49bc09` | informational | T1588.007 |
| [observed_ai_fingerprint_decoy_block](../../resources/examples/code_review/observed_ai_fingerprint_decoy_block.yml) | `67764bde-a15e-58a9-b8b0-c7a2cdf84762` | low | T1027.016 |
| [observed_ai_fingerprint_docstring_density](../../resources/examples/code_review/observed_ai_fingerprint_docstring_density.yml) | `c8a1802e-65ee-5331-bd9e-3b4946c97cdc` | low | T1588.007 |
| [observed_ai_fingerprint_hallucinated_cvss](../../resources/examples/code_review/observed_ai_fingerprint_hallucinated_cvss.yml) | `f6df2c93-3e57-5bf7-b3c4-0aa7322c7423` | low | T1588.007 |
| [template_ai_fingerprint_hallucinated_import](../../resources/examples/code_review/template_ai_fingerprint_hallucinated_import.yml) | `ba9168d9-c764-56fa-9414-ecf3523d3d50` | medium | T1195.001 |
| [template_ai_fingerprint_prompt_artifacts](../../resources/examples/code_review/template_ai_fingerprint_prompt_artifacts.yml) | `db1cc369-6509-5f40-ae62-f3a6b470d0df` | low | T1588.007 |
| [template_ai_fingerprint_unicode_watermark](../../resources/examples/code_review/template_ai_fingerprint_unicode_watermark.yml) | `9e486fcf-547e-5ff7-815d-8c5b78d9eabc` | low | T1036 |
<!-- /NOTE-RULES -->

These nine rules do not detect an attack. They turn the findings of a code scanner into Sigma matches. A match tells a reviewer where to look. It does not prove that a model wrote the code, and it does not mean the code is wrong.

## What each rule looks for

The scanner reads Python files only.

| Detector | What it looks for | What to check after a match |
|---|---|---|
| `ai_prose` | At least two writing habits in one file: more than 3.83 em dashes per 1,000 words, words such as "delve", stock phrases, lists of three, lists with bold labels | Nothing on its own; the weakest sign of the nine |
| `ai_provenance` | A line that says an AI tool wrote the code | Was the change reviewed like any other? |
| `ansi_color_class` | A class named `Colors`, `Ansi`, `Style` or similar with three or more ANSI color codes | Nothing on its own |
| `decoy_block` | A function with an unused parameter, or with more than twice as many comment lines as code lines | Does the function do anything? |
| `docstring_density` | More than 35% comment and docstring lines, and at least three lines with tutorial wording | Nothing on its own |
| `hallucinated_cvss` | A CVSS score or CVE ID in a comment or multi-line string | Is the score or ID real? |
| `hallucinated_import` | An import of `huggingface_cli`, the one name on the list today | Is this package the one you meant to install? |
| `prompt_artifacts` | Text that looks like part of a prompt | Should this prompt be in the code? |
| `unicode_watermark` | Zero-width characters, Cyrillic or Greek letters inside a Latin word, curly quotes | Does a look-alike letter hide a second name? |

## How the rules match

Each rule matches the name in the `detector:` field, so it fires on every finding that detector writes. Only `decoy_block` also reads `evidence`, to leave out findings about unused imports. A file with two findings from one detector gives two matches.

The rules need the scanner's output as events. They do not search source code themselves.

## ATT&CK tags

A tag names the technique a finding could belong to. It does not say that an attack took place.

| Tag | Rules | Why |
|---|---|---|
| T1588.007, Artificial Intelligence | `ai_prose`, `ai_provenance`, `ansi_color_class`, `docstring_density`, `hallucinated_cvss` | MITRE lists malware that analysts judged to be written with a model from its comments and coding patterns (LazyWiper, NIMBUS MANTICORE) |
| T1588.007, Artificial Intelligence | `prompt_artifacts` | MITRE lists LAMEHUG, Python malware that asks a model for commands |
| T1027.016, Junk Code Insertion | `decoy_block` | Google's report gives this technique for the decoy code in CANFAIL and LONGSTREAM |
| T1195.001, Compromise Software Dependencies and Development Tools | `hallucinated_import` | MITRE names packages with misleading names as a way to reach users of a dependency |
| T1036, Masquerading | `unicode_watermark` | Applies to look-alike letters in a name, not to curly quotes |

## Limits

- No false-positive rate was measured for these rules. We ran the scanner on 778 Python files and compared its findings with the rules, but nobody marked which files a model wrote.
- `hallucinated_cvss` does not look up the score or the ID. It also reports lines that name their source.
- `decoy_block` measures unused parameters and comment lines. It cannot tell padding from a callback that must accept a parameter.
- `ansi_color_class` goes by the class name. The class in Google's report was named `_C`, and the detector does not report that name.
- `unicode_watermark` does not look for bidirectional control characters.
- A model can write code that shows none of these signs, so no match does not mean that a person wrote the code.

## Sources

- `docstring_density`, `hallucinated_cvss`, `ansi_color_class`, `decoy_block`, `prompt_artifacts`: [Google Threat Intelligence report](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access). It describes the first three in an exploit script, decoy code in the CANFAIL and LONGSTREAM malware, and the phrase "Core Judgment Rules" in PROMPTSPY.
- `ai_prose`: [The Last Fingerprint](https://arxiv.org/abs/2603.27006), for the em dash median of 3.83 per 1,000 words in human texts. The word and phrase lists are our own.
- `ai_provenance`: [Claude Code settings](https://code.claude.com/docs/en/settings-reference), for the line that tool adds to commit messages.
- `hallucinated_import`: [Lasso Security](https://www.lasso.security/blog/ai-package-hallucinations), for the `huggingface-cli` experiment.
- `unicode_watermark`: [Trojan Source](https://trojansource.codes/), for look-alike letters. We have no source that links zero-width characters or curly quotes to AI tools.
