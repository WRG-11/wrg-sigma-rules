# Checks for a Sigma rule

Read the rule against each row. A person or a model reading a rule can miss what a parser finds, so
a clean result here is not a validation.

## Errors

The rule does not load, or loads with a meaning nobody wrote.

- `title`, `id`, `logsource` and `detection` are present.
- `id` is a UUID.
- `logsource` and `detection` are mappings, and `detection` has a `condition`.
- `condition` names only selections that exist.
- `level`, if present, is `informational`, `low`, `medium`, `high` or `critical`.
- `status`, if present, is `experimental`, `test`, `stable`, `deprecated` or `unsupported`.
- The YAML has no key twice in one mapping.

## Warnings

The names are those that `validate_rule` in the full version reports.

| Name | What to look for |
|---|---|
| `title_length` | The title is under 5 or over 256 characters. |
| `description_missing` | There is no description, or it is under 10 characters. |
| `references_empty` | No source is named. |
| `falsepositives_empty` | No harmless cause is named. |
| `falsepositives_placeholder` | Every entry is filler such as "Unknown", "N/A" or "TODO". |
| `draft_scaffold_left_in` | A `REPLACE_ME` value is still there, so the rule looks for that word. |
| `mitre_tag_missing` | There is no `attack.tXXXX` tag. |
| `broad_contains_value` | A `contains` value is empty and matches every event that has the field. |
| `unsafe_regex_shape` | A regex repeats a group that already repeats, such as `(a+)+`, and can hang the search. |
| `condition_default` | The condition is only `selection` while other blocks, often a filter, are unused. |
| `deprecated_pipe_condition` | The condition has an old count such as `\| count() > 5`. Converters reject it; use a correlation rule. |
| `logsource_underspecified` | The log source has no product, category or service. |

## Logic

- A list under one field means "any of these". Fields in one selection mean "all of these".
- `|all` turns a list into "all of these".
- A filter must be negated in the condition (`selection and not filter`).
- A Windows path in a `contains` or `endswith` value uses single backslashes. In Sigma, `\*` and `\?`
  mean the literal characters.
- A field from one log is not in every log: Sysmon event 1 and Windows event 4688 name the same fact
  differently.
