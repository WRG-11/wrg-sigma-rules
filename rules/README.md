# Rules

A copy of the rule files in [`resources/examples/`](../resources/examples/), in the same
tactic directories and without the sample events. A template that repeats the detection of
an `observed_*` rule is left out, so one event does not match twice. Point a tool that reads
Sigma rules from a folder here.

Do not edit these files. Change the rule under `resources/examples/` and run
`python scripts/sync_codex_runtime.py`; CI fails when the two directories differ.
