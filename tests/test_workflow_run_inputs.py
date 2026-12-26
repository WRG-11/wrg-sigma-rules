"""Workflow run steps must not splice caller-chosen values into shell text.

GitHub expands ``${{ ... }}`` before the shell sees the script, so a tag name or a
dispatch input written there becomes part of the command. Pass such values through
``env:`` and quote the variable.
"""

import re
from pathlib import Path

WORKFLOWS = sorted((Path(__file__).resolve().parents[1] / ".github" / "workflows").glob("*.y*ml"))
CALLER_CHOSEN = re.compile(
    r"\$\{\{[^}]*\b(inputs\.|github\.event\.|github\.head_ref\b|github\.ref_name\b)[^}]*\}\}"
)
RUN_KEY = re.compile(r"(- )?run:\s*(.*)$")


def run_script_lines(text):
    """Yield ``(line number, text)`` for every line that reaches a shell."""
    key_column = None
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        column = len(line) - len(stripped)
        if key_column is not None:
            if not stripped or column > key_column:
                yield number, stripped
                continue
            key_column = None
        match = RUN_KEY.match(stripped)
        if not match:
            continue
        value = match.group(2)
        if value[:1] in ("|", ">"):
            key_column = column + len(match.group(1) or "")
        else:
            yield number, value


def test_scanner_reads_inline_and_block_scripts_but_not_env():
    sample = "\n".join(
        [
            "steps:",
            "  - run: echo ${{ inputs.a }}",
            "  - name: block",
            "    env:",
            "      SAFE: ${{ inputs.b }}",
            "    run: |",
            "      echo start",
            "",
            "      echo ${{ github.event.release.tag_name }}",
            "    shell: ${{ inputs.c }}",
            "  - run: >-",
            "      echo ${{ github.ref_name }}",
            "  - run: echo ${{ github.head_ref }}",
            "  - run: |",
            "      echo done",
            "    shell: ${{ inputs.d }}",
        ]
    )
    hits = [number for number, line in run_script_lines(sample) if CALLER_CHOSEN.search(line)]
    assert hits == [2, 9, 12, 13]


def test_run_steps_take_caller_chosen_values_from_the_environment():
    assert WORKFLOWS, "no workflow files found"
    hits = [
        f"{path.name}:{number}: {line}"
        for path in WORKFLOWS
        for number, line in run_script_lines(path.read_text(encoding="utf-8"))
        if CALLER_CHOSEN.search(line)
    ]
    assert hits == []
