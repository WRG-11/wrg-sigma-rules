"""docs/atlas-mapping.md must keep pointing at rules that exist.

It does not check the technique names or IDs against ATLAS: that needs the network.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "atlas-mapping.md"
ROW = re.compile(
    r"\| (AML\.T\d{4}(?:\.\d{3})?) [^|]+ \| \[`([^`]+)`\]\(\.\./(resources/examples/[^)]+\.yml)\) \| ([^|]+) \|"
)


def _problems(text: str, root: Path) -> list[str]:
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("|---")), None)
    if start is None:
        return ["no table"]
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for line in lines[start + 1 :]:
        if not line.startswith("|"):
            break
        match = ROW.fullmatch(line)
        if not match:
            problems.append(f"malformed row: {line}")
            continue
        technique, name, path, reason = match.groups()
        if Path(path).stem != name:
            problems.append(f"{name}: the link goes to {path}")
        if not (root / path).is_file():
            problems.append(f"{name}: no such rule")
        if len(reason.split()) < 5:
            problems.append(f"{name}: no reason given")
        if (technique, name) in seen:
            problems.append(f"{name}: listed twice")
        seen.add((technique, name))
    claimed = re.search(r"lists the (\d+) rules", text)
    if claimed is None or int(claimed.group(1)) != len({name for _, name in seen}):
        problems.append("the stated number of rules is wrong")
    return problems


def test_every_mapped_rule_exists() -> None:
    assert _problems(DOC.read_text(encoding="utf-8"), ROOT) == []


def test_the_page_names_its_atlas_release() -> None:
    text = DOC.read_text(encoding="utf-8")
    named = re.search(r"\[ATLAS (\d{4}\.\d{2})\]\(https://github\.com/mitre-atlas/atlas-data/releases/tag/v([\d.]+)\)", text)
    assert named and named.group(1) == named.group(2)


GOOD = "| AML.T0029 Denial | [`rule`](../resources/examples/impact/rule.yml) | It stalls the model server completely. |"


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ([GOOD], None),
        ([GOOD.replace("impact/rule", "impact/gone").replace("`rule`", "`gone`")], "no such rule"),
        ([GOOD.replace("`rule`", "`other`")], "the link goes to"),
        ([GOOD.replace("It stalls the model server completely.", "Yes.")], "no reason given"),
        ([GOOD.replace("AML.T0029", "T1499")], "malformed row"),
        ([GOOD, GOOD], "listed twice"),
        ([], "stated number"),
    ],
)
def test_the_check_notices(rows: list[str], message: str | None, tmp_path: Path) -> None:
    rule = tmp_path / "resources" / "examples" / "impact" / "rule.yml"
    rule.parent.mkdir(parents=True)
    rule.write_text("title: x\n", encoding="utf-8")
    text = "This table lists the 1 rules here.\n\n| a | b | c |\n|---|---|---|\n" + "\n".join(rows)
    problems = _problems(text, tmp_path)
    assert (problems == []) if message is None else any(message in problem for problem in problems)


def test_the_check_notices_a_missing_table(tmp_path: Path) -> None:
    assert _problems("no rows", tmp_path) == ["no table"]
