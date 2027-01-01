"""A page under docs/ names only rules that exist.

Notes outlive the rules they describe: a merge or a new file name leaves the old one in the text, and
a reader cannot find it. ``docs/upgrade-from-2.1.0.md`` is about the old names, so it is left out.
The test does not see a rule that is described without its file name.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ABOUT_OLD_NAMES = {"upgrade-from-2.1.0.md"}
_NAME = re.compile(r"(?<![\w/.-])(?:[\w.-]+/)*((?:observed|template)_[a-z0-9_*]+)")


def unknown_names(text: str, known: set[str]) -> list[str]:
    """Rule names in ``text`` that are not in ``known``; ``observed_x_*`` needs at least one match."""
    names = {match.rstrip("_") for match in _NAME.findall(text)}
    return sorted(
        name for name in names
        if name not in known
        and not ("*" in name and fnmatch.filter(known, name))
    )


def _known() -> set[str]:
    rules = {path.stem for path in (ROOT / "resources" / "examples").rglob("*.yml")}
    return rules | {path.stem for folder in ("scripts", "tests") for path in (ROOT / folder).glob("*.py")}


def test_every_rule_named_in_the_docs_exists() -> None:
    known, pages, problems = _known(), 0, []
    for page in sorted((ROOT / "docs").rglob("*.md")):
        if page.name in ABOUT_OLD_NAMES:
            continue
        pages += 1
        names = unknown_names(page.read_text(encoding="utf-8"), known)
        problems += [f"{page.relative_to(ROOT).as_posix()}: {name}" for name in names]
    assert pages > 50, "the notes were not found"
    assert not problems, "these pages name a rule that does not exist:\n" + "\n".join(problems)


def test_a_name_is_read_with_and_without_its_path_and_suffix() -> None:
    known = {"observed_a_t1", "template_b_t2"}
    fine = "`observed_a_t1`, rules/x/template_b_t2.yml, (observed_a_t1) and `observed_a_*`"
    assert unknown_names(fine, known) == []
    gone = "`observed_gone_t1`, rules/x/template_gone_t2.yml and `template_z_*`"
    assert unknown_names(gone, known) == ["observed_gone_t1", "template_gone_t2", "template_z_*"]
