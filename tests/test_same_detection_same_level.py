"""Rules that detect the same thing carry the same level.

A level says what a match proves, so two rules with one detection cannot disagree about it.
Not asked: whether that level is right, or whether two differently written rules match the same events.
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from duplicate_rule_check import logic_key  # noqa: E402

EXAMPLES = ROOT / "resources" / "examples"


def _twins(corpus: Path) -> list[dict[str, str]]:
    """Groups of files with one detection: file name to the level of its last document."""
    groups: dict[str, dict[str, str]] = defaultdict(dict)
    for path in sorted(corpus.rglob("*.yml")):
        text = path.read_text(encoding="utf-8")
        last = [doc for doc in yaml.safe_load_all(text) if isinstance(doc, dict)][-1]
        groups[logic_key(text)][path.stem] = str(last.get("level"))
    return [group for group in groups.values() if len(group) > 1]


def _conflicts(corpus: Path) -> list[dict[str, str]]:
    return [group for group in _twins(corpus) if len(set(group.values())) > 1]


def test_rules_with_one_detection_have_one_level() -> None:
    assert _twins(EXAMPLES), "no twins found, so the check measured nothing"
    assert _conflicts(EXAMPLES) == []


@pytest.mark.parametrize(("image", "level", "found"), [
    ("a.exe", "high", True),
    ("a.exe", "medium", False),
    ("b.exe", "high", False),
])
def test_only_twins_with_two_levels_are_reported(
    tmp_path: Path, image: str, level: str, found: bool
) -> None:
    for name, value, severity in (("one", "a.exe", "medium"), ("two", image, level)):
        (tmp_path / f"{name}.yml").write_text(
            f"detection:\n  selection:\n    Image: {value}\n  condition: selection\nlevel: {severity}\n",
            encoding="utf-8",
        )
    assert bool(_twins(tmp_path)) is (image == "a.exe")
    assert bool(_conflicts(tmp_path)) is found


def test_a_correlation_file_is_read_by_its_last_document(tmp_path: Path) -> None:
    for name, level in (("one", "medium"), ("two", "critical")):
        (tmp_path / f"{name}.yml").write_text(
            f"detection:\n  selection:\n    Image: a.exe\nlevel: informational\n---\ntitle: y\nlevel: {level}\n",
            encoding="utf-8",
        )
    assert _conflicts(tmp_path) == [{"one": "medium", "two": "critical"}]
