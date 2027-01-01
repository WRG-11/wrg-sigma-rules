"""docs/upgrade-from-2.1.0.md is written from the release tag and the rule files."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import upgrade_page as up  # noqa: E402


def _rule(rule_id: str, level: str | None = "high", word: str = "a", **more: object) -> dict:
    return {"id": rule_id, "level": level, "detection": {"s": word, "condition": "s"}, **more}


def test_page_is_current() -> None:
    try:
        tag = subprocess.run(
            ["git", "describe", "--tags", "--abbrev=0"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        if os.environ.get("GITHUB_ACTIONS"):
            pytest.fail("no release tag in the CI checkout; it needs fetch-depth: 0")
        pytest.skip("no git release tag here, nothing to compare with")
    if tag != up.BASE:
        pytest.skip(f"{tag} is released, so the page about {up.BASE} no longer changes")
    assert up.main(["--check"]) == 0


def test_an_id_that_is_gone_needs_a_successor_or_a_reason() -> None:
    with pytest.raises(ValueError, match="x/a: id 1 is gone"):
        up.compare({"x/a": [_rule("1")]}, {}, [])


def test_the_successor_comes_from_related_or_the_retired_list() -> None:
    old = {"x/a": [_rule("1")], "x/b": [_rule("2")], "x/c": [_rule("3")]}
    new = {"x/n": [_rule("9", related=[{"id": "1", "type": "merged"}])]}
    retired = [
        {"id": "2", "reason": "moved", "replaced_by": "9"},
        {"id": "3", "reason": "No log has it.", "replaced_by": None},
    ]
    found = up.compare(old, new, retired)
    assert found["gone"] == {
        ("x/a", "`x/n`"): ["1"],
        ("x/b", "`x/n`"): ["2"],
        ("x/c", "Nothing. No log has it."): ["3"],
    }
    assert found["removed_files"] == ["x/a", "x/b", "x/c"]
    assert found["new"] == ["x/n"]


def test_a_rule_is_followed_by_id_through_a_rename() -> None:
    found = up.compare({"x/a": [_rule("1")]}, {"y/b": [_rule("1", "low")]}, [])
    assert found["renamed"] == [("x/a", "y/b")]
    assert found["levels"] == [("y/b", "high", "low")]
    assert found["detections"] == found["new"] == found["removed_files"] == []


@pytest.mark.parametrize(
    ("change", "listed"),
    [
        ({"word": "b"}, True),
        ({"logsource": {"category": "proxy"}}, True),
        ({"correlation": {"type": "event_count"}}, True),
        ({"logsource": {"category": "webserver", "definition": "other text"}}, False),
        ({"title": "Other"}, False),
    ],
)
def test_only_a_change_that_reaches_the_query_is_listed(change: dict, listed: bool) -> None:
    old = {"x/a": [_rule("1", logsource={"category": "webserver", "definition": "text"})]}
    new = {"x/a": [_rule("1", **{"logsource": {"category": "webserver", "definition": "text"}, **change})]}
    assert up.compare(old, new, [])["detections"] == (["x/a"] if listed else [])


def test_intro_counts_lower_and_higher_levels_apart_from_a_first_level(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(up, "ONLY_ON_MAIN", {"z/old": "1"})
    old = {"x/a": [_rule("1", "high")], "x/b": [_rule("2", "low")], "x/c": [_rule("3", None)], "x/d": [_rule("4")]}
    new = {"x/a": [_rule("1", "low")], "x/b": [_rule("2", "high")], "x/c": [_rule("3")], "x/d": [_rule("4", "low")]}
    page = up.render(old, new, [])
    assert "2 rules have a lower `level` and 1 a higher one" in page
    assert "| `x/c` | not set | high |" in page
    assert "| `z/old` | `x/a` |" in page


def test_check_fails_on_an_old_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(up, "released", lambda _tag: {"x/a": [_rule("1")]})
    monkeypatch.setattr(up, "current", lambda: {"x/a": [_rule("1", "low")]})
    monkeypatch.setattr(up, "PAGE", tmp_path / "page.md")
    monkeypatch.setattr(up, "ONLY_ON_MAIN", {})
    assert up.main(["--check"]) == 1
    assert up.main([]) == 0
    assert up.main(["--check"]) == 0
    up.PAGE.write_text("old", encoding="utf-8")
    assert up.main(["--check"]) == 1
