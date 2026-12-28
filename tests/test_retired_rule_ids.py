"""A rule id that shipped in the last release cannot disappear without a trace.

Someone who deployed a rule finds it again by its id. When the rule is gone, the id has to be
under ``related`` of the rule that took over, or in ``docs/retired-rule-ids.json`` with a reason.
Compares with the nearest release tag only; ids dropped before that tag are not looked for.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = "resources/examples"
RETIRED = ROOT / "docs" / "retired-rule-ids.json"
_ID_LINE = re.compile(r"^id: ['\"]?([0-9a-f-]{36})['\"]?\s*$", re.M)


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8")


def _corpus_ids() -> tuple[set[str], set[str]]:
    """(ids of the rules that exist, ids they name under ``related``)."""
    live: set[str] = set()
    related: set[str] = set()
    for path in (ROOT / EXAMPLES).rglob("*.yml"):
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            live.add((document or {}).get("id"))
            related.update(entry["id"] for entry in (document or {}).get("related") or [])
    return live, related


def _retired() -> list[dict]:
    return json.loads(RETIRED.read_text(encoding="utf-8"))


def untraceable(released: set[str], live: set[str], related: set[str], retired: set[str]) -> list[str]:
    return sorted(released - live - related - retired)


def test_every_id_of_the_last_release_can_still_be_traced() -> None:
    try:
        tag = _git("describe", "--tags", "--abbrev=0").strip()
    except (OSError, subprocess.CalledProcessError):
        if os.environ.get("GITHUB_ACTIONS"):
            pytest.fail("no release tag in the CI checkout; it needs fetch-depth: 0")
        pytest.skip("no git release tag here, nothing to compare with")
    released = set(_ID_LINE.findall(_git("grep", "-h", "-E", "^id: ", tag, "--", EXAMPLES)))
    assert released, f"no rule id read from {tag}"
    missing = untraceable(released, *_corpus_ids(), {row["id"] for row in _retired()})
    assert not missing, f"released in {tag}, now gone without a record: {missing}"


@pytest.mark.parametrize("place", ["live", "related", "retired"])
def test_an_id_is_traceable_from_each_of_the_three_places(place: str) -> None:
    known = {"live": set(), "related": set(), "retired": set(), place: {"a"}}
    assert untraceable({"a", "b"}, **known) == ["b"]


def test_retired_rows_are_complete_and_true() -> None:
    live, _related = _corpus_ids()
    rows = _retired()
    assert len({row["id"] for row in rows}) == len(rows)
    for row in rows:
        assert set(row) == {"id", "file", "removed", "reason", "replaced_by"}
        assert row["id"] not in live, f"{row['id']} still exists"
        assert not (ROOT / EXAMPLES / row["file"]).exists()
        assert row["reason"].strip()
        dt.date.fromisoformat(row["removed"])
        assert row["replaced_by"] is None or row["replaced_by"] in live
