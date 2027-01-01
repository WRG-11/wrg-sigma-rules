"""A rule's `date` is the day the rule was written, and `level` is its only rating.

On 2027-01-01 rules in 27 files carried the date of the incident they were built from, some of them years older than
this corpus, and 265 had a `wrg.severity.*` tag that could disagree with `level`.

Not measured: an incident date later than the first rule looks like any other date.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "resources" / "examples"
FIRST_RULE = "2026-05-13"


def problems(text: str) -> list[str]:
    found = []
    for document in yaml.safe_load_all(text):
        if not isinstance(document, dict):
            continue
        written = str(document.get("date", ""))
        if written < FIRST_RULE:
            found.append(f"date {written or 'missing'} is older than the first rule ({FIRST_RULE})")
        if str(document.get("modified", written)) < written:
            found.append(f"modified {document['modified']} is before date {written}")
        found += [f"{tag}: use level" for tag in document.get("tags") or [] if str(tag).startswith("wrg.severity")]
    return found


def test_no_rule_has_an_incident_date_or_a_second_rating() -> None:
    rules = sorted(CORPUS.rglob("*.yml"))
    assert len(rules) > 300
    found = [f"{path.name}: {problem}" for path in rules for problem in problems(path.read_text(encoding="utf-8"))]
    assert not found, "\n" + "\n".join(found)


GOOD = "title: a\ndate: '2026-06-01'\nmodified: '2026-06-02'\ntags:\n- attack.t1059\n- wrg.template\n"


@pytest.mark.parametrize("text", [
    GOOD,
    GOOD.replace("modified: '2026-06-02'\n", ""),
    GOOD.replace("2026-06-01", FIRST_RULE),
    GOOD.replace("'2026-06-02'", "2026-06-01").replace("'2026-06-01'", "2026-06-01"),
])
def test_an_ordinary_rule_passes(text: str) -> None:
    assert problems(text) == []


@pytest.mark.parametrize(("text", "expected"), [
    (GOOD.replace("2026-06-01", "2021-07-08"), "older than the first rule"),
    (GOOD.replace("2026-06-01", "2026-05-12"), "older than the first rule"),
    (GOOD.replace("date: '2026-06-01'\n", ""), "date missing"),
    (GOOD.replace("2026-06-02", "2026-05-31"), "is before date"),
    (GOOD + "- wrg.severity.high\n", "use level"),
    (GOOD + "---\n" + GOOD + "- wrg.severity.low\n", "use level"),
])
def test_a_wrong_one_is_named(text: str, expected: str) -> None:
    found = problems(text)
    assert len(found) == 1 and expected in found[0]
