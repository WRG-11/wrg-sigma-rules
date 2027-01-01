"""The evidence cards: a stale count is not shown as new, and a gap is not shown as zero."""
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import rule_evidence as ev  # noqa: E402

NAME = "observed_a"
RULE = f"resources/examples/impact/{NAME}.yml"
SOURCE = "https://example.org/report"


def _rule(**extra: Any) -> dict[str, Any]:
    return {
        "title": "A | rule", "id": "id-a", "status": "experimental", "level": "low", "references": [SOURCE],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"s": {"Image": "a.exe"}, "condition": "s"}, **extra,
    }


def _root(tmp_path: Path, docs: list[dict[str, Any]] | None = None, entry: dict[str, Any] | None = None,
          samples: list[dict[str, Any]] | None = None, name: str = NAME) -> Path:
    """A corpus of one rule; ``entry`` is its count, measured on the unchanged ``_rule()``."""
    shutil.rmtree(tmp_path / "repo", ignore_errors=True)
    root = tmp_path / "repo"
    examples = root / "resources" / "examples"
    for folder in (examples / "impact", root / "docs" / "source-reviews", root / "scripts"):
        folder.mkdir(parents=True)
    shutil.copy(ev.ROOT / "scripts" / "logsource_defaults.yml", root / "scripts")
    defaults = root / "scripts" / "logsource_defaults.yml"
    rows = yaml.safe_load(defaults.read_text(encoding="utf-8"))["rows"]
    for row in rows:
        row.pop("rules", None)
    defaults.write_text(yaml.safe_dump({"rows": rows}), encoding="utf-8")
    (examples / "impact" / f"{name}.yml").write_text(yaml.safe_dump_all(docs or [_rule()]), encoding="utf-8")
    (examples / "INDEX.json").write_text(json.dumps({"categories": {"impact": [f"impact/{name}.yml"]}}), encoding="utf-8")
    if samples is not None:
        (examples / "impact" / f"{name}.sample.json").write_text(json.dumps(samples), encoding="utf-8")
    stored = {"id-a": {"counted_on": "2027-01-01", "detection_sha256": ev.detection_digest([_rule()]), **entry}} if entry else {}
    (root / ev.COUNTS).write_text(json.dumps({
        "recordings": {"name": "clean", "url": "https://example.org", "machines": 1, "events": 5}, "rules": stored,
    }), encoding="utf-8")
    return root


def _review(root: Path, kind: str, telemetry: dict[str, str],
            attribution: dict[str, str] | None = None) -> None:
    record = {
        "rule": RULE, "source": SOURCE, "review_kind": kind, "reviewed_on": "2027-01-01",
        "attribution_evidence": attribution or {"status": "supported", "quote": "q"},
        "platform_evidence": {"status": "not_assessed"}, "telemetry_manifestation_evidence": telemetry,
    }
    text = yaml.safe_dump({"schema_version": 2, "reviews": [record]})
    (root / "docs" / "source-reviews" / "r.yml").write_text(text, encoding="utf-8")


def _card(root: Path) -> dict[str, Any]:
    return ev.build(root)["rules"][0]


def _line(root: Path) -> str:
    return next(line for line in ev.render(ev.build(root)).splitlines() if line.startswith("| [A"))


def test_the_committed_files_are_current() -> None:
    assert ev.main(["--check"]) == 0


def test_a_current_count_is_shown(tmp_path: Path) -> None:
    root = _root(tmp_path, entry={"detections": 1234})
    assert _card(root)["clean_windows"] == {"result": "measured", "detections": 1234, "counted_on": "2027-01-01"}
    assert "| 1,234 |" in _line(root)
    assert "1,234 from 1 rules. 0 rules had 0." in ev.render(ev.build(root))


@pytest.mark.parametrize("changed", [
    {"detection": {"s": {"Image": "b.exe"}, "condition": "s"}},
    {"logsource": {"category": "image_load", "product": "windows"}},
])
@pytest.mark.parametrize("entry", [{"detections": 7}, {"cannot_be_measured": "no log"}])
def test_a_changed_rule_makes_the_count_old(tmp_path: Path, changed: dict, entry: dict) -> None:
    root = _root(tmp_path, [_rule(**changed)], entry)
    assert _card(root)["clean_windows"] == {"result": "measured_on_older_version", "counted_on": "2027-01-01"}
    assert "| measured on an older version |" in _line(root)


def test_a_changed_correlation_makes_the_count_old(tmp_path: Path) -> None:
    def digest(span: str) -> str:
        return ev.detection_digest([_rule(), {"correlation": {"type": "event_count", "timespan": span}}])

    assert digest("5m") != digest("6m")


def test_a_changed_text_keeps_the_count(tmp_path: Path) -> None:
    root = _root(tmp_path, [_rule(title="A new title", level="high")], {"detections": 7})
    assert _card(root)["clean_windows"]["detections"] == 7


@pytest.mark.parametrize(("entry", "card", "words"), [
    ({"detections": 0}, {"result": "measured", "detections": 0}, "| 0 |"),
    (None, {"result": "not_measured"}, "| not measured |"),
    ({"cannot_be_measured": "no x_y log"}, {"result": "cannot_be_measured", "reason": "no x_y log"},
     r"| cannot be measured: no x\_y log |"),
])
def test_zero_and_the_two_gaps_stay_apart(tmp_path: Path, entry: Any, card: dict, words: str) -> None:
    root = _root(tmp_path, entry=entry)
    found = _card(root)["clean_windows"]
    found.pop("counted_on", None)
    assert found == card
    assert words in _line(root)


@pytest.mark.parametrize(("samples", "origin", "events", "words"), [
    ([{"origin": "capture", "expect_match": True}, {"origin": "synthetic", "expect_match": True}], "capture", 1, "| recorded |"),
    ([{"origin": "capture", "expect_match": False}, {"origin": "synthetic", "expect_match": True}], "synthetic", 0, "| written by hand |"),
    ([{"expect_match": True}, {"origin": "synthetic", "expect_match": True}], "unknown", 0, "| origin not stated |"),
    ([{"origin": "documented", "expect_match": True}], "documented", 0, "| copied from a document |"),
    (None, "none", 0, "| no sample |"),
])
def test_only_a_matching_recorded_event_counts(tmp_path: Path, samples: Any, origin: str, events: int, words: str) -> None:
    root = _root(tmp_path, samples=samples)
    assert _card(root)["matching_sample"] == {"origin": origin, "recorded_events": events}
    assert words in _line(root)


@pytest.mark.parametrize("kind", ["comparison", "human"])
def test_the_source_answers_and_who_gave_them(tmp_path: Path, kind: str) -> None:
    root = _root(tmp_path)
    _review(root, kind, {"status": "not_supported", "quote": "q"})
    found = _card(root)["source_comparison"]
    assert found == {
        "result": "compared", "human_review": kind == "human", "compared_on": "2027-01-01",
        "attribution": "supported", "platform": "not_assessed", "telemetry_manifestation": "not_supported",
    }
    assert "| yes / open / no |" in _line(root)
    assert f"| Did a human review that comparison? | {int(kind == 'human')} rules |" in ev.render(ev.build(root))


def test_a_record_without_an_answer_is_not_a_comparison(tmp_path: Path) -> None:
    root = _root(tmp_path)
    _review(root, "comparison", {"status": "not_assessed"}, {"status": "not_assessed"})
    assert _card(root)["source_comparison"] == {"result": "not_assessed", "recorded_on": "2027-01-01"}
    assert "| source not assessed |" in _line(root)
    assert "| 0 of the 1 `observed_*` rules. 1 has a record" in ev.render(ev.build(root))


def test_the_readme_and_the_cards_count_the_same_comparisons() -> None:
    readme = " ".join((ev.ROOT / "README.md").read_text(encoding="utf-8").split())
    claim = re.search(r"(\d+) of the (\d+) were compared with the text of a source", readme)
    assert claim
    cards = json.loads((ev.ROOT / ev.DATA).read_text(encoding="utf-8"))["rules"]
    results = [c["source_comparison"]["result"] for c in cards if c["source_comparison"]["result"] != "pattern_rule"]
    assert (int(claim[1]), int(claim[2])) == (results.count("compared"), len(results))


@pytest.mark.parametrize(("name", "words"), [(NAME, "| not compared |"), ("template_a", "| pattern rule |")])
def test_a_rule_without_a_record(tmp_path: Path, name: str, words: str) -> None:
    assert words in _line(_root(tmp_path, name=name))


def test_a_correlated_rule_is_named_by_its_alert(tmp_path: Path) -> None:
    alert = {"title": "The alert", "id": "id-c", "status": "test", "level": "high", "correlation": {"type": "event_count"}}
    card = _card(_root(tmp_path, [_rule(title="Part (Base)"), alert]))
    assert (card["title"], card["status"], card["level"], card["id"]) == ("The alert", "test", "high", "id-a")


@pytest.mark.parametrize(("logsource", "field", "group"), [
    ({"category": "webserver"}, "cs-uri", "stock"),
    ({"category": "webserver"}, "cs-body", "field"),
    ({"category": "process_creation", "product": "windows"}, "Image", "setting"),
])
def test_default_log(tmp_path: Path, logsource: dict, field: str, group: str) -> None:
    docs = [_rule(logsource=logsource, detection={"s": {field: "a"}, "condition": "s"})]
    root = _root(tmp_path, docs)
    assert _card(root)["default_log"] == group
    assert _line(root).endswith(f"| {ev.DEFAULT_LOG[group]} |")


def test_it_stops_on_a_count_without_a_rule_and_on_an_unknown_origin(tmp_path: Path, capsys) -> None:
    root = _root(tmp_path, [_rule(id="id-b")], {"detections": 1})
    assert ev.main(["--check"], root) == 2
    assert "id-a" in capsys.readouterr().err
    root = _root(tmp_path, samples=[{"origin": "guess", "expect_match": True}])
    assert ev.main([], root) == 2
    assert "guess" in capsys.readouterr().err


@pytest.mark.parametrize("target", [ev.DATA, ev.PAGE])
def test_check_sees_drift_in_either_file_and_writes_nothing(tmp_path: Path, target: Path) -> None:
    root = _root(tmp_path, entry={"detections": 1})
    assert ev.main(["--check"], root) == 1
    assert not (root / ev.DATA).exists() and not (root / ev.PAGE).exists()
    assert ev.main([], root) == 0
    assert ev.main(["--check"], root) == 0
    (root / target).write_text("edited", encoding="utf-8")
    assert ev.main(["--check"], root) == 1
    assert (root / target).read_text(encoding="utf-8") == "edited"
