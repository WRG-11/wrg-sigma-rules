"""The log source table is counted from the rules, and stops on what it does not know."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import logsource_table as lt  # noqa: E402

ROWS = [
    {
        "name": "Web",
        "group": "stock",
        "turn_on": "{covered} work, {short} do not",
        "sources": ["-/webserver/-"],
        "fields": ["cs-uri-stem"],
        "extra": ["cs-body"],
    },
    {"name": "Logons", "group": "stock", "turn_on": "x", "sources": ["windows/-/security"], "event_ids": [4624]},
    {"name": "Tickets", "group": "setting", "turn_on": "x", "sources": ["windows/-/security"], "event_ids": [4769]},
    {"name": "Custom", "group": "none", "turn_on": "x", "sources": ["-/email/-"], "rules": ["named"]},
]


def _web(detection: dict) -> dict:
    return {"logsource": {"category": "webserver"}, "detection": detection}


def _security(event_id: object) -> dict:
    return {
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"a": {"EventID": event_id}, "condition": "a"},
    }


def _corpus(root: Path, **rules: list[dict]) -> Path:
    for name, documents in rules.items():
        (root / f"{name}.yml").write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    return root


PATH_RULE = _web({"a": {"cs-uri-stem": "/x"}, "condition": "a"})
BODY_RULE = _web({"a": {"cs-body|contains": "x"}, "condition": "a"})
NAMED_RULE = {"logsource": {"category": "email"}, "detection": {"a": {"b": 1}, "condition": "a"}}


def test_the_written_counts_match_the_corpus() -> None:
    assert lt.main(["--check"]) == 0


def test_every_rule_file_is_counted_once() -> None:
    rows = yaml.safe_load(lt.DEFAULTS.read_text(encoding="utf-8"))["rows"]
    examples = lt.ROOT / "resources" / "examples"
    assert sum(lt.count(examples, rows)[0]) == len(list(examples.rglob("*.yml")))


def _pages(root: Path) -> tuple[Path, Path]:
    summary = "<!-- LOGSOURCE-SUMMARY -->\n<!-- /LOGSOURCE-SUMMARY -->\n"
    readme, page = root / "README.md", root / "docs" / "log-sources.md"
    page.parent.mkdir()
    readme.write_text(f"before\n{summary}after\n", encoding="utf-8")
    page.write_text(f"top\n{summary}<!-- LOGSOURCES -->\n<!-- /LOGSOURCES -->\nend\n", encoding="utf-8")
    return readme, page


def _repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    examples = tmp_path / "resources" / "examples"
    examples.mkdir(parents=True)
    defaults = tmp_path / "defaults.yml"
    defaults.write_text(yaml.safe_dump({"rows": ROWS}), encoding="utf-8")
    monkeypatch.setattr(lt, "DEFAULTS", defaults)
    return _corpus(examples, one=[PATH_RULE], named=[NAMED_RULE])


def test_a_new_rule_makes_the_check_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    examples = _repo(tmp_path, monkeypatch)
    readme, page = _pages(tmp_path)
    assert lt.main(["--check"], tmp_path) == 1
    assert lt.main([], tmp_path) == 0
    assert lt.main(["--check"], tmp_path) == 0
    written = [path.read_text(encoding="utf-8") for path in (readme, page)]
    assert written[0].startswith("before\n") and written[0].endswith("after\n")
    assert written[1].startswith("top\n") and written[1].endswith("end\n")
    assert all("for 1 of the 2 rules" in text for text in written)
    assert "| Web | 1 | yes | 1 work, 0 do not |" in written[1]
    assert "| Web |" not in written[0]

    _corpus(examples, two=[BODY_RULE])
    assert lt.main(["--check"], tmp_path) == 1
    assert [path.read_text(encoding="utf-8") for path in (readme, page)] == written, "--check must not write"

    _corpus(examples, three=[{**PATH_RULE, "logsource": {"category": "new"}}])
    assert lt.main([], tmp_path) == 2
    assert [path.read_text(encoding="utf-8") for path in (readme, page)] == written


@pytest.mark.parametrize("broken", [0, 1])
def test_a_page_without_its_block_is_an_error_and_nothing_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broken: int
) -> None:
    _repo(tmp_path, monkeypatch)
    pages = _pages(tmp_path)
    pages[broken].write_text("no block\n", encoding="utf-8")
    before = [path.read_text(encoding="utf-8") for path in pages]
    assert lt.main([], tmp_path) == 2
    assert [path.read_text(encoding="utf-8") for path in pages] == before


@pytest.mark.parametrize(
    "document, message",
    [
        ({"logsource": {"category": "new"}, "detection": {"condition": "a"}}, "log source"),
        (_security(9999), "9999"),
        ({"logsource": {"product": "windows", "service": "security"}, "detection": {"condition": "a"}}, "none given"),
    ],
)
def test_an_unlisted_source_or_event_stops_the_count(document: dict, message: str) -> None:
    with pytest.raises(lt.UnlistedError, match=message):
        lt.row_for("rule", document, ROWS)


def test_an_unlisted_field_stops_the_count() -> None:
    with pytest.raises(lt.UnlistedError, match="cs-new"):
        lt.can_match(_web({"a": {"cs-new": 1}, "condition": "a"}), ROWS[0])


def test_a_source_or_a_rule_in_two_rows_stops_the_count() -> None:
    rows = copy.deepcopy(ROWS)
    rows[3]["sources"].append("-/webserver/-")
    with pytest.raises(lt.UnlistedError, match="in 2 rows"):
        lt.row_for("rule", PATH_RULE, rows)
    rows[0]["rules"] = ["named"]
    with pytest.raises(lt.UnlistedError, match="more than one"):
        lt.row_for("named", PATH_RULE, rows)


def test_a_named_rule_that_is_gone_stops_the_count(tmp_path: Path) -> None:
    with pytest.raises(lt.UnlistedError, match="named"):
        lt.count(_corpus(tmp_path, one=[PATH_RULE]), ROWS)


def test_a_file_without_a_detection_stops_the_count(tmp_path: Path) -> None:
    with pytest.raises(lt.UnlistedError, match="no detection"):
        lt.count(_corpus(tmp_path, one=[{"title": "x"}], named=[NAMED_RULE]), ROWS)


def test_the_event_id_and_the_rule_name_choose_the_row() -> None:
    assert lt.row_for("rule", _security(4624), ROWS) == 1
    assert lt.row_for("rule", _security([4624, 4769]), ROWS) == 2
    assert lt.row_for("named", PATH_RULE, ROWS) == 3


def test_a_file_with_two_sources_counts_under_the_one_that_asks_for_more(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path, pair=[PATH_RULE, _security(4769)], named=[NAMED_RULE])
    assert lt.count(corpus, ROWS) == ([0, 0, 1, 1], [0, 0, 0, 0])


@pytest.mark.parametrize(
    "condition, expected",
    [
        ("path", True),
        ("body", False),
        ("path and body", False),
        ("path or body", True),
        ("path and not body", True),
        ("body and not path", False),
        ("body and (path or body)", False),
        ("path or path and body", True),
        ("1 of *", True),
        ("all of *", False),
        ("2 of them", False),
        ("any of p*", True),
        ("1 of b*", False),
    ],
)
def test_a_condition_is_read_with_the_missing_field_in_mind(condition: str, expected: bool) -> None:
    detection = {"path": {"cs-uri-stem": "/x"}, "body": {"cs-body": "x"}, "condition": condition}
    assert lt.can_match(_web(detection), ROWS[0]) is expected


@pytest.mark.parametrize("condition", ["path path", "(path or path"])
def test_a_condition_that_cannot_be_read_is_an_error(condition: str) -> None:
    detection = {"path": {"cs-uri-stem": "/x"}, "condition": condition}
    with pytest.raises((ValueError, IndexError)):
        lt.can_match(_web(detection), ROWS[0])


def test_selection_shapes_with_a_missing_field() -> None:
    def fires(selection: object) -> bool:
        return lt.can_match(_web({"a": selection, "condition": "a"}), ROWS[0])

    assert fires([{"cs-body": "x"}, {"cs-uri-stem": "/x"}])
    assert not fires({"cs-uri-stem": "/x", "cs-body": "x"})
    assert fires({"cs-body": None}), "an absent field equals null"


def test_a_file_with_a_correlation_per_log_source_is_placed_by_the_last_one(tmp_path: Path) -> None:
    web = {"name": "web", **_web({"a": {"cs-uri-stem": "/x"}, "condition": "a"})}
    logon = {"name": "logon", **_security(4624)}
    rule = tmp_path / "rule.yml"
    for last, row in (("web", 0), ("logon", 1)):
        first = "logon" if last == "web" else "web"
        docs = [web, logon, *({"correlation": {"rules": [name]}} for name in (first, last))]
        rule.write_text(yaml.safe_dump_all(docs), encoding="utf-8")
        assert lt.place(rule, ROWS) == (row, False)
