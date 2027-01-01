"""A ``status: test`` rule needs a matching sample taken from a log or from its source.

A sample that was written by hand to match the rule only shows that the rule matches itself.
``ORIGIN_UNKNOWN_BASELINE.json`` held the rules that were ``test`` before the field existed. It has been
empty since 2027-01-01 and stays empty.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import sample_match_gate as gate  # noqa: E402

BASELINE = ROOT / "resources" / "examples" / "ORIGIN_UNKNOWN_BASELINE.json"
REF = "https://example.org/report"


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cases: list[dict], *,
         status: str = "test", listed: tuple[str, ...] = (), docs: list[dict] | None = None,
         flags: tuple[str, ...] = ("--require-origin",)) -> int:
    examples = tmp_path / "resources" / "examples"
    (examples / "impact").mkdir(parents=True)
    rule = examples / "impact" / "rule.yml"
    docs = docs or [{"title": "r", "status": status,
                     "detection": {"s": {"Image": "a.exe"}, "condition": "s"}}]
    rule.write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    rule.with_suffix(".sample.json").write_text(json.dumps(cases), encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"origin_unknown": list(listed)}), encoding="utf-8")
    monkeypatch.setattr(gate, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(gate, "EXAMPLES_DIR", examples)
    return gate.main([*flags, "--origin-baseline", str(baseline)])


RULE = "resources/examples/impact/rule.yml"


def _hit(**extra: object) -> dict:
    return {"expect_match": True, "event": {"Image": "a.exe"}, **extra}


MISS = {"expect_match": False, "event": {"Image": "b.exe"}}


@pytest.mark.parametrize("origin", ["capture", "documented"])
def test_a_log_or_a_source_is_enough(tmp_path, monkeypatch, origin) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(origin=origin, origin_ref=REF), MISS]) == 0


@pytest.mark.parametrize("other", [{}, {"origin": "synthetic"}], ids=["unknown", "synthetic"])
def test_one_sourced_match_is_enough_beside_others(tmp_path, monkeypatch, other) -> None:
    cases = [_hit(**other), _hit(origin="capture", origin_ref=REF), MISS]
    assert _run(tmp_path, monkeypatch, cases) == 0


@pytest.mark.parametrize("extra", [{}, {"origin": "synthetic"}], ids=["unknown", "synthetic"])
def test_a_test_rule_without_a_source_fails(tmp_path, monkeypatch, capsys, extra) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(**extra), MISS]) == 1
    assert RULE in capsys.readouterr().out.rsplit("FAIL", 1)[1]


def test_an_origin_on_a_sample_that_must_not_match_does_not_count(tmp_path, monkeypatch) -> None:
    quiet = {**MISS, "origin": "capture", "origin_ref": REF}
    assert _run(tmp_path, monkeypatch, [_hit(), quiet]) == 1


def test_an_experimental_rule_does_not_need_one(tmp_path, monkeypatch) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(), MISS], status="experimental") == 0


@pytest.mark.parametrize(
    "bad",
    [
        {"origin": "capture"},
        {"origin": "documented", "origin_ref": "  "},
        {"origin": "documented", "origin_ref": 7},
        {"origin": "lab", "origin_ref": REF},
        {"origin": None},
        {"origin": ["capture"], "origin_ref": REF},
        {"origin_ref": REF},
    ],
)
@pytest.mark.parametrize("status", ["test", "experimental"])
def test_a_malformed_origin_fails_any_rule(tmp_path, monkeypatch, bad, status) -> None:
    cases = [_hit(origin="capture", origin_ref=REF), _hit(**bad), MISS]
    assert _run(tmp_path, monkeypatch, cases, status=status) == 1


def test_a_listed_rule_passes_while_its_origin_is_unknown(tmp_path, monkeypatch) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(), MISS], listed=(RULE,)) == 0


def test_the_list_does_not_cover_a_rule_known_to_be_handwritten(tmp_path, monkeypatch) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(origin="synthetic"), MISS], listed=(RULE,)) == 1


@pytest.mark.parametrize(
    ("cases", "status", "listed"),
    [
        ([_hit(origin="capture", origin_ref=REF), MISS], "test", RULE),
        ([_hit(), MISS], "experimental", RULE),
        ([_hit(origin="capture", origin_ref=REF), MISS], "test", "resources/examples/gone.yml"),
    ],
    ids=["origin found", "no longer test", "file gone"],
)
def test_a_listed_rule_that_no_longer_needs_it_must_leave(
    tmp_path, monkeypatch, capsys, cases, status, listed
) -> None:
    assert _run(tmp_path, monkeypatch, cases, status=status, listed=(listed,)) == 1
    assert listed in capsys.readouterr().out


def test_the_rule_that_alerts_decides_the_status(tmp_path, monkeypatch) -> None:
    """In a correlation file the base document may say ``test`` while the alert does not."""
    base = {"title": "b", "name": "b", "status": "test",
            "detection": {"s": {"Image": "a.exe"}, "condition": "s"}}
    alert = {"title": "c", "status": "experimental",
             "correlation": {"type": "event_count", "rules": ["b"], "timespan": "5m",
                             "condition": {"gte": 1}}}
    cases = [{"expect_match": True, "events": [{"Image": "a.exe"}]},
             {"expect_match": False, "events": [{"Image": "b.exe"}]}]
    assert _run(tmp_path, monkeypatch, cases, docs=[base, alert]) == 0
    (tmp_path / "second").mkdir()
    alert["status"] = "test"
    assert _run(tmp_path / "second", monkeypatch, cases, docs=[base, alert]) == 1


def test_an_unreadable_list_is_not_an_empty_one(tmp_path, capsys) -> None:
    broken = tmp_path / "b.json"
    broken.write_text("{}", encoding="utf-8")
    assert gate.main(["--require-origin", "--origin-baseline", str(broken)]) == 2


def test_without_the_flag_the_origins_are_counted_but_not_required(tmp_path, monkeypatch, capsys) -> None:
    out = tmp_path / "out.json"
    cases = [_hit(origin="synthetic"), MISS]
    assert _run(tmp_path, monkeypatch, cases, flags=("--json", str(out))) == 0
    assert "origin of 1 status:test rule(s): 0 capture, 0 documented, 1 synthetic, 0 unknown" in capsys.readouterr().out
    assert [rule["origin"] for rule in json.loads(out.read_text(encoding="utf-8"))["with_sample"]] == ["synthetic"]


def test_the_flag_needs_its_list() -> None:
    with pytest.raises(SystemExit) as stop:
        gate.main(["--require-origin"])
    assert stop.value.code == 2


def test_the_corpus_passes_and_the_list_stays_empty() -> None:
    listed = json.loads(BASELINE.read_text(encoding="utf-8"))["origin_unknown"]
    assert listed == []
    assert gate.main(["--require-origin", "--origin-baseline", str(BASELINE)]) == 0


def test_ci_runs_the_check() -> None:
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    assert "--require-origin --origin-baseline resources/examples/ORIGIN_UNKNOWN_BASELINE.json" in " ".join(
        workflow.split()
    )
