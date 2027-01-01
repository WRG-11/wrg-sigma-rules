"""A new or changed sample says where it comes from; the older ones are listed and the list only shrinks."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import sample_match_gate as gate  # noqa: E402

LIST = ROOT / "resources" / "examples" / "UNLABELLED_SAMPLE_BASELINE.json"
# Lower this when samples get an origin. Never raise it: label the new sample instead.
LISTED = 801
RULE = "resources/examples/impact/rule.yml"
HIT = {"expect_match": True, "event": {"Image": "a.exe"}}
MISS = {"expect_match": False, "event": {"Image": "b.exe"}}
SAID = {"origin": "synthetic"}


def _digest(case: dict) -> str:
    return gate._sample_digest(case)


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    examples = tmp_path / "resources" / "examples"
    (examples / "impact").mkdir(parents=True)
    rule = examples / "impact" / "rule.yml"
    rule.write_text("title: r\nstatus: experimental\ndetection: {s: {Image: a.exe}, condition: s}\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    monkeypatch.setattr(gate, "EXAMPLES_DIR", examples)

    def go(cases: list[dict], listed: dict, flag: str = "--require-new-sample-origin") -> int:
        rule.with_suffix(".sample.json").write_text(json.dumps(cases), encoding="utf-8")
        baseline.write_text(json.dumps({"about": "x", "samples": listed}), encoding="utf-8")
        return gate.main([flag, "--sample-origin-baseline", str(baseline)])

    go.baseline = baseline
    return go


def test_labelled_samples_pass(run) -> None:
    assert run([{**HIT, **SAID}, {**MISS, **SAID}], {}) == 0


@pytest.mark.parametrize("position", [0, 1], ids=["must match", "must not match"])
def test_a_new_sample_without_an_origin_fails_and_is_named(run, capsys, position) -> None:
    cases = [{**HIT, **SAID}, {**MISS, **SAID}]
    del cases[position]["origin"]
    assert run(cases, {}) == 1
    assert f"{RULE} case[{position}]" in capsys.readouterr().out.rsplit("FAIL", 1)[1]


def test_a_listed_sample_passes_wherever_it_stands_in_the_file(run) -> None:
    assert run([{**HIT, **SAID}, MISS], {RULE: [_digest(MISS)]}) == 0
    assert run([MISS, {**HIT, **SAID}], {RULE: [_digest(MISS)]}) == 0


def test_the_list_covers_one_file_only(run, capsys) -> None:
    assert run([{**HIT, **SAID}, MISS], {"resources/examples/impact/other.yml": [_digest(MISS)]}) == 1
    assert f"{RULE} case[1]" in capsys.readouterr().out.rsplit("FAIL", 1)[1]


@pytest.mark.parametrize("change", [{"event": {"Image": "c.exe"}}, {"note": "x"}])
def test_a_changed_sample_is_a_new_one(run, change) -> None:
    assert run([{**HIT, **SAID}, {**MISS, **change}], {RULE: [_digest(MISS)]}) == 1


def test_the_expected_result_is_part_of_the_sample() -> None:
    assert _digest(HIT) != _digest({**HIT, "expect_match": False})


@pytest.mark.parametrize("gone", [RULE, "resources/examples/gone.yml"], ids=["labelled", "file gone"])
def test_a_settled_sample_has_to_leave_the_list(run, capsys, gone) -> None:
    assert run([{**HIT, **SAID}, {**MISS, **SAID}], {gone: [_digest(MISS)]}) == 1
    assert f"{gone} {_digest(MISS)}" in capsys.readouterr().out


def test_prune_takes_out_settled_samples_and_adds_none(run) -> None:
    listed = {RULE: [_digest(HIT), _digest(MISS)], "resources/examples/gone.yml": ["0" * 16]}
    new = {"expect_match": False, "event": {"Image": "new.exe"}}
    assert run([{**HIT, **SAID}, MISS, new], listed, "--prune-sample-origin-baseline") == 0
    assert json.loads(run.baseline.read_text(encoding="utf-8")) == {"about": "x", "samples": {RULE: [_digest(MISS)]}}


@pytest.mark.parametrize("text", ["{}", "[]", "not json", '{"samples": []}', '{"samples": {"r": [1]}}', '{"samples": {"r": 1}}'])
def test_an_unreadable_list_is_not_an_empty_one(run, capsys, text) -> None:
    run.baseline.write_text(text, encoding="utf-8")
    assert gate.main(["--require-new-sample-origin", "--sample-origin-baseline", str(run.baseline)]) == 2
    assert str(run.baseline) in capsys.readouterr().err


def test_a_missing_list_is_an_error(run) -> None:
    assert gate.main(["--require-new-sample-origin", "--sample-origin-baseline", str(run.baseline)]) == 2


@pytest.mark.parametrize("flag", ["--require-new-sample-origin", "--prune-sample-origin-baseline"])
def test_the_flags_need_their_list(flag) -> None:
    with pytest.raises(SystemExit) as stop:
        gate.main([flag])
    assert stop.value.code == 2


def test_the_corpus_passes_and_the_list_did_not_grow() -> None:
    assert sum(map(len, gate._load_sample_baseline(LIST).values())) == LISTED
    assert gate.main(["--require-new-sample-origin", "--sample-origin-baseline", str(LIST)]) == 0


def test_ci_asks_for_it() -> None:
    assert "--require-new-sample-origin" in (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
