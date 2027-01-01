"""The table and the prose of a detection note must agree with the rule files.

Before this check, 17 of the 75 notes named a level or a technique that no rule
in the note has. Measured in the run that added the tables.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from scripts import detection_note_rules as notes

ROOT = Path(__file__).resolve().parents[1]
ID_A = "00000000-0000-4000-8000-00000000000a"
ID_B = "00000000-0000-4000-8000-00000000000b"
RULE = """title: Example
id: {id}
tags: [attack.execution, attack.{tag}, cve.2026-1]
logsource: {{category: process_creation}}
detection: {{selection: {{Image: x}}, condition: selection}}
level: {level}
"""
NOTE = "# A note\n\nThe rule `observed_alpha_t1059` has level `high` and technique T1059.\n"


def _rule(root: Path, folder: str, name: str, rule_id: str = ID_A, tag: str = "t1059", level: str = "high") -> Path:
    path = root / "resources" / "examples" / folder / f"{name}.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(RULE.format(id=rule_id, tag=tag, level=level), encoding="utf-8")
    return path


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _rule(tmp_path, "execution", "observed_alpha_t1059")
    folder = tmp_path / "docs" / "detection-notes"
    folder.mkdir(parents=True)
    (folder / "a.md").write_text(NOTE, encoding="utf-8")
    assert notes.main([], tmp_path) == 0
    return tmp_path


def _note(repo: Path) -> Path:
    return repo / "docs" / "detection-notes" / "a.md"


def _append(repo: Path, text: str) -> None:
    _note(repo).write_text(_note(repo).read_text(encoding="utf-8") + text, encoding="utf-8")


def test_the_notes_of_this_repository_agree_with_their_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code = notes.main(["--check"])
    assert code == 0, capsys.readouterr().err


def test_the_table_is_written_once_and_then_stable(repo: Path) -> None:
    text = _note(repo).read_text(encoding="utf-8")
    row = f"| [observed_alpha_t1059](../../resources/examples/execution/observed_alpha_t1059.yml) | `{ID_A}` | high | T1059 |"
    assert row in text and text.startswith("# A note\n\n<!-- NOTE-RULES -->\n")
    assert notes.main(["--check"], repo) == 0
    assert notes.main([], repo) == 0
    assert _note(repo).read_text(encoding="utf-8") == text


@pytest.mark.parametrize(
    ("added", "message"),
    [
        ("\nSee `observed_gone_t1059`.\n", "no rule file is called observed_gone_t1059"),
        ("\nMapped to T1190.\n", "T1190 is not a technique"),
        ("\nIts level is `low`.\n", "level low is not the level of a rule in this note"),
        ("\n`observed_alpha_t1059` is `level: low`.\n", "level low is not the level of observed_alpha_t1059"),
    ],
)
def test_a_wrong_name_technique_or_level_is_reported(
    repo: Path, capsys: pytest.CaptureFixture[str], added: str, message: str
) -> None:
    _append(repo, added)
    assert notes.main(["--check"], repo) == 1
    assert message in capsys.readouterr().err


def test_a_level_must_belong_to_the_rule_named_in_the_same_paragraph(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _rule(repo, "execution", "template_beta_t1059", ID_B, level="low")
    _append(repo, "\nAlso `template_beta_t1059`.\n\n- `template_beta_t1059` is `low`.\n")
    assert notes.main([], repo) == 0
    _append(repo, "- `observed_alpha_t1059` is `high`.\n- `template_beta_t1059` is `high`.\n")
    assert notes.main(["--check"], repo) == 1
    assert "level high is not the level of template_beta_t1059" in capsys.readouterr().err


def test_all_of_a_number_of_rules_must_have_the_level(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _rule(repo, "execution", "template_beta_t1059", ID_B)
    _append(repo, "\nAlso `template_beta_t1059`.\n\nAll two rules here are `high`. All three steps are `high`.\n")
    assert notes.main([], repo) == 0
    _rule(repo, "execution", "template_beta_t1059", ID_B, level="low")
    assert notes.main([], repo) == 1
    assert capsys.readouterr().err.splitlines() == ["a.md: not all two rules are high"]


def test_a_changed_rule_makes_the_table_stale(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _rule(repo, "execution", "observed_alpha_t1059", level="low")
    assert notes.main(["--check"], repo) == 1
    err = capsys.readouterr().err
    assert "table is stale" in err and "level high" in err


def test_a_renamed_and_moved_rule_is_followed_by_its_id(repo: Path) -> None:
    _append(repo, "\nFile: `resources/examples/execution/observed_alpha_t1059.yml`, not `observed_alpha_t1059_001`.\n")
    _rule(repo, "execution", "observed_alpha_t1059_001", ID_B)
    _rule(repo, "impact", "observed_gamma_t1059")
    old = repo / "resources" / "examples" / "execution" / "observed_alpha_t1059.yml"
    old.unlink()
    assert notes.main(["--check"], repo) == 1
    assert notes.main([], repo) == 0
    text = _note(repo).read_text(encoding="utf-8")
    assert "The rule `observed_gamma_t1059` has" in text
    assert "`resources/examples/impact/observed_gamma_t1059.yml`, not `observed_alpha_t1059_001`" in text


def test_a_removed_rule_is_reported_from_the_table_alone(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _note(repo)
    path.write_text(path.read_text(encoding="utf-8").replace("The rule `observed_alpha_t1059`", "The rule"), encoding="utf-8")
    _rule(repo, "execution", "template_beta_t1059", ID_B)
    _append(repo, "\n`template_beta_t1059`\n")
    assert notes.main([], repo) == 0
    (repo / "resources" / "examples" / "execution" / "observed_alpha_t1059.yml").unlink()
    assert notes.main(["--check"], repo) == 1
    assert "table is stale" in capsys.readouterr().err


def test_links_to_other_sites_are_not_our_names(repo: Path) -> None:
    _append(repo, "\n[T1999 observed_other_rule](https://example.org/T1998) and https://example.org/observed_x/T1997\n")
    assert notes.main(["--check"], repo) == 0


def test_the_base_of_a_correlation_does_not_count(repo: Path) -> None:
    base = RULE.format(id=ID_B, tag="t1110", level="informational") + "name: base_event\n"
    correlation = (
        f"title: Many\nid: {ID_A}\ntags: [attack.t1059]\nlevel: high\n"
        "correlation: {type: event_count, rules: [base_event], timespan: 5m}\n"
    )
    path = repo / "resources" / "examples" / "execution" / "observed_alpha_t1059.yml"
    path.write_text(f"{base}---\n{correlation}", encoding="utf-8")
    rule = notes.read_rule(path)
    assert (rule.ids, rule.level, rule.techniques) == ((ID_A,), "high", ("T1059",))


def test_a_file_with_two_alerting_rules_has_both_levels(repo: Path) -> None:
    path = repo / "resources" / "examples" / "execution" / "observed_alpha_t1059.yml"
    second = RULE.format(id=ID_B, tag="t1059", level="low")
    path.write_text(f"{path.read_text(encoding='utf-8')}---\n{second}", encoding="utf-8")
    _append(repo, "\nThe second one is `low`.\n")
    assert notes.main([], repo) == 0
    assert "| high, low | T1059 |" in _note(repo).read_text(encoding="utf-8")


def test_a_note_without_a_rule_is_reported(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (repo / "docs" / "detection-notes" / "b.md").write_text("# B\n\nNo rule here.\n", encoding="utf-8")
    assert notes.main(["--check"], repo) == 1
    assert "b.md: the note names no rule" in capsys.readouterr().err


def test_nothing_to_check_is_not_a_pass(tmp_path: Path) -> None:
    assert notes.main(["--check"], tmp_path) == 2
    (tmp_path / "docs" / "detection-notes").mkdir(parents=True)
    (tmp_path / "docs" / "detection-notes" / "a.md").write_text(NOTE, encoding="utf-8")
    assert notes.main(["--check"], tmp_path) == 2


def test_rules_without_notes_are_not_a_pass(tmp_path: Path) -> None:
    _rule(tmp_path, "execution", "observed_alpha_t1059")
    assert notes.main(["--check"], tmp_path) == 2


def test_the_readme_of_the_folder_is_not_a_note(repo: Path) -> None:
    (repo / "docs" / "detection-notes" / "README.md").write_text("# Notes\n", encoding="utf-8")
    assert notes.main(["--check"], repo) == 0
