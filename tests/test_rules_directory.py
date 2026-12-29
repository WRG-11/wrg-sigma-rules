"""``rules/`` is a generated copy of the rule files under ``resources/examples/``."""
from __future__ import annotations

from pathlib import Path

import pytest

from scripts import sync_codex_runtime as sync


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = Path("resources") / "examples"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A small checkout whose generated copies are in sync."""
    for name in sync.FILES:
        (tmp_path / name).write_text("x\n", encoding="utf-8")
    for name in sync.DIRECTORIES:
        (tmp_path / name).mkdir()
    _write(tmp_path / EXAMPLES / "impact" / "a.yml", "title: A\n")
    _write(tmp_path / EXAMPLES / "impact" / "a.sample.json", "{}\n")
    _write(tmp_path / EXAMPLES / "execution" / "b.yaml", "title: B\n")
    _write(tmp_path / "rules" / "README.md", "generated\n")
    assert _sync(tmp_path) == []
    return tmp_path


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _runtime(root: Path) -> Path:
    return root / "plugins" / "runtime"


def _sync(root: Path) -> list[str]:
    return sync.sync_all(root, _runtime(root))


def _rules(root: Path) -> dict[str, str]:
    rules = root / "rules"
    return {p.relative_to(rules).as_posix(): p.read_text(encoding="utf-8") for p in rules.rglob("*") if p.is_file()}


def test_the_shipped_directory_equals_the_corpus() -> None:
    assert sync.rules_differences() == []
    corpus = {p.relative_to(ROOT / EXAMPLES) for p in (ROOT / EXAMPLES).rglob("*.yml")}
    assert len(corpus) > 400
    assert {p.relative_to(ROOT / "rules") for p in (ROOT / "rules").rglob("*.yml")} == corpus


def test_only_rule_files_are_copied(repo: Path) -> None:
    assert _rules(repo) == {"README.md": "generated\n", "impact/a.yml": "title: A\n", "execution/b.yaml": "title: B\n"}
    assert sync.rules_differences(repo) == []


def test_a_changed_an_added_and_a_removed_rule_reach_the_copy(repo: Path) -> None:
    _write(repo / EXAMPLES / "impact" / "a.yml", "title: A2\n")
    _write(repo / EXAMPLES / "stealth" / "c.yml", "title: C\n")
    (repo / EXAMPLES / "execution" / "b.yaml").unlink()
    assert sync.rules_differences(repo) == [
        "rules/ differs: execution/b.yaml",
        "rules/ differs: impact/a.yml",
        "rules/ differs: stealth/c.yml",
    ]
    assert _sync(repo) == []
    assert _rules(repo) == {"README.md": "generated\n", "impact/a.yml": "title: A2\n", "stealth/c.yml": "title: C\n"}
    assert not (repo / "rules" / "execution").exists()


@pytest.mark.parametrize("name", ["impact/a.yml", "impact/new.yml"])
def test_a_rule_written_into_the_copy_is_not_lost(repo: Path, name: str) -> None:
    _write(repo / "rules" / name, "title: by hand\n")
    _write(repo / EXAMPLES / "execution" / "b.yaml", "title: B2\n")
    before = _rules(repo)
    assert _sync(repo) == [name]
    assert _rules(repo) == before
    assert (_runtime(repo) / EXAMPLES / "execution" / "b.yaml").read_text(encoding="utf-8") == "title: B\n"


def test_an_edit_that_was_moved_to_the_corpus_is_accepted(repo: Path) -> None:
    for folder in (repo / "rules", repo / EXAMPLES):
        _write(folder / "impact" / "a.yml", "title: A3\n")
        _write(folder / "impact" / "new.yml", "title: N\n")
    assert _sync(repo) == []
    assert sync.rules_differences(repo) == []


def test_removing_one_rule_keeps_its_neighbours(repo: Path) -> None:
    _write(repo / EXAMPLES / "impact" / "z.yml", "title: Z\n")
    assert _sync(repo) == []
    (repo / EXAMPLES / "impact" / "z.yml").unlink()
    assert _sync(repo) == []
    assert set(_rules(repo)) == {"README.md", "impact/a.yml", "execution/b.yaml"}


def test_a_deleted_copy_comes_back(repo: Path) -> None:
    (repo / "rules" / "impact" / "a.yml").unlink()
    assert _sync(repo) == []
    assert "impact/a.yml" in _rules(repo)


def test_line_endings_do_not_count_as_an_edit(repo: Path) -> None:
    (repo / "rules" / "impact" / "a.yml").write_bytes(b"title: A\r\n")
    assert sync.rules_differences(repo) == []
    assert _sync(repo) == []


def test_the_command_reports_both_copies(repo: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(sync, "ROOT", repo)
    monkeypatch.setattr(sync, "RUNTIME", _runtime(repo))
    assert sync.main(["--check"]) == 0
    assert "rules/ is in sync" in capsys.readouterr().out
    _write(repo / "server.py", "changed\n")
    assert sync.main(["--check"]) == 1
    assert "content differs: server.py" in capsys.readouterr().out
    _write(repo / "server.py", "x\n")
    _write(repo / "rules" / "impact" / "a.yml", "title: by hand\n")
    assert sync.main(["--check"]) == 1
    assert "rules/ differs: impact/a.yml" in capsys.readouterr().out
    assert sync.main([]) == 1
    out = capsys.readouterr().out
    assert "impact/a.yml" in out and "resources/examples/" in out
    _write(repo / EXAMPLES / "impact" / "a.yml", "title: by hand\n")
    assert sync.main([]) == 0
    assert sync.main(["--check"]) == 0
