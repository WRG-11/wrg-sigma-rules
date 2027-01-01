"""The rule zip holds every rule of ``rules/`` and has the same bytes each time."""
from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import build_rule_pack as pack  # noqa: E402


def _tree(base: Path, rules: dict[str, bytes], listed: list[str], license_text: bytes = b"MIT\n") -> Path:
    for name, text in rules.items():
        path = base / "rules" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text)
    (base / "docs").mkdir(parents=True)
    rows = [{"rule": f"resources/examples/{name}"} for name in listed]
    (base / "docs" / "rule-evidence.json").write_text(json.dumps({"rules": rows}), encoding="utf-8")
    (base / "LICENSE").write_bytes(license_text)
    return base


def test_the_zip_holds_the_rules_of_this_repository() -> None:
    with zipfile.ZipFile(io.BytesIO(pack.build(pack.contents()))) as archive:
        names = archive.namelist()
        assert archive.testzip() is None
        on_disk = {path.relative_to(ROOT).as_posix() for path in (ROOT / "rules").rglob("*.yml")}
        assert {name for name in names if name.startswith("rules/")} == on_disk
        assert {name for name in names if not name.startswith("rules/")} == {
            "LICENSE", "README.md", "rule-evidence.json",
        }
        assert f"{len(on_disk)} Sigma rules" in archive.read("README.md").decode("utf-8")
        stable = [name for name in names if b"\nstatus: stable" in archive.read(name)]
        assert not stable, "the README of the zip says that no rule is stable"


def test_line_ends_and_file_dates_do_not_change_the_bytes(tmp_path: Path) -> None:
    unix = _tree(tmp_path / "a", {"x/b.yml": b"id: 2\n", "x/a.yml": b"id: 1\n"}, ["x/a.yml", "x/b.yml"])
    windows = _tree(
        tmp_path / "b", {"x/a.yml": b"id: 1\r\n", "x/b.yml": b"id: 2\r\n"}, ["x/a.yml", "x/b.yml"], b"MIT\r\n"
    )
    data = pack.build(pack.contents(unix))
    assert data == pack.build(pack.contents(windows))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
    assert [entry.filename for entry in entries] == sorted(entry.filename for entry in entries)
    assert {(e.date_time, e.create_system, e.external_attr, e.compress_type) for e in entries} == {
        ((1980, 1, 1, 0, 0, 0), 3, 0o100644 << 16, zipfile.ZIP_STORED)
    }


def test_entries_are_sorted_whatever_the_input_order() -> None:
    assert pack.build({"b": b"2", "a": b"1"}) == pack.build({"a": b"1", "b": b"2"})


def test_a_rule_without_evidence_or_an_empty_directory_stops_the_build(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not in rule-evidence.json: x/b.yml"):
        pack.contents(_tree(tmp_path / "a", {"x/a.yml": b"", "x/b.yml": b""}, ["x/a.yml"]))
    with pytest.raises(ValueError, match="no rule under"):
        pack.contents(_tree(tmp_path / "b", {}, []))


@pytest.mark.parametrize(
    ("listed", "text"),
    [
        (["x/a.yml"], "lists 1 rules. All of them are in this zip."),
        (["x/a.yml", "x/b.yml"], "lists 2 rules. 1 of them is not in this zip"),
        (["x/a.yml", "x/b.yml", "x/c.yml"], "lists 3 rules. 2 of them are not in this zip"),
    ],
)
def test_the_readme_says_how_many_rules_are_left_out(tmp_path: Path, listed: list[str], text: str) -> None:
    files = pack.contents(_tree(tmp_path / "t", {"x/a.yml": b""}, listed))
    assert text in files["README.md"].decode("utf-8")


def test_the_command_writes_the_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "new" / "pack.zip"
    assert pack.main(["--output", str(output)]) == 0
    assert output.read_bytes() == pack.build(pack.contents())
    assert "sha256" in capsys.readouterr().out
