"""The plugin in ``directory-plugin/`` stays inside what the Claude directory accepts.

The directory takes programs, local MCP servers and tools other than Read, Grep, Glob and LS only
from verified organizations. ``directory-plugin/`` is the text-only edition for it. These tests hold
the rules that the directory states in its findings; they do not replace its own scan.
"""
from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import directory_plugin as sync  # noqa: E402

PLUGIN = ROOT / "directory-plugin"
FILES = sorted(p for p in PLUGIN.rglob("*") if p.is_file())
TEXTS = [p for p in FILES if p.suffix != ".png"]
SKILLS = sorted((PLUGIN / "skills").glob("*/SKILL.md"))
MAX_TEXT_BYTES = 500 * 1024
CREDENTIAL = re.compile(r"\$\{?\w*(?:TOKEN|SECRET|PASSWORD|KEY)\b", re.IGNORECASE)
LINK = re.compile(r"\]\(([^)\s]+)\)")


def _front_matter(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8").split("---\n")[1])


def test_only_accepted_file_types() -> None:
    names = {p.relative_to(PLUGIN).as_posix() for p in FILES}
    assert {"README.md", "LICENSE", ".claude-plugin/plugin.json", ".claude-plugin/icon.png"} <= names
    assert [n for n in names if n != "LICENSE" and not n.endswith((".md", ".json", ".png"))] == []


def test_text_stays_under_the_limit() -> None:
    assert sum(p.stat().st_size for p in TEXTS) < MAX_TEXT_BYTES


def test_manifest_declares_no_component_that_runs() -> None:
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    full = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == full["name"]
    assert not {"mcpServers", "hooks", "lspServers", "commands", "agents"} & set(manifest)
    assert not (PLUGIN / ".mcp.json").exists() and not (PLUGIN / "hooks").exists()


def test_skills_match_the_full_plugin() -> None:
    assert [p.parent.name for p in SKILLS] == sorted(p.parent.name for p in (ROOT / "skills").glob("*/SKILL.md"))


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.parent.name)
def test_skill_asks_for_reading_tools_only(skill: Path) -> None:
    meta = _front_matter(skill)
    assert meta["name"] == skill.parent.name
    assert set(meta["allowed-tools"]) <= {"Read", "Grep", "Glob", "LS"}


@pytest.mark.parametrize("path", TEXTS, ids=lambda p: p.relative_to(PLUGIN).as_posix())
def test_text_names_no_server_tool_and_no_credential(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "mcp__" not in text and "wrg-sigma://" not in text
    assert CREDENTIAL.findall(text) == []


@pytest.mark.parametrize("path", [p for p in TEXTS if p.suffix == ".md"], ids=lambda p: p.relative_to(PLUGIN).as_posix())
def test_relative_links_stay_in_the_plugin(path: Path) -> None:
    for target in LINK.findall(path.read_text(encoding="utf-8")):
        if target.startswith(("https://", "#")):
            continue
        dest = (path.parent / target).resolve()
        assert dest.is_file() and dest.is_relative_to(PLUGIN.resolve()), target


def test_links_to_rules_name_files_that_exist() -> None:
    linked = {
        target.removeprefix(sync.BLOB)
        for path in TEXTS
        for target in LINK.findall(path.read_text(encoding="utf-8"))
        if target.startswith(sync.BLOB)
    }
    assert len(linked) > 100
    assert [name for name in sorted(linked) if not (ROOT / name).is_file()] == []


def test_checklist_names_every_linter_rule() -> None:
    source = (ROOT / "tools" / "validate_rule" / "validate_rule.py").read_text(encoding="utf-8")
    rules = set(re.findall(r'"rule": "(\w+)"', source))
    listed = set(re.findall(r"^\| `(\w+)` \|", (ROOT / sync.CHECKS).read_text(encoding="utf-8"), re.MULTILINE))
    assert len(rules) > 10 and listed == rules


def test_icon_is_a_square_png_the_directory_takes() -> None:
    data = (PLUGIN / ".claude-plugin" / "icon.png").read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", data[16:24])
    assert width == height and 512 <= width <= 2048 and len(data) < 2 * 1024 * 1024


def test_copies_are_current() -> None:
    assert sync.differences(ROOT) == []


def _small_repo(root: Path) -> Path:
    for name, text in {
        "LICENSE": "license\n",
        "docs/rules-by-product.md": "| [A](../rules/x/a.yml) | [B](#b) |\n",
        "resources/canonical-patterns/INDEX.md": "index\n",
        "resources/canonical-patterns/01-a.md": "- `x/a.yml`\n- **`Image`**\n",
        str(sync.CHECKS): "checks\n",
    }.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def test_sync_rewrites_links_and_reports_drift(tmp_path: Path) -> None:
    root = _small_repo(tmp_path)
    assert len(sync.differences(root)) == 4
    sync.sync(root)
    assert sync.differences(root) == []
    writer = root / "directory-plugin/skills/sigma-rule-writer/references"
    assert (writer / "rules-by-product.md").read_text(encoding="utf-8") == f"| [A]({sync.BLOB}rules/x/a.yml) | [B](#b) |\n"
    assert (writer / "patterns/01-a.md").read_text(encoding="utf-8") == (
        f"- [`x/a.yml`]({sync.BLOB}resources/examples/x/a.yml)\n- `Image`\n"
    )
    assert not (writer / "patterns/INDEX.md").exists()
    assert sync.main(["--check"], root) == 0
    (writer / "patterns/01-a.md").write_text("changed\n", encoding="utf-8")
    assert sync.main(["--check"], root) == 1
    assert sync.differences(root) == ["skills/sigma-rule-writer/references/patterns/01-a.md"]


def test_sync_removes_a_pattern_that_is_gone(tmp_path: Path) -> None:
    root = _small_repo(tmp_path)
    assert sync.main([], root) == 0
    (root / "resources/canonical-patterns/01-a.md").rename(root / "resources/canonical-patterns/01-b.md")
    assert len(sync.differences(root)) == 2
    sync.sync(root)
    assert sync.differences(root) == []
