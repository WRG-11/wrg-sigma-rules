"""Tests for the safe, read-only Codex-runtime parity check."""
from __future__ import annotations

import importlib.util
import hashlib
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "sync_codex_runtime.py"
SPEC = importlib.util.spec_from_file_location("sync_codex_runtime", SCRIPT)
assert SPEC and SPEC.loader
runtime_sync = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = runtime_sync
SPEC.loader.exec_module(runtime_sync)


def _write_runtime_tree(root: Path) -> None:
    root.joinpath("server.py").write_text("server\n", encoding="utf-8")
    root.joinpath("requirements.txt").write_text("dependency\n", encoding="utf-8")
    for directory in (".claude-plugin", "tools", "resources"):
        path = root / directory
        path.mkdir()
        path.joinpath("content.txt").write_text(directory, encoding="utf-8")


def test_runtime_differences_is_empty_for_identical_trees(tmp_path: Path) -> None:
    source = tmp_path / "source"
    runtime = tmp_path / "runtime"
    source.mkdir()
    runtime.mkdir()
    _write_runtime_tree(source)
    _write_runtime_tree(runtime)

    assert runtime_sync.runtime_differences(source, runtime) == []


def test_runtime_differences_names_missing_and_changed_content(tmp_path: Path) -> None:
    source = tmp_path / "source"
    runtime = tmp_path / "runtime"
    source.mkdir()
    runtime.mkdir()
    _write_runtime_tree(source)
    _write_runtime_tree(runtime)
    runtime.joinpath("server.py").write_text("stale\n", encoding="utf-8")
    runtime.joinpath("resources", "content.txt").unlink()

    assert runtime_sync.runtime_differences(source, runtime) == [
        "content differs: server.py",
        "content differs: resources/content.txt",
    ]


def test_runtime_parity_ignores_checkout_line_endings(tmp_path: Path) -> None:
    source = tmp_path / "source"
    runtime = tmp_path / "runtime"
    source.mkdir()
    runtime.mkdir()
    _write_runtime_tree(source)
    _write_runtime_tree(runtime)
    source.joinpath("requirements.txt").write_bytes(b"pysigma>=2,<3\r\n")
    runtime.joinpath("requirements.txt").write_bytes(b"pysigma>=2,<3\n")
    source.joinpath("tools", "content.txt").write_bytes(b"same\r\ncontent\r\n")
    runtime.joinpath("tools", "content.txt").write_bytes(b"same\ncontent\n")

    assert runtime_sync.runtime_differences(source, runtime) == []


def test_line_ending_guard_rejects_separate_mutant_and_restores_copy(
    tmp_path: Path,
) -> None:
    source = SCRIPT.read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    copy = tmp_path / "sync_codex_runtime.py"
    copy.write_bytes(source)
    original = copy.read_text(encoding="utf-8")
    target = 'data.replace(b"\\r\\n", b"\\n")'
    assert target in original
    try:
        copy.write_text(original.replace(target, "data", 1), encoding="utf-8")
        spec = importlib.util.spec_from_file_location("sync_mutant", copy)
        assert spec and spec.loader
        mutant = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mutant)
        source_tree = tmp_path / "source"
        runtime_tree = tmp_path / "runtime"
        source_tree.mkdir()
        runtime_tree.mkdir()
        _write_runtime_tree(source_tree)
        _write_runtime_tree(runtime_tree)
        source_tree.joinpath("requirements.txt").write_bytes(b"same\r\n")
        runtime_tree.joinpath("requirements.txt").write_bytes(b"same\n")
        assert mutant.runtime_differences(source_tree, runtime_tree)
    finally:
        copy.write_bytes(source)
    assert hashlib.sha256(copy.read_bytes()).hexdigest() == digest
    assert hashlib.sha256(SCRIPT.read_bytes()).hexdigest() == digest
