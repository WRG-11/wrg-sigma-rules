"""Dependabot must update both shipped Python requirement manifests together."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".github" / "dependabot.yml"


def _pip_update(source: Path) -> dict:
    config = yaml.safe_load(source.read_text(encoding="utf-8"))
    updates = [item for item in config["updates"] if item["package-ecosystem"] == "pip"]
    assert len(updates) == 1
    return updates[0]


def _assert_both_manifests(source: Path) -> None:
    update = _pip_update(source)
    assert set(update["directories"]) == {"/", "/plugins/wrg-sigma-rules/runtime"}


def _assert_one_update_per_dependency(source: Path) -> None:
    update = _pip_update(source)
    assert any(
        isinstance(group, dict) and group.get("group-by") == "dependency-name"
        for group in update["groups"].values()
    )


def test_dependabot_watches_both_runtime_manifests() -> None:
    _assert_both_manifests(CONFIG)


def test_dependabot_groups_the_same_dependency_across_directories() -> None:
    _assert_one_update_per_dependency(CONFIG)


@pytest.mark.parametrize(
    ("replacement", "guard"),
    [
        ("      - /plugins/wrg-sigma-rules/runtime\n", _assert_both_manifests),
        ("        group-by: dependency-name\n", _assert_one_update_per_dependency),
    ],
)
def test_dependabot_guards_reject_separate_mutants_and_restore_copy(
    tmp_path: Path, replacement: str, guard
) -> None:
    source = CONFIG.read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    copy = tmp_path / "dependabot.yml"
    copy.write_bytes(source)
    text = copy.read_text(encoding="utf-8")
    assert replacement in text
    try:
        copy.write_text(text.replace(replacement, "", 1), encoding="utf-8")
        with pytest.raises((AssertionError, KeyError)):
            guard(copy)
    finally:
        copy.write_bytes(source)
    assert hashlib.sha256(copy.read_bytes()).hexdigest() == digest
    assert hashlib.sha256(CONFIG.read_bytes()).hexdigest() == digest
