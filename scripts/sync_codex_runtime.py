"""Refresh or verify the generated copies: the Codex plugin runtime and ``rules/``.

Run this before committing changes to ``server.py``, ``tools/``, ``resources/``
or ``requirements.txt`` that must also reach installed Codex plugins. The
matching regression test prevents a stale runtime from being published.

``rules/`` holds the rule files of ``resources/examples/`` and nothing else. A
template that detects the same thing as an ``observed_*`` rule is left out, so
that loading the directory does not report one event twice.
At least one rule collector skips any path that has ``examples`` in it, so the
corpus also has to be readable from a path that says what it is. Write rules in
``resources/examples/``; a rule written into ``rules/`` by hand stops the sync
instead of being overwritten.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from duplicate_rule_check import logic_key  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "plugins" / "wrg-sigma-rules" / "runtime"
FILES = ("server.py", "requirements.txt")
DIRECTORIES = (".claude-plugin", "tools", "resources")
EXAMPLES = Path("resources") / "examples"
RULE_SUFFIXES = frozenset({".yml", ".yaml"})
TEXT_SUFFIXES = frozenset({".py", ".txt", ".json", ".md", ".yaml", ".yml", ".cfg", ".toml"})


def _content_hash(path: Path) -> str:
    """Compare committed content, independent of a checkout's line endings."""
    data = path.read_bytes()
    if path.suffix in TEXT_SUFFIXES:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _tree_hashes(root: Path) -> dict[Path, str]:
    """Return content hashes without treating a snapshot as trustworthy."""
    if not root.is_dir():
        return {}
    return {
        path.relative_to(root): _content_hash(path)
        for path in root.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }


def runtime_differences(root: Path = ROOT, runtime: Path = RUNTIME) -> list[str]:
    """List canonical/runtime mismatches suitable for a CI or release gate."""
    differences: list[str] = []
    for name in FILES:
        source = root / name
        copied = runtime / name
        if not copied.is_file():
            differences.append(f"missing runtime file: {name}")
        elif _content_hash(source) != _content_hash(copied):
            differences.append(f"content differs: {name}")
    for name in DIRECTORIES:
        source_hashes = _tree_hashes(root / name)
        runtime_hashes = _tree_hashes(runtime / name)
        for path in sorted(set(source_hashes).union(runtime_hashes)):
            if source_hashes.get(path) != runtime_hashes.get(path):
                differences.append(f"content differs: {name}/{path.as_posix()}")
    return differences


def sync_runtime(root: Path = ROOT, runtime: Path = RUNTIME) -> None:
    """Replace the generated snapshot with the canonical runtime inputs."""
    if runtime.exists():
        shutil.rmtree(runtime)
    runtime.mkdir(parents=True)
    for name in FILES:
        shutil.copy2(root / name, runtime / name)
    for name in DIRECTORIES:
        shutil.copytree(root / name, runtime / name)


def _rule_hashes(root: Path) -> dict[Path, str]:
    return {path: digest for path, digest in _tree_hashes(root).items() if path.suffix in RULE_SUFFIXES}


def repeated_templates(root: Path = ROOT) -> dict[Path, Path]:
    """Templates that detect the same thing as an ``observed_*`` rule, with that rule."""
    examples = root / EXAMPLES
    observed: dict[str, Path] = {}
    templates: dict[Path, str] = {}
    for path in sorted(_rule_hashes(examples)):
        key = logic_key((examples / path).read_text(encoding="utf-8"))
        if path.name.startswith("observed_"):
            observed[key] = path
        elif path.name.startswith("template_"):
            templates[path] = key
    return {path: observed[key] for path, key in templates.items() if key in observed}


def _published_hashes(root: Path) -> dict[Path, str]:
    """What ``rules/`` has to hold."""
    left_out = repeated_templates(root)
    return {path: digest for path, digest in _rule_hashes(root / EXAMPLES).items() if path not in left_out}


def rules_differences(root: Path = ROOT) -> list[str]:
    """List the rule files that ``rules/`` lacks, has too many of or has in another version."""
    source, copied = _published_hashes(root), _rule_hashes(root / "rules")
    return [
        f"rules/ differs: {path.as_posix()}"
        for path in sorted(set(source).union(copied))
        if source.get(path) != copied.get(path)
    ]


def _written_by_hand(root: Path, runtime: Path) -> list[str]:
    """Files in ``rules/`` that are neither the current rule nor the last synced one.

    The runtime snapshot is refreshed together with ``rules/``, so before a sync it
    still holds what the last sync wrote.
    """
    source, synced = _rule_hashes(root / EXAMPLES), _rule_hashes(runtime / EXAMPLES)
    return [
        path.as_posix()
        for path, digest in sorted(_rule_hashes(root / "rules").items())
        if digest not in (source.get(path), synced.get(path))
    ]


def sync_rules(root: Path) -> None:
    """Make the rule files in ``rules/`` equal to the published part of the corpus; other files stay."""
    source, rules = root / EXAMPLES, root / "rules"
    wanted = _published_hashes(root)
    for path in _rule_hashes(rules):
        if path not in wanted:
            (rules / path).unlink()
            if not any((rules / path).parent.iterdir()):
                (rules / path).parent.rmdir()
    for path in wanted:
        (rules / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / path, rules / path)


def sync_all(root: Path, runtime: Path) -> list[str]:
    """Refresh both copies, or change nothing and name the rules written into ``rules/``."""
    by_hand = _written_by_hand(root, runtime)
    if not by_hand:
        sync_rules(root)
        sync_runtime(root, runtime)
    return by_hand


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify both copies without modifying them",
    )
    args = parser.parse_args(argv)

    if args.check:
        differences = runtime_differences(ROOT, RUNTIME)
        if differences:
            print("Codex runtime is stale:")
            for difference in differences:
                print(f"  - {difference}")
        else:
            print(f"Codex runtime is in sync: {RUNTIME}")
        stale_rules = rules_differences(ROOT)
        if stale_rules:
            print("rules/ is stale:")
            for difference in stale_rules:
                print(f"  - {difference}")
        else:
            print("rules/ is in sync")
        return 1 if differences or stale_rules else 0

    by_hand = sync_all(ROOT, RUNTIME)
    if by_hand:
        print("Nothing was synced. These files were written into rules/, which is generated:")
        for name in by_hand:
            print(f"  - {name}")
        print("Move the change to the same path under resources/examples/ and run this again.")
        return 1
    print(f"Synced Codex runtime: {RUNTIME}")
    print("Synced rules/")
    for template, observed in repeated_templates(ROOT).items():
        print(f"  left out {template.as_posix()}: same detection as {observed.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
