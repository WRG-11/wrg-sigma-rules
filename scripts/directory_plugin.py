"""Refresh or verify the copied files in ``directory-plugin/``.

``directory-plugin/`` is the text-only plugin for the Claude plugin directory. Its
manifest, README, icon, skills and checklist are written there. Its license, detection
patterns and product table are copies, with links that lead to this repository, because
an installed plugin holds only its own folder. The patterns lose their bold type.

Usage::

    python scripts/directory_plugin.py [--check]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = Path("directory-plugin")
REFERENCES = Path("skills") / "sigma-rule-writer" / "references"
CHECKS = PLUGIN / REFERENCES / "checks.md"
BLOB = "https://github.com/WRG-11/wrg-sigma-rules/blob/main/"


def copies(root: Path) -> dict[Path, str]:
    """Every copied file, by its path in the plugin, with the text it has to hold."""

    def read(path: Path) -> str:
        return (root / path).read_text(encoding="utf-8")

    found = {
        Path("LICENSE"): read(Path("LICENSE")),
        Path("skills") / "sigma-rule-reviewer" / "references" / "checks.md": read(CHECKS),
        REFERENCES / "rules-by-product.md": read(Path("docs") / "rules-by-product.md").replace(
            "](../rules/", f"]({BLOB}rules/"
        ),
    }
    for pattern in sorted((root / "resources" / "canonical-patterns").glob("[0-9]*.md")):
        found[REFERENCES / "patterns" / pattern.name] = re.sub(
            r"`(\w+/\w+\.yml)`", rf"[`\1`]({BLOB}resources/examples/\1)", read(pattern).replace("**", "")
        )
    return found


def _gone(root: Path, wanted: dict[Path, str]) -> list[Path]:
    """Pattern copies whose source file is no longer there."""
    plugin = root / PLUGIN
    present = (path.relative_to(plugin) for path in (plugin / REFERENCES / "patterns").glob("*"))
    return [path for path in present if path not in wanted]


def differences(root: Path = ROOT) -> list[str]:
    """The copies that are missing, changed or no longer made."""
    wanted, plugin = copies(root), root / PLUGIN
    stale = [
        path
        for path, text in wanted.items()
        if not (plugin / path).is_file() or (plugin / path).read_text(encoding="utf-8") != text
    ]
    return sorted(path.as_posix() for path in stale + _gone(root, wanted))


def sync(root: Path = ROOT) -> None:
    """Write the copies; the files written in the plugin by hand stay."""
    wanted, plugin = copies(root), root / PLUGIN
    for path in _gone(root, wanted):
        (plugin / path).unlink()
    for path, text in wanted.items():
        (plugin / path).parent.mkdir(parents=True, exist_ok=True)
        (plugin / path).write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="fail if a copy is out of date; write nothing")
    if parser.parse_args(argv).check:
        stale = differences(root)
        for path in stale:
            print(f"directory-plugin/{path} is out of date; run python scripts/directory_plugin.py", file=sys.stderr)
        return 1 if stale else 0
    sync(root)
    print("wrote the copies in directory-plugin/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
