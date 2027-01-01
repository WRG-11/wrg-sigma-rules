"""Write the page that says which log each rule needs, and the README line about it.

The groups come from ``scripts/logsource_defaults.yml``. The counts come from the
rule files, so a new rule changes the table and ``--check`` fails until it is
written again. A log source, event ID or field that the YAML file does not list
stops the script: an unknown source must not be counted as anything.

A rule file counts once. If its documents need different sources, it is counted
under the one that asks for more.

Not measured: whether a given machine writes the log, whether the log reaches your
SIEM, and whether the rule then finds anything.

Usage::

    python scripts/logsource_table.py [--check]
"""
from __future__ import annotations

import argparse
import fnmatch
import re
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULTS = Path(__file__).resolve().parent / "logsource_defaults.yml"
GROUPS = ("stock", "setting", "none")
SUMMARY = "LOGSOURCE-SUMMARY"
TABLE = "LOGSOURCES"
TARGETS = {"README.md": (SUMMARY,), "docs/log-sources.md": (SUMMARY, TABLE)}
_NOT_SELECTIONS = {"condition", "timeframe"}


class UnlistedError(ValueError):
    """The corpus holds something the defaults file does not describe."""


def source_key(document: dict[str, Any]) -> str:
    """Return ``product/category/service`` with ``-`` for a missing part."""
    logsource = document.get("logsource") or {}
    return "/".join(str(logsource.get(part) or "-") for part in ("product", "category", "service"))


def _fields(node: Any) -> Iterator[tuple[str, Any]]:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, dict) or (
                isinstance(value, list) and any(isinstance(item, dict) for item in value)
            ):
                yield from _fields(value)
            else:
                yield key.split("|")[0], value
    elif isinstance(node, list):
        for item in node:
            yield from _fields(item)


def _selections(document: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in document["detection"].items() if k not in _NOT_SELECTIONS}


def _event_ids(document: dict[str, Any]) -> set[int]:
    found: set[int] = set()
    for field, value in _fields(_selections(document)):
        if field == "EventID":
            found.update(int(v) for v in (value if isinstance(value, list) else [value]))
    return found


def _possible(node: Any, has: Callable[[str], bool]) -> bool:
    """Can this selection match when only the fields ``has`` accepts are logged?"""
    if isinstance(node, dict):
        return all(value is None or has(key.split("|")[0]) for key, value in node.items())
    if isinstance(node, list):
        return any(_possible(item, has) if isinstance(item, dict) else True for item in node)
    return True


def _condition_possible(condition: str, possible: dict[str, bool]) -> bool:
    """Evaluate a Sigma condition. ``not X`` holds: a missing field cannot match."""
    tokens = re.findall(r"[()]|[\w*]+", condition)
    position = 0

    def take() -> str:
        nonlocal position
        position += 1
        return tokens[position - 1]

    def peek() -> str:
        return tokens[position] if position < len(tokens) else ""

    def term() -> bool:
        token = take()
        if token == "not":
            term()
            return True
        if token == "(":
            value = either()
            if take() != ")":
                raise ValueError(f"unbalanced condition: {condition}")
            return value
        if peek() == "of":
            take()
            pattern = take()
            names = [n for n in possible if pattern == "them" or fnmatch.fnmatch(n, pattern)]
            hits = sum(possible[name] for name in names)
            return hits == len(names) if token == "all" else hits >= (1 if token == "any" else int(token))
        return possible[token]

    def both() -> bool:
        value = term()
        while peek() == "and":
            take()
            value = term() and value
        return value

    def either() -> bool:
        value = both()
        while peek() == "or":
            take()
            value = both() or value
        return value

    result = either()
    if position != len(tokens):
        raise ValueError(f"cannot read condition: {condition}")
    return result


def can_match(document: dict[str, Any], row: dict[str, Any]) -> bool:
    """Can the rule match on the fields the stock format of ``row`` holds?"""
    if "fields" not in row:
        return True
    known, extra = set(row["fields"]), set(row["extra"])
    selections = _selections(document)
    unlisted = {field for field, _ in _fields(selections)} - known - extra
    if unlisted:
        raise UnlistedError(f"{row['name']}: fields not listed: {sorted(unlisted)}")
    possible = {name: _possible(node, known.__contains__) for name, node in selections.items()}
    conditions = document["detection"]["condition"]
    conditions = conditions if isinstance(conditions, list) else [conditions]
    return any(_condition_possible(condition, possible) for condition in conditions)


def row_for(name: str, document: dict[str, Any], rows: list[dict[str, Any]]) -> int:
    """Return the index of the one row this rule document belongs to."""
    named = [i for i, row in enumerate(rows) if name in row.get("rules", ())]
    if named:
        if len(named) > 1:
            raise UnlistedError(f"{name}: named in more than one row")
        return named[0]
    key = source_key(document)
    matches = [i for i, row in enumerate(rows) if key in row["sources"]]
    if matches and "event_ids" in rows[matches[0]]:
        wanted = _event_ids(document)
        unlisted = wanted - {e for i in matches for e in rows[i]["event_ids"]}
        if not wanted or unlisted:
            raise UnlistedError(f"{name}: event IDs not listed: {sorted(unlisted) or 'none given'}")
        matches = [i for i in matches if wanted & set(rows[i]["event_ids"])][-1:]
    if len(matches) != 1:
        raise UnlistedError(f"{name}: log source {key} is in {len(matches)} rows, not one")
    return matches[0]


def place(path: Path, rows: list[dict[str, Any]]) -> tuple[int, bool]:
    """Return the row of one rule file, and whether the rule needs more than its fields.

    A file with a correlation per log source is counted once, under the last one.
    """
    everything = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    documents = [d for d in everything if "detection" in d]
    used = (everything[-1].get("correlation") or {}).get("rules", []) if everything else []
    documents = [d for d in documents if d.get("name") in used] or documents
    if not documents:
        raise UnlistedError(f"{path.name}: no detection to read")
    placed = [row_for(path.stem, document, rows) for document in documents]
    index = max(placed, key=lambda i: (GROUPS.index(rows[i]["group"]), i))
    return index, not all(can_match(d, rows[i]) for d, i in zip(documents, placed, strict=True))


def count(examples: Path, rows: list[dict[str, Any]]) -> tuple[list[int], list[int]]:
    """Return rules per row, and the rules per row that need more than its fields."""
    total, short = [0] * len(rows), [0] * len(rows)
    seen: set[str] = set()
    for path in sorted(p for p in examples.rglob("*") if p.suffix in {".yml", ".yaml"}):
        index, lacking = place(path, rows)
        seen.add(path.stem)
        total[index] += 1
        short[index] += lacking
    gone = {name for row in rows for name in row.get("rules", ())} - seen
    if gone:
        raise UnlistedError(f"named in the defaults file but not in the corpus: {sorted(gone)}")
    return total, short


def render(examples: Path, rows: list[dict[str, Any]]) -> dict[str, str]:
    """Return the summary sentence and the table, by the name of their marker."""
    total, short = count(examples, rows)
    by_group = {g: sum(n for n, row in zip(total, rows, strict=True) if row["group"] == g) for g in GROUPS}
    missing = sum(n for n, row in zip(short, rows, strict=True) if row["group"] == "stock")
    corpus = sum(total)
    label = {"stock": "yes", "setting": "no", "none": "no standard log"}
    summary = (
        f"A stock installation writes the log for {by_group['stock']} of the {corpus} rules. "
        f"{missing} of those read a field the default format leaves out, so "
        f"{by_group['stock'] - missing} rules can match without a change. "
        f"{by_group['setting']} need a setting or an agent, and {by_group['none']} read "
        "records that have no standard log.\n"
    )
    lines = [
        "| Log | Rules | Written by default | What to turn on |",
        "|---|---|---|---|",
    ]
    for row, rules, lacking in zip(rows, total, short, strict=True):
        text = row["turn_on"].format(covered=rules - lacking, short=lacking).rstrip(".")
        links = ", ".join(f"[{name}]({url})" for name, url in row.get("docs", {}).items())
        lines.append(f"| {row['name']} | {rules} | {label[row['group']]} | {text}{f' ({links})' if links else ''} |")
    return {SUMMARY: summary, TABLE: "\n".join(lines) + "\n"}


def main(argv: list[str] | None = None, root: Path | None = None) -> int:
    root = root or ROOT
    parser = argparse.ArgumentParser(description="Write docs/log-sources.md's table and the README line about it.")
    parser.add_argument("--check", action="store_true", help="exit 1 on drift, write nothing")
    args = parser.parse_args(argv)
    rows = yaml.safe_load(DEFAULTS.read_text(encoding="utf-8"))["rows"]
    try:
        blocks = render(root / "resources" / "examples", rows)
    except UnlistedError as error:
        print(f"error: {error}. Add it to {DEFAULTS.name}.", file=sys.stderr)
        return 2
    changed = {}
    for name, markers in TARGETS.items():
        path = root / name
        old = new = path.read_text(encoding="utf-8")
        for marker in markers:
            block = re.compile(rf"(<!-- {marker} -->\n).*?(<!-- /{marker} -->)", re.DOTALL)
            new, found = block.subn(lambda match, text=blocks[marker]: match[1] + text + match[2], new)
            if found != 1:
                print(f"error: expected one {marker} block in {name}, found {found}", file=sys.stderr)
                return 2
        if new != old:
            changed[path] = new
    if changed and args.check:
        names = ", ".join(sorted(path.name for path in changed))
        print(f"the log source counts are stale in {names}: run scripts/logsource_table.py", file=sys.stderr)
        return 1
    for path, text in changed.items():
        path.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
