#!/usr/bin/env python3
"""Write the rule table at the top of each detection note, and check the prose against it.

A note under ``docs/detection-notes/`` explains one or more rule files. The table
gives the id, level and techniques of every rule file the note names, read from the
rule files. The id is what ties a note to its rule: when a rule file is renamed or
moved, the next run finds it by id and replaces the old name in the whole note.

Checked in the text around the table:

* every ``observed_`` or ``template_`` name belongs to a rule file;
* every ATT&CK technique number is a tag of a rule the note names;
* every level in backticks (`` `medium` `` or `` `level: medium` ``) is the level of a
  rule named in the same paragraph, or of any rule in the note when none is named there;
* "all four ... `medium`" holds for every rule, when the note has that many rules.

Addresses and the text of links to other sites are left out of those checks, because
they are other people's names.

Not checked: whether the prose describes the detection correctly, and a level or a
technique written in words only.

Usage::

    python scripts/detection_note_rules.py [--check]
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
START, END = "<!-- NOTE-RULES -->", "<!-- /NOTE-RULES -->"
HEAD = "| Rule | Id | Level | Techniques |\n|---|---|---|---|\n"
_BLOCK = re.compile(rf"{re.escape(START)}\n.*?{re.escape(END)}\n", re.DOTALL)
_ROW = re.compile(r"^\| \[([a-z0-9_]+)\]\(([^)]+)\) \| ([^|]+) \|", re.MULTILINE)
_NAME = re.compile(r"\b(?:observed|template)_[a-z0-9_]*[a-z0-9]")
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)")
_LEVEL = re.compile(r"`(?:level: )?(critical|high|medium|low|informational)`")
_NUMBERS = {w: n for n, w in enumerate("two three four five six seven eight nine ten".split(), 2)}
_ALL = re.compile(rf"\b[Aa]ll ({'|'.join(_NUMBERS)})\b[^.`]*{_LEVEL.pattern}")
_EXTERNAL = re.compile(r"\[[^\]]*\]\(https?://[^)]*\)|https?://[^\s)>`]+")


@dataclass(frozen=True)
class Rule:
    """What a note may say about one rule file."""

    name: str
    folder: str
    ids: tuple[str, ...]
    level: str
    techniques: tuple[str, ...]

    def row(self) -> str:
        link = f"../../resources/examples/{self.folder}/{self.name}.yml"
        return f"| [{self.name}]({link}) | {', '.join(f'`{i}`' for i in self.ids)} | {self.level} | {', '.join(self.techniques)} |\n"


def read_rule(path: Path) -> Rule:
    """Read one rule file. Documents that only feed a correlation raise no alert."""
    docs: list[dict[str, Any]] = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    fed = {name for d in docs for name in (d.get("correlation") or {}).get("rules", [])}
    alerts = [d for d in docs if not fed & {d.get("name"), d.get("id")}]
    levels = sorted({str(d["level"]) for d in alerts})
    tags = [m[1].upper() for d in alerts for t in d.get("tags", []) if (m := _TAG.fullmatch(t))]
    return Rule(path.stem, path.parent.name, tuple(d["id"] for d in alerts), ", ".join(levels), tuple(dict.fromkeys(tags)))


def read_corpus(root: Path) -> dict[str, Rule]:
    """Return every rule of the corpus by file name without the extension."""
    return {p.stem: read_rule(p) for p in sorted((root / "resources" / "examples").rglob("*.yml"))}


def prose(text: str) -> str:
    """The note without its table and without links to other sites."""
    return _EXTERNAL.sub("", _BLOCK.sub("", text))


def update(text: str, corpus: dict[str, Rule]) -> str:
    """Return the note with today's table, and with renamed rules under their new name."""
    by_id = {rule_id: rule for rule in corpus.values() for rule_id in rule.ids}
    block = _BLOCK.search(text)
    for name, link, ids in _ROW.findall(block[0]) if block else ():
        rule = next((by_id[i] for i in re.findall(r"[0-9a-f-]{36}", ids) if i in by_id), None)
        if rule is None:
            continue
        old_path = link.removeprefix("../../resources/examples/").removesuffix(".yml")
        text = text.replace(f"{old_path}.yml", f"{rule.folder}/{rule.name}.yml")
        text = re.sub(rf"\b{re.escape(name)}\b", rule.name, text)
    names = dict.fromkeys(_NAME.findall(_BLOCK.sub("", text)))
    listed = [row[0] for row in _ROW.findall(_BLOCK.search(text)[0])] if block else []
    rules = [corpus[n] for n in dict.fromkeys([*listed, *names]) if n in corpus]
    if not rules:
        return _BLOCK.sub("", text)
    table = f"{START}\n{HEAD}{''.join(rule.row() for rule in rules)}{END}\n"
    if block:
        return _BLOCK.sub(lambda _: table, text)
    return re.sub(r"^# .+\n", lambda m: f"{m[0]}\n{table}", text, count=1, flags=re.MULTILINE)


def problems(text: str, corpus: dict[str, Rule]) -> list[str]:
    """Say where the prose of one note disagrees with the rules it names."""
    body = prose(text)
    block = _BLOCK.search(text)
    listed = [row[0] for row in _ROW.findall(block[0])] if block else []
    found = [f"no rule file is called {n}" for n in dict.fromkeys([*listed, *_NAME.findall(body)]) if n not in corpus]
    rules = [corpus[n] for n in listed if n in corpus]
    if not rules:
        return [*found, "the note names no rule"]
    allowed = {t for rule in rules for t in rule.techniques}
    found += [f"{t} is not a technique of a rule in this note" for t in dict.fromkeys(_TECHNIQUE.findall(body)) if t not in allowed]
    for paragraph in re.split(r"\n\s*\n|\n(?=\s*(?:[-*|]|\d+\.) )", body):
        near = [corpus[n] for n in _NAME.findall(paragraph) if n in corpus] or rules
        found += [
            f"level {level} is not the level of {', '.join(sorted({r.name for r in near})) if near is not rules else 'a rule in this note'}"
            for level in dict.fromkeys(_LEVEL.findall(paragraph))
            if level not in {part for r in near for part in r.level.split(", ")}
        ]
    found += [
        f"not all {number} rules are {level}"
        for number, level in _ALL.findall(body)
        if _NUMBERS[number] == len(rules) and any(r.level != level for r in rules)
    ]
    return found


def main(argv: list[str] | None = None, root: Path | None = None) -> int:
    root = root or ROOT
    parser = argparse.ArgumentParser(description="Write and check the rule table of each detection note.")
    parser.add_argument("--check", action="store_true", help="exit 1 on drift, write nothing")
    args = parser.parse_args(argv)
    notes = [p for p in sorted((root / "docs" / "detection-notes").glob("*.md")) if p.name != "README.md"]
    corpus = read_corpus(root)
    if not notes or not corpus:
        print("error: no notes or no rules found", file=sys.stderr)
        return 2
    bad = []
    for path in notes:
        old = path.read_text(encoding="utf-8")
        new = update(old, corpus)
        if new != old:
            if args.check:
                bad.append(f"{path.name}: the rule table is stale, run scripts/detection_note_rules.py")
            else:
                path.write_text(new, encoding="utf-8", newline="\n")
        bad += [f"{path.name}: {problem}" for problem in problems(new, corpus)]
    for line in bad:
        print(line, file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
