"""Write ``docs/upgrade-from-2.1.0.md``: what changed for someone who deployed release 2.1.0.

It compares the rule files of the ``v2.1.0`` tag with the working tree: rule ids that are gone and what
took over, file names, levels, detections and new rules. The successor of an id comes from ``related``
or from ``docs/retired-rule-ids.json``; the script stops on an id that has neither.

It does not say why a detection changed. ``CHANGELOG.md`` does, for groups of rules.

Usage::

    python scripts/upgrade_page.py [--check]
"""
from __future__ import annotations

import argparse
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
BASE = "v2.1.0"
EXAMPLES = "resources/examples/"
RETIRED = ROOT / "docs" / "retired-rule-ids.json"
PAGE = ROOT / "docs" / "upgrade-from-2.1.0.md"
# Files that were on main between the releases, and the id of the rule that holds their logic now.
ONLY_ON_MAIN = {
    "defense_impairment/observed_aurora_t1685": "35e8e218-ca43-5aaf-bf06-bae50fd51198",
    "stealth/observed_aurora_t1070": "6241b4e4-ab74-59df-811d-2982ddac3cfb",
    "stealth/observed_shared_t1027_encoded_powershell_or_long_base64_blob": "d735a2ed-439d-5a15-b31d-9c04955794cb",
}
LEVELS = ["informational", "low", "medium", "high", "critical"]

Corpus = dict[str, list[dict[str, Any]]]

INTRO = """# Upgrade from 2.1.0

What to do when you deployed rules from release 2.1.0. `python scripts/upgrade_page.py` writes this page
by comparing the two sets of rule files; do not edit it. [CHANGELOG.md](../CHANGELOG.md) has the reasons.

1. **Look rules up by `id`, not by title or path.** Most titles changed, and some files have a new name.
2. **Replace the rules that are gone.** The first table names the rule that took over, or the reason.
3. **Convert every rule again.** The converter needs pySigma 2.5, which writes many queries differently,
   and {detections} rules have a new detection, correlation or log source.
4. **Check your alert threshold.** {lower} rules have a lower `level` and {higher} a higher one. If you only
   alert on `high` and `critical`, some rules no longer reach you.
5. **Change filters on tags.** `wrg.severity.*` is gone; use `level`. Generic rules no longer carry
   `wrg.observed.actor.*`, and `wrg.observed.cluster.nx_campaign_4_vector` is gone.
6. **Check the log fields.** For Open WebUI rules, convert with the `open-webui` pipeline.
   [Log settings](application-log-fields.md) says what to turn on.
"""


def released(tag: str) -> Corpus:
    """Rule files of a release, by path without the examples directory and the suffix."""
    tar = subprocess.run(["git", "archive", tag, EXAMPLES], cwd=ROOT, capture_output=True, check=True).stdout
    found: Corpus = {}
    with tarfile.open(fileobj=io.BytesIO(tar)) as archive:
        for member in archive.getmembers():
            if member.isfile() and member.name.endswith(".yml"):
                handle = archive.extractfile(member)
                assert handle is not None
                found[member.name.removeprefix(EXAMPLES)[:-4]] = _documents(handle.read().decode("utf-8"))
    return found


def current() -> Corpus:
    base = ROOT / EXAMPLES
    return {
        path.relative_to(base).with_suffix("").as_posix(): _documents(path.read_text(encoding="utf-8"))
        for path in sorted(base.rglob("*.yml"))
    }


def _documents(text: str) -> list[dict[str, Any]]:
    return [document for document in yaml.safe_load_all(text) if document]


def _logic(documents: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    """What a converted query depends on. ``logsource.definition`` is text for people, so it is left out."""
    return [
        (
            {key: value for key, value in (doc.get("logsource") or {}).items() if key != "definition"},
            doc.get("detection"),
            doc.get("correlation"),
        )
        for doc in documents
    ]


def _homes(corpus: Corpus) -> dict[str, str]:
    return {doc["id"]: name for name, documents in corpus.items() for doc in documents}


def compare(old: Corpus, new: Corpus, retired: list[dict[str, Any]]) -> dict[str, Any]:
    """Everything the page lists. Raises ``ValueError`` on an id that is gone without a record."""
    before, after = _homes(old), _homes(new)
    successor = {
        entry["id"]: name for name, documents in new.items() for doc in documents for entry in doc.get("related") or []
    }
    reasons = {row["id"]: row for row in retired}
    gone: dict[tuple[str, str], list[str]] = {}
    for rule_id, name in before.items():
        if rule_id in after:
            continue
        if rule_id in successor:
            now = f"`{successor[rule_id]}`"
        elif rule_id in reasons:
            row = reasons[rule_id]
            now = f"`{after[row['replaced_by']]}`" if row["replaced_by"] else f"Nothing. {row['reason']}"
        else:
            raise ValueError(f"{name}: id {rule_id} is gone without a successor or a reason")
        gone.setdefault((name, now), []).append(rule_id)
    pairs = sorted({(before[i], after[i]) for i in before if i in after})
    return {
        "removed_files": sorted(n for n in old if not any(doc["id"] in after for doc in old[n])),
        "gone": gone,
        "renamed": [(a, b) for a, b in pairs if a != b],
        "levels": [
            (b, old[a][-1].get("level"), new[b][-1].get("level"))
            for a, b in pairs
            if old[a][-1].get("level") != new[b][-1].get("level")
        ],
        "detections": sorted({b for a, b in pairs if _logic(old[a]) != _logic(new[b])}),
        "new": sorted(n for n in new if not any(doc["id"] in before for doc in new[n])),
    }


def _by_tactic(names: list[str]) -> str:
    groups: dict[str, list[str]] = {}
    for name in names:
        tactic, _, stem = name.partition("/")
        groups.setdefault(tactic, []).append(f"- `{stem}`")
    return "\n".join(f"**{tactic}**\n\n" + "\n".join(stems) + "\n" for tactic, stems in sorted(groups.items()))


def render(old: Corpus, new: Corpus, retired: list[dict[str, Any]]) -> str:
    found = compare(old, new, retired)
    moves = [LEVELS.index(now) - LEVELS.index(was) for _, was, now in found["levels"] if was]
    lower, higher = sum(move < 0 for move in moves), sum(move > 0 for move in moves)
    gone = "\n".join(
        f"| `{name}` | {'<br>'.join(f'`{i}`' for i in sorted(ids))} | {now.replace('|', chr(92) + '|')} |"
        for (name, now), ids in sorted(found["gone"].items())
    )
    renamed = "\n".join(f"| `{a}` | `{b}` |" for a, b in found["renamed"])
    homes = _homes(new)
    on_main = "\n".join(f"| `{name}` | `{homes[rule_id]}` |" for name, rule_id in ONLY_ON_MAIN.items())
    levels = "\n".join(f"| `{name}` | {was or 'not set'} | {now} |" for name, was, now in found["levels"])
    return (
        INTRO.format(detections=len(found["detections"]), lower=lower, higher=higher)
        + f"""
{len(old)} rule files became {len(new)}: {len(found["new"])} are new and {len(found["removed_files"])} are gone. This counts
by `id`: a file is new when 2.1.0 had none of its ids. Paths are under `resources/examples/`, without `.yml`.

## Rule ids that are gone

{sum(map(len, found["gone"].values()))} ids. A file can hold more than one id, because a correlation and its base events each have one. Where the
old and the new name are the same, the file stayed and only that id changed.

| Rule in 2.1.0 | Old id | Use this now |
|---|---|---|
{gone}

## Files with a new name

{len(found["renamed"])} files. Their ids are the same.

| Name in 2.1.0 | Name now |
|---|---|
{renamed}

Three more names were on `main` between the releases and are in no release:

| Name on `main` | Name now |
|---|---|
{on_main}

## Rules with another level

{len(found["levels"])} rules that stayed.

| Rule | Level in 2.1.0 | Level now |
|---|---|---|
{levels}

## Rules with another detection

{len(found["detections"])} rules that stayed and have a changed detection, correlation or log source.

{_by_tactic(found["detections"])}
## New rules

{len(found["new"])} rules.

{_by_tactic(found["new"])}"""
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare the page, write nothing")
    args = parser.parse_args(argv)
    page = render(released(BASE), current(), json.loads(RETIRED.read_text(encoding="utf-8")))
    if args.check:
        if not PAGE.exists() or PAGE.read_text(encoding="utf-8") != page:
            print(f"{PAGE.name} is out of date: run python scripts/upgrade_page.py", file=sys.stderr)
            return 1
        return 0
    PAGE.write_text(page, encoding="utf-8", newline="\n")
    print(f"wrote {PAGE.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
