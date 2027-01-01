"""Write one evidence card per rule: ``docs/rule-evidence.json`` and ``docs/rule-evidence.md``.

A card says how far a rule was checked. It is put together from files that already
exist, so nobody fills it in by hand:

* the comparison with the cited source, from ``docs/source-reviews/``
* the origin of the sample events the rule must match, from ``*.sample.json``
* the detections on clean Windows recordings, from ``scripts/clean_windows_counts.json``
* whether a stock installation writes the log, from ``scripts/logsource_defaults.yml``
* ``status`` and ``level``, from the rule

Each count is stored with the date and the SHA-256 of what was counted: the
``logsource``, ``detection`` and ``correlation`` of every document in the file. When
that text changes, the card says "measured on an older version" and no longer
gives the old number as the result.

"0 detections", "not measured" and "cannot be measured" are three different results.
The card has no score: one number would hide which part is missing.

Not checked here: whether a source page or a rule changed after the comparison. The
evaluator that counts the detections is not part of this repository.

Usage::

    python scripts/rule_evidence.py [--check]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import logsource_table  # noqa: E402
from observed_evidence_inventory import load_source_reviews  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
COUNTS = Path("scripts") / "clean_windows_counts.json"
DATA = Path("docs") / "rule-evidence.json"
PAGE = Path("docs") / "rule-evidence.md"
MATCHES = ("attribution", "platform", "telemetry_manifestation")
ORIGINS = ("capture", "documented", "unknown", "synthetic")
DEFAULT_LOG = {
    "stock": "yes",
    "field": "a field is missing",
    "setting": "needs a setting or an agent",
    "none": "no standard log",
}
_ANSWER = {"supported": "yes", "not_supported": "no", "not_assessed": "open"}


def documents(path: Path) -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]


def detection_digest(docs: list[dict[str, Any]]) -> str:
    """SHA-256 of the parts that decide what a rule matches."""
    parts = [{key: d[key] for key in ("logsource", "detection", "correlation") if key in d} for d in docs]
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


def source_comparison(path: str, reviews: dict[str, dict[str, Any]]) -> dict[str, Any]:
    review = reviews.get(path)
    if review is None:
        observed = Path(path).name.startswith("observed_")
        return {"result": "not_compared" if observed else "pattern_rule"}
    if all(review[f"{match}_evidence"] == "not_assessed" for match in MATCHES):
        return {"result": "not_assessed", "recorded_on": review["_reviewed_on"]}
    return {
        "result": "compared",
        "human_review": review["_review_kind"] == "human",
        "compared_on": review["_reviewed_on"],
        **{match: review[f"{match}_evidence"] for match in MATCHES},
    }


def matching_sample(rule: Path) -> dict[str, Any]:
    """The best origin among the samples the rule must match; the others prove no match."""
    sample = rule.with_suffix(".sample.json")
    cases = json.loads(sample.read_text(encoding="utf-8")) if sample.is_file() else []
    found = Counter(case.get("origin", "unknown") for case in cases if case["expect_match"] is True)
    if unlisted := set(found) - set(ORIGINS):
        raise ValueError(f"{sample.name}: unknown origin {sorted(unlisted)}")
    return {"origin": next((o for o in ORIGINS if found[o]), "none"), "recorded_events": found["capture"]}


def clean_windows(entry: dict[str, Any] | None, digest: str) -> dict[str, Any]:
    if entry is None:
        return {"result": "not_measured"}
    dated = {"counted_on": entry["counted_on"]}
    if entry["detection_sha256"] != digest:
        return {"result": "measured_on_older_version", **dated}
    if "cannot_be_measured" in entry:
        return {"result": "cannot_be_measured", "reason": entry["cannot_be_measured"], **dated}
    return {"result": "measured", "detections": entry["detections"], **dated}


def build(root: Path) -> dict[str, Any]:
    """The JSON document for the corpus under ``root``."""
    examples = root / "resources" / "examples"
    index = json.loads((examples / "INDEX.json").read_text(encoding="utf-8"))
    counts = json.loads((root / COUNTS).read_text(encoding="utf-8"))
    rows = yaml.safe_load((root / "scripts" / "logsource_defaults.yml").read_text(encoding="utf-8"))["rows"]
    reviews = load_source_reviews(root / "docs" / "source-reviews")
    left = set(counts["rules"])
    cards = []
    for name in (path for group in index["categories"].values() for path in group):
        rule = examples / name
        docs = documents(rule)
        row, lacking = logsource_table.place(rule, rows)
        group = rows[row]["group"]
        rule_id = str(docs[0]["id"])
        left.discard(rule_id)
        path = f"resources/examples/{name}"
        cards.append({
            "rule": path,
            "id": rule_id,
            "title": docs[-1]["title"],
            "status": docs[-1].get("status"),
            "level": docs[-1].get("level"),
            "source_comparison": source_comparison(path, reviews),
            "matching_sample": matching_sample(rule),
            "clean_windows": clean_windows(counts["rules"].get(rule_id), detection_digest(docs)),
            "default_log": "field" if group == "stock" and lacking else group,
        })
    if left:
        raise ValueError(f"{COUNTS.name} has counts for rules that are gone: {sorted(left)}")
    return {
        "about": "Written by scripts/rule_evidence.py. A source comparison is not a human review.",
        "clean_windows_recordings": counts["recordings"],
        "rules": cards,
    }


def _cell(text: str) -> str:
    return re.sub(r"([\\|<>*_`\[\]])", r"\\\1", " ".join(text.split()))


def _source(card: dict[str, Any]) -> str:
    found = card["source_comparison"]
    if found["result"] == "compared":
        return " / ".join(_ANSWER[found[match]] for match in MATCHES)
    return {"not_compared": "not compared", "not_assessed": "source not assessed", "pattern_rule": "pattern rule"}[found["result"]]


def _clean(card: dict[str, Any]) -> str:
    found = card["clean_windows"]
    if found["result"] == "measured":
        return f"{found['detections']:,}"
    if found["result"] == "cannot_be_measured":
        return f"cannot be measured: {_cell(found['reason'])}"
    return found["result"].replace("_on_older", " on an older").replace("_", " ")


def _sample(card: dict[str, Any]) -> str:
    return {
        "capture": "recorded", "documented": "copied from a document", "synthetic": "written by hand",
        "unknown": "origin not stated", "none": "no sample",
    }[card["matching_sample"]["origin"]]


def render(data: dict[str, Any]) -> str:
    """The page for the cards in ``data``."""
    cards, logs = data["rules"], data["clean_windows_recordings"]
    source = Counter(c["source_comparison"]["result"] for c in cards)
    human = sum(c["source_comparison"].get("human_review", False) for c in cards)
    sample = Counter(c["matching_sample"]["origin"] for c in cards)
    clean = Counter(c["clean_windows"]["result"] for c in cards)
    hits = [n for c in cards if (n := c["clean_windows"].get("detections"))]
    default = Counter(c["default_log"] for c in cards)
    observed = source["compared"] + source["not_assessed"] + source["not_compared"]
    lines = [
        "# Evidence for each rule",
        "",
        f"How far was each of the {len(cards)} rules checked? This page has one line per rule. "
        "`rule-evidence.json` has the same facts for programs.",
        "",
        "There is no score, because one number would hide which part is missing.",
        "",
        "| Question | Answer |",
        "|---|---|",
        f"| Was it compared with the source it cites? | {source['compared']} of the {observed} `observed_*` rules. "
        f"{source['not_assessed']} has a record that answers none of the three questions, {source['not_compared']} have no record. The other {source['pattern_rule']} are pattern rules, which claim no incident |",
        f"| Did a human review that comparison? | {human} rules |",
        f"| Where does the event it must match come from? | Recorded log: {sample['capture']}. "
        f"Copied from a document: {sample['documented']}. Written by hand: {sample['synthetic']}. "
        f"Origin not stated: {sample['unknown']}. No such sample: {sample['none']} |",
        f"| How many detections on clean Windows logs? | {sum(hits):,} from {len(hits)} rules. "
        f"{clean['measured'] - len(hits)} rules had 0. {clean['cannot_be_measured']} cannot be measured there, "
        f"{clean['not_measured']} not measured, {clean['measured_on_older_version']} measured on an older version |",
        f"| Does a stock installation write its log? | Yes: {default['stock']}. Yes, but a field is missing: {default['field']}. "
        f"Needs a setting or an agent: {default['setting']}. No standard log: {default['none']} |",
        "",
        "## How to read the table",
        "",
        "- **Source.** Three answers: does the source support the actor or flaw, the platform, and the trace in "
        "the log? \"open\" means that no conclusion was recorded. A program-assisted comparison with the text "
        "is not a human review. \"source not assessed\" means that a record exists and all three answers are open, "
        "for example because the source could not be read. The quotes are in [source-reviews](source-reviews/).",
        "- **Sample.** Only \"recorded\" means that the rule matched an event from a real log.",
        f"- **Clean logs.** Detections in the [{logs['name']}]({logs['url']}): {logs['machines']} Windows machines, "
        f"{logs['events']:,} events. Nobody attacked them, so each detection is a false alert.",
        "  - \"0\": the rule stayed silent, and it could have matched. The log and its fields were there, and so were the "
        "programs and event IDs the rule names. A product that only a path or a domain points to may still have been absent.",
        "  - \"cannot be measured\": one of these was not there, so silence would say nothing.",
        "  - \"measured on an older version\": the detection changed after the count.",
        "- **Default log.** From [log-sources.md](log-sources.md).",
        "",
        "`python scripts/rule_evidence.py` writes this page; do not edit it. The counts are in "
        "`scripts/clean_windows_counts.json`. The program that counts them is not in this repository.",
    ]
    folder = ""
    for card in cards:
        path = card["rule"]
        if (here := path.split("/")[2]) != folder:
            folder = here
            lines += ["", f"## {folder}", "", "| Rule | Status, level | Source | Sample | Clean logs | Default log |", "|---|---|---|---|---|---|"]
        lines.append(
            f"| [{_cell(card['title'])}](../{path}) | {card['status']}, {card['level']} | {_source(card)} | "
            f"{_sample(card)} | {_clean(card)} | {DEFAULT_LOG[card['default_log']]} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="fail if a file is out of date; write nothing")
    args = parser.parse_args(argv)
    try:
        data = build(root)
    except ValueError as exc:
        print(f"rule evidence: {exc}", file=sys.stderr)
        return 2
    wanted = {DATA: json.dumps(data, indent=1, ensure_ascii=False) + "\n", PAGE: render(data)}
    stale = [p for p, text in wanted.items() if not (root / p).is_file() or (root / p).read_text(encoding="utf-8") != text]
    if args.check:
        if stale:
            names = ", ".join(p.name for p in stale)
            print(f"{names} out of date; run python scripts/rule_evidence.py", file=sys.stderr)
        return int(bool(stale))
    for path in stale:
        (root / path).write_text(wanted[path], encoding="utf-8", newline="\n")
        print(f"wrote {path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
