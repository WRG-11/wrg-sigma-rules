"""An `observed_*` rule may rest on an incident report or on an advisory.

README.md defines the prefix that way, so nothing may present all of these
rules as incidents, and a rule about a disclosed flaw may not claim that it
came from breach data. The kind of source is read from the existing
`wrg.observed.cve.*` tag, not from the wording of the rule.

stdlib + PyYAML + pytest; no network.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools" / "resources"))

import coverage_resource as cr  # noqa: E402

EXAMPLES = REPO_ROOT / "resources" / "examples"
CVE_TAG = "wrg.observed.cve."


def _docs(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]


def _advisory_rules() -> dict[str, list[dict]]:
    found = {}
    for path in sorted(EXAMPLES.rglob("observed_*.yml")):
        docs = _docs(path)
        if any(str(t).startswith(CVE_TAG) for d in docs for t in d.get("tags") or []):
            found[path.name] = docs
    return found


def test_advisory_rules_do_not_claim_breach_data() -> None:
    rules = _advisory_rules()
    assert len(rules) > 100, "the tag no longer selects the advisory rules"
    wrong = [n for n, docs in rules.items()
             if any(re.search(r"breach (corpus|data)", f"{d.get('author')} {d.get('description')}") for d in docs)]
    assert wrong == []


def test_advisory_rules_name_the_advisory_or_flaw() -> None:
    silent = [
        name for name, docs in _advisory_rules().items()
        if not re.search(r"advisory|disclos|CVE-\d{4}-\d+|GHSA-",
                         " ".join(str(d.get("description", "")) for d in docs))
    ]
    assert silent == []


def test_coverage_summary_counts_the_files_under_each_prefix() -> None:
    body = cr.coverage_matrix_body()
    for label, prefix in (("Rules from a cited source", "observed"),
                          ("Pattern rules", "template")):
        count = len(list(EXAMPLES.rglob(f"{prefix}_*.yml")))
        assert count, prefix
        assert f"- {label} ({prefix}_*): {count}" in body.splitlines()
    assert "Incident rules" not in body
