"""The ``observed_`` prefix says that a cited source describes what the rule looks for.

On 2026-12-31, 35 ``observed_*`` rules said in their own description that their logic was a generic
pattern, and 31 of them still carried the tag of a threat actor. Such a rule is a ``template_*``.

The check reads the words of the description and the addresses in ``references``. It cannot tell
whether a source really describes the logic; a person has to read it. A generic rule that uses other
words for it gets past.

stdlib + PyYAML + pytest; no network.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

EXAMPLES = Path(__file__).resolve().parents[1] / "resources" / "examples"
OBSERVED_TAG = "wrg.observed"
SAYS_GENERIC = re.compile(
    r"\bgeneric (?:pattern|detection)|not the documented tradecraft|not taken from the reporting"
    r"|no report is cited",
    re.I,
)
TECHNIQUE_PAGE = re.compile(r"^https?://attack\.mitre\.org/techniques/", re.I)


def _docs(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]


def prefix_problems(name: str, docs: list[dict]) -> list[str]:
    text = re.sub(r"\s+", " ", " ".join(str(d.get("description", "")) for d in docs))
    references = [str(r) for d in docs for r in d.get("references") or []]
    tags = [str(t) for d in docs for t in d.get("tags") or []]
    problems = []
    if name.startswith("observed_"):
        if SAYS_GENERIC.search(text):
            problems.append("calls itself generic")
        if all(TECHNIQUE_PAGE.match(r) for r in references):
            problems.append("cites no source besides an ATT&CK technique page")
    elif any(t == OBSERVED_TAG or t.startswith(OBSERVED_TAG + ".actor.") for t in tags):
        problems.append("carries an observed tag without the prefix")
    return problems


def test_every_prefix_matches_what_the_rule_says() -> None:
    paths = sorted(EXAMPLES.rglob("*.yml"))
    assert sum(p.name.startswith("observed_") for p in paths) > 200, "no corpus to check"
    wrong = {p.name: found for p in paths if (found := prefix_problems(p.name, _docs(p)))}
    assert wrong == {}


REPORT = "https://example.org/report"
TECHNIQUE = "https://attack.mitre.org/techniques/T1059/"


@pytest.mark.parametrize(
    "description",
    [
        "The logic is a generic pattern, so a hit names nobody.",
        "Generic detection for T1059.",
        "The logic is a generic\n  pattern.",
        "Not the documented tradecraft of these actors.",
        "The logic was not taken from the reporting on this actor.",
        "No report is cited for it.",
    ],
)
def test_an_observed_rule_that_calls_itself_generic_is_named(description: str) -> None:
    doc = {"description": description, "references": [REPORT]}
    assert prefix_problems("observed_a.yml", [doc]) == ["calls itself generic"]
    assert prefix_problems("template_a.yml", [doc]) == []


@pytest.mark.parametrize("references", [None, [], [TECHNIQUE]])
def test_an_observed_rule_without_a_source_is_named(references) -> None:
    doc = {"description": "From the report.", "references": references}
    assert prefix_problems("observed_a.yml", [doc]) == [
        "cites no source besides an ATT&CK technique page"
    ]
    assert prefix_problems("template_a.yml", [doc]) == []


def test_a_source_in_either_document_is_enough() -> None:
    docs = [{"description": "Base."}, {"description": "Alert.", "references": [TECHNIQUE, REPORT]}]
    assert prefix_problems("observed_a.yml", docs) == []


def test_the_word_generic_alone_is_not_a_problem() -> None:
    doc = {"description": "Matches the loader, not a generic downloader.", "references": [REPORT]}
    assert prefix_problems("observed_a.yml", [doc]) == []


@pytest.mark.parametrize("tag", ["wrg.observed", "wrg.observed.actor.someone"])
def test_a_template_with_an_observed_tag_is_named(tag: str) -> None:
    doc = {"description": "A shape.", "tags": ["attack.t1059", tag]}
    assert prefix_problems("template_a.yml", [doc]) == ["carries an observed tag without the prefix"]


def test_a_template_may_name_a_cve() -> None:
    doc = {"description": "A shape.", "tags": ["wrg.observed.cve.2026_1", "wrg.template"]}
    assert prefix_problems("template_a.yml", [doc]) == []
