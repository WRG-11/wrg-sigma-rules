"""The corpus passes the checks `sigma check` runs, without touching the network.

pySigma ships the validators SigmaHQ runs on its own rules. Five are not used
here, each for a stated reason:

* `escaped_wildcard` asks an author to confirm every ``\*`` or ``\?``. Here
  each one is deliberate (a literal ``"Action":"*"``), and
  `test_sigma_semantics.py` checks the opposite mistake instead.

* `attacktag`, `d3_fendtag` download MITRE data at run time; the offline tag
  checks below cover the spelling of `attack.*` tags instead.
* `namespace_tag` rejects this corpus's documented `wrg`, `owasp` and `ofac`
  namespaces; the allowed list below replaces it.
* `number_as_string` flags `ResultType: '0'`, which is a string column in the
  sign-in logs that rule reads.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.validation import SigmaValidator
from sigma.validators.core import validators

EXAMPLES = Path(__file__).resolve().parents[1] / "resources" / "examples"
NOT_USED = {"attacktag", "d3_fendtag", "namespace_tag", "number_as_string", "escaped_wildcard"}
NAMESPACES = {"attack", "cve", "detection", "wrg", "owasp", "ofac"}
TACTICS = {
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
}
ATTACK_TAG = re.compile(r"attack\.(t\d{4}(\.\d{3})?|[gs]\d{4})")


def tag_is_spelled_right(tag: str) -> bool:
    namespace, _, name = tag.partition(".")
    if namespace not in NAMESPACES:
        return False
    if namespace == "attack":
        return name in TACTICS or ATTACK_TAG.fullmatch(tag) is not None
    return bool(name)


def _rules():
    for path in sorted(EXAMPLES.rglob("*.yml")):
        documents = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        yield path.relative_to(EXAMPLES).as_posix(), documents


def test_pysigma_validators_report_nothing() -> None:
    collection = SigmaCollection.load_ruleset([EXAMPLES])
    checks = [check for name, check in validators.items() if name not in NOT_USED]

    issues = SigmaValidator(checks).validate_rules(collection.rules)

    assert not collection.errors, collection.errors
    assert not issues, "\n".join(sorted(str(issue)[:300] for issue in issues))


def test_every_tag_is_spelled_as_the_specification_spells_it() -> None:
    offenders = [
        f"{path}: {tag}"
        for path, documents in _rules()
        for document in documents
        for tag in document.get("tags") or []
        if not tag_is_spelled_right(str(tag))
    ]

    assert not offenders, "\n".join(offenders)


def test_every_rule_states_its_level() -> None:
    missing = [path for path, documents in _rules() if not documents[-1].get("level")]

    assert not missing, missing


@pytest.mark.parametrize("tag, ok", [
    ("attack.command-and-control", True),
    ("attack.command_and_control", False),
    ("attack.t1059.001", True),
    ("attack.g0107", True),
    ("cve.2026-65920", True),
    ("wrg.observed.actor.apt45", True),
    ("madeup.tag", False),
])
def test_the_tag_check_separates_good_spellings_from_bad(tag: str, ok: bool) -> None:
    assert tag_is_spelled_right(tag) is ok
