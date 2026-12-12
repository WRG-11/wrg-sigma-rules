"""Corpus validation -- every WRG sigma rule example validates clean.

One parametrized test per rule file under resources/examples/**/*.yml,
discovered at collection time, so every tactic directory is covered.

pytest.importorskip("sigma") skips the whole module when pySigma is not
installed; with pySigma installed, every rule must validate clean.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Import-guard: ALL tests in this module skip if pySigma is absent.
# When pySigma is installed, every corpus rule must validate clean.
pytest.importorskip("sigma", reason="pySigma required for corpus validation")

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PLUGIN_ROOT))

from tools.validate_rule import validate_rule_body  # noqa: E402

_EXAMPLES_DIR = _PLUGIN_ROOT / "resources" / "examples"


def _collect_corpus_rules() -> list[Path]:
    return sorted(_EXAMPLES_DIR.rglob("*.yml"))


_CORPUS_RULES = _collect_corpus_rules()

# These warnings are zero-debt hardening rules. A newly committed corpus
# member must never introduce one: each represents either a rule that matches
# almost everything, a regex that can consume disproportionate SIEM CPU, a
# rule with no route to telemetry, or unfinished/unconvertible scaffolding.
#
# A one-selection condition is valid and is no longer warned on. Every
# remaining warning category is zero-debt and therefore blocking.
_BLOCKING_LINTER_RULES = frozenset(
    {
        "broad_contains_value",
        "unsafe_regex_shape",
        "logsource_underspecified",
        "draft_scaffold_left_in",
        "deprecated_pipe_condition",
        "falsepositives_placeholder",
        "condition_default",
    }
)

# Known corpus quality issues: rules with structural anomalies that pre-date
# this test scaffold. These are KNOWN and ACCEPTED; each entry documents
# the known schema defect. These should be fixed in a future pass.
# Keyed by file stem -> list of allowed schema error field values.
#
# Note: the nil-UUID entry for observed_sigma_rule_lockbit_btc was
# removed here -- _UUID_RE now accepts the nil UUID as a valid RFC 4122
# special case, so that rule's zero-UUID id no longer produces a schema
# error and needs no allowlisting.
_KNOWN_SCHEMA_QUALITY_ISSUES: dict[str, list[str]] = {}


@pytest.mark.parametrize(
    "rule_path",
    _CORPUS_RULES,
    ids=[p.stem for p in _CORPUS_RULES],
)
def test_corpus_rule_schema_valid(rule_path: Path) -> None:
    """Every published corpus rule must pass schema + pySigma validation.

    Rules listed in _KNOWN_SCHEMA_QUALITY_ISSUES are allowed to have the
    specific schema defects documented there (zero-UUID placeholder etc.).
    All other schema errors are hard failures.
    """
    yaml_content = rule_path.read_text(encoding="utf-8")
    result = validate_rule_body(yaml_content)

    assert result["ok"] is True, (
        f"{rule_path.name}: validate_rule_body returned ok=False"
    )

    known_allowed_fields = _KNOWN_SCHEMA_QUALITY_ISSUES.get(rule_path.stem, [])
    unexpected_errors = [
        e for e in result["schema_errors"]
        if e.get("kind") != "multi_doc" and e.get("field") not in known_allowed_fields
    ]
    assert unexpected_errors == [], (
        f"{rule_path.name} unexpected schema errors: {unexpected_errors}\n"
        f"(known allowed fields: {known_allowed_fields})"
    )

    hard_failures = [
        e for e in result.get("pysigma_errors", [])
        if e.get("kind") == "pysigma_parse"
    ]
    assert not hard_failures, (
        f"{rule_path.name} pySigma parse errors: {hard_failures}"
    )

    # Linter warnings are quality hints, not blocking errors.
    # Allow up to 2 (condition_default for code_review + one other).
    assert len(result["linter_warnings"]) <= 2, (
        f"{rule_path.name} has {len(result['linter_warnings'])} linter "
        f"warnings: {[w['rule'] for w in result['linter_warnings']]}"
    )

    blocking_warnings = [
        warning["rule"]
        for warning in result["linter_warnings"]
        if warning.get("rule") in _BLOCKING_LINTER_RULES
    ]
    assert not blocking_warnings, (
        f"{rule_path.name} has blocking linter warning(s): {blocking_warnings}"
    )

    strict_result = validate_rule_body(yaml_content, strict=True)
    strict_warnings = [
        error for error in strict_result["schema_errors"]
        if error.get("kind") == "linter_strict"
    ]
    assert not strict_warnings, (
        f"{rule_path.name} fails strict linter mode: {strict_warnings}"
    )


@pytest.mark.parametrize(
    "rule_path",
    _CORPUS_RULES,
    ids=[p.stem for p in _CORPUS_RULES],
)
def test_corpus_rule_ascii_output(rule_path: Path) -> None:
    """Validate output strings must be ASCII-only."""
    yaml_content = rule_path.read_text(encoding="utf-8")
    result = validate_rule_body(yaml_content)
    for err in result.get("schema_errors", []):
        msg = err.get("message", "")
        assert all(ord(c) < 128 for c in msg), (
            f"{rule_path.name} non-ASCII in schema error: {msg!r}"
        )


def test_corpus_rule_count_meets_minimum() -> None:
    """Corpus must contain at least 51 rules (migration baseline)."""
    assert len(_CORPUS_RULES) >= 51, (
        f"Expected >= 51 corpus rules, found {len(_CORPUS_RULES)}"
    )


def test_corpus_rules_span_minimum_6_tactics() -> None:
    """Corpus must cover at least 6 MITRE tactic categories."""
    tactic_dirs = {p.parent.name for p in _CORPUS_RULES}
    assert len(tactic_dirs) >= 6, (
        f"Expected >= 6 tactic dirs, found {tactic_dirs}"
    )


def test_corpus_observed_rules_have_actor_tags() -> None:
    """Observed rules (prefix 'observed_') must carry a wrg.observed tag."""
    import yaml as _yaml

    observed_paths = [p for p in _CORPUS_RULES if p.stem.startswith("observed_")]
    assert observed_paths, "No observed_ rules found in corpus"
    for p in observed_paths:
        # Base-rule + correlation-rule pairs are 2 documents; the last one
        # (the correlation rule) carries the full original metadata
        # (title/tags/falsepositives) -- the base doc only has a minimal
        # attack.tXXXX tag. safe_load_all keeps this working for both
        # plain single-document rules and correlation pairs.
        docs = [d for d in _yaml.safe_load_all(p.read_text(encoding="utf-8")) if d]
        doc = docs[-1]
        tags = [t.lower() for t in (doc.get("tags") or [])]
        assert any(t in ("wrg.observed", "wrg.observed.actor") or t.startswith("wrg.observed")
                   for t in tags), (
            f"{p.name}: observed rule missing wrg.observed tag; tags={tags}"
        )


def test_corpus_template_rules_have_status_experimental() -> None:
    """Template rules (prefix 'template_') must be status=experimental."""
    import yaml as _yaml

    template_paths = [p for p in _CORPUS_RULES if p.stem.startswith("template_")]
    assert template_paths, "No template_ rules found in corpus"
    for p in template_paths:
        docs = [d for d in _yaml.safe_load_all(p.read_text(encoding="utf-8")) if d]
        doc = docs[-1]
        status = doc.get("status", "")
        assert status in ("experimental", "test"), (
            f"{p.name}: template rule has unexpected status='{status}'"
        )


def test_corpus_rule_names_declare_their_provenance() -> None:
    """Every rule file name starts with 'observed_' or 'template_'.

    CONTRIBUTING.md makes the prefix the rule's provenance claim, and the two
    tests above only look at rules that carry one: a rule named with neither
    prefix passed both of them.
    """
    unlabelled = [
        p.relative_to(_EXAMPLES_DIR).as_posix()
        for p in _CORPUS_RULES
        if not p.stem.startswith(("observed_", "template_"))
    ]
    assert not unlabelled, (
        f"rules named with neither observed_ nor template_: {unlabelled}"
    )
