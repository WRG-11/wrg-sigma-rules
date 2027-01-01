"""Unit tests for ``mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__draft_rule`` tool.

Design-discipline coverage:
* pySigma-missing envelope -- ``test_pysigma_missing_returns_actionable_envelope``
  uses monkeypatch to simulate ImportError.
* YAML line + column -- covered via the validate_rule tests; draft
  itself produces parseable YAML by construction.
* Always-redact -- ``test_internal_ip_redacted`` /
  ``test_internal_domain_redacted``.
* ASCII-only -- ``test_ascii_only_output``.

10-case happy + edge + error coverage pattern.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PLUGIN_ROOT))

from tools.draft_rule import draft_rule_body  # noqa: E402
from tools.draft_rule.draft_rule import _pysigma_validation  # noqa: E402


def test_draft_rule_happy_path_process_creation() -> None:
    result = draft_rule_body(
        "Detect suspicious PowerShell encoded command MITRE T1059.001",
        rule_type="process_creation",
        severity="high",
        references=["https://attack.mitre.org/techniques/T1059/001/"],
    )
    assert result["ok"] is True
    assert "yaml" in result
    assert "T1059.001" in result["mitre_mapping"]
    assert result["validation"]["available"] is True
    assert result["validation"]["valid"] is True


def test_draft_rule_empty_description_returns_error() -> None:
    result = draft_rule_body("")
    assert result["ok"] is False
    assert "description" in result["error"].lower()


def test_draft_rule_oversized_input_is_rejected_before_processing() -> None:
    result = draft_rule_body("A" * (300 * 1024))
    assert result["ok"] is False
    assert result["kind"] == "input_too_large"
    assert "262144" in result["error"]


def test_draft_rule_long_no_period_description_title_not_cut_mid_word() -> None:
    """G dogfood-audit: no caller-supplied title + a description with no
    period (common for a short one-liner) used to hard-slice the raw
    description at exactly 80 chars via first_sentence[:80] -- no ellipsis,
    no word-boundary awareness, silently dropping the tail (e.g. cutting
    "...via IEX (Invoke-Expression), common initial-access loader pattern"
    down to "...via IEX (Invoke-Expr"). The title must never end mid-word."""
    import yaml

    description = (
        "Detect PowerShell downloading and executing a remote script via IEX "
        "(Invoke-Expression), common initial-access loader pattern"
    )
    assert len(description) > 80  # sanity: truncation is actually exercised

    result = draft_rule_body(description, rule_type="process_creation")
    assert result["ok"] is True
    parsed = yaml.safe_load(result["yaml"])
    title = parsed["title"]

    assert title != description[:80]  # not a raw mid-word slice
    assert title.endswith("...")  # truncation must be visible to the reader
    stem = title[:-3].rstrip()
    assert description[: len(stem)] == stem  # stem is an exact prefix
    next_idx = len(stem)
    assert next_idx == len(description) or description[next_idx] == " "  # cut at a word boundary


def test_draft_rule_invalid_severity_returns_error() -> None:
    result = draft_rule_body(
        "Some threat", severity="extreme"
    )
    assert result["ok"] is False
    assert "severity" in result["error"].lower()
    assert "valid_severity" in result


def test_internal_ip_redacted() -> None:
    # Always-redact -- internal IP must be replaced with placeholder.
    result = draft_rule_body(
        "C2 beaconing from 10.10.5.42 to attacker server",
        rule_type="network_connection",
    )
    assert result["ok"] is True
    assert "10.10.5.42" not in result["yaml"]
    assert "<internal-ip>" in result["yaml"]
    assert any(
        "redact" in note.lower() for note in result["draft_notes"]
    )


def test_internal_domain_redacted() -> None:
    # Always-redact -- ``.corp`` / ``.internal`` suffixes redacted.
    result = draft_rule_body(
        "User joe@acme.corp received phishing link from finance.lan",
        rule_type="authentication",
    )
    assert result["ok"] is True
    assert "joe@acme.corp" not in result["yaml"]
    assert "finance.lan" not in result["yaml"]


def test_draft_rule_redacts_all_echoed_text_inputs() -> None:
    result = draft_rule_body(
        "Normal description",
        title="Investigation for acme.corp at 10.10.5.42",
        author="joe@acme.corp",
        references=["https://acme.corp/runbook?host=10.10.5.42"],
    )
    assert result["ok"] is True
    assert "acme.corp" not in str(result)
    assert "10.10.5.42" not in str(result)
    assert "joe@acme.corp" not in str(result)
    assert "<internal-domain>" in result["yaml"]
    assert result["draft_notes"]


def test_draft_rule_redacts_invalid_severity_error() -> None:
    result = draft_rule_body("Normal description", severity="acme.corp")
    assert result["ok"] is False
    assert "acme.corp" not in str(result)
    assert "<internal-domain>" in result["error"]


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"description": 7}, "description"),
        ({"description": "Normal", "references": "https://example.com"}, "references"),
        ({"description": "Normal", "mitre_ttps": ["T1059", 7]}, "mitre_ttps"),
    ],
)
def test_draft_rule_rejects_invalid_input_types(kwargs: dict[str, object], field: str) -> None:
    result = draft_rule_body(**kwargs)  # type: ignore[arg-type]
    assert result == {"ok": False, "error": f"{field} must be a string" if field == "description" else f"{field} must be a list of strings", "kind": "invalid_input"}


def test_ascii_only_output() -> None:
    # ASCII-only -- em-dashes + non-ASCII inputs scrubbed in YAML body.
    result = draft_rule_body(
        "Detect command-line encoded payload — T1027",
        rule_type="process_creation",
    )
    assert result["ok"] is True
    assert all(ord(c) < 128 for c in result["yaml"])


def test_pysigma_missing_returns_actionable_envelope(monkeypatch: pytest.MonkeyPatch) -> None:
    # pySigma-missing envelope -- simulate pySigma not installed.
    import builtins
    original_import = builtins.__import__

    def fake_import(name: str, *args: object, **kwargs: object) -> object:
        if name == "sigma.rule" or name.startswith("sigma."):
            raise ImportError("No module named 'sigma'")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    result = draft_rule_body(
        "Detect suspicious PowerShell command",
        rule_type="process_creation",
    )
    # YAML still produced (best-effort) but validation block degrades.
    assert result["ok"] is True
    assert "yaml" in result
    assert result["validation"]["available"] is False
    assert "pip install pysigma" in result["validation"]["hint"]


def test_deterministic_uuid_for_same_inputs() -> None:
    a = draft_rule_body(
        "Identical threat description", rule_type="process_creation"
    )
    b = draft_rule_body(
        "Identical threat description", rule_type="process_creation"
    )
    assert a["yaml"].split("\n")[1] == b["yaml"].split("\n")[1]


def test_distinct_drafts_with_the_same_truncated_title_get_distinct_uuids() -> None:
    prefix = (
        "Detect a suspicious process with a deliberately identical long title "
        "prefix used for identity collision "
    )
    first = draft_rule_body(prefix + "first behaviour T1059", rule_type="process_creation")
    second = draft_rule_body(prefix + "second behaviour T1057", rule_type="file_event")

    assert first["yaml"].split("\n")[1] != second["yaml"].split("\n")[1]


def test_mitre_ttps_declared_wins_over_description_scan() -> None:
    result = draft_rule_body(
        "Generic threat T1059 mentioned in description",
        rule_type="process_creation",
        mitre_ttps=["T9999"],
    )
    # Declared takes precedence even when the value is exotic.
    assert "T9999" in result["mitre_mapping"]


def test_logsource_platform_override() -> None:
    # ``target_platform=linux`` should swap ``product:`` to linux.
    result = draft_rule_body(
        "Detect suspicious bash subshell invocation",
        rule_type="process_creation",
        target_platform="linux",
    )
    assert result["ok"] is True
    assert "product: linux" in result["yaml"]


def test_yaml_emit_neutralizes_reference_newline_injection() -> None:
    # SIGMA-LM-001: a newline embedded in a reference must not break out of the
    # YAML list context and inject a sibling top-level key. The control char is
    # collapsed to inline whitespace instead.
    result = draft_rule_body(
        "Detect process spawning child",
        references=["http://legit.example/a\n  injected_key: pwned"],
    )
    assert result["ok"] is True
    lines = result["yaml"].splitlines()
    # No emitted line may begin with the injected key (the injection vector).
    assert not any(line.lstrip().startswith("injected_key") for line in lines)
    # The payload survives, collapsed onto the single reference list item.
    assert any(
        line.lstrip().startswith("- ") and "injected_key: pwned" in line
        for line in lines
    )


def test_yaml_emit_leaves_normal_url_reference_unquoted() -> None:
    # Behaviour-neutral: a clean URL reference (which contains ':') stays an
    # unquoted list item -- YAML's plain-scalar rule only requires quoting
    # a colon followed by whitespace, which "https://..." never is.
    result = draft_rule_body(
        "Detect suspicious activity",
        references=["https://attack.mitre.org/techniques/T1059/"],
    )
    assert result["ok"] is True
    lines = result["yaml"].splitlines()
    assert any(
        line.lstrip() == "- https://attack.mitre.org/techniques/T1059/"
        for line in lines
    )
    assert "'https://attack.mitre.org" not in result["yaml"]


def test_yaml_emit_round_trips_reference_with_colon_and_hash() -> None:
    # Round-trip property: the prior hand-rolled emitter only
    # quoted problem characters in TOP-LEVEL scalars -- a list item
    # containing ':' re-parsed as a nested one-key mapping instead of a
    # plain string, and an inline ' #' anywhere silently truncated the rest
    # of the value as a YAML comment. safe_dump quotes correctly in every
    # position, so the parsed rule must reproduce the input exactly.
    import yaml

    tricky_refs = [
        "Note: see section 3:15 for details",
        "http://example.com/path #not-a-comment",
    ]
    result = draft_rule_body("Detect suspicious activity", references=tricky_refs)
    assert result["ok"] is True
    parsed = yaml.safe_load(result["yaml"])
    assert parsed["references"] == tricky_refs


def test_falsepositives_placeholder_names_itself_as_unfinished() -> None:
    """The draft must not emit a placeholder that reads as a finished field.

    It used to emit `falsepositives: ["Unknown"]`, which parses, validates
    and looks complete -- so a rule carrying it survives review and ships.
    56 of the 76 rules in this corpus reached publication with a placeholder
    of that shape. The replacement has to be visibly unfinished.
    """
    import yaml

    parsed = yaml.safe_load(draft_rule_body("Detect suspicious activity")["yaml"])
    falsepositives = parsed["falsepositives"]
    assert falsepositives, "falsepositives must not be empty"
    joined = " ".join(falsepositives).lower()
    assert "unknown" not in joined, (
        "'Unknown' reads as a completed field; CONTRIBUTING.md rules it out"
    )
    assert "todo" in joined, "the placeholder must announce that it is unfinished"


def test_draft_notes_flag_the_falsepositives_placeholder() -> None:
    """A TODO the author never reads is the same as no TODO."""
    notes = " ".join(draft_rule_body("Detect suspicious activity")["draft_notes"])
    assert "falsepositives" in notes.lower()


def test_draft_notes_carry_a_logsource_specific_hint() -> None:
    """The hint belongs in the notes, not in the rule: the tool does not know
    what the rule matches, so any scenario it wrote into the YAML would be
    plausible-sounding filler -- the exact problem being fixed."""
    import yaml

    result = draft_rule_body("Detect suspicious logon", rule_type="authentication")
    notes = " ".join(result["draft_notes"]).lower()
    assert "service account" in notes or "shared egress" in notes, (
        f"no authentication-specific hint in draft_notes: {result['draft_notes']}"
    )
    # ...and it must NOT have been written into the rule body.
    parsed = yaml.safe_load(result["yaml"])
    assert "service account" not in " ".join(parsed["falsepositives"]).lower()


def test_pysigma_validation_reports_parse_failure_structure() -> None:
    """``_pysigma_validation`` is called on structured-payload output, so
    draft_rule's own happy paths never reach the except-branch -- test it
    directly instead of hunting for a draft_rule_body() call that produces
    schema-invalid YAML by accident. A `condition:` naming a selection that
    was never defined is a real pySigma rejection, not a synthetic one."""
    broken_yaml = """
title: broken
logsource:
    category: process_creation
detection:
    condition: selection
"""
    result = _pysigma_validation(broken_yaml)
    assert result["available"] is True
    assert result["valid"] is False
    assert len(result["errors"]) == 1
    assert "detection" in result["errors"][0]["message"].lower()


@pytest.mark.parametrize("ttps", [["T1059.001"], None])
def test_severity_is_accepted_and_changes_nothing(ttps) -> None:
    drafts = [draft_rule_body("Encoded script launch", severity=s, mitre_ttps=ttps) for s in ("low", "critical")]

    assert drafts[0]["ok"] is True
    assert drafts[0] == drafts[1]
    assert "wrg.severity" not in drafts[0]["yaml"]
    assert drafts[0]["validation"]["valid"] is True
