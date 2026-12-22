"""Shapes that parse, pass their own samples and still cannot mean what they say.

Each check below is a defect found by reading every rule on 2026-12-22.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

EXAMPLES = Path(__file__).resolve().parents[1] / "resources" / "examples"
PROCESS_FIELDS = {"Image", "ParentImage", "CommandLine", "ParentCommandLine", "OriginalFileName"}
SYSMON_DNS_FIELDS = PROCESS_FIELDS | {"QueryName", "QueryResults", "QueryStatus"}
SECURITY_GROUP_FIELDS = {"IpAddress", "TargetUserName", "SubjectUserName", "ShareName", "ObjectName"}
URI_QUERY_FIELDS = {"c-uri-query", "cs-uri-query"}
BARE_PREFIX = re.compile(r"(10|127|169\.254|192\.168)\.")


def _rules():
    for path in sorted(EXAMPLES.rglob("*.yml")):
        documents = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        yield path.relative_to(EXAMPLES).as_posix(), documents


def _selections(document: dict):
    """(field, modifiers, values) for every field of every selection."""
    for name, selection in (document.get("detection") or {}).items():
        if name == "condition":
            continue
        for item in selection if isinstance(selection, list) else [selection]:
            if not isinstance(item, dict):
                continue
            for key, value in item.items():
                field, _, modifiers = str(key).partition("|")
                yield field, modifiers.split("|"), value if isinstance(value, list) else [value]


def _fields(document: dict) -> set[str]:
    return {field for field, _, _ in _selections(document)}


def process_fields_in_a_web_or_mail_log(document: dict) -> set[str]:
    """A parent-child process pair cannot be read from a web server or mail log."""
    if (document.get("logsource") or {}).get("category") not in ("webserver", "email"):
        return set()
    return _fields(document) & PROCESS_FIELDS


def sysmon_fields_in_a_generic_dns_log(document: dict) -> set[str]:
    """`dns` is a resolver log; Sysmon's process-aware fields are `dns_query`."""
    if (document.get("logsource") or {}).get("category") != "dns":
        return set()
    return _fields(document) & SYSMON_DNS_FIELDS


def json_rpc_in_a_url(document: dict) -> bool:
    """MCP sends every JSON-RPC message in the body of an HTTP POST."""
    return any(
        field in URI_QUERY_FIELDS and any('"method"' in str(v) or "tools/call" in str(v) for v in values)
        for field, _, values in _selections(document))


def unanchored_address_prefixes(document: dict) -> list[str]:
    """`contains: '10.'` also matches 210.5.1.1 and version 10.2."""
    return [
        f"{field}: {value}"
        for field, modifiers, values in _selections(document) if "contains" in modifiers
        for value in values if BARE_PREFIX.fullmatch(str(value))
    ]


def test_no_web_or_mail_rule_selects_process_fields() -> None:
    bad = [f"{p}: {sorted(x)}" for p, docs in _rules() for d in docs if (x := process_fields_in_a_web_or_mail_log(d))]

    assert not bad, "\n".join(bad)


def test_no_generic_dns_rule_selects_sysmon_fields() -> None:
    bad = [f"{p}: {sorted(x)}" for p, docs in _rules() for d in docs if (x := sysmon_fields_in_a_generic_dns_log(d))]

    assert not bad, "\n".join(bad)


def test_no_rule_looks_for_a_json_rpc_call_in_the_url() -> None:
    bad = [p for p, docs in _rules() if any(json_rpc_in_a_url(d) for d in docs)]

    assert not bad, "\n".join(bad)


def test_no_rule_matches_a_bare_address_prefix_anywhere_in_a_string() -> None:
    bad = [f"{p}: {x}" for p, docs in _rules() for d in docs for x in unanchored_address_prefixes(d)]

    assert not bad, "\n".join(bad)


def test_service_installation_event_7045_is_read_through_image_path() -> None:
    bad = [
        p for p, docs in _rules() for d in docs
        if any(f == "EventID" and 7045 in v for f, _, v in _selections(d)) and "ServiceFileName" in _fields(d)
    ]

    assert not bad, bad


def test_windows_security_correlations_group_by_a_field_the_log_has() -> None:
    bad = []
    for path, documents in _rules():
        base = [d for d in documents if d.get("detection")]
        if not all((d.get("logsource") or {}).get("service") == "security" for d in base):
            continue
        for document in documents:
            for field in (document.get("correlation") or {}).get("group-by") or []:
                if field not in SECURITY_GROUP_FIELDS:
                    bad.append(f"{path}: {field}")

    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("check, category, field, value, caught", [
    (process_fields_in_a_web_or_mail_log, "webserver", "ParentImage", "x", True),
    (process_fields_in_a_web_or_mail_log, "email", "Image", "x", True),
    (process_fields_in_a_web_or_mail_log, "process_creation", "Image", "x", False),
    (sysmon_fields_in_a_generic_dns_log, "dns", "QueryName", "x", True),
    (sysmon_fields_in_a_generic_dns_log, "dns_query", "QueryName", "x", False),
    (json_rpc_in_a_url, "proxy", "c-uri-query|contains", '"method":"tools/call"', True),
    (json_rpc_in_a_url, "proxy", "cs-body|contains", '"method":"tools/call"', False),
    (unanchored_address_prefixes, "dns_query", "QueryResults|contains", "10.", True),
    (unanchored_address_prefixes, "proxy", "c-uri-query|contains", "http://10.", False),
])
def test_each_check_separates_the_defect_from_its_neighbour(check, category, field, value, caught) -> None:
    document = {"logsource": {"category": category}, "detection": {"s": {field: value}, "condition": "s"}}

    assert bool(check(document)) is caught
