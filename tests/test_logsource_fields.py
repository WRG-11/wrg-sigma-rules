"""Every field a rule selects on must exist in the log source the rule declares.

A rule that asks `process_creation` for `TargetImage`, or `network_connection`
for `EventID 4624` and `LogonType`, parses, converts and passes a sample that
was written from the rule itself -- and then never matches real telemetry.
This gate compares the rule with the log source instead of with its own sample.

Field names come from SigmaHQ's `tests/logsource.json` (commit f76bd016,
2026-12-21), the `legit` and `common` lists only: `addon` fields need enriched
telemetry that stock Sysmon does not emit.

`proxy` and `webserver` field sets depend on the product that writes the log,
so a rule may select on more than SigmaHQ lists -- but it then has to say so in
`logsource.definition`, or nobody can tell why it stays quiet.

Not covered: `application` and service log sources.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

EXAMPLES = Path(__file__).resolve().parents[1] / "resources" / "examples"
PATTERNS = EXAMPLES.parent / "canonical-patterns"

COMMON = {"EventID", "Provider_Name", "Channel", "Computer", "Security_UserID"}
_FIELDS = {
    "process_creation": (
        "CommandLine Company CurrentDirectory Description FileVersion Hashes Image "
        "IntegrityLevel LogonGuid LogonId OriginalFileName ParentCommandLine ParentImage "
        "ParentProcessGuid ParentProcessId ParentUser ProcessGuid ProcessId Product "
        "TerminalSessionId User GrandParentImage"
    ),
    "process_access": (
        "CallTrace GrantedAccess SourceImage SourceProcessGUID SourceProcessId "
        "SourceThreadId SourceUser TargetImage TargetProcessGUID TargetProcessId TargetUser"
    ),
    "file_event": "CreationUtcTime Image ProcessGuid ProcessId TargetFilename User",
    "network_connection": (
        "DestinationHostname DestinationIp DestinationIsIpv6 DestinationPort "
        "DestinationPortName Image Initiated ProcessGuid ProcessId Protocol SourceHostname "
        "SourceIp SourceIsIpv6 SourcePort SourcePortName User ParentImage"
    ),
    "dns_query": "Image ProcessGuid ProcessId QueryName QueryResults QueryStatus User",
    "image_load": (
        "Company Description FileVersion Hashes Image ImageLoaded OriginalFileName "
        "ProcessGuid ProcessId Product Signature SignatureStatus Signed User"
    ),
    "registry_set": "Details EventType Image ProcessGuid ProcessId TargetObject User",
    "create_remote_thread": (
        "NewThreadId SourceImage SourceProcessGuid SourceProcessId SourceUser StartAddress "
        "StartFunction StartModule TargetImage TargetProcessGuid TargetProcessId TargetUser"
    ),
    "file_access": "Irp FileObject IssuingThreadId CreateOptions CreateAttributes ShareAccess FileName",
}
FIELDS = {category: set(names.split()) | COMMON for category, names in _FIELDS.items()}
# `addon` fields a rule may use when its `logsource.definition` names them.
DECLARABLE = {"file_access": {"Image", "CommandLine", "ParentImage", "ParentCommandLine", "User"}}

_WEB_FIELDS = {
    "proxy": (
        "c-uri c-uri-extension c-uri-query c-uri-stem c-useragent cs-bytes cs-cookie cs-host "
        "cs-method cs-uri-stem r-dns cs-referrer cs-version sc-bytes sc-status src_ip dst_ip cs-uri"
    ),
    "webserver": (
        "date time c-ip cs-username s-sitename s-computername s-ip cs-method cs-uri-stem "
        "cs-uri-query s-port sc-status sc-win32-status sc-bytes cs-bytes time-taken cs-version "
        "cs-host cs-user-agent cs-referer cs-cookie"
    ),
}
WEB_FIELDS = {category: set(names.split()) for category, names in _WEB_FIELDS.items()}


def selected_fields(selection: object) -> set[str]:
    """Field names of one selection: a map, or a list of maps."""
    items = selection if isinstance(selection, list) else [selection]
    return {str(key).split("|")[0] for item in items if isinstance(item, dict) for key in item}


def foreign_fields(document: dict) -> set[str]:
    """Fields the document selects or filters on that its log source never emits."""
    logsource = document.get("logsource") or {}
    known = FIELDS.get(logsource.get("category"))
    if known is None:
        return set()
    detection = document.get("detection") or {}
    used: set[str] = set()
    for name, selection in detection.items():
        if name != "condition":
            used |= selected_fields(selection)
    definition = str(logsource.get("definition", ""))
    declared = {f for f in DECLARABLE.get(logsource.get("category"), set()) if f in definition}
    return used - known - declared


def unlisted_web_fields(document: dict) -> set[str]:
    """Fields of a proxy or webserver document that SigmaHQ's list does not name."""
    known = WEB_FIELDS.get((document.get("logsource") or {}).get("category"))
    if known is None:
        return set()
    detection = document.get("detection") or {}
    used: set[str] = set()
    for name, selection in detection.items():
        if name != "condition":
            used |= selected_fields(selection)
    return used - known


def _documents():
    for path in sorted(EXAMPLES.rglob("*.yml")):
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(document, dict) and document.get("detection"):
                yield path.relative_to(EXAMPLES).as_posix(), document


def _pattern_documents():
    """The YAML shapes inside the canonical-pattern pages the server hands out."""
    for path in sorted(PATTERNS.glob("*.md")):
        for block in re.findall(r"^```yaml\n(.*?)^```", path.read_text(encoding="utf-8"), re.M | re.S):
            for document in yaml.safe_load_all(block):
                if isinstance(document, dict) and document.get("detection"):
                    yield path.name, document


def test_every_canonical_pattern_shape_uses_fields_of_its_own_log_source() -> None:
    documents = list(_pattern_documents())
    offenders = [
        f"{name}: {document['logsource']['category']} has no {', '.join(sorted(extra))}"
        for name, document in documents
        if (extra := foreign_fields(document))
    ]

    assert len(documents) >= 5, "no pattern shapes were measured"
    assert not offenders, "\n".join(offenders)


def test_every_corpus_rule_a_canonical_pattern_cites_exists() -> None:
    missing = [
        f"{path.name}: {cited}"
        for path in sorted(PATTERNS.glob("*.md"))
        for cited in re.findall(r"`([a-z_]+/[a-z0-9_]+\.yml)`", path.read_text(encoding="utf-8"))
        if not (EXAMPLES / cited).is_file()
    ]

    assert not missing, "\n".join(missing)


def test_every_selected_field_exists_in_the_declared_log_source() -> None:
    offenders = [
        f"{path}: {document['logsource']['category']} has no {', '.join(sorted(extra))}"
        for path, document in _documents()
        if (extra := foreign_fields(document))
    ]

    assert not offenders, "\n".join(offenders)


def test_the_gate_looked_at_the_corpus() -> None:
    measured = [
        path for path, document in _documents()
        if (document.get("logsource") or {}).get("category") in FIELDS
    ]

    assert len(measured) > 100, f"only {len(measured)} documents were measured"


@pytest.mark.parametrize("category, detection, expected", [
    ("process_creation", {"s": {"TargetImage|endswith": "x"}}, {"TargetImage"}),
    ("process_creation", {"s": {"Image": "x"}, "filter_signed": {"Signed": "true"}}, {"Signed"}),
    ("process_access", {"s": {"TargetImage": "x", "GrantedAccess": "y"}}, set()),
    ("network_connection", {"s": [{"LogonType": 10}, {"Image": "x"}]}, {"LogonType"}),
    ("dns_query", {"s": {"EventID": 22, "QueryName|re": "x"}}, set()),
    ("proxy", {"s": {"cs-body|contains": "x"}}, set()),
])
def test_the_gate_separates_foreign_fields_from_real_ones(category, detection, expected) -> None:
    document = {"logsource": {"category": category}, "detection": {**detection, "condition": "s"}}

    assert foreign_fields(document) == expected


def test_a_web_rule_with_unlisted_fields_states_what_it_needs() -> None:
    silent = [
        f"{path}: {', '.join(sorted(extra))}"
        for path, document in _documents()
        if (extra := unlisted_web_fields(document))
        and not all(field in str(document["logsource"].get("definition", "")) for field in extra)
    ]

    assert not silent, "\n".join(silent)


@pytest.mark.parametrize("category, field, expected", [
    ("proxy", "cs-body", {"cs-body"}),
    ("proxy", "c-uri", set()),
    ("webserver", "c-uri", {"c-uri"}),
    ("process_creation", "cs-body", set()),
])
def test_the_web_field_list_is_per_category(category, field, expected) -> None:
    document = {"logsource": {"category": category}, "detection": {"s": {field: "x"}, "condition": "s"}}

    assert unlisted_web_fields(document) == expected


def test_no_rule_treats_the_whole_of_172_as_internal() -> None:
    """Only 172.16.0.0/12 is private; the rest of 172/8 is the public internet."""
    offenders = [
        path for path, document in _documents()
        for selection in (document.get("detection") or {}).values()
        if isinstance(selection, dict)
        and "172." in (selection.get("IpAddress|startswith") or [])
    ]

    assert not offenders, offenders
