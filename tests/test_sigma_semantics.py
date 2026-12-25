"""Mistakes that load and convert cleanly but make a rule fire on the wrong events.

Every check here was written after finding the mistake in the corpus:

* ``*`` and ``?`` are wildcards in a Sigma value, so ``"Action":"*"`` matched
  every IAM statement and ``/*`` matched any path.
* A reference or false-positive line holding ``": "`` without quotes is read by
  YAML as a mapping, and pySigma then cannot load the rule at all.
* A leading ``/`` in ``|endswith`` misses a file at the repository root.
* Windows security events have fixed field names; a filter on a field an event
  does not carry never excludes anything.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import sample_match_gate as gate  # noqa: E402

EXAMPLES = ROOT / "resources" / "examples"
RULES = sorted(EXAMPLES.rglob("*.yml"))


def _docs(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]


def _selections(doc: dict):
    for name, block in (doc.get("detection") or {}).items():
        if name == "condition":
            continue
        for item in block if isinstance(block, list) else [block]:
            if isinstance(item, dict):
                yield name, item


def _fields(doc: dict):
    for name, item in _selections(doc):
        for spec, value in item.items():
            field, *mods = spec.split("|")
            yield name, field, mods, value if isinstance(value, list) else [value]


def _relative(path: Path) -> str:
    return path.relative_to(EXAMPLES).as_posix()


# The sample gate has to read values the way Sigma does, or a sample proves nothing.


@pytest.mark.parametrize(
    ("spec", "expected", "value", "fires"),
    [
        ("f|contains", '"Action":"*"', '"Action":"s3:GetObject"', True),
        ("f|contains", '"Action":"\\*"', '"Action":"s3:GetObject"', False),
        ("f|contains", '"Action":"\\*"', '"Action":"*"', True),
        ("f|contains", "a?c", "abc", True),
        ("f|contains", "a\\?c", "abc", False),
        ("f|contains", "a\\?c", "a?c", True),
        ("f|endswith", "\\cmd.exe", "C:\\Windows\\System32\\CMD.EXE", True),
        ("f", "Invoke-Thing", "invoke-thing", True),
        ("f|contains|cased", "ABC", "abc", False),
        ("f|startswith", "C:\\Windows\\", "c:\\windows\\x", True),
        ("f|re", "abc", "ABC", False),
        ("f|re|i", "abc", "ABC", True),
    ],
)
def test_gate_matches_values_the_way_sigma_does(spec: str, expected: str, value: str, fires: bool) -> None:
    assert gate._match_selection({spec: expected}, {"f": value}) is fires


# Corpus checks.


def _loose_wildcard(value: str) -> bool:
    """A wildcard standing where the author almost certainly meant the character."""
    bare = re.sub(r"\\\\|\\[*?]", "", value)
    return bool(re.search(r"\"\*\"|'\*'|/\*$|\?[A-Za-z_]+=", bare))


def test_loose_wildcard_canary() -> None:
    assert _loose_wildcard('"Action":"*"')
    assert _loose_wildcard("/*")
    assert _loose_wildcard("/auth/login?next=")
    assert not _loose_wildcard('"Action":"\\*"')
    assert not _loose_wildcard("*\\Temp\\*")


def test_no_value_leaves_a_literal_character_as_a_wildcard() -> None:
    bad = [
        (_relative(path), value)
        for path in RULES
        for doc in _docs(path)
        for _, _, mods, values in _fields(doc)
        if "re" not in mods
        for value in values
        if isinstance(value, str) and _loose_wildcard(value)
    ]
    assert bad == []


def test_list_entries_are_strings() -> None:
    bad = [
        (_relative(path), key, entry)
        for path in RULES
        for doc in _docs(path)
        for key in ("references", "falsepositives", "tags", "fields")
        for entry in doc.get(key) or []
        if not isinstance(entry, str)
    ]
    assert bad == []


def test_every_rule_is_dated() -> None:
    assert [_relative(p) for p in RULES if not any(d.get("date") for d in _docs(p))] == []


def test_relative_paths_are_not_anchored_on_a_leading_separator() -> None:
    """``|endswith: /.mcp.json`` misses the file at the repository root."""
    bad = []
    for path in RULES:
        for doc in _docs(path):
            for _, field, mods, values in _fields(doc):
                if field == "file_path" and "endswith" in mods:
                    anchored = {v for v in values if v.startswith("/")}
                    exact = {
                        v for _, f, m, vs in _fields(doc) if f == "file_path" and not m for v in vs
                    }
                    bad += [(_relative(path), v) for v in anchored if v[1:] not in exact]
    assert bad == []


# Field names from the Microsoft audit-event reference for each event.
_LOGON = {"TargetUserName", "LogonType", "IpAddress", "WorkstationName", "AuthenticationPackageName"}
_SECURITY_EVENT_FIELDS = {
    1102: {"SubjectUserName"},
    4624: _LOGON,
    4625: _LOGON,
    4670: {"ObjectName", "SubjectUserName"},
    4720: {"TargetUserName", "SubjectUserName"},
    4722: {"TargetUserName", "SubjectUserName"},
    4738: {"TargetUserName", "SubjectUserName"},
    4741: {"TargetUserName", "SubjectUserName"},
    4769: {"ServiceName", "TicketEncryptionType", "TargetUserName", "IpAddress"},
    4781: {"OldTargetUserName", "NewTargetUserName", "SubjectUserName"},
    5140: {"ShareName", "SubjectUserName", "IpAddress"},
}


def test_windows_security_fields_belong_to_the_event() -> None:
    bad = []
    for path in RULES:
        for doc in _docs(path):
            if (doc.get("logsource") or {}).get("service") != "security":
                continue
            ids = {
                int(v)
                for _, field, _, values in _fields(doc)
                if field == "EventID"
                for v in values
            }
            assert ids <= set(_SECURITY_EVENT_FIELDS), (_relative(path), ids)
            allowed = set().union(*(_SECURITY_EVENT_FIELDS[i] for i in ids)) if ids else set()
            used = {field for _, field, _, _ in _fields(doc)} - {"EventID"}
            if used - allowed:
                bad.append((_relative(path), sorted(used - allowed)))
    assert bad == []


def test_windows_logon_rules_name_the_security_log() -> None:
    """``category: authentication`` is not a Sigma log source a pipeline can map."""
    bad = [
        _relative(path)
        for path in RULES
        for doc in _docs(path)
        if (doc.get("logsource") or {}).get("category") == "authentication"
        and (doc.get("logsource") or {}).get("product") == "windows"
    ]
    assert bad == []


def test_network_log_sources_do_not_claim_a_windows_host() -> None:
    bad = [
        _relative(path)
        for path in RULES
        for doc in _docs(path)
        if (doc.get("logsource") or {}).get("category") in {"proxy", "webserver", "email"}
        and (doc.get("logsource") or {}).get("product") == "windows"
    ]
    assert bad == []


def test_application_rules_say_what_the_log_has_to_record() -> None:
    """No application writes these fields by default; a rule has to say which ones it needs."""
    bad = [
        _relative(path)
        for path in RULES
        for doc in _docs(path)
        if (doc.get("logsource") or {}).get("category") == "application"
        and not str((doc.get("logsource") or {}).get("definition", "")).strip()
    ]
    assert bad == []


def test_short_substrings_do_not_identify_a_program() -> None:
    """``Image|contains: sd`` also matches ``sshd``."""
    bad = [
        (_relative(path), value)
        for path in RULES
        for doc in _docs(path)
        for name, field, mods, values in _fields(doc)
        if field.endswith("Image") and "contains" in mods and not name.startswith("filter")
        for value in values
        if len(str(value)) < 4
    ]
    assert bad == []


@pytest.mark.parametrize(
    ("condition", "results", "fires"),
    [
        ("base and 1 of selection_*_dir", {"base": True, "selection_a_dir": False, "selection_b_dir": True}, True),
        ("base and 1 of selection_*_dir", {"base": True, "selection_a_dir": False, "selection_b_dir": False}, False),
        ("all of selection_*_dir", {"selection_a_dir": True, "selection_b_dir": False}, False),
    ],
)
def test_gate_reads_a_wildcard_in_the_middle_of_a_selection_name(
    condition: str, results: dict[str, bool], fires: bool
) -> None:
    assert gate._evaluate_condition(condition, results) is fires


def test_a_sample_that_cannot_be_evaluated_fails_the_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An ``ERR`` case once left the rule marked OK and the gate exiting 0."""
    rule = tmp_path / "rule.yml"
    rule.write_text(
        "title: t\nstatus: test\nlogsource:\n  category: proxy\n"
        "detection:\n  selection:\n    f|nosuchmodifier: x\n  condition: selection\n",
        encoding="utf-8",
    )
    rule.with_suffix(".sample.json").write_text(
        '[{"expect_match": true, "event": {"f": "x"}}, {"expect_match": false, "event": {"f": "y"}}]',
        encoding="utf-8",
    )
    monkeypatch.setattr(gate, "REPO_ROOT", tmp_path)
    check = gate.check_rule(rule)
    assert any("ERR" in line for line in check.sample_results)
    assert check.ok is False


class _UniqueKeyLoader(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys without saying so."""


def _unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    keys = [key.value for key, _ in node.value if isinstance(key, yaml.ScalarNode)]
    repeated = sorted({k for k in keys if keys.count(k) > 1})
    if repeated:
        raise yaml.constructor.ConstructorError(None, None, f"repeated keys {repeated}", node.start_mark)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def test_unique_key_loader_canary() -> None:
    with pytest.raises(yaml.constructor.ConstructorError):
        yaml.load("modified: a\nmodified: b\n", Loader=_UniqueKeyLoader)


def test_no_rule_repeats_a_key() -> None:
    bad = []
    for path in RULES:
        try:
            list(yaml.load_all(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader))
        except yaml.constructor.ConstructorError as exc:
            bad.append((_relative(path), exc.problem))
    assert bad == []


# A process image is an executable file. A batch file, a script or a package runs inside an interpreter.

_NOT_AN_IMAGE = (".cmd", ".bat", ".vbs", ".js", ".ps1", ".msi")


def test_no_image_is_a_file_that_cannot_be_a_process() -> None:
    dead = [
        f"{_relative(path)}: {field} {value}"
        for path in RULES
        for doc in _docs(path)
        for _, field, mods, values in _fields(doc)
        if field in {"Image", "ParentImage"} and "re" not in mods
        for value in values
        if str(value).lower().endswith(_NOT_AN_IMAGE)
    ]

    assert not dead, "\n".join(dead)


def test_windows_images_carry_an_extension() -> None:
    dead = [
        f"{_relative(path)}: {field} {value}"
        for path in RULES
        for doc in _docs(path)
        if (doc.get("logsource") or {}).get("product") == "windows"
        for _, field, mods, values in _fields(doc)
        if field in {"Image", "ParentImage"} and "endswith" in mods
        for value in values
        if str(value).startswith("\\") and "." not in str(value)
    ]

    assert not dead, "\n".join(dead)


def test_linux_shell_lists_include_dash() -> None:
    # /bin/sh is a link to dash on Debian and Ubuntu, and sensors record the resolved path.
    missing = [
        f"{_relative(path)}: {name}"
        for path in RULES
        for doc in _docs(path)
        if (doc.get("logsource") or {}).get("product") == "linux"
        for name, field, _, values in _fields(doc)
        if field in {"Image", "ParentImage"} and "/sh" in values and "/dash" not in values
    ]

    assert not missing, "\n".join(missing)


def test_a_short_option_is_not_matched_as_a_bare_substring() -> None:
    # `-O` as a substring also matches `--output`, and Sigma ignores case.
    loose = [
        f"{_relative(path)}: {name} {value!r}"
        for path in RULES
        for doc in _docs(path)
        for name, field, mods, values in _fields(doc)
        if field == "CommandLine" and "contains" in mods
        for value in values
        if re.fullmatch(r"-[A-Za-z]", str(value))
    ]

    assert not loose, "\n".join(loose)


def test_no_filter_exempts_a_command_line_shape_alone() -> None:
    # An exemption an attacker satisfies by adding a flag is a bypass, not a filter.
    bypass = []
    for path in RULES:
        for doc in _docs(path):
            for name, block in (doc.get("detection") or {}).items():
                if name.startswith("filter") and isinstance(block, dict):
                    fields = {spec.split("|")[0] for spec in block}
                    flags = [v for spec, v in block.items() if spec.startswith("CommandLine") and str(v).strip().startswith("-")]
                    if fields == {"CommandLine"} and flags:
                        bypass.append(f"{_relative(path)}: {name}")

    assert not bypass, "\n".join(bypass)
