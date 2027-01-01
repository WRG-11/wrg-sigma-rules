"""Regression tests for the correlation sidecar evaluator."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "sample_match_gate.py"
_SPEC = importlib.util.spec_from_file_location("sample_match_gate", _SCRIPT)
assert _SPEC and _SPEC.loader
gate = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = gate
_SPEC.loader.exec_module(gate)


def test_event_count_correlation_requires_threshold_per_group() -> None:
    docs = [
        {
            "name": "base",
            "detection": {
                "selection": {"EventID": 4625},
                "condition": "selection",
            },
        },
        {
            "correlation": {
                "type": "event_count",
                "rules": ["base"],
                "group-by": ["SourceIP"],
                "condition": {"gt": 2},
            }
        },
    ]
    assert gate._correlation_fires(
        docs,
        [
            {"EventID": 4625, "SourceIP": "198.51.100.10"},
            {"EventID": 4625, "SourceIP": "198.51.100.10"},
            {"EventID": 4625, "SourceIP": "198.51.100.10"},
        ],
    )
    assert not gate._correlation_fires(
        docs,
        [
            {"EventID": 4625, "SourceIP": "198.51.100.10"},
            {"EventID": 4625, "SourceIP": "198.51.100.11"},
            {"EventID": 4625, "SourceIP": "198.51.100.12"},
        ],
    )


def _count_docs(kind: str, operator: str = "gte", threshold: int = 3) -> list[dict]:
    condition: dict = {operator: threshold}
    if kind == "value_count":
        condition["field"] = "User"
    return [
        {"name": "base", "detection": {"selection": {"EventID": 4625}, "condition": "selection"}},
        {
            "correlation": {
                "type": kind, "rules": ["base"], "group-by": ["Ip"],
                "timespan": "5m", "condition": condition,
            }
        },
    ]


def _logons(*times: str | None, ip: str = "198.51.100.10") -> list[dict]:
    events = []
    for index, time in enumerate(times):
        event = {"EventID": 4625, "Ip": ip, "User": f"user{index}"}
        if time is not None:
            event["timestamp"] = f"2026-09-11T{time}+00:00"
        events.append(event)
    return events


@pytest.mark.parametrize("kind", ["event_count", "value_count"])
@pytest.mark.parametrize(
    ("times", "expected"),
    [
        (("12:00:00", "12:02:00", "12:05:00"), True),
        (("12:00:00", "12:02:00", "12:05:01"), False),
        (("12:05:00", "12:00:00", "12:02:00"), True),
        # An early event must not hide the burst that follows it.
        (("11:00:00", "12:00:00", "12:01:00", "12:02:00"), True),
        # Every step is short, but no single window holds three events.
        (("12:00:00", "12:04:00", "12:08:00", "12:12:00"), False),
    ],
)
def test_count_correlations_only_count_inside_the_time_window(
    kind: str, times: tuple[str, ...], expected: bool
) -> None:
    assert gate._correlation_fires(_count_docs(kind), _logons(*times)) is expected
    strict = _count_docs(kind, "gt", 2)
    assert gate._correlation_fires(strict, _logons(*times)) is expected


@pytest.mark.parametrize("kind", ["event_count", "value_count"])
def test_count_correlations_keep_groups_apart_inside_one_window(kind: str) -> None:
    events = _logons("12:00:00", "12:01:00") + _logons("12:02:00", ip="198.51.100.11")
    assert gate._correlation_fires(_count_docs(kind), events) is False


@pytest.mark.parametrize("kind", ["event_count", "value_count"])
def test_count_events_without_timestamps_count_as_simultaneous(kind: str) -> None:
    assert gate._correlation_fires(_count_docs(kind), _logons(None, None, None)) is True
    assert gate._correlation_fires(_count_docs(kind), _logons(None, None)) is False


@pytest.mark.parametrize("kind", ["event_count", "value_count"])
def test_count_events_must_all_have_timestamps_or_none(kind: str) -> None:
    with pytest.raises(gate.EvaluatorError, match="all matching events or none"):
        gate._correlation_fires(_count_docs(kind), _logons("12:00:00", None, "12:01:00"))


def test_temporal_ordered_correlation_requires_order_group_and_timespan() -> None:
    docs = [
        {"name": "first", "detection": {"selection": {"EventID": 1}, "condition": "selection"}},
        {"name": "second", "detection": {"selection": {"EventID": 2}, "condition": "selection"}},
        {
            "correlation": {
                "type": "temporal_ordered",
                "rules": ["first", "second"],
                "group-by": ["Computer"],
                "timespan": "5m",
            }
        },
    ]
    assert gate._correlation_fires(
        docs,
        [
            {"EventID": 1, "Computer": "host-a", "timestamp": "2026-09-11T12:00:00+00:00"},
            {"EventID": 2, "Computer": "host-a", "timestamp": "2026-09-11T12:02:00+00:00"},
        ],
    )
    assert not gate._correlation_fires(
        docs,
        [
            {"EventID": 1, "Computer": "host-a", "timestamp": "2026-09-11T12:00:00+00:00"},
            {"EventID": 2, "Computer": "host-a", "timestamp": "2026-09-11T12:06:00+00:00"},
        ],
    )
    assert not gate._correlation_fires(
        docs,
        [
            {"EventID": 1, "Computer": "host-a", "timestamp": "2026-09-11T12:00:00+00:00"},
            {"EventID": 2, "Computer": "host-b", "timestamp": "2026-09-11T12:02:00+00:00"},
        ],
    )
    with pytest.raises(gate.EvaluatorError, match="non-decreasing timestamp order"):
        gate._correlation_fires(
            docs,
            [
                {"EventID": 1, "Computer": "host-a", "timestamp": "2026-09-11T12:02:00+00:00"},
                {"EventID": 2, "Computer": "host-a", "timestamp": "2026-09-11T12:00:00+00:00"},
            ],
        )


def test_value_count_and_temporal_correlations_measure_distinct_values_and_windows() -> None:
    value_count_docs = [
        {"name": "base", "detection": {"selection": {"EventID": 4625}, "condition": "selection"}},
        {
            "correlation": {
                "type": "value_count", "rules": ["base"], "group-by": ["IpAddress"],
                "condition": {"field": "TargetUserName", "gt": 2},
            }
        },
    ]
    assert gate._correlation_fires(
        value_count_docs,
        [
            {"EventID": 4625, "IpAddress": "198.51.100.10", "TargetUserName": name}
            for name in ("alex", "bea", "chen")
        ],
    )
    assert not gate._correlation_fires(
        value_count_docs,
        [
            {"EventID": 4625, "IpAddress": "198.51.100.10", "TargetUserName": "alex"},
            {"EventID": 4625, "IpAddress": "198.51.100.10", "TargetUserName": "alex"},
            {"EventID": 4625, "IpAddress": "198.51.100.10", "TargetUserName": "bea"},
        ],
    )
    temporal_docs = [
        {"name": "first", "detection": {"selection": {"EventID": 1}, "condition": "selection"}},
        {"name": "second", "detection": {"selection": {"EventID": 2}, "condition": "selection"}},
        {"correlation": {"type": "temporal", "rules": ["first", "second"], "group-by": ["Computer"], "timespan": "5m"}},
    ]
    assert gate._correlation_fires(
        temporal_docs,
        [
            {"EventID": 2, "Computer": "host-a", "timestamp": "2026-09-11T12:00:00+00:00"},
            {"EventID": 1, "Computer": "host-a", "timestamp": "2026-09-11T12:02:00+00:00"},
        ],
    )
    assert not gate._correlation_fires(
        temporal_docs,
        [
            {"EventID": 2, "Computer": "host-a", "timestamp": "2026-09-11T12:00:00+00:00"},
            {"EventID": 1, "Computer": "host-a", "timestamp": "2026-09-11T12:06:00+00:00"},
        ],
    )


def test_test_status_correlation_rejects_legacy_single_event_sidecar(tmp_path: Path) -> None:
    rule = tmp_path / "correlation.yml"
    rule.write_text(
        """title: Base
name: base
id: 11111111-1111-4111-8111-111111111111
status: test
logsource: {category: process_creation}
detection:
  selection: {EventID: 1}
  condition: selection
---
title: Correlation
id: 22222222-2222-4222-8222-222222222222
status: test
correlation:
  type: event_count
  rules: [base]
  group-by: [SourceIP]
  timespan: 5m
  condition: {gt: 2}
""",
        encoding="utf-8",
    )
    rule.with_suffix(".sample.json").write_text(
        '[{"expect_match": true, "event": {"EventID": 1}}]',
        encoding="utf-8",
    )
    result = gate.check_rule(rule)
    assert not result.ok
    assert any("requires an 'events' sequence" in item for item in result.sample_results)


def test_require_correlation_samples_covers_experimental_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rule = tmp_path / "correlation.yml"
    rule.write_text(
        """title: Correlation
id: 22222222-2222-4222-8222-222222222222
status: experimental
correlation:
  type: event_count
  rules: [base]
  group-by: [SourceIP]
  timespan: 5m
  condition: {gt: 2}
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(gate, "EXAMPLES_DIR", tmp_path)
    assert gate.main(["--require-correlation-samples"]) == 1


def test_require_new_experimental_samples_rejects_unlisted_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule = tmp_path / "experimental.yml"
    rule.write_text(
        """title: Experimental
id: 22222222-2222-4222-8222-222222222222
status: experimental
logsource: {category: process_creation}
detection:
  selection: {EventID: 1}
  condition: selection
""",
        encoding="utf-8",
    )
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"missing_experimental_samples": []}', encoding="utf-8")
    monkeypatch.setattr(gate, "EXAMPLES_DIR", tmp_path)
    assert gate.main([
        "--require-new-experimental-samples", "--experimental-baseline", str(baseline)
    ]) == 1


def test_sidecar_rejects_non_boolean_expectation(tmp_path: Path) -> None:
    rule = tmp_path / "rule.yml"
    rule.write_text(
        """title: Rule
id: 11111111-1111-4111-8111-111111111111
status: test
logsource: {category: process_creation}
detection:
  selection: {EventID: 1}
  condition: selection
""",
        encoding="utf-8",
    )
    rule.with_suffix(".sample.json").write_text(
        '[{"expect_match": "true", "event": {"EventID": 1}}]',
        encoding="utf-8",
    )
    result = gate.check_rule(rule)
    assert not result.ok
    assert any("expect_match must be a boolean" in item for item in result.sample_results)


def test_cidr_treats_a_value_that_is_not_an_address_as_outside_every_range() -> None:
    # Windows writes "-" into IpAddress when a logon carries no network source.
    rule = {"detection": {"s": {"IpAddress|cidr": ["10.0.0.0/8"]}, "condition": "s"}}

    assert not gate.rule_fires(rule, {"IpAddress": "-"})
    assert gate.rule_fires(rule, {"IpAddress": "10.1.2.3"})


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("Size|gt", 5), ("Size|gte", 5), ("Size|lt", 5), ("Size|lte", 5),
        ("Ip|cidr", "10.0.0.0/8"),
        ("Text|contains", "on"), ("Text|startswith", "No"), ("Text|endswith", "ne"),
        ("Text|re", "."),
        ("Text", "None"),
    ],
)
def test_an_absent_field_does_not_match(spec: str, expected: object) -> None:
    rule = {"detection": {"selection": {spec: expected}, "condition": "selection"}}
    assert gate.rule_fires(rule, {"Other": "x"}) is False


def test_an_absent_field_still_matches_null_in_a_list() -> None:
    rule = {"detection": {"selection": {"Header": [None, "-"]}, "condition": "selection"}}
    assert gate.rule_fires(rule, {"Other": "x"}) is True
    assert gate.rule_fires(rule, {"Header": "-"}) is True
    assert gate.rule_fires(rule, {"Header": "Bearer x"}) is False


def _per_log_source() -> list[dict]:
    docs: list[dict] = []
    for system in ("linux", "windows"):
        names = [f"{system}_{step}" for step in ("a", "b")]
        docs += [{"name": n, "detection": {"s": {"Image": n}, "condition": "s"}} for n in names]
        docs.append({"correlation": {"type": "temporal", "rules": names, "timespan": "5m"}})
    return docs


def _pair(one: str, two: str) -> list[dict]:
    return [{"Image": one, "timestamp": "2027-01-01T12:00:00+00:00"},
            {"Image": two, "timestamp": "2027-01-01T12:01:00+00:00"}]


@pytest.mark.parametrize(
    ("one", "two", "expected"),
    [("linux_a", "linux_b", True), ("windows_a", "windows_b", True), ("linux_a", "windows_b", False)],
)
def test_each_correlation_in_a_file_can_fire_on_its_own(one: str, two: str, expected: bool) -> None:
    assert gate._correlation_fires(_per_log_source(), _pair(one, two)) is expected


@pytest.mark.parametrize("fires", ["linux", "windows"])
def test_an_unsupported_correlation_is_an_error_even_when_another_one_fires(fires: str) -> None:
    docs = _per_log_source()
    docs[5 if fires == "linux" else 2]["correlation"]["type"] = "unknown"
    with pytest.raises(gate.EvaluatorError):
        gate._correlation_fires(docs, _pair(f"{fires}_a", f"{fires}_b"))


def test_a_file_without_a_correlation_is_an_error_not_a_silent_no() -> None:
    with pytest.raises(gate.EvaluatorError):
        gate._correlation_fires(_per_log_source()[:2], _pair("linux_a", "linux_b"))
