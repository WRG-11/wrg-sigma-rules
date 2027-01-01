"""The Open WebUI field mapping finds the attack in a record shaped like the audit log.

A converted query that names the right fields can still ask the wrong question, so
each mapped rule is evaluated here against audit records. The records are synthetic.
Their keys come from `file_format` in Open WebUI v0.14.3 (`utils/logger.py`).

Not covered: a running Open WebUI, and a SIEM executing the converted query.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
from sigma.processing.pipeline import ProcessingPipeline
from sigma.types import SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import logsource_table as lt  # noqa: E402
from tools.convert_rule import convert_rule_body  # noqa: E402

EXAMPLES = ROOT / "resources" / "examples"
PAGE = ROOT / "docs" / "application-log-fields.md"
PIPELINE = ROOT / "resources" / "pipelines" / "open-webui-audit-log.yml"
AUDIT_KEYS = {
    "id", "timestamp", "user", "audit_level", "verb", "request_uri", "response_status_code",
    "source_ip", "user_agent", "model_id", "usage", "request_object", "response_object", "extra",
}
CHAT = "/api/chat/completions"


def record(uri: str, body: Any = "", verb: str = "POST") -> dict[str, Any]:
    return {
        "verb": verb,
        "request_uri": f"http://chat.example{uri}",
        "request_object": body if isinstance(body, str) else json.dumps(body),
        "response_status_code": 200,
        "source_ip": "198.51.100.7",
        "user_agent": "synthetic",
        "user": {"id": "u1"},
    }


def chat(text: str) -> dict[str, Any]:
    return record(CHAT, {"messages": [{"role": "user", "content": text}]})


# rule file -> (record that must match, record that must not)
CASES = {
    "observed_open_webui_automation_recurrence_dos_t1499_004": (
        record("/api/v1/automations/create", {"data": {"rrule": "FREQ=MINUTELY"}}),
        record("/api/v1/automations/create", {"data": {"rrule": "FREQ=DAILY"}}),
    ),
    "observed_open_webui_channel_message_cross_channel_overwrite_t1565_001": (
        record(CHAT, {"chat_id": "channel:c1", "message_id": "m1"}),
        record(CHAT, {"chat_id": "c1", "message_id": "m1"}),
    ),
    "observed_open_webui_chat_features_image_gen_permission_bypass_t1068": (
        record(CHAT, {"features": {"image_generation": True}, "params": {"function_calling": "legacy"}}),
        record(CHAT, {"features": {"image_generation": False}, "params": {"function_calling": "legacy"}}),
    ),
    "observed_open_webui_image_url_file_id_ocr_exfil_t1213": (
        record(CHAT, {"content": [{"type": "image_url", "image_url": {"url": "5f0e2d11-0000"}}]}),
        record(CHAT, {"content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AA"}}]}),
    ),
    "observed_open_webui_katex_stack_overflow_xss_t1059_007": (
        chat("$$x$$ <img src=x onerror=alert(1)>"), chat("$$x$$"),
    ),
    "observed_open_webui_mermaid_loose_security_xss_t1059_007": (
        chat("```mermaid\nclick A javascript:alert(1)\n```"), chat("```mermaid\nA-->B\n```"),
    ),
    "observed_open_webui_model_profile_svg_xss_takeover_t1059_007": (
        record("/api/v1/models/model/update", {"meta": {"profile_image_url": "data:image/svg+xml;base64,AA"}}),
        record("/api/v1/models/model/update", {"meta": {"profile_image_url": "/static/favicon.png"}}),
    ),
    "observed_open_webui_skill_mention_regex_redos_t1499_004": (chat("<$aaaa"), chat("<$skill>")),
    "observed_open_webui_vega_resource_loader_ssrf_t1190": (
        chat('```vega\n{"url": "http://169.254.169.254/"}\n```'), chat('```vega\n{"url": "https://a.example/"}\n```'),
    ),
    # Web server rules that the audit log can serve without a proxy that logs bodies.
    "observed_open_webui_calendar_event_destination_bypass_t1565_001": (
        record("/api/v1/calendars/events/e1/update", {"calendar_id": "c2"}),
        record("/api/v1/calendars/events/e1/update", {"title": "x"}),
    ),
    "observed_open_webui_milvus_collection_name_injection_t1190": (
        record("/api/v1/retrieval/query/collection", {"collection_names": ["x' or '1"]}),
        record("/api/v1/retrieval/query/collection", {"collection_names": ["file-1"]}),
    ),
    "observed_open_webui_nat64_ipv6_transition_ssrf_t1190": (
        record("/api/v1/retrieval/process/web", {"url": "http://[64:ff9b::a9fe:a9fe]/"}),
        record("/api/v1/retrieval/process/web", {"url": "https://a.example/"}),
    ),
    "observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1565_001": (
        record("/api/v1/files/", '--b\r\nname="metadata"\r\n\r\n{"knowledge_id":"k1"}'),
        record("/api/v1/files/", '--b\r\nname="metadata"\r\n\r\n{}'),
    ),
}


def rule_path(name: str) -> Path:
    return next(EXAMPLES.rglob(f"{name}.yml"))


def value_matches(expected: Any, actual: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, SigmaRegularExpression):
        return re.search(str(expected.regexp), str(actual)) is not None
    if isinstance(expected, SigmaString):
        pattern = "".join(
            re.escape(part) if isinstance(part, str)
            else ".*" if part == SpecialChars.WILDCARD_MULTI else "."
            for part in expected.s
        )
        return re.fullmatch(pattern, str(actual), re.I | re.S) is not None
    if isinstance(expected, SigmaNumber):
        return str(expected) == str(actual)
    raise TypeError(type(expected))


def evaluate(node: Any, event: dict[str, Any]) -> bool:
    if isinstance(node, ConditionAND):
        return all(evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], event)
    return value_matches(node.value, event.get(node.field))


def fires(name: str, event: dict[str, Any]) -> bool:
    (rule,) = SigmaCollection.from_yaml(rule_path(name).read_text(encoding="utf-8")).rules
    ProcessingPipeline.from_yaml(PIPELINE.read_text(encoding="utf-8")).apply(rule)
    return any(evaluate(condition.parsed, event) for condition in rule.detection.parsed_condition)


@pytest.mark.parametrize("name", CASES)
def test_the_mapped_rule_separates_the_attack_from_ordinary_use(name: str) -> None:
    attack, ordinary = CASES[name]
    assert fires(name, attack)
    assert not fires(name, ordinary)


def test_every_audit_log_rule_has_a_case_or_is_a_correlation() -> None:
    rows = yaml.safe_load(lt.DEFAULTS.read_text(encoding="utf-8"))["rows"]
    (row,) = [r for r in rows if r["name"] == "Open WebUI audit log"]
    names = set(row["rules"]) | {"observed_open_webui_signin_timing_account_enumeration_t1087"}
    correlations = {
        n for n in names if "correlation:" in rule_path(n).read_text(encoding="utf-8")
    }
    assert correlations == {
        "observed_open_webui_shared_chat_file_ownership_bypass_t1213",
        "observed_open_webui_signin_timing_account_enumeration_t1087",
    }
    assert names - correlations <= set(CASES)


def test_the_mapping_only_writes_fields_the_audit_log_has() -> None:
    written: set[str] = set()
    for item in yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))["transformations"]:
        for target in item.get("mapping", {}).values():
            written |= set(target if isinstance(target, list) else [target])
    assert written
    assert {field.split(".")[0] for field in written} <= AUDIT_KEYS


@pytest.mark.parametrize("target", ["splunk", "elastic", "opensearch", "esql", "eql", "opensearch-ppl"])
@pytest.mark.parametrize("name", CASES)
def test_the_converter_writes_audit_log_fields(name: str, target: str) -> None:
    text = rule_path(name).read_text(encoding="utf-8")
    mapped = convert_rule_body(text, target=target, config={"pipeline": "open-webui"})
    plain = convert_rule_body(text, target=target)

    assert mapped["ok"], mapped
    assert mapped["pipelines_applied"] == ["open-webui"]
    assert "request_object" in mapped["query"] and "request_object" not in plain["query"]
    assert not re.search(r"\bMessage\b|cs-(body|uri|method)", mapped["query"])


@pytest.mark.parametrize("target", ["splunk", "eql"])
def test_a_correlation_groups_by_the_user_of_the_audit_record(target: str) -> None:
    text = rule_path("observed_open_webui_shared_chat_file_ownership_bypass_t1213").read_text(encoding="utf-8")
    result = convert_rule_body(text, target=target, config={"pipeline": "open-webui"})

    assert result["ok"], result
    assert "user.id" in result["query"] and "user_id" not in result["query"]


def test_a_rule_that_needs_a_header_is_refused() -> None:
    text = rule_path("observed_open_webui_cross_origin_postmessage_prompt_injection_t1189").read_text(encoding="utf-8")

    assert convert_rule_body(text, target="splunk")["ok"]
    result = convert_rule_body(text, target="splunk", config={"pipeline": "open-webui"})
    assert not result["ok"]
    assert "does not record this header" in result["error"]


@pytest.mark.parametrize("field", ["cs(Authorization)", "cs-host", "cs-cookie", "cs-bytes", "cs-referer"])
def test_each_field_the_audit_log_lacks_stops_the_conversion(field: str) -> None:
    rule = yaml.safe_dump({
        "title": "Header rule for a test",
        "logsource": {"category": "webserver"},
        "detection": {"selection": {field: "x"}, "condition": "selection"},
    })
    result = convert_rule_body(rule, target="splunk", config={"pipeline": "open-webui"})

    assert not result["ok"]
    assert "does not record this header" in result["error"]


def test_other_products_are_left_alone() -> None:
    text = rule_path("observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1685").read_text(encoding="utf-8")
    result = convert_rule_body(text, target="splunk", config={"pipeline": "open-webui"})

    assert result["ok"] and "request_object" not in result["query"]


def web_counts() -> tuple[int, int, int, int]:
    """Web server rules: all, and how many can match with each set of logged fields."""
    rows = yaml.safe_load(lt.DEFAULTS.read_text(encoding="utf-8"))["rows"]
    (web,) = [r for r in rows if r["name"] == "Web server access log"]
    stock, extra = set(web["fields"]), set(web["extra"])
    files = []
    for path in EXAMPLES.rglob("*.yml"):
        documents = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d and "detection" in d]
        documents = [d for d in documents if d["logsource"].get("category") == "webserver"]
        if documents:
            files.append(documents)

    def able(fields: set[str]) -> int:
        row = {"name": "web", "fields": fields, "extra": (stock | extra) - fields}
        return sum(all(lt.can_match(d, row) for d in documents) for documents in files)

    return len(files), able(stock), able(stock | extra - {"cs-body"}), able(stock | extra)


def test_the_page_states_the_counts_of_this_corpus() -> None:
    total, stock, headers, body = web_counts()
    text = " ".join(PAGE.read_text(encoding="utf-8").split())

    assert total == body
    assert f"{total} rule files read a web server log" in text
    assert f"| The `combined` format | {stock} |" in text
    assert f"| Plus headers, host and request size | {headers} |" in text
    assert f"| Plus the request body | {body} |" in text


def test_the_page_shows_the_mapping_of_the_pipeline() -> None:
    section = PAGE.read_text(encoding="utf-8").split("### How the fields map", 1)[1].split("###", 1)[0]
    shown = {
        rule_field: set(re.findall(r"`([^`]+)`", right))
        for left, right in re.findall(r"^\| (`.*?) \| (`.*?) \|$", section, re.M)
        for rule_field in re.findall(r"`([^`]+)`", left)
    }
    mapped = {
        rule_field: set(target if isinstance(target, list) else [target])
        for item in yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))["transformations"]
        for rule_field, target in item.get("mapping", {}).items()
    }
    assert shown == mapped
