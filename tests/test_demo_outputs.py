"""The outputs printed in DEMO.md are what the tools return today."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.convert_rule.convert_rule import convert_rule_body  # noqa: E402
from tools.validate_rule.validate_rule import validate_rule_body  # noqa: E402

DEMO = (ROOT / "DEMO.md").read_text(encoding="utf-8")
RULES = ROOT / "resources" / "examples"
C2 = "command_and_control/observed_mini_shai_hulud_npm_supply_chain_c2_t1071_001.yml"
PROXY = "command_and_control/template_t1090_001_netsh_portproxy_configuration.yml"
LOGONS = "credential_access/template_t1110_brute_force_high_volume_failed_logons.yml"


def _blocks(kind: str) -> list[str]:
    return re.findall(rf"^```{kind}\n(.*?)^```$", DEMO, re.M | re.S)


def _rule(path: str) -> str:
    return (RULES / path).read_text(encoding="utf-8")


def test_the_rule_in_the_demo_is_the_rule_file() -> None:
    assert [block.strip() for block in _blocks("yaml")] == [_rule(C2).strip()]


def test_every_printed_output_is_current() -> None:
    calls = [
        validate_rule_body(_rule(C2)),
        convert_rule_body(_rule(C2), target="splunk"),
        convert_rule_body(_rule(C2), target="elasticsearch"),
        convert_rule_body(_rule(PROXY), target="splunk"),
        convert_rule_body(_rule(PROXY), target="splunk", config={"pipeline": "sysmon"}),
        convert_rule_body(_rule(LOGONS), target="splunk"),
        convert_rule_body(_rule(LOGONS), target="elastic"),
        convert_rule_body(_rule(LOGONS), target="opensearch-ppl"),
    ]
    printed = [json.loads(block) for block in _blocks("json")]
    assert len(printed) == len(calls)
    for number, (shown, real) in enumerate(zip(printed, calls), start=1):
        assert shown, number
        assert shown == {key: real.get(key) for key in shown}, f"JSON block {number} is out of date"


def test_the_demo_names_the_rules_it_runs() -> None:
    script = next(block for block in _blocks("bash") if "validate_rule_body" in block)
    for path in (C2, PROXY, LOGONS):
        assert f"resources/examples/{path}" in script
