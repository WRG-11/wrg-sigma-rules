"""README says how many rules carry a detection no other rule has; measure it here.

An ``observed_*`` rule and the ``template_*`` of its technique may share one detection
on purpose, so the rule count alone overstates how many detections there are.
Upper and lower case and the order of values make no difference; thresholds do.
A correlation counts whole events, so ``gt: 5`` and ``gte: 6`` are one threshold.
"""

import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from duplicate_rule_check import logic_key  # noqa: E402

EXAMPLES = ROOT / "resources" / "examples"
CLAIM = re.compile(r"hold\s+(\d+)\s+different\s+detections:\s+(\d+)\s+`observed_\*`\s+rules?\b")


def _groups():
    groups = defaultdict(list)
    for path in EXAMPLES.rglob("*.yml"):
        groups[logic_key(path.read_text(encoding="utf-8"))].append(path.name)
    return groups


def test_readme_states_the_measured_number_of_detections():
    groups = _groups()
    rules = sum(len(names) for names in groups.values())
    claim = CLAIM.search((ROOT / "README.md").read_text(encoding="utf-8"))
    assert claim, "README no longer states how many different detections there are"
    assert (int(claim[1]), int(claim[2])) == (len(groups), rules - len(groups))


def test_readme_explains_why_the_two_directories_differ():
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    claim = re.search(r"holds (\d+) files: the (\d+) in \[`resources/examples/`\]\(resources/examples/\) minus (\d+) ", text)
    assert claim, "README no longer says why rules/ is smaller"
    copied, corpus = (len(list((ROOT / name).rglob("*.yml"))) for name in ("rules", "resources/examples"))
    assert tuple(map(int, claim.groups())) == (copied, corpus, corpus - copied)


def test_every_repeat_is_an_observed_rule_and_its_template():
    odd = [
        names
        for names in _groups().values()
        if len(names) > 1 and sorted(name.split("_")[0] for name in names) != ["observed", "template"]
    ]
    assert odd == []


def test_key_ignores_order_and_case_but_not_values_or_thresholds():
    rule = """
name: base
logsource: {category: process_creation}
detection:
  selection: {Image: ['A.exe', 'b.exe']}
  condition: selection
---
correlation: {type: event_count, rules: [base], condition: {gte: 5}}
"""
    same = rule.replace("['A.exe', 'b.exe']", "['B.exe', 'a.exe']").replace("base", "other")
    assert logic_key(same) == logic_key(rule)
    assert logic_key(rule.replace("b.exe", "c.exe")) != logic_key(rule)
    assert logic_key(rule.replace("gte: 5", "gte: 6")) != logic_key(rule)
    assert logic_key(rule.replace("gte: 5", "gt: 4")) == logic_key(rule)
    assert logic_key(rule.replace("gte: 5", "gt: 5")) != logic_key(rule)
    assert logic_key(rule.replace("gte: 5", "lt: 5")) == logic_key(rule.replace("gte: 5", "lte: 4"))
    assert logic_key(rule.replace("gte: 5", "lt: 5")) != logic_key(rule)
    both = rule.replace("gte: 5", "gt: 4, gte: 9")
    assert logic_key(both) not in {logic_key(rule), logic_key(rule.replace("gte: 5", "gte: 9"))}
    assert logic_key(rule.replace("process_creation", "file_event")) != logic_key(rule)
