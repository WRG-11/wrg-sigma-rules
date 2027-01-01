"""README says what was tested. The counts that can be read from this repository are read here.

Not checked: the count of detections on the wrong event type. That needs the logs and Hayabusa.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "resources" / "examples"
README = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())


def _samples() -> dict[str, list[dict]]:
    return {
        rule.stem: json.loads(sample.read_text(encoding="utf-8"))
        for rule in EXAMPLES.rglob("*.yml")
        if (sample := rule.with_name(f"{rule.stem}.sample.json")).is_file()
    }


def test_readme_counts_the_rules_with_a_sample() -> None:
    claim = re.search(r"(\d+) of the (\d+) rules have one", README)
    assert claim, "README no longer says how many rules have a sample event"
    assert (int(claim[1]), int(claim[2])) == (len(_samples()), len(list(EXAMPLES.rglob("*.yml"))))


def test_readme_counts_the_rules_with_a_recorded_event() -> None:
    claim = re.search(r"matching event recorded in a real log\? \| For (\d+) rules", README)
    assert claim, "README no longer says how many samples come from a real log"
    recorded = [
        name
        for name, cases in _samples().items()
        if any(case.get("origin") == "capture" and case["expect_match"] for case in cases)
    ]
    assert int(claim[1]) == len(recorded)
    printed = [
        name
        for name, cases in _samples().items()
        if name not in recorded
        and any(case.get("origin") == "documented" and case["expect_match"] for case in cases)
    ]
    claim = re.search(r"For (\d+) more, the cited source prints the command", README)
    assert claim, "README no longer says how many samples are copied from a source"
    assert int(claim[1]) == len(printed)


def test_readme_credits_every_project_a_recorded_event_comes_from() -> None:
    refs = {
        case["origin_ref"]
        for cases in _samples().values()
        for case in cases
        if case.get("origin") == "capture"
    }
    projects = {m[0] for ref in refs if (m := re.match(r"https://(?:github\.com/[^/]+/[^/]+|doi\.org/[^ ]+)", ref))}
    assert projects, "no recorded sample names a project"
    assert not {project for project in projects if project not in README}


def test_readme_counts_the_rules_compared_with_a_source() -> None:
    claim = re.search(r"(\d+) of the (\d+) were compared with the text of a source", README)
    assert claim, "README no longer says how many rules were compared with their source"
    compared, human = set(), set()
    for path in (ROOT / "docs" / "source-reviews").glob("*.yml"):
        for record in yaml.safe_load(path.read_text(encoding="utf-8"))["reviews"]:
            outcomes = {value["status"] for key, value in record.items() if key.endswith("_evidence")}
            if outcomes != {"not_assessed"}:
                compared.add(record["rule"])
            if record["review_kind"] == "human":
                human.add(record["rule"])
    assert (int(claim[1]), int(claim[2])) == (len(compared), len(list(EXAMPLES.rglob("observed_*.yml"))))
    assert not human, "README says that no human reviewed the rules"


def test_readme_counts_the_clean_windows_detections() -> None:
    claim = re.search(r"(\d+) detections from (\d+) rules.*?(\d+) other rules stayed silent, and (\d+) could", README)
    assert claim, "README no longer gives the counts on the clean Windows logs"
    page = " ".join((ROOT / "docs" / "rule-evidence.md").read_text(encoding="utf-8").split())
    card = re.search(r"(\d+) from (\d+) rules\. (\d+) rules had 0\. (\d+) cannot be measured there, 0 not measured, 0 ", page)
    assert card, "docs/rule-evidence.md has no counts, or some of them are missing or old"
    assert claim.groups() == card.groups()


def test_readme_sigma_cli_command_gives_the_query_it_shows() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    command = re.search(r"^sigma convert (.+)$", text, re.M)
    assert command, "README no longer shows a sigma convert command"
    shown = text[command.end() :].split("```", 3)[2].strip()
    options, rule = command[1].rsplit(" ", 1)
    assert options == "-t splunk -p sysmon -p splunk_windows"
    code = (
        "import sys\n"
        "from sigma.backends.splunk import SplunkBackend\n"
        "from sigma.collection import SigmaCollection\n"
        "from sigma.pipelines.splunk import splunk_windows_pipeline\n"
        "from sigma.pipelines.sysmon import sysmon_pipeline\n"
        "rules = SigmaCollection.from_yaml(open(sys.argv[1], encoding='utf-8').read())\n"
        "print(*SplunkBackend(sysmon_pipeline() + splunk_windows_pipeline()).convert(rules))\n"
    )
    run = subprocess.run(
        [sys.executable, "-c", code, str(ROOT / rule)], capture_output=True, text=True, encoding="utf-8", check=True
    )
    assert run.stdout.strip() == shown
