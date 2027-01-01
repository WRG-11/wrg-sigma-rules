"""Every rule title reads the same way and every rule names its author the same way.

An analyst sees the title before anything else. On 2027-01-01 160 of 426 titles carried a technique number that
`tags` already holds, 34 were longer than 110 characters, and `author` had 17 spellings.

Length, first word, last character and capitals follow the title checks of SigmaHQ (pySigma-validators-sigmaHQ
0.30.0, `title.py`), with 110 characters where SigmaHQ allows 120. SigmaHQ says nothing about technique numbers;
leaving them out is a rule of this corpus.

Not measured: whether the title says what the rule finds. That is checked in review.
"""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "resources" / "examples"
MAX_TITLE = 110
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b|\bTA\d{4}\b")

# An outside contributor is added here under the name they want to be credited with.
AUTHORS = {"WinstonRedGuard"}

SMALL_WORDS = {
    "a", "an", "and", "as", "at", "by", "for", "from", "in", "new", "of", "on", "or", "over", "the", "through", "to",
    "via", "with", "without",
}
# Programs, packages, commands and values that are written in lower case.
LOWER_CASE_NAMES = {
    "agno", "apos", "axios", "banks", "cacheable", "certutil", "cr", "create", "curl", "data", "drawtext", "git",
    "gyp", "httpfs", "js", "k", "m3rx", "mcp-pinot", "mcp-server-kubernetes", "mem0", "n0n", "n8n", "npm",
    "nx-console", "pathsec", "pip", "psexesvc", "python", "python-httpx", "python-requests", "run-code",
    "s1ngularity", "sshpass", "supervisord", "svchost", "sys32data", "systemd-resolved", "textfile", "urlopen",
    "vdaemon", "vshost32", "wget", "wsmprovhost", "variables:view", "x-request-from",
    "bc1qjnt7vjqyzpyjs6ne5xfu44p4uy4xyl0vudr4dp",
}


def _needs_capital(word: str) -> bool:
    core = word.strip("(),:;")
    if not core.islower() or core in SMALL_WORDS or core in LOWER_CASE_NAMES:
        return False
    return not (core[0].isdigit() or core[0] in "-$" or re.search(r"[./_]|\(\)", word))


def problems(document: dict) -> list[str]:
    title, author = str(document.get("title", "")), document.get("author")
    found = []
    if len(title) > MAX_TITLE:
        found.append(f"title has {len(title)} characters, the limit is {MAX_TITLE}")
    if TECHNIQUE.search(title):
        found.append("title holds a technique number; it belongs in tags")
    if " -- " in title or title.startswith("Template"):
        found.append('title uses " -- " or the word Template; write "Subject - What Happens"')
    if title.startswith(("Detect ", "Detects ")):
        found.append("title starts with Detect")
    if title.endswith("."):
        found.append("title ends with a dot")
    found += [f"title word {word!r} needs a capital" for word in title.split() if _needs_capital(word)]
    if author not in AUTHORS:
        found.append(f"author {author!r} is not in AUTHORS")
    return found


def _documents() -> list[tuple[str, dict]]:
    return [
        (path.name, document)
        for path in sorted(CORPUS.rglob("*.yml"))
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8"))
        if document
    ]


def test_every_rule_has_a_plain_title_and_a_known_author() -> None:
    documents = _documents()
    assert len(documents) > 400
    found = [f"{name}: {problem}" for name, document in documents for problem in problems(document)]
    assert not found, "\n" + "\n".join(found)


def test_no_two_rules_share_a_title() -> None:
    titles = Counter(document["title"] for _, document in _documents())
    assert [title for title, count in titles.items() if count > 1] == []


def _rule(title: str = "curl Posts to webhook.site", author: str | None = "WinstonRedGuard") -> dict:
    return {"title": title, "author": author}


@pytest.mark.parametrize("title", [
    "curl Posts to webhook.site",
    "Osiris - Mimikatz Build Named kaz.exe",
    "MaxKB Code Sandbox - sendto() with MSG_FASTOPEN Bypasses the connect() Hook",
    "Termite - Encryptor Target Switches --onefile and --shares",
    "BAVACAI - 32-bit Command Shell Starts a 64-bit One through Sysnative",
    "Tortoiseshell - Request to a Domain Facebook Listed in 2021",
    "Remote Command Execution through WinRM (wsmprovhost Child Process)",
    "Flowise Custom Function Sandbox - $vars Exposes Workspace Secrets",
    "A" * MAX_TITLE,
])
def test_an_ordinary_title_passes(title: str) -> None:
    assert problems(_rule(title)) == []


@pytest.mark.parametrize(("document", "expected"), [
    (_rule("A" * (MAX_TITLE + 1)), "the limit is"),
    (_rule("Osiris T1003.001 Mimikatz"), "technique number"),
    (_rule("Osiris (T1003)"), "technique number"),
    (_rule("Discovery TA0007"), "technique number"),
    (_rule("Prompt Injection AML.T0051"), "technique number"),
    (_rule("Osiris -- Mimikatz"), '" -- "'),
    (_rule("Template - Mimikatz"), "the word Template"),
    (_rule("Detect Mimikatz"), "starts with Detect"),
    (_rule("Detects Mimikatz"), "starts with Detect"),
    (_rule("Mimikatz Started."), "ends with a dot"),
    (_rule("Mimikatz started"), "'started' needs a capital"),
    (_rule("Mimikatz (base)"), "'(base)' needs a capital"),
    (_rule(author="WinstonRedGuard -- sigma plugin observed rules"), "not in AUTHORS"),
    (_rule(author=None), "not in AUTHORS"),
])
def test_a_wrong_title_or_author_is_named(document: dict, expected: str) -> None:
    found = problems(document)
    assert len(found) == 1 and expected in found[0], found
