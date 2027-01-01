"""docs/ai-attack-index.md is written from ai_attacks.yml, and stops on an AI rule it cannot place."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import ai_attack_table as table  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PRODUCTS = {"Chat": ["chat_*"], "Wiki": ["wiki_*"]}
CONFIG = {
    "other_products": ["Wiki"],
    "attacks": {
        "Open door (any)": {"about": "No login.", "rules": ["chat_open", "base_*"], "lab": ["s16"], "code_rule": True, "gap": "Hard to see."},
        "Nothing yet": {"about": "Unseen.", "rules": [], "gap": "No rule."},
    },
    "left_out": {"Style": ["style_*"]},
}


def _rule(title: str, **extra: object) -> dict:
    return {"title": title, "logsource": {"category": "webserver"}, **extra}


CORPUS = {
    "observed_chat_open": [_rule("Chat | open")],
    "template_base_pair": [_rule("Feeds the alert"), {"title": "The alert", "correlation": {}}],
    "observed_style_a": [_rule("Written by an LLM")],
    "observed_wiki_a": [_rule("Wiki flaw")],
    "template_generic": [_rule("Any host")],
}


def _root(tmp_path: Path, corpus: dict, samples: dict | None = None) -> Path:
    folder = tmp_path / "resources" / "examples" / "impact"
    folder.mkdir(parents=True)
    for name, documents in corpus.items():
        (folder / f"{name}.yml").write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    for name, entries in (samples or {}).items():
        (folder / f"{name}.sample.json").write_text(json.dumps(entries), encoding="utf-8")
    index = {"categories": {"impact": [f"impact/{name}.yml" for name in corpus]}}
    (folder.parent / "INDEX.json").write_text(json.dumps(index), encoding="utf-8")
    return tmp_path


def _config(**changes: object) -> dict:
    return {**CONFIG, **changes}


def test_the_committed_page_is_current() -> None:
    assert table.main(["--check"]) == 0


def test_page_content(tmp_path: Path) -> None:
    page = table.render(_root(tmp_path, CORPUS), PRODUCTS, CONFIG)
    assert "The 2 Sigma rules here" in page
    summary = next(line for line in page.splitlines() if line.startswith("| [Open door"))
    assert summary.startswith("| [Open door (any)](#open-door-any) | 2 | [S16](")
    assert "/challenges/s16.md), [code rules](" in summary and summary.endswith("| Hard to see. |")
    assert "| [Nothing yet](#nothing-yet) | 0 | none | No rule. |" in page
    assert r"| [Chat \| open](../resources/examples/impact/observed_chat_open.yml) | webserver | no sample |" in page
    assert "[The alert](" in page and "Feeds the alert" not in page
    assert "- Style: 1 rule\n" in page
    assert "Wiki" not in page and "Any host" not in page and "Written by an LLM" not in page


@pytest.mark.parametrize(
    ("entries", "basis"),
    [
        (None, "no sample"),
        ([{"expect_match": False, "origin": "capture"}], "no sample"),
        ([{"expect_match": True}], "origin not recorded"),
        ({"expect_match": True, "origin": "synthetic"}, "written by hand"),
        ([{"expect_match": True, "origin": "synthetic"}, {"expect_match": True}], "origin not recorded"),
        ([{"expect_match": True}, {"expect_match": True, "origin": "documented"}], "log example in the source"),
        ([{"expect_match": True, "origin": "documented"}, {"expect_match": True, "origin": "capture"}], "recorded log"),
    ],
)
def test_sample_basis(tmp_path: Path, entries: object, basis: str) -> None:
    samples = {} if entries is None else {"observed_chat_open": entries}
    root = _root(tmp_path, CORPUS, samples)
    assert table.sample_basis(root / "resources/examples/impact/observed_chat_open.yml") == basis
    page = table.render(root, PRODUCTS, CONFIG)
    counts = {name: int(n) for name, n in re.findall(r"^\| ([a-z ]+) \| (\d+) \|$", page, re.M)}
    assert sum(counts.values()) == 2
    assert counts[basis] == (2 if basis == "no sample" else 1)


@pytest.mark.parametrize(
    "extra",
    [
        {"observed_chat_new": [_rule("Plain title")]},
        {"observed_x": [_rule("Uses an LLM")]},
        {"observed_x": [_rule("X", description="An AI agent reads it")]},
        {"observed_x": [_rule("X", tags=["wrg.observed.source.open_webui_flaw"])]},
        {"observed_x": [_rule("X", logsource={"product": "vllm"})]},
        {"observed_some_mcp_server": [_rule("X")]},
        {"observed_indirect_prompt_injection": [_rule("X")]},
        {"observed_x": [_rule("X"), {"title": "Ollama alert"}]},
    ],
)
def test_an_ai_rule_without_a_place_stops_the_page(tmp_path: Path, extra: dict) -> None:
    with pytest.raises(ValueError, match="has no place in scripts/ai_attacks.yml"):
        table.render(_root(tmp_path, {**CORPUS, **extra}), PRODUCTS, CONFIG)


def test_an_ai_term_inside_another_word_does_not_count(tmp_path: Path) -> None:
    corpus = {**CORPUS, "observed_x": [_rule("Precursor of a dllmain hook, a cursory look")]}
    assert "Precursor" not in table.render(_root(tmp_path, corpus), PRODUCTS, CONFIG)


@pytest.mark.parametrize(
    ("config", "message"),
    [
        (_config(other_products=["Wiki", "Gone"]), "other_products: Gone"),
        (_config(left_out={"Style": ["style_*"], "Old": ["old_*"]}), "no rule matches old_"),
        (_config(left_out={"Style": ["style_*", "chat_open"]}), "matches Open door"),
    ],
)
def test_it_stops_on_a_wrong_list(tmp_path: Path, config: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        table.render(_root(tmp_path, CORPUS), PRODUCTS, config)


def test_check_writes_nothing_and_sees_a_change(tmp_path: Path, monkeypatch, capsys) -> None:
    root, page = _root(tmp_path, CORPUS), tmp_path / "page.md"
    for name, data in (("PRODUCTS", PRODUCTS), ("ATTACKS", CONFIG)):
        file = tmp_path / f"{name}.yml"
        file.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        monkeypatch.setattr(table, name, file)
    assert table.main(["--check"], root, page) == 1
    assert not page.exists()
    assert table.main([], root, page) == 0
    assert table.main(["--check"], root, page) == 0
    page.write_text(page.read_text(encoding="utf-8") + "by hand\n", encoding="utf-8")
    assert table.main(["--check"], root, page) == 1
    (tmp_path / "ATTACKS.yml").write_text(yaml.safe_dump(_config(left_out={})), encoding="utf-8")
    capsys.readouterr()
    assert table.main(["--check"], root, page) == 2
    assert "has no place" in capsys.readouterr().err


def test_links_inside_the_repository_resolve() -> None:
    text = table.PAGE.read_text(encoding="utf-8")
    links = re.findall(r"\]\(((?:\.\./|[a-z-]+\.md)[^)]*)\)", text)
    assert len(links) > 100
    assert [link for link in links if not (table.PAGE.parent / link).is_file()] == []
    headings = {table._anchor(h) for h in re.findall(r"^## (.+)$", text, re.M)}
    anchors = re.findall(r"\]\(#([^)]+)\)", text)
    assert len(anchors) > 10 and set(anchors) <= headings
