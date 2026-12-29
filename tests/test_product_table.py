"""docs/rules-by-product.md is written from the index, and stops on a rule it cannot place."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import product_table as pt  # noqa: E402

PRODUCTS = {"Zeta Server": ["zeta_*"], "alpha": ["alpha_*", "*_alpha_mcp"]}


def _root(tmp_path: Path, **rules: list[dict]) -> Path:
    folder = tmp_path / "resources" / "examples" / "impact"
    folder.mkdir(parents=True)
    for name, documents in rules.items():
        (folder / f"{name}.yml").write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    index = {"categories": {"impact": [f"impact/{name}.yml" for name in rules]}}
    (folder.parent / "INDEX.json").write_text(json.dumps(index), encoding="utf-8")
    return tmp_path


def _rule(title: str, *tags: str, **extra: object) -> dict:
    return {"title": title, "tags": list(tags), "logsource": {"category": "webserver"}, **extra}


CORPUS = {
    "observed_zeta_a": [_rule("Zeta | <b>", "cve.2026-1234", "wrg.observed.source.zeta_ghsa_aaaa_bbbb_cccc")],
    "template_x_alpha_mcp": [_rule("Alpha two", description="unlike CVE-2020-0001")],
    "observed_alpha_one": [_rule("Alpha one", "wrg.ghsa_aaaa_bbbb_cccc")],
    "template_generic": [_rule("Any host", description="see CVE-2020-0002")],
}


def test_the_committed_page_is_current() -> None:
    assert pt.main(["--check"]) == 0


def test_page_content(tmp_path: Path) -> None:
    page = pt.render(_root(tmp_path, **CORPUS), PRODUCTS)
    assert "3 of the 4 rules here are about one of these 2 products" in page
    assert page.index("| [alpha](#alpha) | 2 |") < page.index("| [Zeta Server](#zeta-server) | 1 |")
    assert r"| CVE-2026-1234 | [Zeta \| \<b\>](../rules/impact/observed_zeta_a.yml) | webserver |" in page
    assert "| GHSA-aaaa-bbbb-cccc | [Alpha one](" in page
    assert "| none | [Alpha two](" in page
    assert "CVE-2020" not in page and "Any host" not in page


def test_number_in_the_title_or_in_a_later_document_counts() -> None:
    assert pt.numbers([{"title": "A (CVE-2021-42278)"}, {"tags": ["cve.2021-42287"]}]) == [
        "CVE-2021-42278",
        "CVE-2021-42287",
    ]


@pytest.mark.parametrize(
    ("corpus", "products", "message"),
    [
        ({"observed_new_a": [_rule("New", "cve.2026-9999")]}, {}, "CVE-2026-9999 has no product"),
        (CORPUS, {**PRODUCTS, "gone": ["gone_*"]}, "gone: no rule matches gone_*"),
        (CORPUS, {**PRODUCTS, "again": ["zeta_a"]}, "matches Zeta Server and again"),
    ],
)
def test_it_stops_instead_of_guessing(tmp_path: Path, corpus: dict, products: dict, message: str) -> None:
    with pytest.raises(ValueError) as error:
        pt.render(_root(tmp_path, **corpus), products)
    assert message in str(error.value)


def test_check_writes_nothing_and_sees_a_change(tmp_path: Path, monkeypatch, capsys) -> None:
    root = _root(tmp_path, **CORPUS)
    config, page = tmp_path / "products.yml", tmp_path / "page.md"
    config.write_text(yaml.safe_dump(PRODUCTS), encoding="utf-8")
    monkeypatch.setattr(pt, "PRODUCTS", config)
    assert pt.main(["--check"], root, page) == 1
    assert not page.exists()
    assert pt.main([], root, page) == 0
    assert pt.main(["--check"], root, page) == 0
    page.write_text(page.read_text(encoding="utf-8") + "by hand\n", encoding="utf-8")
    assert pt.main(["--check"], root, page) == 1
    config.write_text(yaml.safe_dump({"zeta": ["zeta_*"]}), encoding="utf-8")
    capsys.readouterr()
    assert pt.main(["--check"], root, page) == 2
    assert "has no product" in capsys.readouterr().err
