"""Write ``docs/ai-attack-index.md``: attacks on AI applications and the rules for each.

Attack types and the rules under them come from ``scripts/ai_attacks.yml``, titles and log
sources from the rule files, and the sample column from the ``.sample.json`` next to a rule.

The script stops when a rule about an AI product, or one whose title, description, tags or
file name holds an AI term, is in neither list; when a rule is in two places; and when a
pattern matches no rule. It finds a new kind of AI rule only by those two signs.

Usage::

    python scripts/ai_attack_table.py [--check]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from product_table import PRODUCTS, ROOT, _anchor, _cell, _log, assign  # noqa: E402

ATTACKS = Path(__file__).with_name("ai_attacks.yml")
PAGE = ROOT / "docs" / "ai-attack-index.md"
LAB = "https://github.com/WRG-11/mcp-objauthz-lab/blob/main"
_AI = re.compile(
    r"(?<![a-z0-9])(?:mcp|llms?|vllm|ollama|langchain|langflow|open.?webui|gradio|claude|openai|chatgpt|copilot|cursor"
    r"|gemini|ai agents?|agentic|prompt injection|litellm|n8n|dify|flowise|hugging ?face|mlflow|comfyui|jupyter)(?![a-z0-9])",
    re.I,
)
# What the samples of a rule rest on, the strongest first.
_ORIGINS = {
    "capture": "recorded log",
    "documented": "log example in the source",
    "unknown": "origin not recorded",
    "synthetic": "written by hand",
}


def names_ai(path: str, documents: list[dict[str, Any]]) -> bool:
    """Whether the text of a rule holds an AI term. ``_`` and ``.`` separate words."""
    parts = [path, *(str(doc.get(key, "")) for doc in documents for key in ("title", "description", "tags", "logsource"))]
    return bool(_AI.search(re.sub(r"[_.]", " ", " ".join(parts))))


def sample_basis(rule: Path) -> str:
    """The best origin among the samples that must match, or ``no sample``."""
    sidecar = rule.with_suffix(".sample.json")
    if not sidecar.is_file():
        return "no sample"
    entries = json.loads(sidecar.read_text(encoding="utf-8"))
    entries = entries if isinstance(entries, list) else [entries]
    found = {entry.get("origin", "unknown") for entry in entries if entry.get("expect_match")}
    return next((text for origin, text in _ORIGINS.items() if origin in found), "no sample")


def _lab(attack: dict[str, Any]) -> str:
    parts = [f"[{name.upper()}]({LAB}/challenges/{name}.md)" for name in attack.get("lab", [])]
    if attack.get("code_rule"):
        parts.append(f"[code rules]({LAB}/docs/detection-map.md)")
    return ", ".join(parts) or "none"


def render(root: Path, products: dict[str, list[str]], config: dict[str, Any]) -> str:
    """The whole page for the corpus under ``root``."""
    examples = root / "resources" / "examples"
    index = json.loads((examples / "INDEX.json").read_text(encoding="utf-8"))
    paths = [path for group in index["categories"].values() for path in group]
    unknown = set(config["other_products"]) - set(products)
    if unknown:
        raise ValueError(f"other_products: {', '.join(sorted(unknown))} is not in scripts/products.yml")
    attacks = config["attacks"]
    groups = {name: attack["rules"] for name, attack in attacks.items()} | {
        f"left out: {reason}": patterns for reason, patterns in config["left_out"].items()
    }
    placed = assign(paths, groups)
    ai_products = {name: patterns for name, patterns in products.items() if name not in config["other_products"]}
    about_ai = assign(paths, ai_products)
    rows: dict[str, list[tuple[str, str]]] = {name: [] for name in attacks}
    basis: dict[str, int] = {}
    for path in paths:
        documents = [d for d in yaml.safe_load_all((examples / path).read_text(encoding="utf-8")) if d]
        if path not in placed:
            if path in about_ai or names_ai(path, documents):
                raise ValueError(f"{path}: is about AI and has no place in scripts/ai_attacks.yml")
            continue
        if placed[path] not in rows:
            continue
        # In a correlation the last document is the alert; the ones before it only feed it.
        title = _cell(str(documents[-1].get("title") or documents[0]["title"]))
        sample = sample_basis(examples / path)
        basis[sample] = basis.get(sample, 0) + 1
        rows[placed[path]].append(
            (title.casefold(), f"| [{title}](../resources/examples/{path}) | {_cell(_log(documents))} | {sample} |")
        )
    total = sum(len(found) for found in rows.values())
    order = [*_ORIGINS.values(), "no sample"]
    counts = [f"| {name} | {basis.get(name, 0)} |" for name in order]
    lines = [
        "# Attacks on AI applications",
        "",
        "For people who run or test chat applications, model servers, agents and MCP servers. "
        f"The {total} Sigma rules here about such software are sorted by attack. "
        "The third column leads to the code side: exercises and Semgrep rules in "
        "[mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab), a vulnerable MCP server to practise on.",
        "",
        "| Attack | Sigma rules | Exercise and code rules | What is missing |",
        "|---|---|---|---|",
        *(f"| [{name}](#{_anchor(name)}) | {len(rows[name])} | {_lab(attack)} | {attack['gap']} |" for name, attack in attacks.items()),
        "",
        "## How far the rules were tried",
        "",
        "A test in this repository checks that a rule matches its sample event. That shows that the rule does what it "
        "says. It does not show that the product writes such a line, or that the rule was tried on a real attack. "
        "The samples rest on:",
        "",
        "| Basis of the sample | Rules |",
        "|---|---|",
        *counts,
        "",
        "A rule can be about a flaw that nobody has been seen using. Its description says which one it is, "
        "and its `falsepositives:` block says what else can match.",
        "",
        "See also [rules by product](rules-by-product.md) and the [MITRE ATLAS mapping](atlas-mapping.md).",
        "",
        "`python scripts/ai_attack_table.py` writes this page from `scripts/ai_attacks.yml`; do not edit it.",
    ]
    for name, attack in attacks.items():
        lines += ["", f"## {name}", "", attack["about"]]
        if rows[name]:
            lines += ["", "| Rule | Log source | Basis of the sample |", "|---|---|---|"]
            lines += [row for _, row in sorted(rows[name])]
        else:
            lines += ["", attack["gap"]]
    lines += ["", "## Left out", "", "These rules name an AI product or term and do not detect an attack on an AI application:", ""]
    for reason in config["left_out"]:
        number = sum(1 for place in placed.values() if place == f"left out: {reason}")
        lines.append(f"- {reason}: {number} rules" if number != 1 else f"- {reason}: 1 rule")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, root: Path = ROOT, page: Path = PAGE) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="fail if the page is out of date; write nothing")
    args = parser.parse_args(argv)
    try:
        products, config = (yaml.safe_load(f.read_text(encoding="utf-8")) for f in (PRODUCTS, ATTACKS))
        text = render(root, products, config)
    except ValueError as exc:
        print(f"AI attack table: {exc}", file=sys.stderr)
        return 2
    if args.check:
        if not page.is_file() or page.read_text(encoding="utf-8") != text:
            print(f"{page.name} is out of date; run python scripts/ai_attack_table.py", file=sys.stderr)
            return 1
        return 0
    page.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {page.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
