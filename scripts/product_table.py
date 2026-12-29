"""Write ``docs/rules-by-product.md``: from a product name to its CVEs and rules.

The rule list comes from ``resources/examples/INDEX.json``, the product names from
``scripts/products.yml`` and the CVE and GHSA numbers from the tags and title of each
rule. A number that only the description mentions is left out: it is often there to
say what the rule is not about.

The script stops when a numbered rule has no product, when a rule has two, and when a
pattern matches no rule. Rules without a number are listed only if a pattern names them.

Usage::

    python scripts/product_table.py [--check]
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sync_codex_runtime import repeated_templates  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PRODUCTS = Path(__file__).with_name("products.yml")
PAGE = ROOT / "docs" / "rules-by-product.md"
_NUMBER = re.compile(r"cve[-_.](\d{4})[-_](\d{4,})|ghsa((?:[-_][0-9a-z]{4}){3})", re.I)


def numbers(documents: list[dict[str, Any]]) -> list[str]:
    """CVE numbers of a rule, or its GHSA numbers when it has no CVE."""
    text = " ".join(str(part) for doc in documents for part in [doc.get("title", ""), *(doc.get("tags") or [])])
    cves: set[str] = set()
    advisories: set[str] = set()
    for year, serial, advisory in _NUMBER.findall(text):
        if year:
            cves.add(f"CVE-{year}-{serial}")
        else:
            advisories.add("GHSA" + advisory.lower().replace("_", "-"))
    return sorted(cves or advisories)


def assign(paths: list[str], products: dict[str, list[str]]) -> dict[str, str]:
    """Rule path to product; raises ``ValueError`` on a dead pattern or a double match."""
    found: dict[str, str] = {}
    for product, patterns in products.items():
        for pattern in patterns:
            hits = [p for p in paths if fnmatch.fnmatchcase(re.sub(r"^(observed|template)_", "", Path(p).stem), pattern)]
            if not hits:
                raise ValueError(f"{product}: no rule matches {pattern}")
            for path in hits:
                if path in found:
                    raise ValueError(f"{path}: matches {found[path]} and {product}")
                found[path] = product
    return found


def _log(documents: list[dict[str, Any]]) -> str:
    source = next((doc["logsource"] for doc in documents if doc.get("logsource")), {})
    return " / ".join(str(source[key]) for key in ("product", "category", "service") if source.get(key))


def _cell(text: str) -> str:
    return re.sub(r"([\\|<>*_`\[\]])", r"\\\1", " ".join(text.split()))


def render(root: Path, products: dict[str, list[str]]) -> str:
    """The whole page for the corpus under ``root``."""
    examples = root / "resources" / "examples"
    index = json.loads((examples / "INDEX.json").read_text(encoding="utf-8"))
    paths = [path for group in index["categories"].values() for path in group]
    owner = assign(paths, products)
    repeats = len(repeated_templates(root))
    rows: dict[str, list[tuple[str, str]]] = {product: [] for product in products}
    for path in paths:
        documents = [d for d in yaml.safe_load_all((examples / path).read_text(encoding="utf-8")) if d]
        ids = numbers(documents)
        if path not in owner:
            if ids:
                raise ValueError(f"{path}: {', '.join(ids)} has no product in scripts/products.yml")
            continue
        label = ", ".join(ids) or "none"
        title = _cell(str(documents[0]["title"]))
        rows[owner[path]].append((label, f"| {label} | [{title}](../rules/{path}) | {_cell(_log(documents))} |"))
    ordered = sorted(rows, key=str.casefold)
    lines = [
        "# Rules by product",
        "",
        f"{len(owner)} of the {len(paths)} rules here are about one of these {len(ordered)} products or product types. "
        "The other rules are not listed.",
        "",
        "A rule can be about a flaw that nobody has been seen using. Its description says which one it is, "
        "and its `falsepositives:` block says what else can match. \"none\" means there is no CVE or advisory number in the rule's title or tags.",
        "",
        f"The links go to `rules/`, which holds {len(paths) - repeats} files: the {len(paths)} in `resources/examples/` "
        f"minus {repeats} templates that repeat the detection of an `observed_*` rule.",
        "",
        "`python scripts/product_table.py` writes this page; do not edit it.",
        "",
        "| Product | Rules |",
        "|---|---|",
        *(f"| [{name}](#{_anchor(name)}) | {len(rows[name])} |" for name in ordered),
    ]
    for name in ordered:
        lines += ["", f"## {name}", "", "| CVE or advisory | Rule | Log source |", "|---|---|---|"]
        lines += [row for _, row in sorted(rows[name])]
    return "\n".join(lines) + "\n"


def _anchor(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")


def main(argv: list[str] | None = None, root: Path = ROOT, page: Path = PAGE) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="fail if the page is out of date; write nothing")
    args = parser.parse_args(argv)
    try:
        text = render(root, yaml.safe_load(PRODUCTS.read_text(encoding="utf-8")))
    except ValueError as exc:
        print(f"product table: {exc}", file=sys.stderr)
        return 2
    if args.check:
        if not page.is_file() or page.read_text(encoding="utf-8") != text:
            print(f"{page.name} is out of date; run python scripts/product_table.py", file=sys.stderr)
            return 1
        return 0
    page.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {page.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
