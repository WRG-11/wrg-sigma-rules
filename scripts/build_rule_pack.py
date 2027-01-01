"""Write a zip with the rules for people who do not need the rest of the repository.

It holds ``rules/``, ``LICENSE``, ``rule-evidence.json`` and a short README. The same input gives the same
bytes on every computer: names are sorted, every date is 1980-01-01, line ends are LF, and nothing is
compressed, because the output of a compressor depends on its version.

It does not check the rules, choose a version number or publish anything.

Usage::

    python scripts/build_rule_pack.py [--output dist/wrg-sigma-rules-pack.zip]
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "dist" / "wrg-sigma-rules-pack.zip"

README = """# WRG Sigma rules

{count} Sigma rules for Windows, Linux, macOS, cloud and AI application logs. The files are a copy of
`rules/` in https://github.com/WRG-11/wrg-sigma-rules.

- **Before you deploy a rule,** look up its `id` in `rule-evidence.json`. It says whether the rule was
  compared with its source, where its sample comes from, and what it did on clean Windows logs. No rule
  is marked `stable`.
- **To convert a rule,** use sigma-cli with the pipeline of your log source, for example
  `sigma convert -t splunk -p sysmon rules/<tactic>/<rule>.yml`. Without a pipeline, the query can match
  events the rule was not written for.
- **`logsource.definition`** in a rule says what the log has to record.

`rule-evidence.json` lists {evidence} rules. {difference}
The license is in `LICENSE`.
"""


def contents(root: Path = ROOT) -> dict[str, bytes]:
    """File name in the zip to its bytes. Raises ``ValueError`` on a rule without evidence."""
    rules = {
        path.relative_to(root).as_posix(): _text(path) for path in sorted((root / "rules").rglob("*.yml"))
    }
    if not rules:
        raise ValueError(f"no rule under {root / 'rules'}")
    evidence = _text(root / "docs" / "rule-evidence.json")
    listed = {row["rule"].removeprefix("resources/examples/") for row in json.loads(evidence)["rules"]}
    packed = {name.removeprefix("rules/") for name in rules}
    if missing := sorted(packed - listed):
        raise ValueError(f"not in rule-evidence.json: {', '.join(missing)}")
    left_out = len(listed - packed)
    difference = (
        f"{left_out} of them {'is' if left_out == 1 else 'are'} not in this zip, because another rule has the same detection."
        if left_out
        else "All of them are in this zip."
    )
    readme = README.format(count=len(rules), evidence=len(listed), difference=difference)
    return {
        **rules,
        "LICENSE": _text(root / "LICENSE"),
        "README.md": readme.encode("utf-8"),
        "rule-evidence.json": evidence,
    }


def _text(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def build(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in sorted(files):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3  # the same on Windows and Linux
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, files[name])
    return buffer.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    files = contents()
    data = build(files)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(data)
    rules = sum(name.startswith("rules/") for name in files)
    print(f"wrote {args.output}: {rules} rules, {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
