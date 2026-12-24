"""The image installs exactly the hashed versions in requirements-lock.txt.

requirements.txt holds ranges, so two builds of the same commit could ship
different packages. The lock pins one set; these tests keep it in step with the
ranges and keep the Dockerfile on it.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

_ROOT = Path(__file__).resolve().parent.parent
_REFRESH = (
    "uv pip compile requirements.txt --universal --python-version 3.13 "
    "--generate-hashes --no-annotate -o requirements-lock.txt"
)


def _logical_lines(text: str) -> list[str]:
    joined = text.replace("\r\n", "\n").replace("\\\n", " ")
    lines = (re.sub(r"(^|\s)#.*$", "", line).strip() for line in joined.split("\n"))
    return [line for line in lines if line]


def _problems(requirements: str, lock: str, dockerfile: str) -> list[str]:
    found: list[str] = []
    pinned: dict[str, str] = {}
    for line in _logical_lines(lock):
        entry = Requirement(line.split(" --hash=")[0].strip())
        specs = list(entry.specifier)
        if len(specs) != 1 or specs[0].operator != "==":
            found.append(f"not pinned: {entry.name}")
            continue
        if "--hash=sha256:" not in line:
            found.append(f"no hash: {entry.name}")
        pinned[canonicalize_name(entry.name)] = specs[0].version
    for line in _logical_lines(requirements):
        wanted = Requirement(line)
        version = pinned.get(canonicalize_name(wanted.name))
        if version is None:
            found.append(f"missing from lock: {wanted.name}")
        elif not wanted.specifier.contains(version, prereleases=True):
            found.append(f"outside its range: {wanted.name}=={version}")
    installs = [line for line in _logical_lines(dockerfile) if "pip install" in line]
    if not installs:
        found.append("Dockerfile installs nothing")
    for line in installs:
        if "--require-hashes" not in line or "-r requirements-lock.txt" not in line:
            found.append(f"unhashed install: {line}")
    return found


def test_lock_covers_requirements_and_the_image_installs_it() -> None:
    texts = [
        (_ROOT / name).read_text(encoding="utf-8")
        for name in ("requirements.txt", "requirements-lock.txt", "Dockerfile")
    ]
    assert _problems(*texts) == [], f"refresh with: {_REFRESH}"


_LOCK = "demo==1.5 \\\n    --hash=sha256:abc\n"
_DOCKERFILE = "RUN pip install --require-hashes -r requirements-lock.txt\n"


def test_a_matching_set_has_no_problem() -> None:
    assert _problems("demo>=1,<2\n", _LOCK, _DOCKERFILE) == []


@pytest.mark.parametrize(
    ("requirements", "lock", "dockerfile", "expected"),
    [
        ("demo>=1\n", "demo>=1.5 \\\n    --hash=sha256:abc\n", _DOCKERFILE, "not pinned"),
        ("demo>=1\n", "demo==1.5\n", _DOCKERFILE, "no hash"),
        ("demo>=1\nother>=1\n", _LOCK, _DOCKERFILE, "missing from lock"),
        ("demo>=2\n", _LOCK, _DOCKERFILE, "outside its range"),
        ("demo>=1\n", _LOCK, "RUN echo ready\n", "installs nothing"),
        ("demo>=1\n", _LOCK, "RUN pip install -r requirements-lock.txt\n", "unhashed install"),
        ("demo>=1\n", _LOCK, "RUN pip install --require-hashes -r requirements.txt\n", "unhashed install"),
    ],
)
def test_each_drift_is_reported(requirements: str, lock: str, dockerfile: str, expected: str) -> None:
    assert any(expected in problem for problem in _problems(requirements, lock, dockerfile))
