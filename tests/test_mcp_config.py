"""The published .mcp.json works on any machine and carries no literal secret.

A machine path would break the plugin for everyone else and publish a user
name; a literal value in ``env`` or ``headers`` is how a token gets committed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_MACHINE_PATH = re.compile(r"""(?:^|[=\s"':])(?:[A-Za-z]:[\\/]|/[^/]|~[\\/]|\\\\)""")
_VARIABLE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return [value] if isinstance(value, str) else []


def _problems(config: dict[str, Any]) -> list[str]:
    servers = config.get("mcpServers") or {}
    if not servers:
        return ["no server declared"]
    found: list[str] = []
    for name, server in servers.items():
        for text in _strings(server):
            if _MACHINE_PATH.search(text):
                found.append(f"{name}: machine path: {text}")
        for field in ("env", "headers"):
            for key, value in (server.get(field) or {}).items():
                if not _VARIABLE.search(str(value)):
                    found.append(f"{name}: literal {field} value for {key}")
    return found


def test_published_config_is_portable() -> None:
    assert _problems(json.loads((_ROOT / ".mcp.json").read_text(encoding="utf-8"))) == []


def _config(**server: Any) -> dict[str, Any]:
    return {"mcpServers": {"demo": {"command": "python", **server}}}


@pytest.mark.parametrize(
    "server",
    [
        {"args": ["C:\\Users\\someone\\server.py"]},
        {"args": ["--root=D:/work/repo"]},
        {"cwd": "/home/someone/repo"},
        {"command": "~/bin/python"},
        {"args": ["\\\\host\\share\\server.py"]},
    ],
)
def test_a_machine_path_is_reported(server: dict[str, Any]) -> None:
    assert any("machine path" in problem for problem in _problems(_config(**server)))


@pytest.mark.parametrize("field", ["env", "headers"])
def test_a_literal_value_is_reported(field: str) -> None:
    problems = _problems(_config(**{field: {"API_TOKEN": "abc123"}}))
    assert problems == [f"demo: literal {field} value for API_TOKEN"]


def test_variables_and_relative_values_pass() -> None:
    server = _config(
        args=["${CLAUDE_PLUGIN_ROOT}/server.py", "--mode", "stdio", "https://example.org/x"],
        headers={"Authorization": "Bearer ${API_TOKEN}"},
    )
    assert _problems(server) == []


def test_an_empty_config_is_not_a_pass() -> None:
    assert _problems({}) == ["no server declared"]
