"""No tracked file links to a single leak-site record.

A ransomware.live ``/id/`` address is the base64 form of a victim's name and the
group's name, so the link names the victim. Group pages (``/group/``) do not.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_RECORD_LINK = re.compile(rb"ransomware\.live/id/[A-Za-z0-9+/=_%-]")


def _tracked_files() -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=_ROOT, capture_output=True, check=True
    ).stdout
    return [name for name in listed.decode("utf-8").split("\0") if name]


def test_pattern_tells_a_record_from_a_group_page() -> None:
    assert _RECORD_LINK.search(b"https://www.ransomware.live/" + b"id/RXhhbXBsZQ==")
    assert not _RECORD_LINK.search(b"https://www.ransomware.live/group/example")


def test_no_tracked_file_links_to_a_victim_record() -> None:
    files = _tracked_files()
    assert len(files) > 300, "the file list is too short to be the corpus"
    hits = [f for f in files if (_ROOT / f).is_file() and _RECORD_LINK.search((_ROOT / f).read_bytes())]
    assert hits == []
