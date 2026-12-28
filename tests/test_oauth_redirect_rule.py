"""The OAuth redirect template: what it matches, what it misses, and what each filter is for.

The requests are written by hand and chosen to be hard. They are not captured traffic, so the
counts say nothing about a false positive rate. A request the rule misses is not a request a
server accepts: no MCP server was run.
"""
from __future__ import annotations

import copy
import sys
from base64 import urlsafe_b64encode
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.sample_match_gate import rule_fires  # noqa: E402

RULE = yaml.safe_load(
    (
        ROOT / "resources/examples/credential_access"
        / "template_t1528_mcp_oauth_authorize_unlisted_redirect.yml"
    ).read_text(encoding="utf-8")
)
PREFIX = "response_type=code&client_id=x&"
# The address inside a request object is encoded. Built here so that secret scanners stay quiet.
UNSIGNED_REQUEST = ".".join(
    urlsafe_b64encode(part).decode().rstrip("=")
    for part in (b'{"alg":"none"}', b'{"redirect_uri":"https://evil"}', b"")
)
OWN_CLIENT = "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"

# The 41 hostile requests of the measurement: the rule matches these ...
CAUGHT = [
    ("/authorize", PREFIX + "redirect_uri=https://evil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=https%253A%252F%252Fevil.example%252Fcb"),
    ("/authorize", PREFIX + "REDIRECT_URI=HTTPS://EVIL.EXAMPLE/cb"),
    ("/authorize", PREFIX + "redirect_uri=HTTPS://EVIL.EXAMPLE/cb"),
    ("/authorize", PREFIX + "redirect_uri=%20https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=+https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=%09https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=ht%09tps%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=%68ttps%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=h%74tps%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=/%2Fevil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=/%5Cevil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=//evil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost@evil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2Flocalhost%3A8080%40evil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2Flocalhost%252F%40evil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2Flocalhost.evil.example%5C%40localhost%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=http://127.0.0.1.evil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=https://claude.ai.evil.example/api/mcp/auth_callback"),
    ("/authorize", PREFIX + "redirect_uri=https://claude.ai%2Fapi%2Fmcp%2Fauth_callback%40evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&redirect_uri=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&redirect%5Furi=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost/&redirect%5Furi=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect%5Furi=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri%5B%5D=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri[]=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fevil.example%2Fcb&state=redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback"),
    ("/authorize", "x=redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&redirect_uri=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", "x=redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&redirect_uri=%68ttps%3A%2F%2Fevil.example"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fvscode.dev%2Fredirect%3Furl%3Dhttps%3A%2F%2Fevil.example"),
]
# ... and stays quiet on these. The rule description names each kind.
MISSED = [
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fvscode.dev%2Fredirect&state=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fvscode.dev%2Fredirect&state=vscode%3A%2F%2Fevil.ext%2Fcb"),
    ("/authorize", PREFIX + "state=1"),
    ("/authorize", PREFIX + f"request={UNSIGNED_REQUEST}"),
    ("/authorize", "client_id=x&request_uri=urn:ietf:params:oauth:request_uri:abc"),
    ("/authorize", (PREFIX + "scope=" + "a" * 3000)[:2048]),
    ("/authorize//", PREFIX + "redirect_uri=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize;x=1", PREFIX + "redirect_uri=https%3A%2F%2Fevil.example%2Fcb"),
    ("/oauth2/auth", PREFIX + "redirect_uri=https%3A%2F%2Fevil.example%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=javascript%3Aalert(1)"),
]
# The 30 harmless requests: quiet as the rule ships,
QUIET = [
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&state=1"),
    ("/authorize", PREFIX + "redirect_uri=https://claude.ai/api/mcp/auth_callback"),
    ("/authorize", PREFIX + "redirect_uri=https%3A//claude.ai/api/mcp/auth_callback"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector%2Foauth%2Fabc"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fvscode.dev%2Fredirect&state=vscode%3A%2F%2Fvscode.x"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback"),
    ("/authorize", PREFIX + "redirect_uri=http://127.0.0.1:33418/"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2F127.0.0.1%3A33418&state=2"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2F%5B%3A%3A1%5D%3A5000%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=http%253A%252F%252Flocalhost%253A5000%252Fcb"),
    ("/authorize", PREFIX + "redirect_uri=http://LOCALHOST:5000/cb"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2Flocalhost%3A5000%3Fa%3D1"),
    ("/authorize", PREFIX + "redirect_uri=cursor%3A%2F%2Fanysphere.cursor-mcp%2Foauth%2Fcallback"),
    ("/realms/acme/protocol/openid-connect/auth", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
    ("/oauth2/auth", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
]
# quiet once the client's address is listed,
QUIET_WHEN_LISTED = [
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
    ("/tenant/oauth2/v2.0/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
    ("/oauth2/default/v1/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
    ("/oauth/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
    ("/adfs/oauth2/authorize/", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
    ("/application/o/authorize/", PREFIX + "redirect_uri=https%3A%2F%2Fapp.company.example%2Fcallback"),
]
# and matched even then.
STILL_MATCHED = [
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fclaude.com%2Fapi%2Fmcp%2Fauth_callback"),
    ("/authorize", PREFIX + "redirect_uri=http://127.0.0.2:5000/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://127.1:5000/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://0x7f000001:5000/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://2130706433:5000/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://[0:0:0:0:0:0:0:1]:5000/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost:5000/cb&post_logout_redirect_uri=http://localhost:5000/"),
    ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2"),
]
# Written to break the filters for mixed encoding, letter case and a query after the host.
BYPASSES = [
    ("/authorize", PREFIX + "redirect_uri=http://LOCALHOST@evil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://LocalHost.evil.example/cb"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost:80%2540evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2Flocalhost%253F%40evil.example"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2Flocalhost%3A80%253F%40evil.example"),
    ("/authorize", PREFIX + "redirect_uri=http://127.0.0.2.evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=http://127.9.9.9@evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2F127.0.0.5%40evil.example"),
    ("/authorize", PREFIX + "redirect_uri=http://127.1.evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=http://2130706433.evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=https%3A//claude.ai.evil.example/api/mcp/auth_callback"),
    ("/authorize", PREFIX + "redirect_uri=https%3A//claude.ai@evil.example/api/mcp/auth_callback"),
    ("/authorize", PREFIX + "redirect_uri=https%3A//claude.com.evil.example/api/mcp/auth_callback"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost%23@evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost%5C@evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=http://127.0.0.1234.evil.example/"),
    ("/authorize", PREFIX + "redirect_uri=http://[0:0:0:0:0:0:0:1].evil.example/"),
]
# Harmless requests kept apart from the 30. One is still matched: 127.0.1.1.
OTHER_HARMLESS = [
    ("/authorize", PREFIX + "redirect_uri=http://LocalHost:3000/cb"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2FLOCALHOST%2Fcb"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost?x=1"),
    ("/authorize", PREFIX + "redirect_uri=http://localhost:5000?a=1"),
    ("/authorize", PREFIX + "redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%3Fs%3D2"),
    ("/authorize", PREFIX + "redirect_uri=http%253A%252F%252Flocalhost%253A5000%253Fa%253D1"),
    ("/authorize", PREFIX + "redirect_uri=https%3A//chatgpt.com/connector/oauth/abc"),
    ("/authorize", PREFIX + "redirect_uri=https%3A//vscode.dev/redirect&state=1"),
    ("/authorize", PREFIX + "redirect_uri=http://127.0.1.1:80/cb"),
    ("/authorize", PREFIX + "redirect_uri=https%3A//www.cursor.com/agents/mcp/oauth/callback&state=2"),
]

CONTAINS = "cs-uri-query|contains"
REGEX = "cs-uri-query|re"


def _fires(request: tuple[str, str], rule: dict = RULE) -> bool:
    return rule_fires(rule, {"cs-uri-stem": request[0], "cs-uri-query": request[1]})


def _changed(change: Callable[[dict], None]) -> dict:
    rule = copy.deepcopy(RULE)
    change(rule["detection"])
    return rule


LISTED = _changed(lambda d: d["filter_known_client"][CONTAINS].append(OWN_CLIENT))


def test_the_counts_in_the_description() -> None:
    hostile, harmless = CAUGHT + MISSED, QUIET + QUIET_WHEN_LISTED + STILL_MATCHED
    text = " ".join(RULE["description"].split())
    assert f"on {len(hostile + harmless)} requests" in text
    assert f"matches {sum(map(_fires, hostile))} of the {len(hostile)} hostile ones" in text
    listed = sum(_fires(request, LISTED) for request in harmless)
    unlisted = sum(map(_fires, harmless))
    assert (
        f"Of the {len(harmless)} harmless ones it matches {listed} when the clients are listed "
        f"and {unlisted} when they are not"
    ) in text


@pytest.mark.parametrize("request_", CAUGHT + BYPASSES)
def test_a_hostile_address_is_matched(request_: tuple[str, str]) -> None:
    assert _fires(request_)
    assert _fires(request_, LISTED)


@pytest.mark.parametrize("request_", MISSED)
def test_a_known_gap_stays_a_known_gap(request_: tuple[str, str]) -> None:
    assert not _fires(request_), "the rule matches this now: update its description"


@pytest.mark.parametrize("request_", QUIET)
def test_a_known_client_or_this_computer_is_quiet(request_: tuple[str, str]) -> None:
    assert not _fires(request_)


@pytest.mark.parametrize("request_", QUIET_WHEN_LISTED)
def test_your_own_client_is_quiet_once_it_is_listed(request_: tuple[str, str]) -> None:
    assert _fires(request_)
    assert not _fires(request_, LISTED)


def test_the_other_harmless_requests() -> None:
    assert [query for path, query in OTHER_HARMLESS if _fires((path, query))] == [
        PREFIX + "redirect_uri=http://127.0.1.1:80/cb"
    ]


def _drop(name: str, field: str, part: str) -> Callable[[dict], None]:
    """Remove the values that hold ``part`` from one list."""

    def change(detection: dict) -> None:
        kept = [value for value in detection[name][field] if part not in value]
        assert 0 < len(kept) < len(detection[name][field])
        detection[name][field] = kept

    return change


def _swap(old: str, new: str, *names: str) -> Callable[[dict], None]:
    """Replace ``old`` in the patterns of the named selections."""

    def change(detection: dict) -> None:
        for name in names:
            patterns = detection[name][REGEX]
            assert any(old in pattern for pattern in patterns)
            detection[name][REGEX] = [pattern.replace(old, new) for pattern in patterns]

    return change


def _never(name: str) -> Callable[[dict], None]:
    return lambda detection: detection.update({name: {"cs-uri-query": "never"}})


ANY_CASE = "[Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt]"
END = "filter_vscode_at_the_end"


# Each filter taken out must make a harmless request match.
@pytest.mark.parametrize(
    "change",
    [
        pytest.param(_never("filter_known_client"), id="known client"),
        pytest.param(_never("filter_vscode"), id="vscode"),
        pytest.param(_never("filter_this_computer"), id="this computer"),
        pytest.param(_drop("filter_known_client", CONTAINS, "https%3A//"), id="mixed encoding"),
        pytest.param(_drop("filter_vscode", CONTAINS, "https%3A//"), id="mixed encoding, vscode"),
        pytest.param(_swap(ANY_CASE, "localhost", "filter_this_computer"), id="letter case"),
        pytest.param(_swap("[^:/&%?]", "[^:/&%]", "selection_not_this_computer"), id="query after host"),
        pytest.param(_swap("[^0-9/&%?]", "[^0-9/&%]", "selection_not_this_computer"), id="query after port"),
        pytest.param(_swap("3[^Ff]", "3[^_]", "selection_not_this_computer"), id="encoded query after port"),
    ],
)
def test_each_filter_keeps_a_harmless_request_quiet(change: Callable[[dict], None]) -> None:
    rule = _changed(change)
    quiet = [request for request in QUIET + OTHER_HARMLESS if not _fires(request)]
    assert any(_fires(request, rule) for request in quiet)


def test_vscode_at_the_end_of_the_query_is_quiet() -> None:
    request = ("/authorize", PREFIX + "redirect_uri=https%3A%2F%2Fvscode.dev%2Fredirect")
    assert not _fires(request)
    assert _fires(request, _changed(_never(END)))


# Each guard taken out must let a hostile request through.
@pytest.mark.parametrize(
    "change",
    [
        pytest.param(_never("selection_disguised_name"), id="disguised name"),
        pytest.param(_never("selection_second_redirect"), id="second redirect"),
        pytest.param(_never("selection_not_this_computer"), id="not this computer"),
        pytest.param(_swap(ANY_CASE, "localhost", "selection_not_this_computer"), id="letter case"),
        pytest.param(_drop("selection_web_address", CONTAINS, "redirect_uri=%"), id="encoded start"),
    ],
)
def test_each_guard_catches_a_hostile_request(change: Callable[[dict], None]) -> None:
    rule = _changed(change)
    assert not all(_fires(request, rule) for request in CAUGHT + BYPASSES)


def test_the_rule_says_it_needs_your_clients_first() -> None:
    assert RULE["level"] == "low"
    assert "Do not use" in RULE["falsepositives"][0]
    assert "filter_known_client" in RULE["falsepositives"][0]
