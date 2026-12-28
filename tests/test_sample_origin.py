"""A ``status: test`` rule needs a matching sample taken from a log or from its source.

A sample that was written by hand to match the rule only shows that the rule matches itself.
Rules that were ``test`` before the field existed are listed in ``ORIGIN_UNKNOWN_BASELINE.json``
until someone reads their sources. That list may only get shorter.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import sample_match_gate as gate  # noqa: E402

BASELINE = ROOT / "resources" / "examples" / "ORIGIN_UNKNOWN_BASELINE.json"
REF = "https://example.org/report"
#: The rules that had ``status: test`` on 2026-12-27, before samples could name an origin.
#: Remove a name when its origin is found. Never add one.
BEFORE_THE_FIELD = frozenset(
    """
resources/examples/collection/observed_medusa_t1005.yml
resources/examples/collection/observed_shinyhunters_t1213.yml
resources/examples/command_and_control/observed_shared_t1071_script_host_web_connection_burst.yml
resources/examples/credential_access/observed_dragonforce_t1003.yml
resources/examples/credential_access/observed_shared_t1110_failed_logon_burst_per_source.yml
resources/examples/credential_access/observed_shared_t1552_printer_credential_page_burst.yml
resources/examples/credential_access/template_t1056_001_keylogging_process_indicator.yml
resources/examples/defense_impairment/observed_aurora_t1685.yml
resources/examples/execution/observed_alphv_t1059_001.yml
resources/examples/execution/observed_crypto24_t1569_002.yml
resources/examples/execution/observed_gogs_rebase_rce_t1059.yml
resources/examples/execution/observed_iran_nexus_tortoiseshell_t1204_001.yml
resources/examples/execution/observed_unknown_supply_chain_2026_05_t1059_006.yml
resources/examples/exfiltration/observed_shared_t1567_file_sharing_host_burst.yml
resources/examples/impact/observed_coinbase_cartel_t1657.yml
resources/examples/impact/observed_nullsec_nigeria_t1491_defacement.yml
resources/examples/impact/observed_shared_t1486_ransom_extension_write_burst.yml
resources/examples/impact/observed_shared_t1490_shadow_copy_or_catalog_deletion.yml
resources/examples/impact/template_t1498_network_denial_of_service_ddos_mitigation_event.yml
resources/examples/initial_access/observed_blackwater_t1133.yml
resources/examples/initial_access/observed_inc_ransom_t1566_001.yml
resources/examples/initial_access/observed_interlock_t1189.yml
resources/examples/initial_access/observed_iran_nexus_tortoiseshell_t1566_002.yml
resources/examples/initial_access/observed_lapsus_t1199.yml
resources/examples/initial_access/observed_safepay_t1133.yml
resources/examples/initial_access/observed_shared_t1078_network_or_rdp_logon.yml
resources/examples/initial_access/observed_shared_t1078_remote_logon_burst_per_account.yml
resources/examples/initial_access/observed_shared_t1190_web_server_spawns_shell.yml
resources/examples/initial_access/observed_shared_t1195_unsigned_binary_from_download_folders.yml
resources/examples/lateral_movement/observed_shared_t1021_001_rdp_logon.yml
resources/examples/persistence/observed_photo_zip_nodejs_run_key_persistence_t1547_001.yml
resources/examples/resource_development/observed_apt45_t1588.yml
resources/examples/resource_development/observed_iran_nexus_tortoiseshell_t1585.yml
resources/examples/resource_development/observed_iran_nexus_tortoiseshell_t1585_001.yml
resources/examples/stealth/observed_aurora_t1070.yml
resources/examples/stealth/observed_iran_nexus_tortoiseshell_profile_setup_t1684_001.yml
resources/examples/stealth/observed_iran_nexus_tortoiseshell_t1684_001.yml
resources/examples/stealth/observed_shared_t1027_encoded_powershell_or_long_base64_blob.yml
""".split()
)


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cases: list[dict], *,
         status: str = "test", listed: tuple[str, ...] = (), docs: list[dict] | None = None,
         flags: tuple[str, ...] = ("--require-origin",)) -> int:
    examples = tmp_path / "resources" / "examples"
    (examples / "impact").mkdir(parents=True)
    rule = examples / "impact" / "rule.yml"
    docs = docs or [{"title": "r", "status": status,
                     "detection": {"s": {"Image": "a.exe"}, "condition": "s"}}]
    rule.write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    rule.with_suffix(".sample.json").write_text(json.dumps(cases), encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"origin_unknown": list(listed)}), encoding="utf-8")
    monkeypatch.setattr(gate, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(gate, "EXAMPLES_DIR", examples)
    return gate.main([*flags, "--origin-baseline", str(baseline)])


RULE = "resources/examples/impact/rule.yml"


def _hit(**extra: object) -> dict:
    return {"expect_match": True, "event": {"Image": "a.exe"}, **extra}


MISS = {"expect_match": False, "event": {"Image": "b.exe"}}


@pytest.mark.parametrize("origin", ["capture", "documented"])
def test_a_log_or_a_source_is_enough(tmp_path, monkeypatch, origin) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(origin=origin, origin_ref=REF), MISS]) == 0


@pytest.mark.parametrize("other", [{}, {"origin": "synthetic"}], ids=["unknown", "synthetic"])
def test_one_sourced_match_is_enough_beside_others(tmp_path, monkeypatch, other) -> None:
    cases = [_hit(**other), _hit(origin="capture", origin_ref=REF), MISS]
    assert _run(tmp_path, monkeypatch, cases) == 0


@pytest.mark.parametrize("extra", [{}, {"origin": "synthetic"}], ids=["unknown", "synthetic"])
def test_a_test_rule_without_a_source_fails(tmp_path, monkeypatch, capsys, extra) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(**extra), MISS]) == 1
    assert RULE in capsys.readouterr().out.rsplit("FAIL", 1)[1]


def test_an_origin_on_a_sample_that_must_not_match_does_not_count(tmp_path, monkeypatch) -> None:
    quiet = {**MISS, "origin": "capture", "origin_ref": REF}
    assert _run(tmp_path, monkeypatch, [_hit(), quiet]) == 1


def test_an_experimental_rule_does_not_need_one(tmp_path, monkeypatch) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(), MISS], status="experimental") == 0


@pytest.mark.parametrize(
    "bad",
    [
        {"origin": "capture"},
        {"origin": "documented", "origin_ref": "  "},
        {"origin": "documented", "origin_ref": 7},
        {"origin": "lab", "origin_ref": REF},
        {"origin": None},
        {"origin": ["capture"], "origin_ref": REF},
        {"origin_ref": REF},
    ],
)
@pytest.mark.parametrize("status", ["test", "experimental"])
def test_a_malformed_origin_fails_any_rule(tmp_path, monkeypatch, bad, status) -> None:
    cases = [_hit(origin="capture", origin_ref=REF), _hit(**bad), MISS]
    assert _run(tmp_path, monkeypatch, cases, status=status) == 1


def test_a_listed_rule_passes_while_its_origin_is_unknown(tmp_path, monkeypatch) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(), MISS], listed=(RULE,)) == 0


def test_the_list_does_not_cover_a_rule_known_to_be_handwritten(tmp_path, monkeypatch) -> None:
    assert _run(tmp_path, monkeypatch, [_hit(origin="synthetic"), MISS], listed=(RULE,)) == 1


@pytest.mark.parametrize(
    ("cases", "status", "listed"),
    [
        ([_hit(origin="capture", origin_ref=REF), MISS], "test", RULE),
        ([_hit(), MISS], "experimental", RULE),
        ([_hit(origin="capture", origin_ref=REF), MISS], "test", "resources/examples/gone.yml"),
    ],
    ids=["origin found", "no longer test", "file gone"],
)
def test_a_listed_rule_that_no_longer_needs_it_must_leave(
    tmp_path, monkeypatch, capsys, cases, status, listed
) -> None:
    assert _run(tmp_path, monkeypatch, cases, status=status, listed=(listed,)) == 1
    assert listed in capsys.readouterr().out


def test_the_rule_that_alerts_decides_the_status(tmp_path, monkeypatch) -> None:
    """In a correlation file the base document may say ``test`` while the alert does not."""
    base = {"title": "b", "name": "b", "status": "test",
            "detection": {"s": {"Image": "a.exe"}, "condition": "s"}}
    alert = {"title": "c", "status": "experimental",
             "correlation": {"type": "event_count", "rules": ["b"], "timespan": "5m",
                             "condition": {"gte": 1}}}
    cases = [{"expect_match": True, "events": [{"Image": "a.exe"}]},
             {"expect_match": False, "events": [{"Image": "b.exe"}]}]
    assert _run(tmp_path, monkeypatch, cases, docs=[base, alert]) == 0
    (tmp_path / "second").mkdir()
    alert["status"] = "test"
    assert _run(tmp_path / "second", monkeypatch, cases, docs=[base, alert]) == 1


def test_an_unreadable_list_is_not_an_empty_one(tmp_path, capsys) -> None:
    broken = tmp_path / "b.json"
    broken.write_text("{}", encoding="utf-8")
    assert gate.main(["--require-origin", "--origin-baseline", str(broken)]) == 2


def test_without_the_flag_the_origins_are_counted_but_not_required(tmp_path, monkeypatch, capsys) -> None:
    out = tmp_path / "out.json"
    cases = [_hit(origin="synthetic"), MISS]
    assert _run(tmp_path, monkeypatch, cases, flags=("--json", str(out))) == 0
    assert "origin of 1 status:test rule(s): 0 capture, 0 documented, 1 synthetic, 0 unknown" in capsys.readouterr().out
    assert [rule["origin"] for rule in json.loads(out.read_text(encoding="utf-8"))["with_sample"]] == ["synthetic"]


def test_the_flag_needs_its_list() -> None:
    with pytest.raises(SystemExit) as stop:
        gate.main(["--require-origin"])
    assert stop.value.code == 2


def test_the_corpus_passes_and_the_list_only_shrinks() -> None:
    listed = json.loads(BASELINE.read_text(encoding="utf-8"))["origin_unknown"]
    assert len(listed) == len(set(listed))
    assert set(listed) <= BEFORE_THE_FIELD
    assert gate.main(["--require-origin", "--origin-baseline", str(BASELINE)]) == 0


def test_ci_runs_the_check() -> None:
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    assert "--require-origin --origin-baseline resources/examples/ORIGIN_UNKNOWN_BASELINE.json" in " ".join(
        workflow.split()
    )
