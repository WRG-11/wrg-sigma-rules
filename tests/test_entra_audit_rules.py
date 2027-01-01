"""Entra audit rule examples and their checked event witnesses."""
from __future__ import annotations

import hashlib
import importlib.util
import shutil
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "resources" / "examples"
SCRIPT = ROOT / "scripts" / "sample_match_gate.py"
SPEC = importlib.util.spec_from_file_location("sample_match_gate_entra", SCRIPT)
assert SPEC and SPEC.loader
gate = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = gate
SPEC.loader.exec_module(gate)

RULES = (
    "defense_impairment/template_entra_audit_conditional_access_change_t1556_009.yml",
    "persistence/template_entra_audit_app_permission_consent_t1098_003.yml",
    "privilege_escalation/template_entra_audit_federation_trust_change_t1484_002.yml",
    "persistence/template_entra_audit_mfa_method_change_t1556_006.yml",
    "persistence/template_entra_audit_service_principal_credential_t1098_001.yml",
    "privilege_escalation/template_entra_audit_privileged_role_assignment_t1098_003.yml",
)


@pytest.mark.parametrize("relative", RULES)
def test_rule_and_positive_negative_samples(relative: str) -> None:
    path = EXAMPLES / relative
    rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert rule["logsource"] == {"product": "azure", "service": "auditlogs"}
    assert rule["falsepositives"] and all(len(fp) >= 40 for fp in rule["falsepositives"])
    assert rule["detection"]["condition"] == "selection"
    result = gate.check_rule(path)
    assert result.ok, result.sample_results
    assert len(result.sample_results) >= 2


@pytest.mark.parametrize("relative", RULES)
def test_result_guard_mutant_fails_and_copy_is_restored(tmp_path: Path, relative: str) -> None:
    path = EXAMPLES / relative
    before = path.read_bytes()
    digest = hashlib.sha256(before).hexdigest()
    copy = tmp_path / path.name
    sidecar = copy.with_suffix(".sample.json")
    shutil.copy2(path, copy)
    shutil.copy2(path.with_suffix(".sample.json"), sidecar)
    mutated = before.replace(b"Result: success", b"Result: failure", 1)
    assert mutated != before
    try:
        copy.write_bytes(mutated)
        assert not gate.check_rule(copy).ok
    finally:
        shutil.copy2(path, copy)
    assert hashlib.sha256(copy.read_bytes()).hexdigest() == digest
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
