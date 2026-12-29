"""MCP tool: ``mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__draft_rule``.

Builds a sigma YAML detection rule scaffold from a natural-language threat
description plus structured hints (rule_type, target_platform, references,
severity, mitre_ttps). The tool is deterministic: it does NOT call any LLM.
LLM-assisted enrichment is the calling skill's responsibility
(see ``skills/sigma-rule-writer/SKILL.md``).

Design discipline:

* **pySigma-missing envelope** -- pySigma missing returns an actionable
  envelope including the exact ``pip install`` command. The tool still
  produces a YAML draft (best-effort) so the user can iterate without
  pySigma installed; only the round-trip ``validation`` block is omitted.
* **Parse-error surfacing** -- YAML parse failures (post-draft pySigma
  round-trip) surface line + column when the underlying parser exposes them.
* **Always-redact description** -- the user-supplied ``description`` is
  char-capped + scrubbed for common operator-internal identifier shapes
  (RFC1918 IPs, internal-style hostnames, simple email patterns) before
  being baked into the rule. Replacement placeholders are bracketed
  (``<internal-domain>``) so the operator can clearly see what was redacted.
* **ASCII-only output** -- YAML body is re-encoded through ``ascii`` with
  ``replace`` errors handler before return.

Sibling-module register pattern reused from elsewhere in the corpus
tooling; first-attempt PASS reference.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import date
from typing import Any

import yaml

# Always-redact patterns. Applied to the user-supplied description
# BEFORE it is embedded in the YAML body. Kept conservative: only redact
# shapes that look like operator-internal identifiers.
_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # RFC1918 + common internal CIDR shapes.
    (re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "<internal-ip>"),
    (
        re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b"),
        "<internal-ip>",
    ),
    (
        re.compile(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"),
        "<internal-ip>",
    ),
    # Email -- generic shape; replace local-part + domain wholesale.
    (
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
        "<email>",
    ),
    # Internal-style hostnames (corp / internal / lan / local suffix).
    (
        re.compile(
            r"\b[A-Za-z0-9][A-Za-z0-9._-]*\.(corp|internal|lan|local)\b",
            re.IGNORECASE,
        ),
        "<internal-domain>",
    ),
)

# Always-redact cap. Mirrors the 800-char ceiling used by other WRG
# OPSEC LLM-safe consumers elsewhere in the corpus tooling.
_DESCRIPTION_CAP = 800

# Bound every user-controlled text field before redaction, slugging, YAML
# serialization, or pySigma parsing. The emitted description is much smaller,
# but constraining output alone does not bound work performed on the request.
_MAX_DRAFT_INPUT_BYTES = 256 * 1024

# Severity vocabulary -- matches sigma spec ``level:`` field.
_VALID_SEVERITY: frozenset[str] = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)

# Logsource category by rule_type. Conservative defaults; the skill can
# override per-rule. ``rule_type`` value is normalised lowercase before
# lookup.
_RULE_TYPE_TO_LOGSOURCE: dict[str, dict[str, str]] = {
    "process_creation": {
        "category": "process_creation",
        "product": "windows",
    },
    "file_event": {"category": "file_event", "product": "windows"},
    "registry_event": {
        "category": "registry_event",
        "product": "windows",
    },
    "network_connection": {
        "category": "network_connection",
        "product": "windows",
    },
    "authentication": {
        "category": "authentication",
        "product": "windows",
    },
    "dns": {"category": "dns", "product": "windows"},
    "proxy": {"category": "proxy"},
    "webserver": {"category": "webserver"},
    "linux_audit": {"category": "process_creation", "product": "linux"},
    "macos": {"category": "process_creation", "product": "macos"},
    "cloud_audit": {"product": "aws", "service": "cloudtrail"},
}

# MITRE technique ID shape -- ``Txxxx`` or ``Txxxx.yyy``.
_MITRE_TTP_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Emitted into `falsepositives:` on every draft.
#
# This used to be "Unknown", which CONTRIBUTING.md explicitly rules out --
# and it is the worse kind of placeholder because it reads as a completed
# field. A rule carrying it parses, validates, and looks finished, so it
# survives review and ships; 56 of the 76 rules in this corpus reached
# publication carrying a placeholder of exactly that shape. The wording
# below is deliberately not valid-looking: it names itself as unfinished so
# both the linter and a human reviewer trip over it.
_FALSEPOSITIVE_PLACEHOLDER = (
    "TODO -- replace with a concrete benign scenario that produces this "
    "exact telemetry"
)

# Per-logsource starting points for that TODO, surfaced in draft_notes
# rather than written into the YAML. Writing a generic scenario into the
# rule would recreate the problem this placeholder exists to prevent: the
# tool does not know what the rule actually matches, so any text it invents
# would be plausible-sounding filler. A hint the author has to act on is
# honest; a sentence in the shipped rule is not.
_FALSEPOSITIVE_HINTS: dict[str, str] = {
    "process_creation": "administrative or deployment scripts invoking the same binary",
    "file_event": "backup, archival or sync software writing those paths",
    "registry_event": "software installers and configuration-management agents",
    "network_connection": "monitoring agents, update checks and backup tooling",
    "authentication": "service accounts with stale credentials; shared egress "
                      "(VPN/NAT) aggregating many users behind one address",
    "dns": "security tooling that resolves indicator domains for enrichment",
    "proxy": "vulnerability scanners and automated crawlers",
    "webserver": "vulnerability scanners and uptime monitors",
    "linux_audit": "configuration-management runs and package upgrades",
    "macos": "MDM tooling and OS update flows",
    "cloud_audit": "infrastructure-as-code bootstrap and authorised break-glass access",
}

_PYSIGMA_INSTALL_HINT = (
    "pip install pysigma pysigma-backend-splunk"
)


def _ascii_safe(text: str) -> str:
    """Return text re-encoded as ASCII (always-applied output normalisation)."""
    return text.encode("ascii", errors="replace").decode("ascii")


def _redact_text(text: str, *, cap: int | None = None) -> tuple[str, list[str]]:
    """Redact an externally visible string before it reaches an MCP response."""
    applied: list[str] = []
    for pattern, placeholder in _REDACT_PATTERNS:
        if pattern.search(text):
            text = pattern.sub(placeholder, text)
            if placeholder not in applied:
                applied.append(placeholder)
    if cap is not None and len(text) > cap:
        text = text[:cap].rstrip() + " [TRUNCATED]"
        applied.append("[TRUNCATED]")
    return _ascii_safe(text), applied


def _draft_input_size_bytes(values: list[str]) -> int:
    """Return the UTF-8 request size, replacing malformed surrogates safely."""
    return sum(len(value.encode("utf-8", errors="replace")) for value in values)


def _truncate_title(text: str, limit: int = 80) -> str:
    """Cut *text* to at most *limit* chars at a word boundary, with a visible
    ``...`` marker when truncated. A raw ``text[:limit]`` slice can land
    mid-word (e.g. "...via IEX (Invoke-Expr") and silently drop the rest of
    the sentence with no indication anything was cut."""
    text = text.strip()
    if len(text) <= limit:
        return text
    cut = text[: limit - 3].rstrip()
    last_space = cut.rfind(" ")
    if last_space > 0:
        cut = cut[:last_space]
    return cut.rstrip() + "..."


def _redact_description(description: str) -> tuple[str, list[str]]:
    """Apply always-redact + char cap to user description.

    Returns ``(redacted_text, applied_redactions)``. ``applied_redactions``
    is a list of placeholder labels that were actually substituted at least
    once (useful for the draft_notes block so the operator sees what the
    tool considered sensitive).
    """
    return _redact_text(description or "", cap=_DESCRIPTION_CAP)


def _deterministic_uuid(seed: str) -> str:
    """Stable UUIDv5 from a seed string (so tests are reproducible)."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"wrg-sigma:{seed}"))


def _draft_identity_seed(
    *,
    title: str,
    description: str,
    rule_type: str,
    target_platform: str,
    severity: str,
    mitre_ttps: list[str],
) -> str:
    """Return a stable identity for the fields that shape a draft rule.

    A title slug is display metadata and is deliberately truncated, so it is
    not a safe unique identifier. Include the normalized semantic inputs to
    avoid issuing the same Sigma UUID to distinct drafts with a shared title.
    """
    return json.dumps(
        {
            "description": description,
            "mitre_ttps": mitre_ttps,
            "rule_type": rule_type.strip().lower(),
            "severity": severity,
            "target_platform": target_platform.strip().lower(),
            "title": title,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )


def _detect_mitre_ttps(
    description: str, declared: list[str] | None
) -> list[str]:
    """Extract MITRE ATT&CK technique IDs from declared list + description.

    Declared list wins -- entries are filtered against the ``Txxxx`` /
    ``Txxxx.yyy`` shape and de-duplicated while preserving order. If no
    declared TTPs are present, fall back to a regex scan of the description
    (covers the "user pasted a CVE blog post" case).
    """
    out: list[str] = []
    seen: set[str] = set()
    for raw in declared or []:
        candidate = (raw or "").strip()
        if _MITRE_TTP_RE.match(candidate) and candidate not in seen:
            out.append(candidate)
            seen.add(candidate)
    if out:
        return out
    for match in re.finditer(r"\bT\d{4}(?:\.\d{3})?\b", description or ""):
        candidate = match.group(0)
        if candidate not in seen:
            out.append(candidate)
            seen.add(candidate)
    return out


def _build_logsource(rule_type: str, target_platform: str) -> dict[str, str]:
    """Build the ``logsource:`` block from the typed hints."""
    base = _RULE_TYPE_TO_LOGSOURCE.get(
        rule_type.lower(),
        {"category": "process_creation", "product": "windows"},
    )
    out = dict(base)
    platform = (target_platform or "").lower()
    if platform in {"windows", "linux", "macos"}:
        out["product"] = platform
    elif platform == "network":
        out = {"category": "network_connection"}
    elif platform == "cloud":
        out.setdefault("product", "aws")
        out.setdefault("service", "cloudtrail")
    return out


def _draft_detection_block(
    rule_type: str, target_platform: str
) -> dict[str, Any]:
    """Return a starter ``detection:`` block matching the rule_type.

    Deliberately conservative: a single ``selection`` field with a
    placeholder so the LLM (skill side) can refine. The placeholder uses
    well-known sigma keys for the category so the rule is round-trip
    parseable even before refinement.
    """
    rt = rule_type.lower()
    if rt == "process_creation":
        return {
            "selection": {"Image|endswith": "REPLACE_ME.exe"},
            "condition": "selection",
        }
    if rt == "file_event":
        return {
            "selection": {"TargetFilename|endswith": ".REPLACE_ME"},
            "condition": "selection",
        }
    if rt == "registry_event":
        return {
            "selection": {
                "TargetObject|contains": "\\REPLACE_ME"
            },
            "condition": "selection",
        }
    if rt == "network_connection":
        return {
            "selection": {"DestinationPort": 0},
            "condition": "selection",
        }
    if rt == "authentication":
        return {
            "selection": {"EventID": 4625},
            "condition": "selection",
        }
    if rt == "dns":
        return {
            "selection": {"query|endswith": ".REPLACE_ME.tld"},
            "condition": "selection",
        }
    if rt in {"proxy", "webserver"}:
        return {
            "selection": {"cs-uri-stem|contains": "/REPLACE_ME"},
            "condition": "selection",
        }
    if rt == "cloud_audit":
        return {
            "selection": {"eventName": "REPLACE_ME"},
            "condition": "selection",
        }
    return {"selection": {"REPLACE_ME": "value"}, "condition": "selection"}


# Stable, sigma-spec field order for the emitted YAML.
_FIELD_ORDER: tuple[str, ...] = (
    "title",
    "id",
    "status",
    "description",
    "references",
    "author",
    "date",
    "logsource",
    "detection",
    "falsepositives",
    "level",
    "tags",
)


def _yaml_dump(payload: dict[str, Any]) -> str:
    """Serialize the rule dict to deterministic YAML.

    Uses ``yaml.safe_dump`` rather than a hand-rolled emitter: the prior
    hand-rolled version only quoted top-level scalars (for a leading
    special char or an embedded ``:``) and never quoted list items or
    nested dict values -- a ``references`` URL containing `` #`` (inline
    comment start) or a nested ``detection`` value containing ``:`` would
    silently corrupt the rule on re-parse instead of erroring. safe_dump
    quotes correctly in every position. ``sort_keys=False`` preserves
    ``_FIELD_ORDER`` (payload is filtered into that order below);
    ``allow_unicode=False`` keeps this tool's always-ASCII contract at
    the YAML-escaping level, on top of the ``_ascii_safe`` pass below.
    """
    ordered = {key: payload[key] for key in _FIELD_ORDER if key in payload}
    body = yaml.safe_dump(
        ordered,
        sort_keys=False,
        allow_unicode=False,
        default_flow_style=False,
        width=120,
    )
    return _ascii_safe(body)


def _pysigma_validation(yaml_text: str) -> dict[str, Any]:
    """Round-trip the drafted YAML through pySigma when available.

    Returns ``{"available": bool, "valid": bool, "errors": [...], "hint": ...}``.
    On ImportError: ``available=False`` + actionable pySigma-missing envelope.
    On parse failure: ``valid=False`` + structured error (with line + column
    when the parser exposes them).
    """
    try:
        from sigma.rule import SigmaRule
    except ImportError:
        return {
            "available": False,
            "valid": False,
            "errors": [],
            "hint": (
                "pySigma not installed; install via: "
                f"{_PYSIGMA_INSTALL_HINT}"
            ),
        }
    try:
        SigmaRule.from_yaml(yaml_text)
        return {"available": True, "valid": True, "errors": []}
    except Exception as exc:
        # pySigma raises a typed exception hierarchy; we surface the message
        # plus any line / column attributes the parser exposed. Errors are
        # stringified so the envelope is JSON-safe.
        err: dict[str, Any] = {"message": _ascii_safe(str(exc))}
        line = getattr(exc, "source", None)
        if line and hasattr(line, "line"):
            err["line"] = getattr(line, "line", None)
        if line and hasattr(line, "column"):
            err["column"] = getattr(line, "column", None)
        for attr in ("line", "column"):
            value = getattr(exc, attr, None)
            if value is not None and attr not in err:
                err[attr] = value
        return {
            "available": True,
            "valid": False,
            "errors": [err],
        }


def draft_rule_body(
    description: str,
    *,
    rule_type: str = "process_creation",
    references: list[str] | None = None,
    target_platform: str = "windows",
    severity: str = "medium",
    level: str = "medium",
    mitre_ttps: list[str] | None = None,
    title: str | None = None,
    author: str = "WRG sigma-rule-writer",
) -> dict[str, Any]:
    """Draft a sigma YAML scaffold from natural-language inputs.

    Returns the schema described in ``skills/sigma-rule-writer/SKILL.md``:
    ``{yaml, validation, mitre_mapping, draft_notes}``. Every string field
    is ASCII-coerced. User-supplied ``description`` runs through the
    always-redact + cap discipline described above.

    ``severity`` is how bad the described incident is and goes to the
    ``wrg.severity`` tag only. ``level`` is what a match proves; it is never
    copied from ``severity``.

    Public for testability; do not call MCP machinery here.
    """
    notes: list[str] = []

    if not isinstance(description, str):
        return {"ok": False, "error": "description must be a string", "kind": "invalid_input"}
    if not isinstance(rule_type, str):
        return {"ok": False, "error": "rule_type must be a string", "kind": "invalid_input"}
    if not isinstance(target_platform, str):
        return {"ok": False, "error": "target_platform must be a string", "kind": "invalid_input"}
    if not isinstance(severity, str):
        return {"ok": False, "error": "severity must be a string", "kind": "invalid_input"}
    if not isinstance(level, str):
        return {"ok": False, "error": "level must be a string", "kind": "invalid_input"}
    if title is not None and not isinstance(title, str):
        return {"ok": False, "error": "title must be a string", "kind": "invalid_input"}
    if not isinstance(author, str):
        return {"ok": False, "error": "author must be a string", "kind": "invalid_input"}
    if references is not None and (
        not isinstance(references, list) or not all(isinstance(ref, str) for ref in references)
    ):
        return {"ok": False, "error": "references must be a list of strings", "kind": "invalid_input"}
    if mitre_ttps is not None and (
        not isinstance(mitre_ttps, list) or not all(isinstance(ttp, str) for ttp in mitre_ttps)
    ):
        return {"ok": False, "error": "mitre_ttps must be a list of strings", "kind": "invalid_input"}
    input_texts = [description, rule_type, target_platform, severity, level, author]
    if title is not None:
        input_texts.append(title)
    input_texts.extend(references or [])
    input_texts.extend(mitre_ttps or [])
    if _draft_input_size_bytes(input_texts) > _MAX_DRAFT_INPUT_BYTES:
        return {
            "ok": False,
            "error": "draft input exceeds the 262144 byte safety cap",
            "kind": "input_too_large",
        }
    if not description.strip():
        return {
            "ok": False,
            "error": "description is required (non-empty string)",
            "hint": (
                "Pass a 1-3 sentence threat description; "
                "the tool will draft a sigma scaffold around it."
            ),
        }

    sev = (severity or "medium").lower()
    if sev not in _VALID_SEVERITY:
        safe_severity, _ = _redact_text(severity)
        return {
            "ok": False,
            "error": (
                f"severity '{safe_severity}' not in sigma spec vocabulary"
            ),
            "valid_severity": sorted(_VALID_SEVERITY),
        }
    rule_level = (level or "medium").lower()
    if rule_level not in _VALID_SEVERITY:
        safe_level, _ = _redact_text(level)
        return {
            "ok": False,
            "error": f"level '{safe_level}' not in sigma spec vocabulary",
            "valid_level": sorted(_VALID_SEVERITY),
        }

    safe_description, applied_redactions = _redact_description(description)

    inferred_ttps = _detect_mitre_ttps(safe_description, mitre_ttps)

    # Title -- prefer caller-supplied, else build from the first sentence.
    if title:
        rule_title, title_redactions = _redact_text(title)
        applied_redactions.extend(
            item for item in title_redactions if item not in applied_redactions
        )
    else:
        first_sentence = safe_description.split(".")[0].strip()
        rule_title = _truncate_title(first_sentence) or "Untitled sigma rule"

    safe_author, author_redactions = _redact_text(author)
    applied_redactions.extend(
        item for item in author_redactions if item not in applied_redactions
    )

    rule_id = _deterministic_uuid(
        _draft_identity_seed(
            title=rule_title,
            description=safe_description,
            rule_type=rule_type,
            target_platform=target_platform,
            severity=sev,
            mitre_ttps=inferred_ttps,
        )
    )
    today = date.today().isoformat()

    logsource = _build_logsource(rule_type, target_platform)
    detection = _draft_detection_block(rule_type, target_platform)

    # Tags: MITRE TTPs + severity convention used by this corpus
    # (the ``wrg.severity.<level>`` tag the corpus examples carry).
    tags: list[str] = []
    for ttp in inferred_ttps:
        tags.append(f"attack.{ttp.lower()}")
    tags.append(f"wrg.severity.{sev}")
    if not inferred_ttps:
        notes.append(
            "No MITRE TTP detected from inputs; consider adding a "
            "'tags:' entry like 'attack.txxxx' before shipping."
        )

    # References block -- empty list is a smell flagged in
    # ``sigma-rule-writer`` Step 5 output discipline. We seed an empty list
    # so pySigma still parses; the skill nudges the user to populate.
    refs: list[str] = []
    for reference in references or []:
        if not reference:
            continue
        safe_reference, reference_redactions = _redact_text(reference)
        refs.append(safe_reference)
        applied_redactions.extend(
            item for item in reference_redactions if item not in applied_redactions
        )

    if applied_redactions:
        notes.append("OPSEC redactions applied: " + ", ".join(applied_redactions))

    # The falsepositives placeholder is a TODO, so say so here rather than
    # letting the author discover it at review time (or not at all).
    hint = _FALSEPOSITIVE_HINTS.get(rule_type.strip().lower())
    notes.append(
        "falsepositives is a TODO placeholder, not a finished field -- name "
        "a benign scenario that produces this same telemetry"
        + (f" (for this logsource, typically: {hint})" if hint else "")
        + ". validate_rule flags the placeholder until it is replaced."
    )

    payload: dict[str, Any] = {
        "title": _ascii_safe(rule_title),
        "id": rule_id,
        "status": "experimental",
        "description": _ascii_safe(safe_description),
        "references": refs,
        "author": safe_author,
        "date": today,
        "logsource": logsource,
        "detection": detection,
        "falsepositives": [_FALSEPOSITIVE_PLACEHOLDER],
        "level": rule_level,
        "tags": tags,
    }

    yaml_text = _yaml_dump(payload)
    validation = _pysigma_validation(yaml_text)

    if not validation["available"]:
        notes.append(
            "pySigma not available -- the YAML body was emitted but the "
            "validate round-trip was skipped. Install via: "
            f"{_PYSIGMA_INSTALL_HINT}"
        )
    elif not validation["valid"]:
        notes.append(
            "pySigma parse failed on first draft -- inspect "
            "'validation.errors' for line + column."
        )

    return {
        "ok": True,
        "yaml": yaml_text,
        "validation": validation,
        "mitre_mapping": inferred_ttps,
        "draft_notes": notes,
    }


def register_draft_rule_tool(mcp: Any) -> None:
    """Register the ``draft_rule`` tool on an MCP server.
    """

    @mcp.tool()
    def draft_rule(
        description: str,
        rule_type: str = "process_creation",
        references: list[str] | None = None,
        target_platform: str = "windows",
        severity: str = "medium",
        level: str = "medium",
        mitre_ttps: list[str] | None = None,
        title: str | None = None,
        author: str = "WRG sigma-rule-writer",
    ) -> dict[str, Any]:
        """Draft a sigma detection YAML rule from a natural-language threat description.

        Use when the caller needs a starting-point sigma rule and only has a
        plain-English threat summary plus optional MITRE TTP hints. Returns
        a structured envelope with the YAML body, a pySigma round-trip
        validation result, the inferred MITRE technique IDs, and draft
        notes covering redactions + open issues. Tool is deterministic and
        local -- no network, no LLM call. ``severity`` (how bad the incident
        is) only sets a tag; ``level`` (what a match proves) is separate and
        defaults to medium.
        """
        return draft_rule_body(
            description,
            rule_type=rule_type,
            references=references,
            target_platform=target_platform,
            severity=severity,
            level=level,
            mitre_ttps=mitre_ttps,
            title=title,
            author=author,
        )
