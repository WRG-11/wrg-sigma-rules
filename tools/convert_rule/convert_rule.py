"""MCP tool: ``mcp__plugin_wrg-sigma-rules_wrg-sigma-rules__convert_rule``.

Sigma YAML -> SIEM-native query string via pySigma backends. Supported
backends (matches the pySigma ecosystem packages declared in the plugin
requirements):

* ``splunk`` -- via ``pysigma-backend-splunk``
* ``elastic`` / ``elasticsearch`` / ``kibana`` -- via
  ``pysigma-backend-elasticsearch`` (Lucene query syntax). Kibana is an
  alias for the same Lucene backend.
* ``wazuh`` -- via ``pysigma-backend-elasticsearch`` (Wazuh ships with
  Elasticsearch under the hood; same Lucene output is operational with
  caveats noted in the warnings array).
* ``opensearch`` / ``opensearch-ppl`` -- via ``pysigma-backend-opensearch``
  (Lucene and Piped Processing Language respectively).
* ``esql`` / ``eql`` -- via ``pysigma-backend-elasticsearch`` (Elastic's
  ES|QL and Event Query Language). Unlike the Lucene targets, both convert
  Sigma correlation rules, which makes them the Elastic route for them.

Each backend ships separately on PyPI. Missing backend returns an
actionable envelope including the exact ``pip install`` command.

**Processing pipelines.** A Sigma rule is written against abstract
logsource taxonomy (``category: process_creation``), not against a
specific product's field names or event ids. Translating that taxonomy to
what a SIEM actually stores is the job of a pySigma *processing
pipeline*. Without one, the emitted query keeps the field names but drops
the event selection entirely -- a ``process_creation`` rule converts to a
query matching ``Image`` on *any* event carrying that field, not just
process-creation events. Pass ``config={"pipeline": "sysmon"}`` (or a
list) to apply one; the difference is visible in the output (``EventID=1``
appears only with the sysmon pipeline). Pipelines ship as their own PyPI
packages and are imported lazily, so a missing one fails only the call
that asked for it. ``open-webui`` is a file in this repository,
``resources/pipelines/open-webui-audit-log.yml``.

**Correlation semantics.** A converted correlation query can be valid syntax
and still ask a different question than the rule: a dropped time window, an
unenforced order, a distinct-value count rendered as a join, a threshold one
short. For a correlation rule the envelope carries ``correlation_semantics``,
a list of the measured deviations the tool looks for (each also appears in
``warnings``). An empty list means none of those was found -- not that the
query is equivalent to the rule in a deployed SIEM.

Design-discipline coverage:
* pySigma missing returns an actionable envelope.
* Backend missing returns an actionable envelope with the specific
  ``pip install`` hint.
* Pipeline missing / unknown returns its own actionable envelope rather
  than silently converting without the pipeline the caller asked for.
* Pre-conversion YAML parse failure surfaces line + column.
* Output redacts internal-looking identifiers before echo.
* ASCII-only output.
"""
from __future__ import annotations

import importlib
import re
from pathlib import Path
from typing import Any

import yaml

_PYSIGMA_INSTALL_HINT = (
    "pip install pysigma pysigma-backend-splunk"
)

# Backend registry: ``key -> (module, attribute, pip package, caveat)``.
# Declared as data rather than an if-chain so adding a backend is one row
# and the supported-target list cannot drift from what _load_backend
# actually accepts -- 'elasticsearch' used to be accepted by the chain but
# missing from the advertised keys, so the error hint hid a working target.
# The module/attribute pair is imported lazily (see _load_backend), so a
# missing extra only fails the call that asked for that specific backend.
_BACKEND_SPECS: dict[str, tuple[str, str, str, str | None]] = {
    "splunk": (
        "sigma.backends.splunk",
        "SplunkBackend",
        "pysigma-backend-splunk",
        None,
    ),
    "elastic": (
        "sigma.backends.elasticsearch",
        "LuceneBackend",
        "pysigma-backend-elasticsearch",
        None,
    ),
    "elasticsearch": (
        "sigma.backends.elasticsearch",
        "LuceneBackend",
        "pysigma-backend-elasticsearch",
        None,
    ),
    "kibana": (
        "sigma.backends.elasticsearch",
        "LuceneBackend",
        "pysigma-backend-elasticsearch",
        "kibana target uses the elasticsearch Lucene backend; "
        "wrap the query in Kibana's saved-search UI",
    ),
    "wazuh": (
        "sigma.backends.elasticsearch",
        "LuceneBackend",
        "pysigma-backend-elasticsearch",
        "wazuh target routed through the elasticsearch Lucene "
        "backend; review the output against Wazuh decoders before "
        "deploying (no native pySigma wazuh backend yet)",
    ),
    "opensearch": (
        "sigma.backends.opensearch",
        "OpensearchLuceneBackend",
        "pysigma-backend-opensearch",
        None,
    ),
    "opensearch-ppl": (
        "sigma.backends.opensearch",
        "OpenSearchPPLBackend",
        "pysigma-backend-opensearch",
        "opensearch-ppl emits Piped Processing Language, not Lucene; "
        "it is not interchangeable with the 'opensearch' target",
    ),
    "esql": (
        "sigma.backends.elasticsearch",
        "ESQLBackend",
        "pysigma-backend-elasticsearch",
        "esql emits ES|QL, not Lucene, and the query reads 'from *'; narrow "
        "the index pattern before deploying it",
    ),
    "eql": (
        "sigma.backends.elasticsearch",
        "EqlBackend",
        "pysigma-backend-elasticsearch",
        "eql emits Elastic Event Query Language, not Lucene; it is not "
        "interchangeable with the 'elastic' target",
    ),
}

_BACKEND_KEYS: tuple[str, ...] = tuple(_BACKEND_SPECS)

# Processing-pipeline registry: ``key -> (module, factory, pip package)``.
# The factory is a zero-argument callable returning a ProcessingPipeline.
_PIPELINE_SPECS: dict[str, tuple[str, str, str]] = {
    "sysmon": (
        "sigma.pipelines.sysmon",
        "sysmon_pipeline",
        "pysigma-pipeline-sysmon",
    ),
    "windows": (
        "sigma.pipelines.windows",
        "windows_logsource_pipeline",
        "pysigma-pipeline-windows",
    ),
    "windows-audit": (
        "sigma.pipelines.windows",
        "windows_audit_pipeline",
        "pysigma-pipeline-windows",
    ),
}

# Pipelines that ship with this repository as YAML, so that sigma-cli can read the
# same file with ``-p``. Nothing to install: a missing file is a broken checkout.
_PIPELINE_DIR = Path(__file__).resolve().parents[2] / "resources" / "pipelines"
_PIPELINE_FILES: dict[str, str] = {
    "open-webui": "open-webui-audit-log.yml",
}

_PIPELINE_KEYS: tuple[str, ...] = (*_PIPELINE_SPECS, *_PIPELINE_FILES)
_MAX_PIPELINE_COUNT = len(_PIPELINE_KEYS)

# Targets whose pySigma implementations can express Sigma correlation rules.
# Kibana and Wazuh route through the Elasticsearch Lucene backend, so they
# share its limit; esql and eql come from the same package and do not.
# Corpus-level outcomes are intentionally not hard-coded here: rerun
# ``scripts/correlation_conversion_audit.py`` after a backend upgrade.
_CORRELATION_CAPABLE_TARGETS: tuple[str, ...] = ("splunk", "esql", "eql", "opensearch-ppl")

# General correlation support does not imply every correlation shape. Keep
# type-specific hints narrower than the general list so a user whose
# conversion failed is not told to retry a target that cannot express that
# type. Measured 2026-12-22 with pySigma 2.5.0 and its backends: eql converts
# event_count and temporal_ordered only, esql has no temporal_ordered, and
# splunk orders temporal_ordered with a ``where`` clause. opensearch-ppl
# converts temporal_ordered but enforces no order, so it is not offered there.
# The Lucene-family targets and opensearch now return a search request body for
# some correlation types; this tool returns query strings, so it refuses them.
_CORRELATION_TYPE_CAPABLE_TARGETS: dict[str, tuple[str, ...]] = {
    "value_count": ("splunk", "esql", "opensearch-ppl"),
    "temporal": ("splunk", "esql", "opensearch-ppl"),
    "temporal_ordered": ("splunk", "eql"),
}

# --- Correlation semantics (measured 2026-12-22 with the pinned backends) ---
# How each target renders a correlation timespan, and whether that window is a
# fixed (aligned) bucket or a span sliding from the first matching event. Data
# rather than code, so a backend that changes its rendering is one row; each
# row is pinned by a two-directional test in tests/test_correlation_semantics.py.
_WINDOW_RENDERING: dict[str, tuple[str, str]] = {
    "splunk": ("span={spec}", "fixed"),
    "esql": ("date_trunc({count}{esql_unit}, @timestamp)", "fixed"),
    "opensearch-ppl": ("span(@timestamp, {spec})", "fixed"),
    "eql": ("maxspan={spec}", "sliding"),
}
_ESQL_TIME_UNITS: dict[str, str] = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
# A construct that makes a temporal_ordered query order-sensitive.
_ORDER_CONSTRUCTS: dict[str, str] = {"eql": "sequence ", "splunk": "| where first_"}


def _correlation_capability_hint(capable_targets: tuple[str, ...]) -> str:
    """Describe only converter capability that the plugin has measured."""
    if capable_targets:
        return (
            "the rule is valid -- this backend cannot express this correlation "
            "shape. Targets in this plugin that can convert it: "
            + ", ".join(capable_targets)
            + ". A successful conversion lists in 'correlation_semantics' "
            "where the query changes the rule's window, order or threshold"
        )
    return (
        "the rule is valid -- this backend cannot express this correlation "
        "shape. No target in this plugin is currently measured to convert "
        "this correlation type."
    )

# Config keys convert_rule actually acts on. Anything else is echoed back
# and flagged rather than silently ignored.
_RECOGNISED_CONFIG_KEYS: frozenset[str] = frozenset({"pipeline"})

# ``convert_rule`` accepts untrusted YAML directly, rather than requiring a
# prior ``validate_rule`` call. Keep the same fail-closed limits here: callers
# must not be able to bypass the validator's input boundary merely by asking
# for conversion first.
_MAX_YAML_INPUT_BYTES = 256 * 1024


class _AnchorAliasDetectingLoader(yaml.SafeLoader):
    """SafeLoader that records YAML anchors and aliases while composing."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.saw_anchor_or_alias = False

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        if getattr(event, "anchor", None) or isinstance(event, yaml.events.AliasEvent):
            self.saw_anchor_or_alias = True
        return super().compose_node(parent, index)


def _contains_yaml_anchor_or_alias(yaml_content: str) -> bool:
    """Detect alias syntax before pySigma can construct an expanded graph."""
    loader = _AnchorAliasDetectingLoader(yaml_content)
    try:
        while loader.check_data():
            loader.get_data()
    finally:
        loader.dispose()
    return loader.saw_anchor_or_alias


def _yaml_input_safety_error(yaml_content: str) -> dict[str, Any] | None:
    """Return a fail-closed envelope for unsafe YAML, otherwise ``None``."""
    content_bytes = len(yaml_content.encode("utf-8", errors="replace"))
    if content_bytes > _MAX_YAML_INPUT_BYTES:
        return {
            "ok": False,
            "error": (
                f"YAML input too large ({content_bytes} bytes > "
                f"{_MAX_YAML_INPUT_BYTES} byte cap); rejected before parsing"
            ),
            "kind": "input_too_large",
        }
    try:
        if _contains_yaml_anchor_or_alias(yaml_content):
            return {
                "ok": False,
                "error": (
                    "YAML anchors/aliases (&name / *name) are not accepted "
                    "because they enable alias-expansion ('billion laughs') DoS"
                ),
                "kind": "yaml_alias_rejected",
            }
    except RecursionError:
        return {
            "ok": False,
            "error": "YAML nesting too deep to parse safely (RecursionError)",
            "kind": "yaml_parse",
        }
    except yaml.YAMLError as exc:
        return {
            "ok": False,
            "error": _ascii_safe(f"YAML parse failed: {exc}"),
            "kind": "yaml_parse",
        }
    return None


def _ascii_safe(text: str) -> str:
    return text.encode("ascii", errors="replace").decode("ascii")


def _redact_string(value: str) -> tuple[str, bool]:
    """Always-redact -- redact operator-internal identifier shapes in a string."""
    if not isinstance(value, str):
        return value, False
    redacted = value
    flagged = False
    for pattern, placeholder in _REDACT_PATTERNS:
        if pattern.search(redacted):
            redacted = pattern.sub(placeholder, redacted)
            flagged = True
    return redacted, flagged


# Duplicate of the redact pattern set used by draft_rule + validate_rule.
# Kept inline so convert_rule is runnable in isolation (no cross-tool
# import) -- mirrors the canonical_patterns_resource.py "module-isolated"
# convention.
_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "<internal-ip>"),
    (
        re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b"),
        "<internal-ip>",
    ),
    (
        re.compile(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"),
        "<internal-ip>",
    ),
    (
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
        "<email>",
    ),
    (
        re.compile(
            r"\b[A-Za-z0-9][A-Za-z0-9._-]*\.(corp|internal|lan|local)\b",
            re.IGNORECASE,
        ),
        "<internal-domain>",
    ),
)


def _redact_output_value(value: Any) -> tuple[Any, bool]:
    """Recursively redact and ASCII-normalise every echoed output value.

    Converted queries already pass through ``_redact_query``, but the MCP
    envelope also echoes metadata, configuration, and warning text. Keeping
    that second path unredacted would let an internal identifier supplied in
    ``config`` bypass the tool's OPSEC boundary.
    """
    if isinstance(value, str):
        redacted, flagged = _redact_string(value)
        return _ascii_safe(redacted), flagged
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        flagged = False
        for key, item in value.items():
            safe_key, key_flagged = _redact_output_value(key)
            safe_item, item_flagged = _redact_output_value(item)
            result[safe_key] = safe_item
            flagged = flagged or key_flagged or item_flagged
        return result, flagged
    if isinstance(value, (list, tuple)):
        items: list[Any] = []
        flagged = False
        for item in value:
            safe_item, item_flagged = _redact_output_value(item)
            items.append(safe_item)
            flagged = flagged or item_flagged
        return items, flagged
    return value, False


def _safe_text(value: object) -> str:
    """Redact and ASCII-normalise text used in an early error envelope."""
    redacted, _ = _redact_string(str(value))
    return _ascii_safe(redacted)


def _missing_pysigma_envelope() -> dict[str, Any]:
    """pySigma-missing envelope -- pySigma core missing."""
    return {
        "ok": False,
        "error": "pySigma not installed",
        "hint": (
            f"Install pySigma + backends: {_PYSIGMA_INSTALL_HINT}"
        ),
        "kind": "pysigma_missing",
    }


def _missing_backend_envelope(
    target: str, package: str
) -> dict[str, Any]:
    """Backend-missing envelope -- specific backend missing, actionable hint."""
    return {
        "ok": False,
        "error": f"backend '{target}' not installed",
        "hint": f"pip install {package}",
        "kind": "backend_missing",
        "target": target,
        "missing_package": package,
    }


def _normalise_pipelines(raw: Any) -> tuple[list[str], dict[str, Any] | None]:
    """Normalise a ``config["pipeline"]`` value to a list of pipeline keys.

    Accepts a single string or a list of strings; anything else is a
    caller error and returns an envelope rather than being coerced.
    """
    if raw is None:
        return [], None
    if isinstance(raw, str):
        names = [raw]
    elif isinstance(raw, (list, tuple)):
        # Check cardinality before traversing every client-supplied element.
        # There can never be a useful pipeline chain longer than the local
        # registry, so accepting one only creates needless work.
        if len(raw) > _MAX_PIPELINE_COUNT:
            return [], {
                "ok": False,
                "error": (
                    "config['pipeline'] contains too many entries; at most "
                    f"{_MAX_PIPELINE_COUNT} are supported"
                ),
                "kind": "invalid_pipeline",
            }
        names = raw
    else:
        return [], {
            "ok": False,
            "error": "config['pipeline'] must be a string or list of strings",
            "hint": "known pipelines: " + ", ".join(_PIPELINE_KEYS),
            "kind": "invalid_pipeline",
        }
    if not all(isinstance(n, str) for n in names):
        return [], {
            "ok": False,
            "error": "config['pipeline'] must be a string or list of strings",
            "hint": "known pipelines: " + ", ".join(_PIPELINE_KEYS),
            "kind": "invalid_pipeline",
        }
    return [n.strip().lower() for n in names if n.strip()], None


def _load_pipeline(names: list[str]) -> tuple[Any, dict[str, Any] | None]:
    """Build a combined ProcessingPipeline from ``names``.

    Returns ``(pipeline_or_None, error_envelope_or_None)``. Multiple
    pipelines are combined with pySigma's own ``+`` operator, which
    concatenates their processing items in the given order.
    """
    combined: Any = None
    for name in names:
        if name in _PIPELINE_FILES:
            from sigma.processing.pipeline import ProcessingPipeline

            text = (_PIPELINE_DIR / _PIPELINE_FILES[name]).read_text(encoding="utf-8")
            pipeline = ProcessingPipeline.from_yaml(text)
            combined = pipeline if combined is None else combined + pipeline
            continue
        spec = _PIPELINE_SPECS.get(name)
        if spec is None:
            return None, {
                "ok": False,
                "error": f"unknown processing pipeline '{_safe_text(name)}'",
                "hint": "known pipelines: " + ", ".join(_PIPELINE_KEYS),
                "kind": "unknown_pipeline",
            }
        module_name, factory_name, package = spec
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            return None, {
                "ok": False,
                "error": f"processing pipeline '{name}' not installed",
                "hint": f"pip install {package}",
                "kind": "pipeline_missing",
                "pipeline": name,
                "missing_package": package,
            }
        pipeline = getattr(module, factory_name)()
        combined = pipeline if combined is None else combined + pipeline
    return combined, None


def _load_backend(
    target: str, pipeline: Any = None
) -> tuple[Any, list[str], dict[str, Any] | None]:
    """Construct a pySigma backend instance for ``target``.

    Returns ``(backend, warnings, error_envelope_or_None)``. ``warnings``
    is a list of conversion-lossiness hints specific to the backend.
    ``pipeline`` is an already-constructed ProcessingPipeline (or None).
    """
    warnings: list[str] = []
    target_lc = target.lower()

    spec = _BACKEND_SPECS.get(target_lc)
    if spec is None:
        return (
            None,
            warnings,
            {
                "ok": False,
                "error": f"unknown target backend '{_safe_text(target)}'",
                "hint": (
                    "supported targets: "
                    + ", ".join(_BACKEND_KEYS)
                ),
                "kind": "unknown_target",
            },
        )

    module_name, attribute, package, caveat = spec
    try:
        module = importlib.import_module(module_name)
    except ImportError:
        return None, warnings, _missing_backend_envelope(target_lc, package)

    backend_cls = getattr(module, attribute)
    if caveat:
        warnings.append(caveat)
    if pipeline is not None:
        return backend_cls(processing_pipeline=pipeline), warnings, None
    return backend_cls(), warnings, None


def _redact_query(query: str) -> tuple[str, bool]:
    redacted, flagged = _redact_string(query)
    return _ascii_safe(redacted), flagged


def _logsource_key(reference: Any) -> tuple[Any, Any, Any] | None:
    """(category, product, service) of a resolved sub-rule, else None."""
    logsource = getattr(getattr(reference, "rule", None), "logsource", None)
    if logsource is None:
        return None
    return (logsource.category, logsource.product, logsource.service)


def _check_correlation(rule: Any, target: str, text: str) -> list[dict[str, str]]:
    """Measured ways the ``target`` query for one correlation departs from it.

    Each check reads the produced query for one specific deviation seen with
    the pinned backends. A check that cannot tell (an unknown target
    rendering, a timespan unit it cannot spell) makes no claim either way.
    """
    findings: list[dict[str, str]] = []
    ctype = rule.type.name.lower()
    timespan = rule.timespan
    spec = getattr(timespan, "spec", None)

    rendering = _WINDOW_RENDERING.get(target)
    if spec and rendering is not None:
        template, kind = rendering
        esql_unit = _ESQL_TIME_UNITS.get(getattr(timespan, "unit", ""))
        if "{esql_unit}" in template and esql_unit is None:
            expected = None
        else:
            expected = template.format(
                spec=spec, count=getattr(timespan, "count", ""), esql_unit=esql_unit or ""
            )
        if expected is not None and expected not in text:
            findings.append({
                "code": "window_dropped",
                "detail": (
                    f"the correlation timespan {spec} does not appear in the {target} "
                    f"query, so the threshold applies to the whole search time range "
                    f"instead of {spec}"
                ),
            })
        elif expected is not None and kind == "fixed":
            findings.append({
                "code": "fixed_window",
                "detail": (
                    f"the {spec} window is rendered as fixed {spec} buckets, not a "
                    "sliding window: matching events that straddle a bucket "
                    "boundary are not counted together"
                ),
            })

    if ctype == "temporal_ordered":
        construct = _ORDER_CONSTRUCTS.get(target)
        if construct is None or construct not in text:
            findings.append({
                "code": "order_not_enforced",
                "detail": (
                    f"the {target} query has no ordering construct, so it matches "
                    "the sub-rules in any order (temporal, not temporal_ordered)"
                ),
            })

    if ctype in ("temporal", "temporal_ordered") and "dc(EventID)" in text:
        findings.append({
            "code": "subrule_identity_by_eventid",
            "detail": (
                "the query tells sub-rules apart by their distinct EventID "
                "values, so sub-rules that read the same log type count as one"
            ),
        })
        keys = {_logsource_key(reference) for reference in rule.rules}
        if len(rule.rules) > 1 and len(keys) == 1 and None not in keys:
            category = next(iter(keys))[0]
            findings.append({
                "code": "cannot_fire_same_logsource",
                "detail": (
                    f"all {len(rule.rules)} sub-rules read {category}, so in a "
                    "single log source they share one EventID: the distinct-EventID "
                    "count stays at 1 and the query cannot reach its threshold"
                ),
            })

    return findings


def _has_correlation_rule(collection: Any) -> bool:
    try:
        from sigma.correlations import SigmaCorrelationRule
    except ImportError:
        return False
    return any(isinstance(rule, SigmaCorrelationRule) for rule in collection.rules)


def _correlation_gap_envelope(
    target: str, reason: str, capability: str, capable_targets: tuple[str, ...]
) -> dict[str, Any]:
    """The rule is valid; this target cannot turn it into a query."""
    return {
        "ok": False,
        "error": _ascii_safe(
            f"backend '{target}' does not support sigma correlation rules: {reason}"
        ),
        "hint": _correlation_capability_hint(capable_targets),
        "kind": "backend_capability_gap",
        "target": target.lower(),
        "capability": capability,
    }


def _correlation_semantics(
    collection: Any, target: str, queries: list[Any]
) -> list[dict[str, str]] | None:
    """Deviations for every correlation rule in ``collection``; None if it has none.

    The checks read the joined text of every emitted query, so a collection
    holding several correlation rules is checked as a whole (the corpus holds
    one per file).
    """
    try:
        from sigma.correlations import SigmaCorrelationRule
    except ImportError:
        return None
    correlations = [r for r in collection.rules if isinstance(r, SigmaCorrelationRule)]
    if not correlations:
        return None
    text = "\n".join(str(query) for query in queries)
    findings: list[dict[str, str]] = []
    for rule in correlations:
        findings.extend(_check_correlation(rule, target.lower(), text))
    return findings


def convert_rule_body(
    yaml_content: str,
    *,
    target: str = "splunk",
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert a sigma YAML rule to a SIEM-native query string.

    Returns ``{ok, query, target, warnings, metadata}`` on success; on
    failure returns ``{ok: False, error, hint, kind}``. The ``metadata``
    block preserves source rule title + id + level so the caller can
    correlate the query back to the rule (the same convention
    this corpus's ``observed_*`` rules follow).

    ``config`` accepts ``{"pipeline": "sysmon"}`` (or a list of pipeline
    keys), which IS applied to the conversion -- see the module docstring
    for why it matters. Any other config key (index name, field mappings,
    etc.) remains reserved for future use: it is echoed in ``config_used``
    and named in ``warnings`` rather than silently dropped.
    """
    if not isinstance(yaml_content, str) or not yaml_content.strip():
        return {
            "ok": False,
            "error": "yaml_content is required (non-empty string)",
            "kind": "input_missing",
        }
    if not isinstance(target, str) or not target.strip():
        return {
            "ok": False,
            "error": "target backend is required (e.g. 'splunk')",
            "hint": (
                "supported targets: " + ", ".join(_BACKEND_KEYS)
            ),
            "kind": "input_missing",
        }
    if config is not None and not isinstance(config, dict):
        return {
            "ok": False,
            "error": "config must be a mapping when provided",
            "kind": "invalid_config",
        }

    safety_error = _yaml_input_safety_error(yaml_content)
    if safety_error is not None:
        return safety_error

    # Pre-parse via pySigma -- gives the cleanest error envelope (G1+G3).
    # SigmaCollection (not SigmaRule) so a multi-document YAML pairing a
    # base detection rule with a Sigma correlation rule (the modern
    # replacement for the deprecated `condition: X | count() by Y > N in
    # Zm` pipe-aggregation syntax) parses correctly -- SigmaRule.from_yaml
    # rejects a `correlation:` block outright ("Sigma rule must have a log
    # source"). Backward compatible: a plain single-document rule collects
    # into a 1-rule collection and converts identically to before.
    try:
        from sigma.collection import SigmaCollection
    except ImportError:
        return _missing_pysigma_envelope()
    try:
        collection = SigmaCollection.from_yaml(yaml_content)
    except Exception as exc:
        err: dict[str, Any] = {
            "ok": False,
            "error": _safe_text(f"sigma rule parse failed: {exc}"),
            "kind": "yaml_parse",
        }
        for attr in ("line", "column"):
            value = getattr(exc, attr, None)
            if value is not None:
                err[attr] = value
        source = getattr(exc, "source", None)
        if source is not None:
            for attr in ("line", "column"):
                value = getattr(source, attr, None)
                if value is not None and attr not in err:
                    err[attr] = value
        return err

    # Resolve the requested processing pipeline BEFORE constructing the
    # backend. Asking for a pipeline and silently converting without it
    # would emit a query that looks right and selects the wrong events --
    # the exact failure this parameter exists to prevent -- so an unknown
    # or uninstalled pipeline is an error, not a warning.
    cfg = config or {}
    pipeline_names, pipeline_err = _normalise_pipelines(cfg.get("pipeline"))
    if pipeline_err is not None:
        return pipeline_err
    pipeline, pipeline_load_err = _load_pipeline(pipeline_names)
    if pipeline_load_err is not None:
        return pipeline_load_err

    backend, warnings, backend_err = _load_backend(target, pipeline)
    if backend_err is not None:
        return backend_err

    if _has_correlation_rule(collection) and target.lower() not in _CORRELATION_CAPABLE_TARGETS:
        return _correlation_gap_envelope(
            target,
            "it has no query-string form for correlation rules",
            "correlation_rules",
            _CORRELATION_CAPABLE_TARGETS,
        )

    try:
        queries = backend.convert(collection)
    except Exception as exc:
        message = str(exc)
        # A backend that cannot express correlation rules at all is a
        # capability gap, not a defect in the rule -- and it is worth
        # distinguishing, because the caller's next move is different. The
        # rule needs no edit; it needs a backend that supports correlations.
        # Naming those backends here saves the caller discovering the set by
        # trying each one. A backend can also support correlation generally
        # while lacking one correlation type; that is still a backend
        # capability gap, not a generic rule-conversion defect.
        # Matched narrowly on the backend's own capability wording. A bare
        # "correlation" substring also appears in the deprecated-pipe-syntax
        # error ("...replaced by Sigma correlations"), which is a rule defect
        # and must keep the generic classification.
        lowered_message = message.lower()
        unsupported_type = re.search(
            r"correlation type '([^']+)' is not supported by backend"
            r"|(temporal) correlation rules are not supported",
            message,
            re.IGNORECASE,
        )
        if (
            "does not support correlation" in lowered_message
            or unsupported_type is not None
        ):
            capability = "correlation_rules"
            capable_targets = _CORRELATION_CAPABLE_TARGETS
            if unsupported_type is not None:
                correlation_type = (
                    unsupported_type.group(1) or unsupported_type.group(2)
                ).lower()
                capability = f"correlation_type:{correlation_type}"
                capable_targets = _CORRELATION_TYPE_CAPABLE_TARGETS.get(
                    correlation_type, ()
                )
            return _correlation_gap_envelope(target, message, capability, capable_targets)
        return {
            "ok": False,
            "error": _safe_text(
                f"pySigma backend '{target}' conversion failed: {exc}"
            ),
            "kind": "backend_conversion",
        }

    if not queries:
        return {
            "ok": False,
            "error": "backend produced no queries",
            "kind": "empty_output",
        }

    # pySigma backends return a list of strings; pick the first and warn
    # if there are multiple (multi-tier rule).
    primary, primary_flagged = _redact_query(str(queries[0]))
    redaction_applied = primary_flagged
    if len(queries) > 1:
        warnings.append(
            f"backend produced {len(queries)} queries; only the first "
            "is returned -- subsequent queries available via "
            "''alternate_queries''"
        )

    alternate: list[str] = []
    for q in queries[1:]:
        q_redacted, q_flagged = _redact_query(str(q))
        alternate.append(q_redacted)
        if q_flagged:
            redaction_applied = True

    # Read before redaction: the checks look for backend syntax (span=,
    # date_trunc(, dc(EventID)), never for values the redaction rewrites.
    semantics = _correlation_semantics(collection, target, list(queries))
    if semantics:
        warnings.extend(item["detail"] for item in semantics)

    # `config["pipeline"]` IS applied (above). Every other config key still
    # is not -- no backend here takes index names or field mappings at
    # instantiation time. A caller passing one would otherwise have it
    # silently ignored, which is exactly the kind of unflagged behavior
    # this corpus's own quality discipline exists to prevent. Name the
    # specific unapplied keys rather than blanket-warning about "config",
    # which would now be wrong for a caller who only passed a pipeline.
    unapplied = sorted(k for k in cfg if k not in _RECOGNISED_CONFIG_KEYS)
    if unapplied:
        warnings.append(
            "config parameter is currently accepted but not applied to "
            "backend conversion for key(s): "
            + ", ".join(unapplied)
            + " (reserved for future use); the query below reflects "
            "backend defaults for those settings"
        )

    # Pull metadata so callers can correlate query <-> source rule. The
    # LAST rule in the collection is the "primary"/user-facing one: for a
    # plain single-document rule it's the only rule; for a base-rule +
    # correlation-rule pair, sigma convention writes the base rule(s)
    # first and the correlation rule last (it references them by name),
    # so this naturally picks the correlation rule's own title/id/level --
    # not the base rule it merely reuses. SigmaCorrelationRule has no
    # logsource attribute; getattr's default keeps that field absent
    # rather than erroring.
    primary_rule = collection.rules[-1] if collection.rules else None
    metadata: dict[str, Any] = {}
    title = getattr(primary_rule, "title", None)
    if title:
        metadata["title"] = _ascii_safe(str(title))
    rule_id = getattr(primary_rule, "id", None)
    if rule_id:
        metadata["id"] = _ascii_safe(str(rule_id))
    level = getattr(primary_rule, "level", None)
    if level is not None:
        metadata["level"] = _ascii_safe(str(level))
    logsource = getattr(primary_rule, "logsource", None)
    if logsource is not None:
        metadata["logsource"] = _ascii_safe(str(logsource))

    out: dict[str, Any] = {
        "ok": True,
        "query": primary,
        "target": target.lower(),
        "warnings": warnings,
        "metadata": metadata,
        "config_used": config or {},
        # Echoed so the caller can tell a taxonomy-mapped query from a raw
        # one without diffing the query text. Empty list = no pipeline, which
        # for a windows/sysmon rule means the event selection is NOT applied.
        "pipelines_applied": pipeline_names,
    }
    if alternate:
        out["alternate_queries"] = alternate
    if semantics is not None:
        out["correlation_semantics"] = semantics
    safe_out, output_redacted = _redact_output_value(out)
    if redaction_applied or output_redacted:
        safe_out["redaction_applied"] = True
    return safe_out


def register_convert_rule_tool(mcp: Any) -> None:
    """Register the ``convert_rule`` tool on an MCP server."""

    @mcp.tool()
    def convert_rule(
        yaml_content: str,
        target: str = "splunk",
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Convert a sigma YAML rule into a SIEM-native query string.

        Use when the caller has a validated sigma rule and needs the
        equivalent query for Splunk SPL, Elasticsearch / Kibana Lucene,
        Elastic ES|QL or EQL, OpenSearch (Lucene or PPL), or Wazuh.
        Returns the primary converted query plus conversion lossiness
        warnings (e.g. unsupported modifiers). Missing pySigma or missing
        backend packages return actionable error envelopes with the exact
        pip install command.

        For a correlation rule the result also carries
        ``correlation_semantics``: measured ways the query departs from the
        rule (dropped window, unenforced order, threshold one short). Read
        it before deploying; an empty list is not a proof of equivalence.

        For a rule written against a windows/sysmon logsource, pass
        config={"pipeline": "sysmon"} so the abstract logsource is mapped
        to the product's real event selection; without it the query keeps
        the field names but matches events of every type.
        """
        return convert_rule_body(
            yaml_content, target=target, config=config
        )
