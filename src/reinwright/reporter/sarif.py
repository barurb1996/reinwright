"""SARIF 2.1.0 report generator and `EvidenceSink` for GitHub Code Scanning / CI."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path
from typing import Any

from reinwright.protocols import EvidenceSink
from reinwright.reporter.sections import (
    _redact_inline_secrets,
    _redact_url,
)
from reinwright.types import (
    A11yImpact,
    A11yReport,
    ContractViolation,
    MobileA11yReport,
    SecurityReport,
    SecuritySeverity,
    TestEvidence,
)

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
_FALLBACK_TOOL_VERSION = "1.6.1"


def _default_tool_version() -> str:
    """Resolve Reinwright's package version without importing top-level ``reinwright``."""
    pkg = sys.modules.get("reinwright")
    pkg_ver = getattr(pkg, "__version__", None)
    if isinstance(pkg_ver, str) and pkg_ver.strip():
        return pkg_ver.strip()
    try:
        return _pkg_version("reinwright")
    except PackageNotFoundError:
        return _FALLBACK_TOOL_VERSION


def _redact_artifact_uri(value: str) -> str:
    """Redact credentials, query secrets, and inline secrets in a SARIF artifact URI."""
    if not value:
        return value
    if "://" in value:
        return _redact_inline_secrets(_redact_url(value))
    return _redact_inline_secrets(value)


def _normalize_evidences(
    evidences: Sequence[TestEvidence] | TestEvidence,
) -> list[TestEvidence]:
    if isinstance(evidences, TestEvidence):
        return [evidences]
    return list(evidences)


def _dedup_models(primary: Sequence[Any], secondary: Sequence[Any]) -> list[Any]:
    seen: set[str] = set()
    merged: list[Any] = []
    for item in (*primary, *secondary):
        key = item.model_dump_json() if hasattr(item, "model_dump_json") else repr(item)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _a11y_level(impact: A11yImpact) -> str:
    if impact in (A11yImpact.CRITICAL, A11yImpact.SERIOUS):
        return "error"
    if impact == A11yImpact.MODERATE:
        return "warning"
    return "note"


def _security_level(severity: SecuritySeverity) -> str:
    if severity in (SecuritySeverity.CRITICAL, SecuritySeverity.HIGH):
        return "error"
    if severity == SecuritySeverity.MEDIUM:
        return "warning"
    return "note"


def _contract_level(severity: str) -> str:
    sev = (severity or "error").strip().lower()
    if sev in ("error", "critical", "high"):
        return "error"
    if sev in ("warning", "warn", "medium"):
        return "warning"
    return "note"


def render_sarif_report(
    evidences: Sequence[TestEvidence] | TestEvidence,
    *,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Render A11y, Security, and Contract findings as a SARIF 2.1.0 dict.

    Security findings emit ONLY redacted evidence and never persist raw secrets.
    """
    resolved_version = tool_version if tool_version is not None else _default_tool_version()
    items = _normalize_evidences(evidences)
    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    def _ensure_rule(
        rule_id: str,
        *,
        name: str,
        short_desc: str,
        level: str,
        help_uri: str = "",
        tags: list[str] | None = None,
    ) -> int:
        if rule_id in rule_index_by_id:
            return rule_index_by_id[rule_id]
        idx = len(rules)
        rule_index_by_id[rule_id] = idx
        descriptor: dict[str, Any] = {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": short_desc},
            "defaultConfiguration": {"level": level},
        }
        if help_uri:
            descriptor["helpUri"] = help_uri
        if tags:
            descriptor["properties"] = {"tags": tags}
        rules.append(descriptor)
        return idx

    for ev in items:
        safe_test_name = _redact_inline_secrets(ev.test_name)
        a11y_reports: list[A11yReport] = _dedup_models(
            ev.a11y_reports,
            ev.verification.a11y_reports if ev.verification is not None else (),
        )
        for rep in a11y_reports:
            for v in rep.violations:
                sarif_rule_id = f"a11y/{v.rule_id}"
                level = _a11y_level(v.impact)
                r_idx = _ensure_rule(
                    sarif_rule_id,
                    name=v.rule_id,
                    short_desc=f"WCAG {v.wcag} accessibility rule: {v.rule_id}",
                    level=level,
                    help_uri=v.help_url,
                    tags=["accessibility", f"wcag-{v.wcag}"],
                )
                artifact_uri = _redact_artifact_uri(rep.url or ev.test_name)
                safe_selector = _redact_inline_secrets(v.selector)
                safe_msg = _redact_inline_secrets(v.message)
                loc: dict[str, Any] = {
                    "physicalLocation": {"artifactLocation": {"uri": artifact_uri}}
                }
                if safe_selector:
                    loc["logicalLocations"] = [{"name": safe_selector, "kind": "element"}]
                results.append(
                    {
                        "ruleId": sarif_rule_id,
                        "ruleIndex": r_idx,
                        "level": level,
                        "message": {"text": f"[{safe_test_name}] {safe_msg}"},
                        "locations": [loc],
                        "properties": {
                            "category": "accessibility",
                            "wcag": v.wcag,
                            "impact": v.impact.value,
                            "selector": safe_selector,
                            "test_name": safe_test_name,
                        },
                    }
                )

        sec_reports: list[SecurityReport] = _dedup_models(
            ev.security_reports,
            ev.verification.security_reports if ev.verification is not None else (),
        )
        for rep in sec_reports:
            for f in rep.findings:
                sarif_rule_id = f"security/{f.rule_id}"
                level = _security_level(f.severity)
                r_idx = _ensure_rule(
                    sarif_rule_id,
                    name=f.rule_id,
                    short_desc=f"Security audit rule: {f.rule_id}",
                    level=level,
                    tags=["security", f.category],
                )
                artifact_uri = _redact_artifact_uri(f.location or rep.url or ev.test_name)
                safe_msg = _redact_inline_secrets(f.message)
                safe_evidence = _redact_inline_secrets(f.redacted_evidence)
                msg_text = f"[{safe_test_name}] {safe_msg}"
                if safe_evidence:
                    msg_text = f"{msg_text} (evidence: {safe_evidence})"
                results.append(
                    {
                        "ruleId": sarif_rule_id,
                        "ruleIndex": r_idx,
                        "level": level,
                        "message": {"text": msg_text},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}
                        ],
                        "properties": {
                            "category": "security",
                            "security_category": f.category,
                            "severity": f.severity.value,
                            "redacted_evidence": safe_evidence,
                            "test_name": safe_test_name,
                        },
                    }
                )

        contracts: list[ContractViolation] = _dedup_models(
            ev.contract_violations,
            ev.verification.contract_violations if ev.verification is not None else (),
        )
        for cv in contracts:
            sarif_rule_id = f"contract/{cv.kind}"
            level = _contract_level(cv.severity)
            r_idx = _ensure_rule(
                sarif_rule_id,
                name=cv.kind,
                short_desc=f"API/Realtime contract rule: {cv.kind}",
                level=level,
                tags=["contracts", cv.kind],
            )
            safe_endpoint = _redact_artifact_uri(cv.endpoint) if cv.endpoint else ""
            safe_path = _redact_inline_secrets(cv.path)
            safe_msg = _redact_inline_secrets(cv.message)
            artifact_uri = safe_endpoint or safe_path or safe_test_name
            results.append(
                {
                    "ruleId": sarif_rule_id,
                    "ruleIndex": r_idx,
                    "level": level,
                    "message": {"text": f"[{safe_test_name}] {safe_msg}"},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}
                    ],
                    "properties": {
                        "category": "contract",
                        "kind": cv.kind,
                        "method": cv.method,
                        "endpoint": safe_endpoint,
                        "path": safe_path,
                        "test_name": safe_test_name,
                    },
                }
            )

        # Zero-Trust AI Oracle Guard violations / warnings
        for event in ev.oracle_violations:
            sarif_rule_id = "zero-trust/prohibited-ai-oracle"
            level = "error" if event.mode == "strict" else "warning"
            r_idx = _ensure_rule(
                sarif_rule_id,
                name="prohibited-ai-oracle",
                short_desc=(
                    "Zero-Trust Oracle Guard: AI entrypoints must not be used as pass/fail test oracles."
                ),
                level="error",
                tags=["zero-trust", "oracle-guard"],
            )
            redacted_excerpt = _redact_inline_secrets(event.prompt_excerpt)
            safe_suggestion = _redact_inline_secrets(event.suggestion)
            msg_parts = [
                f"[{safe_test_name}] Prohibited AI oracle in `{event.entrypoint}` "
                f"(rule={event.matched_rule}, mode={event.mode})"
            ]
            if redacted_excerpt:
                msg_parts.append(f"prompt={redacted_excerpt!r}")
            if safe_suggestion:
                msg_parts.append(f"suggestion={safe_suggestion}")
            results.append(
                {
                    "ruleId": sarif_rule_id,
                    "ruleIndex": r_idx,
                    "level": level,
                    "message": {"text": " | ".join(msg_parts)},
                    "locations": [
                        {
                            "physicalLocation": {"artifactLocation": {"uri": safe_test_name}},
                            "logicalLocations": [
                                {"name": event.entrypoint, "kind": "function"},
                            ],
                        }
                    ],
                    "properties": {
                        "category": "zero-trust",
                        "entrypoint": event.entrypoint,
                        "matched_rule": event.matched_rule,
                        "mode": event.mode,
                        "prompt_excerpt": redacted_excerpt,
                        "suggestion": safe_suggestion,
                        "test_name": safe_test_name,
                    },
                }
            )

        # Mobile Accessibility (Android / iOS) violations
        mobile_a11y_reports: list[MobileA11yReport] = _dedup_models(
            ev.mobile_a11y_reports,
            ev.verification.mobile_a11y_reports if ev.verification is not None else (),
        )
        for rep in mobile_a11y_reports:
            for v in rep.violations:
                sarif_rule_id = (
                    v.rule_id
                    if v.rule_id.startswith("mobile-a11y/")
                    else f"mobile-a11y/{v.rule_id}"
                )
                level = _a11y_level(v.impact)
                r_idx = _ensure_rule(
                    sarif_rule_id,
                    name=v.rule_id,
                    short_desc=f"Mobile accessibility rule ({rep.platform.value}): {v.rule_id}",
                    level=level,
                    tags=["accessibility", "mobile", rep.platform.value],
                )
                artifact_uri = _redact_artifact_uri(rep.screen or ev.test_name)
                safe_msg = _redact_inline_secrets(v.message)
                safe_suggestion = _redact_inline_secrets(v.suggestion)
                loc = {"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}
                logical_name = v.element_id or v.element_class
                if logical_name:
                    loc["logicalLocations"] = [{"name": logical_name, "kind": "element"}]
                results.append(
                    {
                        "ruleId": sarif_rule_id,
                        "ruleIndex": r_idx,
                        "level": level,
                        "message": {"text": f"[{safe_test_name}] {safe_msg}"},
                        "locations": [loc],
                        "properties": {
                            "category": "mobile-accessibility",
                            "platform": rep.platform.value,
                            "impact": v.impact.value,
                            "element_id": v.element_id,
                            "element_class": v.element_class,
                            "bounds": list(v.bounds) if v.bounds is not None else None,
                            "suggestion": safe_suggestion,
                            "test_name": safe_test_name,
                        },
                    }
                )

        # Mobile native crash / ANR invariant violations
        if ev.verification is not None:
            for inv in ev.verification.invariant_violations:
                if inv.rule == "no_app_crashes":
                    sarif_rule_id = "zero-trust/app-crash"
                    r_idx = _ensure_rule(
                        sarif_rule_id,
                        name="no_app_crashes",
                        short_desc="Mobile native application crash detected in device logs.",
                        level="error",
                        tags=["zero-trust", "mobile", "crash"],
                    )
                    results.append(
                        {
                            "ruleId": sarif_rule_id,
                            "ruleIndex": r_idx,
                            "level": "error",
                            "message": {
                                "text": f"[{safe_test_name}] {_redact_inline_secrets(inv.message)}"
                            },
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": safe_test_name}}}
                            ],
                            "properties": {
                                "category": "zero-trust",
                                "invariant": inv.rule,
                                "test_name": safe_test_name,
                            },
                        }
                    )
                elif inv.rule == "no_anr":
                    sarif_rule_id = "zero-trust/app-anr"
                    r_idx = _ensure_rule(
                        sarif_rule_id,
                        name="no_anr",
                        short_desc="Android Application Not Responding (ANR) detected in device logs.",
                        level="error",
                        tags=["zero-trust", "mobile", "anr"],
                    )
                    results.append(
                        {
                            "ruleId": sarif_rule_id,
                            "ruleIndex": r_idx,
                            "level": "error",
                            "message": {
                                "text": f"[{safe_test_name}] {_redact_inline_secrets(inv.message)}"
                            },
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": safe_test_name}}}
                            ],
                            "properties": {
                                "category": "zero-trust",
                                "invariant": inv.rule,
                                "test_name": safe_test_name,
                            },
                        }
                    )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Reinwright",
                        "semanticVersion": resolved_version,
                        "informationUri": "https://github.com/barurb1996/reinwright",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def generate_sarif_report(
    evidences: Sequence[TestEvidence] | TestEvidence,
    output_path: str | Path,
    *,
    tool_version: str | None = None,
) -> Path:
    """Render and write a SARIF 2.1.0 JSON report to `output_path`."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = render_sarif_report(evidences, tool_version=tool_version)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out.resolve()


class SARIFSink(EvidenceSink):
    """`EvidenceSink` implementation writing SARIF 2.1.0 reports."""

    def __init__(self, *, tool_version: str | None = None) -> None:
        self.tool_version = tool_version

    def write(
        self,
        evidences: Sequence[TestEvidence] | TestEvidence,
        output_path: str | Path,
    ) -> Path:
        return generate_sarif_report(
            evidences,
            output_path,
            tool_version=self.tool_version,
        )


__all__ = [
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "SARIFSink",
    "generate_sarif_report",
    "render_sarif_report",
]
