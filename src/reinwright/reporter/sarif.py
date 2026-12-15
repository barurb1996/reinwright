"""SARIF 2.1.0 report generator and `EvidenceSink` for GitHub Code Scanning / CI."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from reinwright.protocols import EvidenceSink
from reinwright.types import (
    A11yImpact,
    A11yReport,
    ContractViolation,
    SecurityReport,
    SecuritySeverity,
    TestEvidence,
)

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"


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
    tool_version: str = "1.0.1",
) -> dict[str, Any]:
    """Render A11y, Security, and Contract findings as a SARIF 2.1.0 dict.

    Security findings emit ONLY ``SecurityFinding.redacted_evidence`` and never
    persist raw secrets.
    """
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
                artifact_uri = rep.url or ev.test_name
                loc: dict[str, Any] = {
                    "physicalLocation": {"artifactLocation": {"uri": artifact_uri}}
                }
                if v.selector:
                    loc["logicalLocations"] = [{"name": v.selector, "kind": "element"}]
                results.append(
                    {
                        "ruleId": sarif_rule_id,
                        "ruleIndex": r_idx,
                        "level": level,
                        "message": {"text": f"[{ev.test_name}] {v.message}"},
                        "locations": [loc],
                        "properties": {
                            "category": "accessibility",
                            "wcag": v.wcag,
                            "impact": v.impact.value,
                            "selector": v.selector,
                            "test_name": ev.test_name,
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
                artifact_uri = f.location or rep.url or ev.test_name
                msg_text = f"[{ev.test_name}] {f.message}"
                if f.redacted_evidence:
                    msg_text = f"{msg_text} (evidence: {f.redacted_evidence})"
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
                            "redacted_evidence": f.redacted_evidence,
                            "test_name": ev.test_name,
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
            artifact_uri = cv.endpoint or cv.path or ev.test_name
            results.append(
                {
                    "ruleId": sarif_rule_id,
                    "ruleIndex": r_idx,
                    "level": level,
                    "message": {"text": f"[{ev.test_name}] {cv.message}"},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}
                    ],
                    "properties": {
                        "category": "contract",
                        "kind": cv.kind,
                        "method": cv.method,
                        "endpoint": cv.endpoint,
                        "path": cv.path,
                        "test_name": ev.test_name,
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
                        "semanticVersion": tool_version,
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
    tool_version: str = "1.0.1",
) -> Path:
    """Render and write a SARIF 2.1.0 JSON report to `output_path`."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = render_sarif_report(evidences, tool_version=tool_version)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out.resolve()


class SARIFSink(EvidenceSink):
    """`EvidenceSink` implementation writing SARIF 2.1.0 reports."""

    def __init__(self, *, tool_version: str = "1.0.1") -> None:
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
