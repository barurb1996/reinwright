"""SARIF 2.1.0 report generator and `EvidenceSink` for GitHub Code Scanning / CI."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import sys
from collections.abc import Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from reinwright.protocols import EvidenceSink
from reinwright.redaction import (
    redact_body as _redact_body,
)
from reinwright.redaction import (
    redact_inline_secrets as _redact_inline_secrets,
)
from reinwright.redaction import (
    redact_url as _redact_url,
)
from reinwright.reporter.sections import _normalize_evidences
from reinwright.types import (
    A11yImpact,
    A11yReport,
    ContractViolation,
    MobileA11yReport,
    SecurityReport,
    SecuritySeverity,
    TestEvidence,
)

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
_FALLBACK_TOOL_VERSION = "1.8.0"
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:/")
_URL_SCHEME_RE = re.compile(r"^(?:https?|wss?)://", re.IGNORECASE)
_RUNTIME_LOCATOR_PREFIXES = ("network:", "localstorage:", "sessionstorage:", "console:", "cookie:")
_SOURCE_FILE_EXT_RE = re.compile(
    r"\.(?:py|pyi|js|mjs|cjs|ts|tsx|jsx|html?|css|scss|json|ya?ml|xml|toml|md|kt|kts|java|swift|go|rs|rb|php|sh)$",
    re.IGNORECASE,
)

_SECURITY_INVARIANT_META: dict[str, tuple[str, str, str, str, tuple[str, ...]]] = {
    "no_secret_leaks": (
        "security/no_secret_leaks",
        "Security invariant violated: potential secret or stack trace leak detected.",
        "error",
        "secret",
        ("security", "secret", "invariant"),
    ),
    "require_security_headers": (
        "security/require_security_headers",
        "Security invariant violated: required HTTP security headers missing or misconfigured.",
        "error",
        "headers",
        ("security", "headers", "invariant"),
    ),
    "https_only": (
        "security/https_only",
        "Security invariant violated: insecure HTTP or mixed-content URL detected.",
        "error",
        "transport",
        ("security", "transport", "invariant"),
    ),
    "secure_cookies": (
        "security/secure_cookies",
        "Security invariant violated: cookie missing Secure/HttpOnly/SameSite attributes.",
        "error",
        "cookies",
        ("security", "cookies", "invariant"),
    ),
}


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


def _normalize_file_path_to_rel_uri(raw_path: str, *, repo_root: Path | None = None) -> str:
    """Convert a local/file:// path or pytest nodeid into a repo-relative POSIX URI."""
    cleaned = _redact_artifact_uri(raw_path).strip()
    if not cleaned:
        return ""
    if cleaned.lower().startswith("file://"):
        cleaned = unquote(cleaned[7:])
        # file:///C:/path -> C:/path
        if len(cleaned) >= 3 and cleaned[0] == "/" and cleaned[2] == ":":
            cleaned = cleaned[1:]
    if "::" in cleaned:
        cleaned = cleaned.split("::", 1)[0].strip()
    cleaned = cleaned.replace("\\", "/")

    root_path = (repo_root if repo_root is not None else Path.cwd()).resolve()
    root_posix = root_path.as_posix().rstrip("/")

    if cleaned.startswith("/") or _WIN_DRIVE_RE.match(cleaned):
        norm_abs = posixpath.normpath(cleaned)
        # Case-insensitive drive comparison when comparing Windows-style paths
        if norm_abs.lower().startswith(root_posix.lower() + "/"):
            cleaned = norm_abs[len(root_posix) + 1 :]
        elif norm_abs.lower() == root_posix.lower():
            cleaned = ""
        else:
            cleaned = _WIN_DRIVE_RE.sub("", norm_abs).lstrip("/")

    if not cleaned:
        return ""
    norm_rel = posixpath.normpath(cleaned)
    while norm_rel.startswith("../"):
        norm_rel = norm_rel[3:]
    norm_rel = norm_rel.lstrip("/")
    return "" if norm_rel in ("", ".") else norm_rel


def _extract_test_file_uri(ev: TestEvidence, *, repo_root: Path | None = None) -> str | None:
    """Extract a repo-relative source file URI from test metadata or pytest nodeid."""
    for key in ("file", "test_file", "source_file"):
        raw = ev.metadata.get(key)
        if isinstance(raw, str) and raw.strip():
            norm = _normalize_file_path_to_rel_uri(raw, repo_root=repo_root)
            if norm:
                return norm
    if "::" in ev.test_name:
        norm = _normalize_file_path_to_rel_uri(ev.test_name, repo_root=repo_root)
        if norm:
            return norm
    lower_name = ev.test_name.lower()
    if lower_name.endswith(".py") or "/" in ev.test_name or "\\" in ev.test_name:
        norm = _normalize_file_path_to_rel_uri(ev.test_name, repo_root=repo_root)
        if norm:
            return norm
    return None


def _looks_like_source_file(value: str) -> bool:
    lowered = value.lower()
    if _URL_SCHEME_RE.match(value) or lowered.startswith(_RUNTIME_LOCATOR_PREFIXES):
        return False
    if lowered.startswith("file://") or "::" in value:
        return True
    cleaned = value.replace("\\", "/")
    return bool(_SOURCE_FILE_EXT_RE.search(cleaned))


def _normalize_artifact_uri(
    value: str,
    *,
    fallback_file: str | None = None,
    repo_root: Path | None = None,
) -> str:
    """Normalize a location into a GitHub Code Scanning compliant repo-relative URI."""
    redacted = _redact_artifact_uri(value).strip()
    if not redacted:
        return fallback_file or "unknown"
    lowered = redacted.lower()
    if _URL_SCHEME_RE.match(redacted) or lowered.startswith(_RUNTIME_LOCATOR_PREFIXES):
        if fallback_file:
            return fallback_file
        return redacted
    if fallback_file and not _looks_like_source_file(redacted):
        return fallback_file
    normalized = _normalize_file_path_to_rel_uri(redacted, repo_root=repo_root)
    return normalized or fallback_file or redacted


def _compute_partial_fingerprints(
    *,
    rule_id: str,
    artifact_uri: str,
    test_name: str,
    discriminator: str = "",
) -> dict[str, str]:
    """Compute deterministic SHA-256 partialFingerprints for GitHub Code Scanning."""
    payload = "\0".join((rule_id, artifact_uri, test_name, discriminator))
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return {"primaryLocationLineHash": digest}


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
    repo_root: str | Path | None = None,
) -> dict[str, Any]:
    """Render A11y, Security, Security Invariant, and Contract findings as SARIF 2.1.0.

    Security findings emit ONLY redacted evidence and never persist raw secrets.
    """
    resolved_version = tool_version if tool_version is not None else _default_tool_version()
    resolved_root = Path(repo_root) if repo_root is not None else None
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
        test_file_uri = _extract_test_file_uri(ev, repo_root=resolved_root)
        default_test_uri = test_file_uri or _normalize_artifact_uri(
            ev.test_name,
            repo_root=resolved_root,
        )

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
                raw_target = _redact_artifact_uri(rep.url or ev.test_name)
                artifact_uri = _normalize_artifact_uri(
                    rep.url or ev.test_name,
                    fallback_file=test_file_uri,
                    repo_root=resolved_root,
                )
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
                        "partialFingerprints": _compute_partial_fingerprints(
                            rule_id=sarif_rule_id,
                            artifact_uri=artifact_uri,
                            test_name=safe_test_name,
                            discriminator=f"{raw_target}|{safe_selector or safe_msg}",
                        ),
                        "properties": {
                            "category": "accessibility",
                            "wcag": v.wcag,
                            "impact": v.impact.value,
                            "selector": safe_selector,
                            "target_uri": raw_target,
                            "test_name": safe_test_name,
                        },
                    }
                )

        sec_reports: list[SecurityReport] = _dedup_models(
            ev.security_reports,
            ev.verification.security_reports if ev.verification is not None else (),
        )
        covered_sec_categories: set[str] = set()
        for sec_rep in sec_reports:
            for f in sec_rep.findings:
                if f.category in ("secret", "information-disclosure") or f.rule_id.startswith(
                    "secret-"
                ):
                    covered_sec_categories.add("secret")
                if f.category == "headers" or f.rule_id.startswith("missing-header-"):
                    covered_sec_categories.add("headers")
                if f.category == "transport" or f.rule_id in (
                    "insecure-http-page",
                    "mixed-content",
                ):
                    covered_sec_categories.add("transport")
                if f.category == "cookies" or f.rule_id.startswith("cookie-missing-"):
                    covered_sec_categories.add("cookies")

                sarif_rule_id = f"security/{f.rule_id}"
                level = _security_level(f.severity)
                r_idx = _ensure_rule(
                    sarif_rule_id,
                    name=f.rule_id,
                    short_desc=f"Security audit rule: {f.rule_id}",
                    level=level,
                    tags=["security", f.category],
                )
                raw_location = _redact_artifact_uri(f.location or sec_rep.url or ev.test_name)
                artifact_uri = _normalize_artifact_uri(
                    f.location or sec_rep.url or ev.test_name,
                    fallback_file=test_file_uri,
                    repo_root=resolved_root,
                )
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
                        "partialFingerprints": _compute_partial_fingerprints(
                            rule_id=sarif_rule_id,
                            artifact_uri=artifact_uri,
                            test_name=safe_test_name,
                            discriminator=f"{raw_location}|{safe_evidence or safe_msg}",
                        ),
                        "properties": {
                            "category": "security",
                            "security_category": f.category,
                            "severity": f.severity.value,
                            "location": raw_location,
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
            artifact_uri = _normalize_artifact_uri(
                cv.endpoint or cv.path or ev.test_name,
                fallback_file=test_file_uri,
                repo_root=resolved_root,
            )
            results.append(
                {
                    "ruleId": sarif_rule_id,
                    "ruleIndex": r_idx,
                    "level": level,
                    "message": {"text": f"[{safe_test_name}] {safe_msg}"},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}
                    ],
                    "partialFingerprints": _compute_partial_fingerprints(
                        rule_id=sarif_rule_id,
                        artifact_uri=artifact_uri,
                        test_name=safe_test_name,
                        discriminator=f"{cv.method}|{safe_endpoint}|{safe_path}",
                    ),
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
                            "physicalLocation": {"artifactLocation": {"uri": default_test_uri}},
                            "logicalLocations": [
                                {"name": event.entrypoint, "kind": "function"},
                            ],
                        }
                    ],
                    "partialFingerprints": _compute_partial_fingerprints(
                        rule_id=sarif_rule_id,
                        artifact_uri=default_test_uri,
                        test_name=safe_test_name,
                        discriminator=f"{event.entrypoint}|{event.matched_rule}|{event.mode}",
                    ),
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
        for mob_rep in mobile_a11y_reports:
            for mob_v in mob_rep.violations:
                sarif_rule_id = (
                    mob_v.rule_id
                    if mob_v.rule_id.startswith("mobile-a11y/")
                    else f"mobile-a11y/{mob_v.rule_id}"
                )
                level = _a11y_level(mob_v.impact)
                r_idx = _ensure_rule(
                    sarif_rule_id,
                    name=mob_v.rule_id,
                    short_desc=f"Mobile accessibility rule ({mob_rep.platform.value}): {mob_v.rule_id}",
                    level=level,
                    tags=["accessibility", "mobile", mob_rep.platform.value],
                )
                raw_screen = _redact_artifact_uri(mob_rep.screen or ev.test_name)
                artifact_uri = _normalize_artifact_uri(
                    mob_rep.screen or ev.test_name,
                    fallback_file=test_file_uri,
                    repo_root=resolved_root,
                )
                safe_msg = _redact_inline_secrets(mob_v.message)
                safe_suggestion = _redact_inline_secrets(mob_v.suggestion)
                mob_loc: dict[str, Any] = {
                    "physicalLocation": {"artifactLocation": {"uri": artifact_uri}}
                }
                logical_name = mob_v.element_id or mob_v.element_class
                if logical_name:
                    mob_loc["logicalLocations"] = [{"name": logical_name, "kind": "element"}]
                results.append(
                    {
                        "ruleId": sarif_rule_id,
                        "ruleIndex": r_idx,
                        "level": level,
                        "message": {"text": f"[{safe_test_name}] {safe_msg}"},
                        "locations": [mob_loc],
                        "partialFingerprints": _compute_partial_fingerprints(
                            rule_id=sarif_rule_id,
                            artifact_uri=artifact_uri,
                            test_name=safe_test_name,
                            discriminator=f"{mob_rep.platform.value}|{raw_screen}|{logical_name or safe_msg}",
                        ),
                        "properties": {
                            "category": "mobile-accessibility",
                            "platform": mob_rep.platform.value,
                            "impact": mob_v.impact.value,
                            "element_id": mob_v.element_id,
                            "element_class": mob_v.element_class,
                            "bounds": list(mob_v.bounds) if mob_v.bounds is not None else None,
                            "suggestion": safe_suggestion,
                            "test_name": safe_test_name,
                        },
                    }
                )

        # Invariant violations (mobile native crash/ANR + security invariants)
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
                    safe_inv_msg = _redact_inline_secrets(inv.message)
                    results.append(
                        {
                            "ruleId": sarif_rule_id,
                            "ruleIndex": r_idx,
                            "level": "error",
                            "message": {"text": f"[{safe_test_name}] {safe_inv_msg}"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": default_test_uri}
                                    }
                                }
                            ],
                            "partialFingerprints": _compute_partial_fingerprints(
                                rule_id=sarif_rule_id,
                                artifact_uri=default_test_uri,
                                test_name=safe_test_name,
                                discriminator=f"{inv.rule}|{safe_inv_msg}",
                            ),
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
                    safe_inv_msg = _redact_inline_secrets(inv.message)
                    results.append(
                        {
                            "ruleId": sarif_rule_id,
                            "ruleIndex": r_idx,
                            "level": "error",
                            "message": {"text": f"[{safe_test_name}] {safe_inv_msg}"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": default_test_uri}
                                    }
                                }
                            ],
                            "partialFingerprints": _compute_partial_fingerprints(
                                rule_id=sarif_rule_id,
                                artifact_uri=default_test_uri,
                                test_name=safe_test_name,
                                discriminator=f"{inv.rule}|{safe_inv_msg}",
                            ),
                            "properties": {
                                "category": "zero-trust",
                                "invariant": inv.rule,
                                "test_name": safe_test_name,
                            },
                        }
                    )
                elif inv.rule in _SECURITY_INVARIANT_META:
                    sarif_rule_id, short_desc, level, sec_cat, tags = _SECURITY_INVARIANT_META[
                        inv.rule
                    ]
                    if sec_cat in covered_sec_categories:
                        continue
                    r_idx = _ensure_rule(
                        sarif_rule_id,
                        name=inv.rule,
                        short_desc=short_desc,
                        level=level,
                        tags=list(tags),
                    )
                    safe_inv_msg = _redact_inline_secrets(inv.message)
                    redacted_details = _redact_body(inv.details) if inv.details else {}
                    results.append(
                        {
                            "ruleId": sarif_rule_id,
                            "ruleIndex": r_idx,
                            "level": level,
                            "message": {"text": f"[{safe_test_name}] {safe_inv_msg}"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": default_test_uri}
                                    }
                                }
                            ],
                            "partialFingerprints": _compute_partial_fingerprints(
                                rule_id=sarif_rule_id,
                                artifact_uri=default_test_uri,
                                test_name=safe_test_name,
                                discriminator=f"{inv.rule}|{safe_inv_msg}",
                            ),
                            "properties": {
                                "category": "security",
                                "security_category": sec_cat,
                                "invariant": inv.rule,
                                "details": redacted_details,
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
    repo_root: str | Path | None = None,
) -> Path:
    """Render and write a SARIF 2.1.0 JSON report to `output_path`."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = render_sarif_report(
        evidences,
        tool_version=tool_version,
        repo_root=repo_root,
    )
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out.resolve()


class SARIFSink(EvidenceSink):
    """`EvidenceSink` implementation writing SARIF 2.1.0 reports."""

    def __init__(
        self,
        *,
        tool_version: str | None = None,
        repo_root: str | Path | None = None,
    ) -> None:
        self.tool_version = tool_version
        self.repo_root = repo_root

    def write(
        self,
        evidences: Sequence[TestEvidence] | TestEvidence,
        output_path: str | Path,
    ) -> Path:
        return generate_sarif_report(
            evidences,
            output_path,
            tool_version=self.tool_version,
            repo_root=self.repo_root,
        )


__all__ = [
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "SARIFSink",
    "generate_sarif_report",
    "render_sarif_report",
]
