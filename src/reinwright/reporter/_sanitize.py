"""Evidence redaction, sanitization, and screenshot optimization before disk storage."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal, TypeVar

from reinwright.redaction import (
    is_sensitive_field as _is_sensitive_field,
)
from reinwright.redaction import (
    is_sensitive_key as _is_sensitive_key,
)
from reinwright.redaction import (
    redact_body as _redact_body,
)
from reinwright.redaction import (
    redact_headers as _shared_redact_headers,
)
from reinwright.redaction import (
    redact_inline_secrets as _redact_inline_secrets,
)
from reinwright.redaction import (
    redact_url as _redact_url,
)
from reinwright.reporter.sections import (
    _DEFAULT_JPEG_QUALITY,
    _DEFAULT_MAX_WIDTH,
    _apply_screenshot_mode,
    _maybe_compress_b64,
    _write_external_asset,
)
from reinwright.types import (
    A11yReport,
    AssertionResult,
    AuthMatrixReport,
    ContractViolation,
    FuzzReport,
    IdempotencyReport,
    LoadTestResult,
    SecurityFinding,
    SecurityReport,
    TestEvidence,
    VerificationReport,
    VisualDiffResult,
)

_M = TypeVar("_M")
_SAFE_ASSET_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _step_asset_stem(
    test_name: str, started_iso: str, seq_idx: int, *, asset_prefix: str | None = None
) -> str:
    slug = _SAFE_ASSET_RE.sub("_", asset_prefix or test_name or "test").strip("_-")[:48] or "test"
    digest = hashlib.sha256(
        f"{test_name}:{started_iso}".encode("utf-8", errors="replace")
    ).hexdigest()[:8]
    return f"{slug}_{digest}_s{seq_idx}"


def _redact_nested_strings(value: Any) -> Any:
    return _redact_body(value)


def _redact_header_map(headers: dict[str, str]) -> dict[str, str]:
    return _shared_redact_headers(headers, redact_values=True)


def _redact_fields(obj: Any, spec: Sequence[tuple[str, Callable[[Any], Any]]]) -> tuple[Any, bool]:
    updates: dict[str, Any] = {}
    for attr, fn in spec:
        cur = getattr(obj, attr)
        if cur is None or cur == "":
            continue
        new_val = fn(cur)
        if new_val != cur:
            updates[attr] = new_val
    return (obj.model_copy(update=updates), True) if updates else (obj, False)


def _sanitize_seq(
    items: Sequence[_M], transform: Callable[[_M], tuple[_M, bool]]
) -> tuple[list[_M], bool]:
    out: list[_M] = []
    changed = False
    for item in items:
        new_item, item_changed = transform(item)
        changed = changed or item_changed
        out.append(new_item)
    return out, changed


def _sanitize_security_findings(
    findings: Sequence[SecurityFinding],
) -> tuple[list[SecurityFinding], bool]:
    spec = (
        ("location", _redact_inline_secrets),
        ("message", _redact_inline_secrets),
        ("redacted_evidence", _redact_inline_secrets),
    )
    return _sanitize_seq(findings, lambda f: _redact_fields(f, spec))


def _sanitize_security_reports(
    reports: Sequence[SecurityReport],
) -> tuple[list[SecurityReport], bool]:
    def _one(rep: SecurityReport) -> tuple[SecurityReport, bool]:
        red_url = _redact_url(rep.url)
        red_findings, f_changed = _sanitize_security_findings(rep.findings)
        if red_url != rep.url or f_changed:
            return rep.model_copy(update={"url": red_url, "findings": red_findings}), True
        return rep, False

    return _sanitize_seq(reports, _one)


def _sanitize_a11y_reports(reports: Sequence[A11yReport]) -> tuple[list[A11yReport], bool]:
    v_spec = (
        ("message", _redact_inline_secrets),
        ("selector", _redact_inline_secrets),
        ("html_snippet", _redact_inline_secrets),
    )

    def _one(rep: A11yReport) -> tuple[A11yReport, bool]:
        red_url = _redact_url(rep.url)
        new_viols, v_changed = _sanitize_seq(rep.violations, lambda v: _redact_fields(v, v_spec))
        if red_url != rep.url or v_changed:
            return rep.model_copy(update={"url": red_url, "violations": new_viols}), True
        return rep, False

    return _sanitize_seq(reports, _one)


def _sanitize_contract_violations(
    violations: Sequence[ContractViolation],
) -> tuple[list[ContractViolation], bool]:
    spec = (
        ("endpoint", _redact_url),
        ("path", _redact_inline_secrets),
        ("message", _redact_inline_secrets),
        ("expected", _redact_body),
        ("actual", _redact_body),
    )
    return _sanitize_seq(violations, lambda cv: _redact_fields(cv, spec))


def _sanitize_assertion_results(
    results: Sequence[AssertionResult],
) -> tuple[list[AssertionResult], bool]:
    spec = (
        ("name", _redact_inline_secrets),
        ("message", _redact_inline_secrets),
        ("expected", _redact_body),
        ("actual", _redact_body),
    )
    return _sanitize_seq(results, lambda r: _redact_fields(r, spec))


def _sanitize_auth_matrix_reports(
    reports: Sequence[AuthMatrixReport],
) -> tuple[list[AuthMatrixReport], bool]:
    item_spec = (
        ("case_name", _redact_inline_secrets),
        ("path", _redact_url),
        ("message", _redact_inline_secrets),
        ("redacted_request_headers", _redact_header_map),
    )

    def _one(rep: AuthMatrixReport) -> tuple[AuthMatrixReport, bool]:
        updates: dict[str, Any] = {}
        for attr in ("results", "violations"):
            new_items, ch = _sanitize_seq(
                getattr(rep, attr), lambda it: _redact_fields(it, item_spec)
            )
            if ch:
                updates[attr] = new_items
        red_sec, sec_ch = _sanitize_security_findings(rep.security_findings)
        if sec_ch:
            updates["security_findings"] = red_sec
        return (rep.model_copy(update=updates), True) if updates else (rep, False)

    return _sanitize_seq(reports, _one)


def _sanitize_fuzz_reports(reports: Sequence[FuzzReport]) -> tuple[list[FuzzReport], bool]:
    f_spec = (
        ("path", _redact_url),
        ("mutation", _redact_inline_secrets),
        ("field_path", _redact_inline_secrets),
        ("message", _redact_inline_secrets),
        ("redacted_payload", _redact_body),
        ("response_excerpt", _redact_inline_secrets),
    )

    def _one(rep: FuzzReport) -> tuple[FuzzReport, bool]:
        updates: dict[str, Any] = {}
        if (red_eps := [_redact_url(ep) for ep in rep.endpoints_tested]) != rep.endpoints_tested:
            updates["endpoints_tested"] = red_eps
        new_findings, f_ch = _sanitize_seq(rep.findings, lambda f: _redact_fields(f, f_spec))
        if f_ch:
            updates["findings"] = new_findings
        red_sec, sec_ch = _sanitize_security_findings(rep.security_findings)
        if sec_ch:
            updates["security_findings"] = red_sec
        return (rep.model_copy(update=updates), True) if updates else (rep, False)

    return _sanitize_seq(reports, _one)


def _sanitize_idempotency_reports(
    reports: Sequence[IdempotencyReport],
) -> tuple[list[IdempotencyReport], bool]:
    def _one(rep: IdempotencyReport) -> tuple[IdempotencyReport, bool]:
        red_path = _redact_url(rep.path)
        red_msg = _redact_inline_secrets(rep.message)
        red_key = (
            _redact_inline_secrets(rep.idempotency_key) if rep.idempotency_key is not None else None
        )
        red_uids = [_redact_inline_secrets(uid) for uid in rep.unique_ids]
        if (
            red_path != rep.path
            or red_msg != rep.message
            or red_key != rep.idempotency_key
            or red_uids != rep.unique_ids
        ):
            return (
                rep.model_copy(
                    update={
                        "path": red_path,
                        "message": red_msg,
                        "idempotency_key": red_key,
                        "unique_ids": red_uids,
                    }
                ),
                True,
            )
        return rep, False

    return _sanitize_seq(reports, _one)


def _sanitize_load_results(results: Sequence[LoadTestResult]) -> tuple[list[LoadTestResult], bool]:
    def _one(res: LoadTestResult) -> tuple[LoadTestResult, bool]:
        red_name = _redact_inline_secrets(res.name)
        red_viols = [_redact_inline_secrets(v) for v in res.sla_violations]
        red_buckets: dict[str, int] = {}
        for k, count in res.error_buckets.items():
            red_k = _redact_inline_secrets(k)
            red_buckets[red_k] = red_buckets.get(red_k, 0) + count
        if (
            red_name != res.name
            or red_viols != res.sla_violations
            or red_buckets != res.error_buckets
        ):
            return (
                res.model_copy(
                    update={
                        "name": red_name,
                        "sla_violations": red_viols,
                        "error_buckets": red_buckets,
                    }
                ),
                True,
            )
        return res, False

    return _sanitize_seq(results, _one)


def _sanitize_metadata_value(value: Any) -> Any:
    if isinstance(value, str):
        return _redact_url(value) if "://" in value else _redact_body(value)
    if isinstance(value, dict):
        return _sanitize_metadata(value)
    if isinstance(value, list):
        return [_sanitize_metadata_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_metadata_value(item) for item in value)
    return _redact_body(value)


def _sanitize_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    return {
        k: (
            "[REDACTED]"
            if isinstance(k, str) and _is_sensitive_key(k)
            else _sanitize_metadata_value(v)
        )
        for k, v in metadata.items()
    }


def _sanitize_visual_diffs(
    diffs: Sequence[VisualDiffResult],
    *,
    mask_sensitive: bool,
    compress_screenshots: bool | Literal["auto"],
    jpeg_quality: int,
    max_width: int,
) -> tuple[list[VisualDiffResult], bool]:
    def _one(diff: VisualDiffResult) -> tuple[VisualDiffResult, bool]:
        updates: dict[str, Any] = {}
        if diff.diff_image_b64:
            comp = _maybe_compress_b64(
                diff.diff_image_b64,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            if comp != diff.diff_image_b64:
                updates["diff_image_b64"] = comp
        if mask_sensitive:
            for attr in ("name", "baseline_path", "message"):
                if (val := getattr(diff, attr)) and (red := _redact_inline_secrets(val)) != val:
                    updates[attr] = red
        return (diff.model_copy(update=updates), True) if updates else (diff, False)

    return _sanitize_seq(diffs, _one)


def _sanitize_network_records(
    records: Sequence[Any], *, mask_sensitive: bool
) -> tuple[list[Any], bool]:
    spec: tuple[tuple[str, Callable[[Any], Any]], ...] = (
        ("request_headers", _redact_header_map),
        ("response_headers", _redact_header_map),
        *(
            (
                ("url", _redact_url),
                ("request_body", _redact_body),
                ("response_body", _redact_body),
                ("failure_text", _redact_inline_secrets),
                ("graphql_operation", _redact_inline_secrets),
                ("trace_id", _redact_inline_secrets),
            )
            if mask_sensitive
            else ()
        ),
    )
    return _sanitize_seq(records, lambda rec: _redact_fields(rec, spec))


def _sanitize_steps(
    working: TestEvidence,
    *,
    mask_sensitive: bool,
    keep_raw_screenshots: bool,
    externalize: bool,
    assets_path: Path | None,
    asset_prefix: str | None,
    compress_screenshots: bool | Literal["auto"],
    jpeg_quality: int,
    max_width: int,
) -> tuple[list[Any], bool]:
    new_steps: list[Any] = []
    steps_changed = False
    started_iso = working.started_at.isoformat()

    for seq_idx, step in enumerate(working.steps, start=1):
        step_updates: dict[str, Any] = {}
        action_updates: dict[str, Any] = {}
        outcome_updates: dict[str, Any] = {}

        if mask_sensitive:
            step_is_sensitive = _is_sensitive_field(
                f"{step.outcome.target_description} {step.action.reason} {step.goal}"
            )
            if step.action.text:
                red_text = (
                    "[REDACTED]"
                    if (step.action.text != "[REDACTED]" and step_is_sensitive)
                    else _redact_inline_secrets(step.action.text)
                )
                if red_text != step.action.text:
                    action_updates["text"] = red_text
            if step.action.dialog_prompt_text:
                red_prompt = (
                    "[REDACTED]"
                    if (step.action.dialog_prompt_text != "[REDACTED]" and step_is_sensitive)
                    else _redact_inline_secrets(step.action.dialog_prompt_text)
                )
                if red_prompt != step.action.dialog_prompt_text:
                    action_updates["dialog_prompt_text"] = red_prompt
            for attr, fn in (
                ("key", _redact_inline_secrets),
                ("url", _redact_url),
                ("reason", _redact_inline_secrets),
            ):
                if (val := getattr(step.action, attr)) and (red := fn(val)) != val:
                    action_updates[attr] = red
            if step.action.file_paths:
                red_paths = [
                    _redact_url(fp) if "://" in fp else _redact_inline_secrets(fp)
                    for fp in step.action.file_paths
                ]
                if red_paths != step.action.file_paths:
                    action_updates["file_paths"] = red_paths
            for attr, fn in (
                ("url_before", _redact_url),
                ("url_after", _redact_url),
                ("goal", _redact_inline_secrets),
            ):
                if (val := getattr(step, attr)) and (red := fn(val)) != val:
                    step_updates[attr] = red
            for attr, fn in (
                ("url_after", _redact_url),
                ("error", _redact_inline_secrets),
                ("target_description", _redact_inline_secrets),
            ):
                if (val := getattr(step.outcome, attr)) and (red := fn(val)) != val:
                    outcome_updates[attr] = red

        ann_b64, raw_b64, outcome_b64, shot_path = (
            step.annotated_screenshot_b64,
            step.screenshot_b64,
            step.outcome.screenshot_b64,
            step.screenshot_path,
        )
        if outcome_b64 and outcome_b64 == ann_b64:
            outcome_b64 = None
        if raw_b64 and raw_b64 in (ann_b64, outcome_b64):
            raw_b64 = None
        if not keep_raw_screenshots:
            if ann_b64:
                raw_b64 = outcome_b64 = None
            elif outcome_b64:
                raw_b64 = None

        if externalize and assets_path is not None:
            if canonical := ann_b64 or outcome_b64 or raw_b64:
                stem = _step_asset_stem(
                    working.test_name, started_iso, seq_idx, asset_prefix=asset_prefix
                )
                if (
                    rel := _write_external_asset(
                        canonical,
                        stem,
                        assets_path,
                        compress_screenshots=compress_screenshots,
                        jpeg_quality=jpeg_quality,
                        max_width=max_width,
                    )
                ) is not None:
                    shot_path, ann_b64, raw_b64, outcome_b64 = rel, None, None, None
        else:
            if ann_b64:
                ann_b64 = _maybe_compress_b64(
                    ann_b64,
                    compress_screenshots=compress_screenshots,
                    jpeg_quality=jpeg_quality,
                    max_width=max_width,
                )
            if raw_b64:
                raw_b64 = _maybe_compress_b64(
                    raw_b64,
                    compress_screenshots=compress_screenshots,
                    jpeg_quality=jpeg_quality,
                    max_width=max_width,
                )
            if outcome_b64:
                outcome_b64 = _maybe_compress_b64(
                    outcome_b64,
                    compress_screenshots=compress_screenshots,
                    jpeg_quality=jpeg_quality,
                    max_width=max_width,
                )

        for attr, new_val in (
            ("annotated_screenshot_b64", ann_b64),
            ("screenshot_b64", raw_b64),
            ("screenshot_path", shot_path),
        ):
            if new_val != getattr(step, attr):
                step_updates[attr] = new_val
        if outcome_b64 != step.outcome.screenshot_b64:
            outcome_updates["screenshot_b64"] = outcome_b64
        if action_updates:
            step_updates["action"] = step.action.model_copy(update=action_updates)
        if outcome_updates:
            step_updates["outcome"] = step.outcome.model_copy(update=outcome_updates)
        if step_updates:
            steps_changed = True
            new_steps.append(step.model_copy(update=step_updates))
        else:
            new_steps.append(step)

    return new_steps, steps_changed


def _sanitize_verification(
    ver: VerificationReport,
    *,
    mask_sensitive: bool,
    compress_screenshots: bool | Literal["auto"],
    jpeg_quality: int,
    max_width: int,
) -> tuple[VerificationReport, bool]:
    updates: dict[str, Any] = {}
    if ver.visual_diffs:
        vd, vd_ch = _sanitize_visual_diffs(
            ver.visual_diffs,
            mask_sensitive=mask_sensitive,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
        )
        if vd_ch:
            updates["visual_diffs"] = vd
    if mask_sensitive:
        inv_spec = (("message", _redact_inline_secrets), ("details", _redact_body))
        for attr, sanitizer in (
            (
                "invariant_violations",
                lambda xs: _sanitize_seq(xs, lambda iv: _redact_fields(iv, inv_spec)),
            ),
            ("network_results", _sanitize_assertion_results),
            ("assertion_results", _sanitize_assertion_results),
            ("contract_violations", _sanitize_contract_violations),
            ("sla_results", _sanitize_load_results),
            ("a11y_reports", _sanitize_a11y_reports),
            ("security_reports", _sanitize_security_reports),
            ("auth_matrix_reports", _sanitize_auth_matrix_reports),
            ("fuzz_reports", _sanitize_fuzz_reports),
            ("idempotency_reports", _sanitize_idempotency_reports),
        ):
            items = getattr(ver, attr)
            if items:
                red_items, ch = sanitizer(items)
                if ch:
                    updates[attr] = red_items
    return (ver.model_copy(update=updates), True) if updates else (ver, False)


def _prepare_evidence_for_storage(
    ev: TestEvidence,
    *,
    assets_dir: str | Path | None = None,
    asset_prefix: str | None = None,
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    screenshot_mode: Literal["all", "on-failure", "none", "off", "external"] = "all",
) -> TestEvidence:
    """Redact sensitive data, deduplicate/externalize & compress screenshots before storage."""
    working = _apply_screenshot_mode(ev, screenshot_mode)
    mask_sensitive = working.metadata.get("mask_sensitive") is not False
    keep_raw = working.metadata.get("keep_raw_screenshots") is True
    assets_path = Path(assets_dir) if assets_dir is not None else None
    externalize = screenshot_mode == "external" and assets_path is not None
    changed = working is not ev
    ev_updates: dict[str, Any] = {}

    new_net, net_ch = _sanitize_network_records(working.network, mask_sensitive=mask_sensitive)
    if net_ch:
        changed, ev_updates["network"] = True, new_net

    new_steps, steps_ch = _sanitize_steps(
        working,
        mask_sensitive=mask_sensitive,
        keep_raw_screenshots=keep_raw,
        externalize=externalize,
        assets_path=assets_path,
        asset_prefix=asset_prefix,
        compress_screenshots=compress_screenshots,
        jpeg_quality=jpeg_quality,
        max_width=max_width,
    )
    if steps_ch:
        changed, ev_updates["steps"] = True, new_steps

    if mask_sensitive:
        for attr in ("goals", "console_errors", "page_errors"):
            if (vals := getattr(working, attr)) and (
                red := [_redact_inline_secrets(v) for v in vals]
            ) != vals:
                changed, ev_updates[attr] = True, red
        ws_spec = (("url", _redact_url), ("payload", _redact_body), ("raw_text", _redact_body))
        ext_spec = (
            ("url", _redact_url),
            ("prompt", _redact_inline_secrets),
            ("schema_name", _redact_inline_secrets),
            ("raw_output", _redact_body),
            ("validated_output", _redact_body),
            ("error", _redact_inline_secrets),
        )
        exp_spec = (
            ("description", _redact_inline_secrets),
            ("url_pattern", lambda p: _redact_url(p) if "://" in p else _redact_inline_secrets(p)),
        )
        for attr, sanitizer in (
            ("ws_messages", lambda xs: _sanitize_seq(xs, lambda m: _redact_fields(m, ws_spec))),
            ("extractions", lambda xs: _sanitize_seq(xs, lambda e: _redact_fields(e, ext_spec))),
            (
                "web_vitals",
                lambda xs: _sanitize_seq(xs, lambda v: _redact_fields(v, (("url", _redact_url),))),
            ),
            ("load_results", _sanitize_load_results),
            ("contract_violations", _sanitize_contract_violations),
            ("a11y_reports", _sanitize_a11y_reports),
            ("security_reports", _sanitize_security_reports),
            ("auth_matrix_reports", _sanitize_auth_matrix_reports),
            ("fuzz_reports", _sanitize_fuzz_reports),
            ("idempotency_reports", _sanitize_idempotency_reports),
            (
                "network_expectations",
                lambda xs: _sanitize_seq(xs, lambda x: _redact_fields(x, exp_spec)),
            ),
            (
                "oracle_violations",
                lambda xs: _sanitize_seq(
                    xs,
                    lambda o: _redact_fields(
                        o,
                        (
                            ("prompt_excerpt", _redact_inline_secrets),
                            ("suggestion", _redact_inline_secrets),
                        ),
                    ),
                ),
            ),
        ):
            if items := getattr(working, attr):
                red_items, ch = sanitizer(items)
                if ch:
                    changed, ev_updates[attr] = True, red_items
        for attr in ("test_name", "error_message"):
            if (val := getattr(working, attr)) and (red_val := _redact_inline_secrets(val)) != val:
                changed, ev_updates[attr] = True, red_val
        for attr in ("metadata", "extensions"):
            if (mapping := getattr(working, attr)) and (
                red_map := _sanitize_metadata(mapping)
            ) != mapping:
                changed, ev_updates[attr] = True, red_map

    if working.visual_diffs:
        vd, vd_ch = _sanitize_visual_diffs(
            working.visual_diffs,
            mask_sensitive=mask_sensitive,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
        )
        if vd_ch:
            changed, ev_updates["visual_diffs"] = True, vd

    if working.verification is not None:
        new_ver, ver_ch = _sanitize_verification(
            working.verification,
            mask_sensitive=mask_sensitive,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
        )
        if ver_ch:
            changed, ev_updates["verification"] = True, new_ver

    return working.model_copy(update=ev_updates) if changed else working


def _sanitize_evidence_for_disk(
    ev: TestEvidence,
    *,
    assets_dir: str | Path | None = None,
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    screenshot_mode: Literal["all", "on-failure", "none", "off", "external"] = "all",
) -> TestEvidence:
    return _prepare_evidence_for_storage(
        ev,
        assets_dir=assets_dir,
        compress_screenshots=compress_screenshots,
        jpeg_quality=jpeg_quality,
        max_width=max_width,
        screenshot_mode=screenshot_mode,
    )
