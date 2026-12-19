"""JSON evidence persistence and CLI terminal summary formatting for Reinwright."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import TypeAdapter

from reinwright.redaction import (
    SENSITIVE_FIELD_RE,
)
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
    _normalize_evidences,
)
from reinwright.types import (
    A11yReport,
    AssertionResult,
    AuthMatrixReport,
    CDCContract,
    ContractViolation,
    FuzzReport,
    IdempotencyReport,
    LoadTestResult,
    MobileA11yReport,
    SecurityFinding,
    SecurityReport,
    TestEvidence,
    TestStatus,
    TokenUsage,
)

_EVIDENCE_LIST_ADAPTER: TypeAdapter[list[TestEvidence]] = TypeAdapter(list[TestEvidence])
_SENSITIVE_STEP_RE = SENSITIVE_FIELD_RE


def _redact_nested_strings(value: Any) -> Any:
    """Recursively redact sensitive keys and inline secrets without mutating *value*."""
    return _redact_body(value)


def _redact_header_map(headers: dict[str, str]) -> dict[str, str]:
    return _shared_redact_headers(headers, redact_values=True)


def _sanitize_security_findings(
    findings: Sequence[SecurityFinding],
) -> tuple[list[SecurityFinding], bool]:
    out: list[SecurityFinding] = []
    changed = False
    for f in findings:
        red_loc = _redact_inline_secrets(f.location)
        red_msg = _redact_inline_secrets(f.message)
        red_ev = _redact_inline_secrets(f.redacted_evidence)
        if red_loc != f.location or red_msg != f.message or red_ev != f.redacted_evidence:
            changed = True
            out.append(
                f.model_copy(
                    update={
                        "location": red_loc,
                        "message": red_msg,
                        "redacted_evidence": red_ev,
                    }
                )
            )
        else:
            out.append(f)
    return out, changed


def _sanitize_security_reports(
    reports: Sequence[SecurityReport],
) -> tuple[list[SecurityReport], bool]:
    out: list[SecurityReport] = []
    changed = False
    for rep in reports:
        red_url = _redact_url(rep.url)
        red_findings, f_changed = _sanitize_security_findings(rep.findings)
        if red_url != rep.url or f_changed:
            changed = True
            out.append(rep.model_copy(update={"url": red_url, "findings": red_findings}))
        else:
            out.append(rep)
    return out, changed


def _sanitize_a11y_reports(reports: Sequence[A11yReport]) -> tuple[list[A11yReport], bool]:
    out: list[A11yReport] = []
    changed = False
    for rep in reports:
        red_url = _redact_url(rep.url)
        new_viols = []
        v_changed = False
        for v in rep.violations:
            red_msg = _redact_inline_secrets(v.message)
            red_sel = _redact_inline_secrets(v.selector)
            red_snip = _redact_inline_secrets(v.html_snippet)
            if red_msg != v.message or red_sel != v.selector or red_snip != v.html_snippet:
                v_changed = True
                new_viols.append(
                    v.model_copy(
                        update={
                            "message": red_msg,
                            "selector": red_sel,
                            "html_snippet": red_snip,
                        }
                    )
                )
            else:
                new_viols.append(v)
        if red_url != rep.url or v_changed:
            changed = True
            out.append(rep.model_copy(update={"url": red_url, "violations": new_viols}))
        else:
            out.append(rep)
    return out, changed


def _sanitize_mobile_a11y_reports(
    reports: Sequence[MobileA11yReport],
) -> tuple[list[MobileA11yReport], bool]:
    out: list[MobileA11yReport] = []
    changed = False
    for rep in reports:
        red_screen = _redact_inline_secrets(rep.screen)
        new_viols = []
        v_changed = False
        for v in rep.violations:
            red_msg = _redact_inline_secrets(v.message)
            red_sug = _redact_inline_secrets(v.suggestion)
            red_el_id = _redact_inline_secrets(v.element_id)
            red_el_cls = _redact_inline_secrets(v.element_class)
            if (
                red_msg != v.message
                or red_sug != v.suggestion
                or red_el_id != v.element_id
                or red_el_cls != v.element_class
            ):
                v_changed = True
                new_viols.append(
                    v.model_copy(
                        update={
                            "message": red_msg,
                            "suggestion": red_sug,
                            "element_id": red_el_id,
                            "element_class": red_el_cls,
                        }
                    )
                )
            else:
                new_viols.append(v)
        if red_screen != rep.screen or v_changed:
            changed = True
            out.append(rep.model_copy(update={"screen": red_screen, "violations": new_viols}))
        else:
            out.append(rep)
    return out, changed


def _sanitize_contract_violations(
    violations: Sequence[ContractViolation],
) -> tuple[list[ContractViolation], bool]:
    out: list[ContractViolation] = []
    changed = False
    for cv in violations:
        red_ep = _redact_url(cv.endpoint) if cv.endpoint else cv.endpoint
        red_path = _redact_inline_secrets(cv.path)
        red_msg = _redact_inline_secrets(cv.message)
        red_exp = _redact_body(cv.expected)
        red_act = _redact_body(cv.actual)
        if (
            red_ep != cv.endpoint
            or red_path != cv.path
            or red_msg != cv.message
            or red_exp != cv.expected
            or red_act != cv.actual
        ):
            changed = True
            out.append(
                cv.model_copy(
                    update={
                        "endpoint": red_ep,
                        "path": red_path,
                        "message": red_msg,
                        "expected": red_exp,
                        "actual": red_act,
                    }
                )
            )
        else:
            out.append(cv)
    return out, changed


def _sanitize_assertion_results(
    results: Sequence[AssertionResult],
) -> tuple[list[AssertionResult], bool]:
    out: list[AssertionResult] = []
    changed = False
    for r in results:
        red_name = _redact_inline_secrets(r.name)
        red_msg = _redact_inline_secrets(r.message)
        red_exp = _redact_body(r.expected)
        red_act = _redact_body(r.actual)
        if (
            red_name != r.name
            or red_msg != r.message
            or red_exp != r.expected
            or red_act != r.actual
        ):
            changed = True
            out.append(
                r.model_copy(
                    update={
                        "name": red_name,
                        "message": red_msg,
                        "expected": red_exp,
                        "actual": red_act,
                    }
                )
            )
        else:
            out.append(r)
    return out, changed


def _sanitize_auth_matrix_reports(
    reports: Sequence[AuthMatrixReport],
) -> tuple[list[AuthMatrixReport], bool]:
    out: list[AuthMatrixReport] = []
    changed = False
    for rep in reports:
        rep_updates: dict[str, Any] = {}
        for attr in ("results", "violations"):
            items = getattr(rep, attr)
            new_items = []
            items_changed = False
            for item in items:
                red_case = _redact_inline_secrets(item.case_name)
                red_path = _redact_url(item.path)
                red_msg = _redact_inline_secrets(item.message)
                red_hdrs = _redact_header_map(item.redacted_request_headers)
                if (
                    red_case != item.case_name
                    or red_path != item.path
                    or red_msg != item.message
                    or red_hdrs != item.redacted_request_headers
                ):
                    items_changed = True
                    new_items.append(
                        item.model_copy(
                            update={
                                "case_name": red_case,
                                "path": red_path,
                                "message": red_msg,
                                "redacted_request_headers": red_hdrs,
                            }
                        )
                    )
                else:
                    new_items.append(item)
            if items_changed:
                rep_updates[attr] = new_items
        red_sec, sec_changed = _sanitize_security_findings(rep.security_findings)
        if sec_changed:
            rep_updates["security_findings"] = red_sec
        if rep_updates:
            changed = True
            out.append(rep.model_copy(update=rep_updates))
        else:
            out.append(rep)
    return out, changed


def _sanitize_fuzz_reports(reports: Sequence[FuzzReport]) -> tuple[list[FuzzReport], bool]:
    out: list[FuzzReport] = []
    changed = False
    for rep in reports:
        rep_updates: dict[str, Any] = {}
        red_endpoints = [_redact_url(ep) for ep in rep.endpoints_tested]
        if red_endpoints != rep.endpoints_tested:
            rep_updates["endpoints_tested"] = red_endpoints
        new_findings = []
        f_changed = False
        for f in rep.findings:
            red_path = _redact_url(f.path)
            red_mut = _redact_inline_secrets(f.mutation)
            red_field_path = _redact_inline_secrets(f.field_path)
            red_msg = _redact_inline_secrets(f.message)
            red_payload = _redact_body(f.redacted_payload)
            red_excerpt = _redact_inline_secrets(f.response_excerpt)
            if (
                red_path != f.path
                or red_mut != f.mutation
                or red_field_path != f.field_path
                or red_msg != f.message
                or red_payload != f.redacted_payload
                or red_excerpt != f.response_excerpt
            ):
                f_changed = True
                new_findings.append(
                    f.model_copy(
                        update={
                            "path": red_path,
                            "mutation": red_mut,
                            "field_path": red_field_path,
                            "message": red_msg,
                            "redacted_payload": red_payload,
                            "response_excerpt": red_excerpt,
                        }
                    )
                )
            else:
                new_findings.append(f)
        if f_changed:
            rep_updates["findings"] = new_findings
        red_sec, sec_changed = _sanitize_security_findings(rep.security_findings)
        if sec_changed:
            rep_updates["security_findings"] = red_sec
        if rep_updates:
            changed = True
            out.append(rep.model_copy(update=rep_updates))
        else:
            out.append(rep)
    return out, changed


def _sanitize_idempotency_reports(
    reports: Sequence[IdempotencyReport],
) -> tuple[list[IdempotencyReport], bool]:
    out: list[IdempotencyReport] = []
    changed = False
    for rep in reports:
        red_path = _redact_url(rep.path)
        red_msg = _redact_inline_secrets(rep.message)
        red_key = (
            _redact_inline_secrets(rep.idempotency_key)
            if rep.idempotency_key is not None
            else None
        )
        red_uids = [_redact_inline_secrets(uid) for uid in rep.unique_ids]
        if (
            red_path != rep.path
            or red_msg != rep.message
            or red_key != rep.idempotency_key
            or red_uids != rep.unique_ids
        ):
            changed = True
            out.append(
                rep.model_copy(
                    update={
                        "path": red_path,
                        "message": red_msg,
                        "idempotency_key": red_key,
                        "unique_ids": red_uids,
                    }
                )
            )
        else:
            out.append(rep)
    return out, changed


def _sanitize_load_results(
    results: Sequence[LoadTestResult],
) -> tuple[list[LoadTestResult], bool]:
    out: list[LoadTestResult] = []
    changed = False
    for res in results:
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
            changed = True
            out.append(
                res.model_copy(
                    update={
                        "name": red_name,
                        "sla_violations": red_viols,
                        "error_buckets": red_buckets,
                    }
                )
            )
        else:
            out.append(res)
    return out, changed


def _sanitize_cdc_contracts(
    contracts: Sequence[CDCContract],
) -> tuple[list[CDCContract], bool]:
    out: list[CDCContract] = []
    changed = False
    for contract in contracts:
        red_consumer = _redact_inline_secrets(contract.consumer)
        red_provider = _redact_inline_secrets(contract.provider)
        red_version = _redact_inline_secrets(contract.version)
        new_interactions = []
        inter_changed = False
        for inter in contract.interactions:
            red_desc = _redact_inline_secrets(inter.description)
            red_path = _redact_url(inter.path)
            red_query = _redact_body(inter.query) if inter.query else inter.query
            red_req_h = _redact_header_map(inter.request_headers)
            red_resp_h = _redact_header_map(inter.response_headers)
            red_req_body = (
                _redact_body(inter.request_body) if inter.request_body is not None else None
            )
            red_resp_body = (
                _redact_body(inter.response_body) if inter.response_body is not None else None
            )
            if (
                red_desc != inter.description
                or red_path != inter.path
                or red_query != inter.query
                or red_req_h != inter.request_headers
                or red_resp_h != inter.response_headers
                or red_req_body != inter.request_body
                or red_resp_body != inter.response_body
            ):
                inter_changed = True
                new_interactions.append(
                    inter.model_copy(
                        update={
                            "description": red_desc,
                            "path": red_path,
                            "query": red_query,
                            "request_headers": red_req_h,
                            "response_headers": red_resp_h,
                            "request_body": red_req_body,
                            "response_body": red_resp_body,
                        }
                    )
                )
            else:
                new_interactions.append(inter)
        if (
            red_consumer != contract.consumer
            or red_provider != contract.provider
            or red_version != contract.version
            or inter_changed
        ):
            changed = True
            out.append(
                contract.model_copy(
                    update={
                        "consumer": red_consumer,
                        "provider": red_provider,
                        "version": red_version,
                        "interactions": new_interactions,
                    }
                )
            )
        else:
            out.append(contract)
    return out, changed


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
    out: dict[str, Any] = {}
    for k, v in metadata.items():
        if isinstance(k, str) and _is_sensitive_key(k):
            out[k] = "[REDACTED]"
        else:
            out[k] = _sanitize_metadata_value(v)
    return out


def _sanitize_evidence_for_disk(
    ev: TestEvidence,
    *,
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    screenshot_mode: Literal["all", "on-failure", "none", "off", "external"] = "all",
) -> TestEvidence:
    """Redact sensitive data, deduplicate & compress screenshots before writing JSON."""
    working = _apply_screenshot_mode(ev, screenshot_mode)
    mask_sensitive = working.metadata.get("mask_sensitive") is not False
    keep_raw_screenshots = working.metadata.get("keep_raw_screenshots") is True
    changed = working is not ev
    ev_updates: dict[str, Any] = {}

    new_network = []
    net_changed = False
    for rec in working.network:
        rec_updates: dict[str, Any] = {}
        req_h = _redact_header_map(rec.request_headers)
        resp_h = _redact_header_map(rec.response_headers)
        if req_h != rec.request_headers:
            rec_updates["request_headers"] = req_h
        if resp_h != rec.response_headers:
            rec_updates["response_headers"] = resp_h
        if mask_sensitive:
            red_url = _redact_url(rec.url)
            if red_url != rec.url:
                rec_updates["url"] = red_url
            if rec.request_body is not None:
                red_req_body = _redact_body(rec.request_body)
                if red_req_body != rec.request_body:
                    rec_updates["request_body"] = red_req_body
            if rec.response_body is not None:
                red_resp_body = _redact_body(rec.response_body)
                if red_resp_body != rec.response_body:
                    rec_updates["response_body"] = red_resp_body
            if rec.failure_text:
                red_fail = _redact_inline_secrets(rec.failure_text)
                if red_fail != rec.failure_text:
                    rec_updates["failure_text"] = red_fail
            if rec.graphql_operation:
                red_gql = _redact_inline_secrets(rec.graphql_operation)
                if red_gql != rec.graphql_operation:
                    rec_updates["graphql_operation"] = red_gql
            if rec.trace_id:
                red_trace = _redact_inline_secrets(rec.trace_id)
                if red_trace != rec.trace_id:
                    rec_updates["trace_id"] = red_trace
        if rec_updates:
            net_changed = True
            new_network.append(rec.model_copy(update=rec_updates))
        else:
            new_network.append(rec)
    if net_changed:
        changed = True
        ev_updates["network"] = new_network

    new_steps = []
    steps_changed = False
    for step in working.steps:
        step_updates: dict[str, Any] = {}
        action_updates: dict[str, Any] = {}
        outcome_updates: dict[str, Any] = {}

        if mask_sensitive:
            step_context = f"{step.outcome.target_description} {step.action.reason} {step.goal}"
            step_is_sensitive = _is_sensitive_field(step_context)
            if (
                step.action.text
                and step.action.text != "[REDACTED]"
                and step_is_sensitive
            ):
                action_updates["text"] = "[REDACTED]"
            elif step.action.text:
                red_text = _redact_inline_secrets(step.action.text)
                if red_text != step.action.text:
                    action_updates["text"] = red_text
            if step.action.key:
                red_key = _redact_inline_secrets(step.action.key)
                if red_key != step.action.key:
                    action_updates["key"] = red_key
            if step.action.url:
                red_act_url = _redact_url(step.action.url)
                if red_act_url != step.action.url:
                    action_updates["url"] = red_act_url
            if step.action.reason:
                red_reason = _redact_inline_secrets(step.action.reason)
                if red_reason != step.action.reason:
                    action_updates["reason"] = red_reason
            if step.action.file_paths:
                red_paths = [
                    _redact_url(fp) if "://" in fp else _redact_inline_secrets(fp)
                    for fp in step.action.file_paths
                ]
                if red_paths != step.action.file_paths:
                    action_updates["file_paths"] = red_paths
            if step.action.dialog_prompt_text:
                if step.action.dialog_prompt_text != "[REDACTED]" and step_is_sensitive:
                    action_updates["dialog_prompt_text"] = "[REDACTED]"
                else:
                    red_prompt = _redact_inline_secrets(step.action.dialog_prompt_text)
                    if red_prompt != step.action.dialog_prompt_text:
                        action_updates["dialog_prompt_text"] = red_prompt
            if step.url_before:
                red_before = _redact_url(step.url_before)
                if red_before != step.url_before:
                    step_updates["url_before"] = red_before
            if step.url_after:
                red_after = _redact_url(step.url_after)
                if red_after != step.url_after:
                    step_updates["url_after"] = red_after
            if step.goal:
                red_goal = _redact_inline_secrets(step.goal)
                if red_goal != step.goal:
                    step_updates["goal"] = red_goal
            if step.outcome.url_after:
                red_out_url = _redact_url(step.outcome.url_after)
                if red_out_url != step.outcome.url_after:
                    outcome_updates["url_after"] = red_out_url
            if step.outcome.error:
                red_out_err = _redact_inline_secrets(step.outcome.error)
                if red_out_err != step.outcome.error:
                    outcome_updates["error"] = red_out_err
            if step.outcome.target_description:
                red_target_desc = _redact_inline_secrets(step.outcome.target_description)
                if red_target_desc != step.outcome.target_description:
                    outcome_updates["target_description"] = red_target_desc

        ann_b64 = step.annotated_screenshot_b64
        raw_b64 = step.screenshot_b64
        outcome_b64 = step.outcome.screenshot_b64

        # Deduplicate screenshots: drop raw & outcome duplicates when annotated exists
        if ann_b64 and not keep_raw_screenshots:
            raw_b64 = None
            outcome_b64 = None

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

        if ann_b64 != step.annotated_screenshot_b64:
            step_updates["annotated_screenshot_b64"] = ann_b64
        if raw_b64 != step.screenshot_b64:
            step_updates["screenshot_b64"] = raw_b64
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
    if steps_changed:
        changed = True
        ev_updates["steps"] = new_steps

    if mask_sensitive:
        if working.goals:
            red_goals = [_redact_inline_secrets(g) for g in working.goals]
            if red_goals != working.goals:
                changed = True
                ev_updates["goals"] = red_goals

        if working.console_errors:
            red_console = [_redact_inline_secrets(e) for e in working.console_errors]
            if red_console != working.console_errors:
                changed = True
                ev_updates["console_errors"] = red_console

        if working.page_errors:
            red_page_errs = [_redact_inline_secrets(e) for e in working.page_errors]
            if red_page_errs != working.page_errors:
                changed = True
                ev_updates["page_errors"] = red_page_errs

        if working.ws_messages:
            new_ws = []
            ws_changed = False
            for msg in working.ws_messages:
                red_ws_url = _redact_url(msg.url)
                red_ws_payload = _redact_body(msg.payload) if msg.payload is not None else None
                red_ws_raw = _redact_body(msg.raw_text) if msg.raw_text else msg.raw_text
                if (
                    red_ws_url != msg.url
                    or red_ws_payload != msg.payload
                    or red_ws_raw != msg.raw_text
                ):
                    ws_changed = True
                    new_ws.append(
                        msg.model_copy(
                            update={
                                "url": red_ws_url,
                                "payload": red_ws_payload,
                                "raw_text": red_ws_raw,
                            }
                        )
                    )
                else:
                    new_ws.append(msg)
            if ws_changed:
                changed = True
                ev_updates["ws_messages"] = new_ws

        if working.extractions:
            new_exts = []
            ext_changed = False
            for ext in working.extractions:
                red_url = _redact_url(ext.url)
                red_prompt = _redact_inline_secrets(ext.prompt)
                red_schema = _redact_inline_secrets(ext.schema_name)
                red_raw = _redact_body(ext.raw_output)
                red_val = _redact_body(ext.validated_output)
                red_err = _redact_inline_secrets(ext.error) if ext.error else ext.error
                if (
                    red_url != ext.url
                    or red_prompt != ext.prompt
                    or red_schema != ext.schema_name
                    or red_raw != ext.raw_output
                    or red_val != ext.validated_output
                    or red_err != ext.error
                ):
                    ext_changed = True
                    new_exts.append(
                        ext.model_copy(
                            update={
                                "url": red_url,
                                "prompt": red_prompt,
                                "schema_name": red_schema,
                                "raw_output": red_raw,
                                "validated_output": red_val,
                                "error": red_err,
                            }
                        )
                    )
                else:
                    new_exts.append(ext)
            if ext_changed:
                changed = True
                ev_updates["extractions"] = new_exts

        if working.web_vitals:
            new_vitals = []
            vitals_changed = False
            for vital in working.web_vitals:
                red_v_url = _redact_url(vital.url)
                if red_v_url != vital.url:
                    vitals_changed = True
                    new_vitals.append(vital.model_copy(update={"url": red_v_url}))
                else:
                    new_vitals.append(vital)
            if vitals_changed:
                changed = True
                ev_updates["web_vitals"] = new_vitals

        if working.load_results:
            red_load, load_changed = _sanitize_load_results(working.load_results)
            if load_changed:
                changed = True
                ev_updates["load_results"] = red_load

        if working.contract_violations:
            red_contracts, c_changed = _sanitize_contract_violations(working.contract_violations)
            if c_changed:
                changed = True
                ev_updates["contract_violations"] = red_contracts

        if working.a11y_reports:
            red_a11y, a_changed = _sanitize_a11y_reports(working.a11y_reports)
            if a_changed:
                changed = True
                ev_updates["a11y_reports"] = red_a11y

        if working.mobile_a11y_reports:
            red_ma11y, ma_changed = _sanitize_mobile_a11y_reports(working.mobile_a11y_reports)
            if ma_changed:
                changed = True
                ev_updates["mobile_a11y_reports"] = red_ma11y

        if working.security_reports:
            red_sec, s_changed = _sanitize_security_reports(working.security_reports)
            if s_changed:
                changed = True
                ev_updates["security_reports"] = red_sec

        if working.auth_matrix_reports:
            red_auth, am_changed = _sanitize_auth_matrix_reports(working.auth_matrix_reports)
            if am_changed:
                changed = True
                ev_updates["auth_matrix_reports"] = red_auth

        if working.fuzz_reports:
            red_fuzz, fz_changed = _sanitize_fuzz_reports(working.fuzz_reports)
            if fz_changed:
                changed = True
                ev_updates["fuzz_reports"] = red_fuzz

        if working.idempotency_reports:
            red_idem, id_changed = _sanitize_idempotency_reports(working.idempotency_reports)
            if id_changed:
                changed = True
                ev_updates["idempotency_reports"] = red_idem

    new_visual_diffs = []
    diffs_changed = False
    for diff in working.visual_diffs:
        diff_updates: dict[str, Any] = {}
        if diff.diff_image_b64:
            comp_diff = _maybe_compress_b64(
                diff.diff_image_b64,
                compress_screenshots=compress_screenshots,
                jpeg_quality=jpeg_quality,
                max_width=max_width,
            )
            if comp_diff != diff.diff_image_b64:
                diff_updates["diff_image_b64"] = comp_diff
        if mask_sensitive:
            if diff.name:
                red_name = _redact_inline_secrets(diff.name)
                if red_name != diff.name:
                    diff_updates["name"] = red_name
            if diff.baseline_path:
                red_bp = _redact_inline_secrets(diff.baseline_path)
                if red_bp != diff.baseline_path:
                    diff_updates["baseline_path"] = red_bp
            if diff.message:
                red_msg = _redact_inline_secrets(diff.message)
                if red_msg != diff.message:
                    diff_updates["message"] = red_msg
        if diff_updates:
            diffs_changed = True
            new_visual_diffs.append(diff.model_copy(update=diff_updates))
        else:
            new_visual_diffs.append(diff)
    if diffs_changed:
        changed = True
        ev_updates["visual_diffs"] = new_visual_diffs

    if working.verification is not None:
        ver = working.verification
        ver_updates: dict[str, Any] = {}
        if ver.visual_diffs:
            ver_diffs = []
            ver_diffs_changed = False
            for diff in ver.visual_diffs:
                diff_updates = {}
                if diff.diff_image_b64:
                    comp_diff = _maybe_compress_b64(
                        diff.diff_image_b64,
                        compress_screenshots=compress_screenshots,
                        jpeg_quality=jpeg_quality,
                        max_width=max_width,
                    )
                    if comp_diff != diff.diff_image_b64:
                        diff_updates["diff_image_b64"] = comp_diff
                if mask_sensitive:
                    if diff.name:
                        red_name = _redact_inline_secrets(diff.name)
                        if red_name != diff.name:
                            diff_updates["name"] = red_name
                    if diff.baseline_path:
                        red_bp = _redact_inline_secrets(diff.baseline_path)
                        if red_bp != diff.baseline_path:
                            diff_updates["baseline_path"] = red_bp
                    if diff.message:
                        red_msg = _redact_inline_secrets(diff.message)
                        if red_msg != diff.message:
                            diff_updates["message"] = red_msg
                if diff_updates:
                    ver_diffs_changed = True
                    ver_diffs.append(diff.model_copy(update=diff_updates))
                else:
                    ver_diffs.append(diff)
            if ver_diffs_changed:
                ver_updates["visual_diffs"] = ver_diffs

        if mask_sensitive:
            if ver.invariant_violations:
                ver_invs = []
                ver_invs_changed = False
                for inv in ver.invariant_violations:
                    red_msg = _redact_inline_secrets(inv.message)
                    red_details = _redact_body(inv.details) if inv.details else inv.details
                    if red_msg != inv.message or red_details != inv.details:
                        ver_invs_changed = True
                        ver_invs.append(
                            inv.model_copy(update={"message": red_msg, "details": red_details})
                        )
                    else:
                        ver_invs.append(inv)
                if ver_invs_changed:
                    ver_updates["invariant_violations"] = ver_invs

            if ver.network_results:
                red_nr, nr_changed = _sanitize_assertion_results(ver.network_results)
                if nr_changed:
                    ver_updates["network_results"] = red_nr

            if ver.assertion_results:
                red_ar, ar_changed = _sanitize_assertion_results(ver.assertion_results)
                if ar_changed:
                    ver_updates["assertion_results"] = red_ar

            if ver.contract_violations:
                red_cv, cv_changed = _sanitize_contract_violations(ver.contract_violations)
                if cv_changed:
                    ver_updates["contract_violations"] = red_cv

            if ver.sla_results:
                red_sla, sla_changed = _sanitize_load_results(ver.sla_results)
                if sla_changed:
                    ver_updates["sla_results"] = red_sla

            if ver.a11y_reports:
                red_a11y, a_changed = _sanitize_a11y_reports(ver.a11y_reports)
                if a_changed:
                    ver_updates["a11y_reports"] = red_a11y

            if ver.mobile_a11y_reports:
                red_ma11y, ma_changed = _sanitize_mobile_a11y_reports(ver.mobile_a11y_reports)
                if ma_changed:
                    ver_updates["mobile_a11y_reports"] = red_ma11y

            if ver.security_reports:
                red_sec, s_changed = _sanitize_security_reports(ver.security_reports)
                if s_changed:
                    ver_updates["security_reports"] = red_sec

            if ver.auth_matrix_reports:
                red_auth, am_changed = _sanitize_auth_matrix_reports(ver.auth_matrix_reports)
                if am_changed:
                    ver_updates["auth_matrix_reports"] = red_auth

            if ver.fuzz_reports:
                red_fuzz, fz_changed = _sanitize_fuzz_reports(ver.fuzz_reports)
                if fz_changed:
                    ver_updates["fuzz_reports"] = red_fuzz

            if ver.idempotency_reports:
                red_idem, id_changed = _sanitize_idempotency_reports(ver.idempotency_reports)
                if id_changed:
                    ver_updates["idempotency_reports"] = red_idem

        if ver_updates:
            changed = True
            ev_updates["verification"] = ver.model_copy(update=ver_updates)

    if mask_sensitive:
        red_test_name = _redact_inline_secrets(working.test_name)
        if red_test_name != working.test_name:
            changed = True
            ev_updates["test_name"] = red_test_name

        if working.metadata:
            red_metadata = _sanitize_metadata(working.metadata)
            if red_metadata != working.metadata:
                changed = True
                ev_updates["metadata"] = red_metadata

        if working.cdc_contracts:
            red_cdc, cdc_changed = _sanitize_cdc_contracts(working.cdc_contracts)
            if cdc_changed:
                changed = True
                ev_updates["cdc_contracts"] = red_cdc

        if working.network_expectations:
            new_exps = []
            exps_changed = False
            for exp in working.network_expectations:
                red_desc = _redact_inline_secrets(exp.description)
                red_pat = _redact_url(exp.url_pattern) if "://" in exp.url_pattern else _redact_inline_secrets(exp.url_pattern)
                if red_desc != exp.description or red_pat != exp.url_pattern:
                    exps_changed = True
                    new_exps.append(
                        exp.model_copy(update={"description": red_desc, "url_pattern": red_pat})
                    )
                else:
                    new_exps.append(exp)
            if exps_changed:
                changed = True
                ev_updates["network_expectations"] = new_exps

    if mask_sensitive and working.error_message:
        red_err = _redact_inline_secrets(working.error_message)
        if red_err != working.error_message:
            changed = True
            ev_updates["error_message"] = red_err

    new_app_logs = []
    app_logs_changed = False
    for log in working.app_logs:
        red_msg = _redact_inline_secrets(log.message) if mask_sensitive else log.message
        red_tag = _redact_inline_secrets(log.tag) if mask_sensitive else log.tag
        if red_msg != log.message or red_tag != log.tag:
            app_logs_changed = True
            new_app_logs.append(log.model_copy(update={"message": red_msg, "tag": red_tag}))
        else:
            new_app_logs.append(log)
    if app_logs_changed:
        changed = True
        ev_updates["app_logs"] = new_app_logs

    new_oracle_violations = []
    oracle_changed = False
    for event in working.oracle_violations:
        red_excerpt = (
            _redact_inline_secrets(event.prompt_excerpt) if mask_sensitive else event.prompt_excerpt
        )
        red_suggestion = (
            _redact_inline_secrets(event.suggestion) if mask_sensitive else event.suggestion
        )
        if red_excerpt != event.prompt_excerpt or red_suggestion != event.suggestion:
            oracle_changed = True
            new_oracle_violations.append(
                event.model_copy(
                    update={"prompt_excerpt": red_excerpt, "suggestion": red_suggestion}
                )
            )
        else:
            new_oracle_violations.append(event)
    if oracle_changed:
        changed = True
        ev_updates["oracle_violations"] = new_oracle_violations

    if not changed:
        return working
    return working.model_copy(update=ev_updates)


def _format_duration(duration_ms: float) -> str:
    if duration_ms < 1000.0:
        return f"{duration_ms:.0f}ms"
    seconds = duration_ms / 1000.0
    if seconds < 60.0:
        return f"{seconds:.2f}s"
    minutes, rem = divmod(seconds, 60.0)
    return f"{int(minutes)}m {rem:.1f}s"


def _is_zero_trust_violation(ev: TestEvidence) -> bool:
    if ev.verification is None:
        return False
    return not ev.verification.passed


def _dedup_items(primary: Sequence[Any], secondary: Sequence[Any]) -> list[Any]:
    seen: set[str] = set()
    merged: list[Any] = []
    for item in (*primary, *secondary):
        key = item.model_dump_json() if hasattr(item, "model_dump_json") else repr(item)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _ev_token_usage(ev: TestEvidence) -> TokenUsage:
    if ev.token_usage is not None:
        return ev.token_usage
    prompt = 0
    completion = 0
    total = 0
    cost = 0.0
    cache_creation = 0
    cache_read = 0
    usages: list[TokenUsage] = [s.token_usage for s in ev.steps if s.token_usage is not None]
    usages.extend(e.token_usage for e in ev.extractions if e.token_usage is not None)
    for tu in usages:
        prompt += tu.prompt_tokens
        completion += tu.completion_tokens
        total += tu.total_tokens or (tu.prompt_tokens + tu.completion_tokens)
        cost += tu.cost_usd
        cache_creation += tu.cache_creation_tokens
        cache_read += tu.cache_read_tokens
    return TokenUsage(
        prompt_tokens=prompt,
        completion_tokens=completion,
        total_tokens=total,
        cost_usd=cost,
        cache_creation_tokens=cache_creation,
        cache_read_tokens=cache_read,
    )


def save_evidence(
    evidence: TestEvidence | Sequence[TestEvidence],
    path: str | Path,
    *,
    compress_screenshots: bool | Literal["auto"] = "auto",
    jpeg_quality: int = _DEFAULT_JPEG_QUALITY,
    max_width: int = _DEFAULT_MAX_WIDTH,
    screenshot_mode: Literal["all", "on-failure", "none", "off", "external"] = "all",
) -> Path:
    """Serialize one or more `TestEvidence` records to indented JSON.

    Creates parent directories if they do not exist and returns the resolved path.
    """
    items = [
        _sanitize_evidence_for_disk(
            ev,
            compress_screenshots=compress_screenshots,
            jpeg_quality=jpeg_quality,
            max_width=max_width,
            screenshot_mode=screenshot_mode,
        )
        for ev in _normalize_evidences(evidence)
    ]
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = _EVIDENCE_LIST_ADAPTER.dump_json(items, indent=2)
    out_path.write_bytes(payload)
    return out_path.resolve()


def _load_single_json_file(file_path: Path) -> list[TestEvidence]:
    raw_text = file_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    if isinstance(data, list):
        return _EVIDENCE_LIST_ADAPTER.validate_python(data)
    if isinstance(data, dict):
        if "evidences" in data and isinstance(data["evidences"], list):
            return _EVIDENCE_LIST_ADAPTER.validate_python(data["evidences"])
        if "tests" in data and isinstance(data["tests"], list):
            return _EVIDENCE_LIST_ADAPTER.validate_python(data["tests"])
        return [TestEvidence.model_validate(data)]
    raise ValueError(f"Unsupported evidence JSON root in {file_path}: expected object or array.")


def load_evidence(path: str | Path) -> list[TestEvidence]:
    """Load `TestEvidence` records from a JSON file or directory of JSON files.

    Accepts:
    - A single `TestEvidence` JSON object file
    - A JSON array of `TestEvidence` objects
    - A directory containing `*.json` evidence files
    """
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Evidence path does not exist: {target}")

    if target.is_dir():
        collected: list[TestEvidence] = []
        for json_file in sorted(target.glob("*.json")):
            collected.extend(_load_single_json_file(json_file))
        return collected

    return _load_single_json_file(target)


def format_terminal_summary(
    evidences: TestEvidence | Sequence[TestEvidence],
    *,
    report_path: str | Path | None = None,
) -> str:
    """Format a concise, readable terminal summary for pytest and CLI output."""
    items = _normalize_evidences(evidences)
    if not items:
        lines = [
            "Reinwright Evidence Summary (AI Drives, Human Judges)",
            "  No test evidence recorded.",
        ]
        if report_path is not None:
            lines.append(f"  HTML Report: {Path(report_path).resolve()}")
        return "\n".join(lines)

    total = len(items)
    zt_violations = sum(1 for ev in items if _is_zero_trust_violation(ev))
    passed = sum(
        1 for ev in items if ev.status == TestStatus.PASSED and not _is_zero_trust_violation(ev)
    )
    errors = sum(1 for ev in items if ev.status == TestStatus.ERROR)
    skipped = sum(
        1 for ev in items if ev.status == TestStatus.SKIPPED and not _is_zero_trust_violation(ev)
    )
    failed = sum(
        1
        for ev in items
        if ev.status == TestStatus.FAILED
        or (_is_zero_trust_violation(ev) and ev.status != TestStatus.ERROR)
    )
    total_steps = sum(len(ev.steps) for ev in items)
    total_network = sum(len(ev.network) for ev in items)
    total_duration_ms = sum(ev.duration_ms for ev in items)

    usages = [_ev_token_usage(ev) for ev in items]
    total_tokens = sum(u.total_tokens for u in usages)
    total_cost_usd = sum(u.cost_usd for u in usages)
    total_cache_creation = sum(u.cache_creation_tokens for u in usages)
    total_cache_read = sum(u.cache_read_tokens for u in usages)
    cache_hits = sum(1 for ev in items for s in ev.steps if s.from_cache)
    healed_steps = sum(1 for ev in items for s in ev.steps if s.healed)

    a11y_reports: list[A11yReport] = []
    mobile_a11y_reports: list[MobileA11yReport] = []
    sec_reports: list[SecurityReport] = []
    sla_results: list[LoadTestResult] = []
    for ev in items:
        a11y_reports.extend(
            _dedup_items(
                ev.a11y_reports,
                ev.verification.a11y_reports if ev.verification is not None else (),
            )
        )
        mobile_a11y_reports.extend(
            _dedup_items(
                ev.mobile_a11y_reports,
                ev.verification.mobile_a11y_reports if ev.verification is not None else (),
            )
        )
        sec_reports.extend(
            _dedup_items(
                ev.security_reports,
                ev.verification.security_reports if ev.verification is not None else (),
            )
        )
        sla_results.extend(
            _dedup_items(
                ev.load_results,
                ev.verification.sla_results if ev.verification is not None else (),
            )
        )

    skipped_part = f" | {skipped} skipped" if skipped > 0 else ""
    lines = [
        "=" * 72,
        "Reinwright Zero-Trust Evidence Summary (AI Drives, Human Judges)",
        "=" * 72,
        (
            f"Tests: {total} total | {passed} passed | {failed} failed | {errors} error"
            f"{skipped_part} | Zero-Trust violations: {zt_violations}"
        ),
        (
            f"Activity: {total_steps} AI steps | {total_network} network calls"
            f" | Duration: {_format_duration(total_duration_ms)}"
        ),
    ]

    if (
        total_tokens > 0
        or total_cost_usd > 0
        or total_cache_creation > 0
        or total_cache_read > 0
        or cache_hits > 0
        or healed_steps > 0
    ):
        prompt_cache_part = ""
        if total_cache_creation > 0 or total_cache_read > 0:
            prompt_cache_part = (
                f" | Prompt cache: {total_cache_read} read / {total_cache_creation} created"
            )
        lines.append(
            f"LLM Cost: {total_tokens} tokens (${total_cost_usd:.4f})"
            f"{prompt_cache_part}"
            f" | Cache hits: {cache_hits} | Healed: {healed_steps}"
        )

    if a11y_reports or mobile_a11y_reports or sec_reports:
        a11y_violations = sum(len(r.violations) for r in a11y_reports)
        mobile_a11y_violations = sum(len(r.violations) for r in mobile_a11y_reports)
        sec_findings = sum(len(r.findings) for r in sec_reports)
        mobile_part = (
            f" | Mobile A11y {len(mobile_a11y_reports)} audit(s) ({mobile_a11y_violations} violation(s))"
            if mobile_a11y_reports
            else ""
        )
        lines.append(
            f"Audits: A11y {len(a11y_reports)} audit(s) ({a11y_violations} violation(s))"
            f"{mobile_part}"
            f" | Security {len(sec_reports)} audit(s) ({sec_findings} finding(s))"
        )

    if sla_results:
        sla_passed = sum(1 for r in sla_results if r.sla_passed)
        max_p95 = max((r.p95_ms for r in sla_results), default=0.0)
        lines.append(
            f"SLA / Load: {sla_passed}/{len(sla_results)} passed | Peak p95: {max_p95:.1f}ms"
        )

    lines.append("-" * 72)

    for ev in items:
        zt_failed = _is_zero_trust_violation(ev)
        if ev.status == TestStatus.PASSED and not zt_failed:
            badge = "PASS"
        elif zt_failed:
            badge = "ZERO-TRUST FAIL"
        elif ev.status == TestStatus.SKIPPED:
            badge = "SKIP"
        elif ev.status == TestStatus.ERROR:
            badge = "ERROR"
        else:
            badge = "FAIL"

        inv_count = len(ev.verification.invariant_violations) if ev.verification is not None else 0
        checks_total = 0
        checks_passed = 0
        if ev.verification is not None:
            all_checks = [
                *ev.verification.network_results,
                *ev.verification.assertion_results,
            ]
            checks_total = len(all_checks)
            checks_passed = sum(1 for c in all_checks if c.passed)

        lines.append(
            f"[{badge}] {_redact_inline_secrets(ev.test_name)}"
            f"  (steps={len(ev.steps)}, checks={checks_passed}/{checks_total},"
            f" net={len(ev.network)}, invariants_broken={inv_count},"
            f" {_format_duration(ev.duration_ms)})"
        )

        failure_lines: list[str] = []
        if ev.verification is not None:
            failure_lines.extend(ev.verification.all_failures)
        if ev.error_message and ev.error_message not in failure_lines:
            failure_lines.append(ev.error_message)

        for failure in failure_lines:
            safe_failure = _redact_inline_secrets(failure)
            first_line = safe_failure.splitlines()[0] if safe_failure.splitlines() else safe_failure
            lines.append(f"    -> {first_line}")

    lines.append("-" * 72)
    if report_path is not None:
        resolved = Path(report_path).resolve()
        lines.append(f"HTML Evidence Report: {resolved}")
        lines.append(f"Open in browser:      {resolved.as_uri()}")

    return "\n".join(lines)
