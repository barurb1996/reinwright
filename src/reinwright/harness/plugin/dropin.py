"""Zero-Trust drop-in Playwright bridge helpers, redaction wrapping, and trace utilities."""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from reinwright.harness.plugin.options import (
    _STASH_TRACE_STOPPER,
    _resolve_report_dir,
    _stash_get,
    _stash_set,
    _TraceMode,
)
from reinwright.types import TestEvidence

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness

_TRACE_FILENAME_UNSAFE_RE = re.compile(r"[^A-Za-z0-9_-]+")
_TRACE_FILENAME_MAX_STEM = 80


def _sanitize_trace_filename(nodeid: str) -> str:
    """Sanitize a pytest nodeid into a safe, collision-resistant filename stem."""
    raw = str(nodeid or "")
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
    cleaned = _TRACE_FILENAME_UNSAFE_RE.sub("_", raw).strip("_-")
    if len(cleaned) > _TRACE_FILENAME_MAX_STEM:
        cleaned = cleaned[:_TRACE_FILENAME_MAX_STEM].rstrip("_-")
    if not cleaned:
        return f"trace_{digest}"
    return f"{cleaned}_{digest}"


def _start_page_tracing(page: Any) -> Callable[[Path | None], Path | None] | None:
    """Start Playwright tracing on *page*'s context and return an idempotent stopper."""
    page_ctx = getattr(page, "context", None)
    page_tracing = getattr(page_ctx, "tracing", None)
    start_fn = getattr(page_tracing, "start", None)
    stop_fn = getattr(page_tracing, "stop", None)
    if not callable(start_fn) or not callable(stop_fn):
        return None
    try:
        start_fn(screenshots=True, snapshots=True, sources=False)
    except Exception:
        return None

    active = True

    def _stop(output_path: Path | None = None) -> Path | None:
        nonlocal active
        if not active:
            return None
        active = False
        if output_path is not None:
            out = Path(output_path)
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                stop_fn(path=str(out))
                return out
            except Exception:
                return None
        with contextlib.suppress(Exception):
            stop_fn()
        return None

    return _stop


def _finalize_trace_recording(
    request: pytest.FixtureRequest,
    *,
    trace_mode: _TraceMode,
    test_failed: bool,
) -> str | None:
    """Stop active tracing, saving to ``traces/<sanitized>.zip`` when retained."""
    stopper = _stash_get(
        request.node,
        _STASH_TRACE_STOPPER,
        None,
        legacy_attr="_reinwright_trace_stopper",
    )
    _stash_set(
        request.node,
        _STASH_TRACE_STOPPER,
        None,
        legacy_attr="_reinwright_trace_stopper",
    )
    if not callable(stopper):
        return None

    should_save = trace_mode == "all" or (trace_mode == "on-failure" and test_failed)
    if should_save:
        rel_trace = f"traces/{_sanitize_trace_filename(request.node.nodeid)}.zip"
        abs_trace = _resolve_report_dir(request.config) / rel_trace
        saved: Any = None
        with contextlib.suppress(Exception):
            saved = stopper(abs_trace)
        if abs_trace.exists() or (saved is not None and Path(saved).exists()):
            return rel_trace
        return None

    with contextlib.suppress(Exception):
        stopper(None)
    return None


def _is_async_playwright_page(page: Any) -> bool:
    """Duck-type detect ``playwright.async_api.Page`` without eagerly importing ``playwright``."""
    mod = getattr(type(page), "__module__", "")
    if isinstance(mod, str) and mod.startswith("playwright.async_api"):
        return True
    for attr in ("goto", "evaluate", "title", "content", "wait_for_selector", "close"):
        fn = getattr(page, attr, None)
        if inspect.iscoroutinefunction(fn):
            return True
    return False


def _enable_zero_trust_redaction(active_harness: AssertionHarness) -> None:
    """Wrap telemetry recording on an auto-created zero-trust harness to redact secrets eagerly."""
    if getattr(active_harness, "_reinwright_zt_redaction_wrapped", False):
        return

    from reinwright.redaction import (
        redact_body,
        redact_headers,
        redact_inline_secrets,
        redact_text,
        redact_url,
    )

    orig_network = active_harness.record_network
    orig_console = active_harness.record_console_error
    orig_page_error = active_harness.record_page_error

    def _redacted_network(record: Any) -> None:
        lock = getattr(active_harness, "_lock", None)
        ctx = lock if lock is not None else contextlib.nullcontext()
        with ctx:
            record.url = redact_url(record.url)
            record.request_headers = redact_headers(record.request_headers)
            record.response_headers = redact_headers(record.response_headers)
            record.request_body = redact_body(record.request_body)
            record.response_body = redact_body(record.response_body)
            if record.failure_text is not None:
                record.failure_text = redact_text(record.failure_text)
        orig_network(record)

    def _redacted_console(message: str) -> None:
        orig_console(redact_inline_secrets(message))

    def _redacted_page_error(message: str) -> None:
        orig_page_error(redact_inline_secrets(message))

    active_harness.record_network = _redacted_network  # type: ignore[method-assign]
    active_harness.record_console_error = _redacted_console  # type: ignore[method-assign]
    active_harness.record_page_error = _redacted_page_error  # type: ignore[method-assign]
    active_harness._reinwright_zt_redaction_wrapped = True  # type: ignore[attr-defined]


def _attach_zero_trust_page_bridge(page: Any, active_harness: AssertionHarness) -> Any:
    """Attach sync or async Zero-Trust bridge with default runtime invariants and redaction enabled."""
    _enable_zero_trust_redaction(active_harness)
    if _is_async_playwright_page(page):
        from reinwright.harness.async_playwright_bridge import attach_async_playwright_page

        return attach_async_playwright_page(
            page,
            active_harness,
            default_invariants=True,
        )
    from reinwright.harness.playwright_bridge import attach_playwright_page

    return attach_playwright_page(
        page,
        active_harness,
        default_invariants=True,
    )


def _read_viewport_size(obj: Any) -> tuple[int, int] | None:
    """Safely extract ``(width, height)`` from a Playwright page or driver without raising."""
    if obj is None:
        return None
    with contextlib.suppress(Exception):
        vp = getattr(obj, "viewport_size", None)
        if isinstance(vp, Mapping) and vp.get("width") and vp.get("height"):
            return int(vp["width"]), int(vp["height"])
    return None


def _extract_failure_message(rep: pytest.TestReport) -> str:
    longrepr = getattr(rep, "longrepr", None)
    reprcrash = getattr(longrepr, "reprcrash", None)
    crash_msg = getattr(reprcrash, "message", None)
    if isinstance(crash_msg, str) and crash_msg.strip():
        return crash_msg.strip()
    text = getattr(rep, "longreprtext", "")
    if isinstance(text, str) and text.strip():
        lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
        return lines[-1] if lines else text.strip()
    return "Test failed."


def _extract_skip_reason(rep: pytest.TestReport | None) -> str | None:
    if rep is None:
        return None
    longrepr = getattr(rep, "longrepr", None)
    if isinstance(longrepr, tuple) and len(longrepr) >= 3:
        reason = str(longrepr[2]).strip()
        if reason.startswith("Skipped:"):
            reason = reason[len("Skipped:") :].strip()
        return reason or None
    if isinstance(longrepr, str) and longrepr.strip():
        return longrepr.strip()
    text = getattr(rep, "longreprtext", "")
    if isinstance(text, str) and text.strip():
        return text.strip().splitlines()[-1].strip()
    return None


def _strip_step_screenshots(evidence: TestEvidence) -> TestEvidence:
    if not evidence.steps:
        return evidence
    stripped_steps = [
        step.model_copy(
            update={
                "screenshot_b64": None,
                "annotated_screenshot_b64": None,
                "outcome": step.outcome.model_copy(update={"screenshot_b64": None}),
            }
        )
        for step in evidence.steps
    ]
    return evidence.model_copy(update={"steps": stripped_steps})
