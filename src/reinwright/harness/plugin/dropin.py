"""Zero-Trust drop-in Playwright bridge helpers, redaction wrapping, and trace utilities."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import inspect
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.plugin import options as _o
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


def _get_tracing_pair(page: Any) -> tuple[Any, Any] | None:
    tracing = getattr(getattr(page, "context", None), "tracing", None)
    start_fn, stop_fn = getattr(tracing, "start", None), getattr(tracing, "stop", None)
    return (start_fn, stop_fn) if callable(start_fn) and callable(stop_fn) else None


def _mkdir_trace_out(output_path: Path | None) -> Path | None:
    if output_path is None:
        return None
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def _start_page_tracing(page: Any) -> Callable[[Path | None], Path | None] | None:
    """Start Playwright tracing on *page*'s context and return an idempotent stopper."""
    if (pair := _get_tracing_pair(page)) is None:
        return None
    start_fn, stop_fn = pair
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
        try:
            if (out := _mkdir_trace_out(output_path)) is not None:
                stop_fn(path=str(out))
                return out
            stop_fn()
        except Exception:
            pass
        return None

    return _stop


async def _astart_page_tracing(page: Any) -> Callable[[Path | None], Any] | None:
    """Start async Playwright tracing on *page*'s context and return an async stopper."""
    if (pair := _get_tracing_pair(page)) is None:
        return None
    start_fn, stop_fn = pair
    try:
        await start_fn(screenshots=True, snapshots=True, sources=False)
    except Exception:
        return None
    active = True

    async def _astop(output_path: Path | None = None) -> Path | None:
        nonlocal active
        if not active:
            return None
        active = False
        try:
            if (out := _mkdir_trace_out(output_path)) is not None:
                await stop_fn(path=str(out))
                return out
            await stop_fn()
        except Exception:
            pass
        return None

    return _astop


def _trace_paths(node: Any, config: Any) -> tuple[str, Path]:
    rel = f"traces/{_sanitize_trace_filename(node.nodeid)}.zip"
    return rel, _o._resolve_report_dir(config) / rel


def _trace_saved_rel(rel: str, abs_path: Path, saved: Any) -> str | None:
    return rel if (abs_path.exists() or (saved is not None and Path(saved).exists())) else None


def _should_keep_trace(trace_mode: _o._TraceMode, failed: bool) -> bool:
    return trace_mode == "all" or (trace_mode == "on-failure" and failed)


def _finalize_trace_recording(
    request: pytest.FixtureRequest | None = None,
    *,
    node: Any = None,
    config: Any = None,
    trace_mode: _o._TraceMode,
    test_failed: bool,
) -> str | None:
    """Stop active tracing, saving to ``traces/<sanitized>.zip`` when retained."""
    eff_node, eff_cfg = (request.node, request.config) if request is not None else (node, config)
    stopper = _o._stash_get(eff_node, _o._STASH_TRACE_STOPPER, None)
    _o._stash_set(eff_node, _o._STASH_TRACE_STOPPER, None)
    if not callable(stopper):
        return None
    if not _should_keep_trace(trace_mode, test_failed):
        with contextlib.suppress(Exception):
            stopper(None)
        return None
    rel, abs_path = _trace_paths(eff_node, eff_cfg)
    saved: Any = None
    with contextlib.suppress(Exception):
        saved = stopper(abs_path)
    return _trace_saved_rel(rel, abs_path, saved)


def _fail_async_teardown_unverified(active_harness: Any, message: str) -> None:
    from reinwright.types import InvariantViolation

    report = active_harness.evaluate()
    updated = report.model_copy(
        update={
            "passed": False,
            "invariant_violations": [
                *report.invariant_violations,
                InvariantViolation(rule="async_teardown_unverified", message=message),
            ],
        }
    )
    active_harness._last_report = updated
    active_harness._verify_report(updated)


async def _save_or_discard_async_trace(
    node: Any, config: Any, astopper: Any, trace_mode: _o._TraceMode, *, failed: bool
) -> str | None:
    if not _should_keep_trace(trace_mode, failed):
        with contextlib.suppress(Exception):
            await astopper(None)
        return None
    rel, abs_path = _trace_paths(node, config)
    saved: Any = None
    with contextlib.suppress(Exception):
        saved = await astopper(abs_path)
    if (out := _trace_saved_rel(rel, abs_path, saved)) is not None:
        _o._stash_set(node, _o._STASH_TRACE_REL_PATH, out)
        return out
    return None


async def _verify_async_dropin_bridge(active_harness: Any, bridge: Any, page: Any) -> None:
    from reinwright.harness._harness_helpers import _has_active_page_invariants

    await bridge.adrain()
    with active_harness._lock:
        has_a11y = bool(active_harness._a11y_reports)
    if not _has_active_page_invariants(active_harness.invariant_config, has_a11y_reports=has_a11y):
        active_harness.verify()
        return
    if (target_page := getattr(bridge, "page", None) or page) is not None:
        from reinwright.harness.async_harness import AsyncAssertionHarness

        temp_ah = AsyncAssertionHarness(sync_harness=active_harness)
        temp_ah._page, temp_ah._async_bridge = target_page, bridge
        await temp_ah.averify()
        return
    _fail_async_teardown_unverified(
        active_harness,
        "Async browser-state invariants are active, but no async page is attached to verify them.",
    )


def _wrap_async_call(
    item: pytest.Item,
    active_harness: Any,
    async_arg: Any = None,
    *,
    page: Any = None,
    bridge: Any = None,
    trace_mode: _o._TraceMode = "off",
) -> None:
    """Wrap an async test callable for call-phase verification and/or drop-in tracing."""
    bound_async = (
        async_arg is not None
        and getattr(async_arg, "sync_harness", None) is active_harness
        and callable(getattr(async_arg, "averify", None))
    )
    has_async_bridge = bridge is not None and callable(getattr(bridge, "adrain", None))
    driver_trace_stopper = getattr(
        getattr(async_arg, "_async_driver", None), "_rw_trace_stopper", None
    )
    want_trace = (
        page is not None and trace_mode in ("on-failure", "all") and _is_async_playwright_page(page)
    )
    orig = getattr(item, "obj", None)
    if (
        (
            not bound_async
            and not want_trace
            and not has_async_bridge
            and not callable(driver_trace_stopper)
        )
        or orig is None
        or getattr(orig, "_rw_averify_wrapped", False)
        or not inspect.iscoroutinefunction(inspect.unwrap(orig))
    ):
        return

    @functools.wraps(orig)
    async def _wrapped(*args: Any, **kwargs: Any) -> Any:
        astopper = await _astart_page_tracing(page) if want_trace else None
        failed = False
        try:
            res = await orig(*args, **kwargs)
            if not item.config.getoption("--reinwright-no-auto-verify") and not _o._stash_get(
                item, _o._STASH_VERIFIED_IN_CALL, False
            ):
                _o._stash_set(item, _o._STASH_VERIFIED_IN_CALL, True)
                try:
                    if bound_async:
                        await async_arg.averify()
                    elif has_async_bridge:
                        await _verify_async_dropin_bridge(active_harness, bridge, page)
                    else:
                        active_harness.verify()
                except ZeroTrustViolationError as exc:
                    _o._stash_set(item, _o._STASH_CALL_ERROR, exc)
                    raise
            return res
        except BaseException as exc:
            failed = not isinstance(exc, (pytest.skip.Exception, KeyboardInterrupt, SystemExit))
            raise
        finally:
            if astopper is not None:
                await _save_or_discard_async_trace(
                    item, item.config, astopper, trace_mode, failed=failed
                )
            cur_stopper = (
                driver_trace_stopper
                if callable(driver_trace_stopper)
                else getattr(getattr(async_arg, "_async_driver", None), "_rw_trace_stopper", None)
            )
            if callable(cur_stopper):
                with contextlib.suppress(Exception):
                    await cur_stopper(failed=failed)

    _wrapped._rw_averify_wrapped = True  # type: ignore[attr-defined]
    item.obj = _wrapped  # type: ignore[attr-defined]


def _wire_dropin_tracing(
    item: pytest.Item, active_harness: Any, async_arg: Any, page: Any, bridge: Any
) -> None:
    trace_mode = _o._resolve_trace_mode(item.config)
    if _is_async_playwright_page(page):
        _wrap_async_call(
            item, active_harness, async_arg, page=page, bridge=bridge, trace_mode=trace_mode
        )
    elif (
        trace_mode in ("on-failure", "all")
        and _o._stash_get(item, _o._STASH_TRACE_STOPPER, None) is None
        and (stopper := _start_page_tracing(page)) is not None
    ):
        _o._stash_set(item, _o._STASH_TRACE_STOPPER, stopper)


def _stop_sync_dropin_trace(
    item: pytest.Item, active_harness: Any, trace_mode: _o._TraceMode, *, failed: bool
) -> None:
    if (
        _o._stash_get(item, _o._STASH_TRACE_REL_PATH, None) is not None
        or _o._stash_get(item, _o._STASH_TRACE_STOPPER, None) is None
    ):
        return
    last_rep = _o._stash_get(item, _o._STASH_TEARDOWN_REPORT, None) or active_harness._last_report
    zt_failed = _o._stash_get(item, _o._STASH_TEARDOWN_ERROR, None) is not None or (
        last_rep is not None and not last_rep.passed
    )
    rel = _finalize_trace_recording(
        node=item, config=item.config, trace_mode=trace_mode, test_failed=failed or zt_failed
    )
    if rel:
        _o._stash_set(item, _o._STASH_TRACE_REL_PATH, rel)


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
