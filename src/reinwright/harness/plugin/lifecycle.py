"""Pytest lifecycle hooks and evidence finalization for the Reinwright plugin."""

from __future__ import annotations

import contextlib
import os
from collections.abc import Generator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.plugin.dropin import (
    _attach_zero_trust_page_bridge,
    _extract_failure_message,
    _extract_skip_reason,
    _finalize_trace_recording,
    _read_viewport_size,
    _strip_step_screenshots,
)
from reinwright.harness.plugin.options import (
    _EVIDENCES_KEY,
    _REINWRIGHT_CLI_OPTIONS,
    _REINWRIGHT_FIXTURE_NAMES,
    _REINWRIGHT_INI_OPTIONS,
    _REPORT_PATHS_KEY,
    _STASH_CALL_ERROR,
    _STASH_DROPIN_MODE,
    _STASH_EVIDENCES,
    _STASH_HARNESS,
    _STASH_PAGE_VIEWPORT,
    _STASH_REP_BY_WHEN,
    _STASH_REP_CALL,
    _STASH_REP_SETUP,
    _STASH_REPORT_PATHS,
    _STASH_SESSION_INITIALIZED,
    _STASH_TEARDOWN_ERROR,
    _STASH_TEARDOWN_REPORT,
    _STASH_TRACE_REL_PATH,
    _STASH_VERIFIED_IN_CALL,
    _STASH_ZERO_TRUST_AUTO_BRIDGE,
    _STASH_ZERO_TRUST_OWNED_HARNESS,
    _get_ini_str,
    _resolve_browser,
    _resolve_device,
    _resolve_junit_path,
    _resolve_platform,
    _resolve_provider_name,
    _resolve_report_dir,
    _resolve_report_html_path,
    _resolve_sarif_path,
    _resolve_screenshot_mode,
    _resolve_zero_trust_enabled,
    _stash_get,
    _stash_set,
    _TraceMode,
)
from reinwright.types import TestEvidence, TestStatus, VerificationReport

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness


def _is_collect_only(config: pytest.Config) -> bool:
    """Return ``True`` when pytest is running in ``--collect-only`` / ``--co`` mode."""
    option = getattr(config, "option", None)
    if option is not None and hasattr(option, "collectonly"):
        return bool(option.collectonly)
    try:
        return bool(config.getoption("--collect-only"))
    except (ValueError, KeyError, AttributeError):
        return False


def _has_reinwright_config_options(config: pytest.Config) -> bool:
    """Return True when any Reinwright CLI flag, ini option, or env var is explicitly active."""
    for opt in _REINWRIGHT_CLI_OPTIONS:
        try:
            val = config.getoption(opt)
        except (ValueError, KeyError, AttributeError):
            continue
        if val not in (None, False, ""):
            return True
    for ini in _REINWRIGHT_INI_OPTIONS:
        if _get_ini_str(config, ini):
            return True
    return any(
        key.startswith("REINWRIGHT_") and key != "REINWRIGHT_NO_DOTENV" and bool(val.strip())
        for key, val in os.environ.items()
    )


def _ensure_reinwright_session_initialized(config: pytest.Config) -> None:
    """Lazily load `.env` and clean stale xdist shards once Reinwright is actually active."""
    if _stash_get(config, _STASH_SESSION_INITIALIZED, False):
        return
    _stash_set(config, _STASH_SESSION_INITIALIZED, True)

    from reinwright.harness.dotenv import auto_load_dotenv

    try:
        no_dotenv = bool(config.getoption("--reinwright-no-dotenv"))
    except (ValueError, KeyError, AttributeError):
        no_dotenv = False
    search_dirs: list[Path] = [Path.cwd()]
    rootpath = getattr(config, "rootpath", None)
    if rootpath is not None:
        search_dirs.append(Path(rootpath))
    auto_load_dotenv(search_dirs=search_dirs, disabled=no_dotenv)

    if not os.environ.get("PYTEST_XDIST_WORKER") and not _is_collect_only(config):
        from reinwright.harness.xdist_merge import cleanup_stale_shards

        report_dir = _resolve_report_dir(config)
        cleanup_stale_shards(report_dir)
        stale_jsonl = report_dir / "evidence.jsonl"
        with contextlib.suppress(OSError):
            if stale_jsonl.is_file():
                stale_jsonl.unlink()


def _is_xdist_controller(config: pytest.Config) -> bool:
    """Return True when running as the pytest-xdist controller process (not a worker)."""
    if os.environ.get("PYTEST_XDIST_WORKER"):
        return False
    numproc: Any = None
    try:
        numproc = config.getoption("numprocesses")
    except (ValueError, KeyError, AttributeError, TypeError):
        numproc = getattr(getattr(config, "option", None), "numprocesses", None)
    if numproc is None or numproc is False:
        return False
    return str(numproc).strip().lower() not in {"", "0", "false", "none"}


def pytest_configure(config: pytest.Config) -> None:
    """Initialize per-session evidence storage and markers (deferring `.env`/shard I/O until active)."""
    _stash_set(config, _STASH_EVIDENCES, [], legacy_attr=_EVIDENCES_KEY)
    _stash_set(config, _STASH_REPORT_PATHS, None, legacy_attr=_REPORT_PATHS_KEY)
    _stash_set(config, _STASH_SESSION_INITIALIZED, False)
    config.addinivalue_line(
        "markers",
        "reinwright: Zero-Trust AI E2E browser test driven by Reinwright.",
    )

    if _has_reinwright_config_options(config):
        _ensure_reinwright_session_initialized(config)
    elif _is_xdist_controller(config) and not _is_collect_only(config):
        from reinwright.harness.xdist_merge import cleanup_stale_shards

        report_dir = _resolve_report_dir(config)
        cleanup_stale_shards(report_dir)
        stale_jsonl = report_dir / "evidence.jsonl"
        with contextlib.suppress(OSError):
            if stale_jsonl.is_file():
                stale_jsonl.unlink()


def pytest_collection_modifyitems(
    session: pytest.Session,
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Activate `.env` loading and stale shard cleanup when collected tests use Reinwright."""
    if _stash_get(config, _STASH_SESSION_INITIALIZED, False):
        return
    for item in items:
        fixturenames = getattr(item, "fixturenames", ())
        if any(name in _REINWRIGHT_FIXTURE_NAMES for name in fixturenames):
            _ensure_reinwright_session_initialized(config)
            return
        if item.get_closest_marker("reinwright") is not None:
            _ensure_reinwright_session_initialized(config)
            return


def _build_evidence_with_cached_report(
    active_harness: AssertionHarness,
    *,
    cached_report: VerificationReport | None,
    status: TestStatus | None,
    error_message: str | None,
    metadata: dict[str, Any],
) -> TestEvidence:
    """Build ``TestEvidence``, reusing *cached_report* directly without monkey-patching."""
    return active_harness.build_evidence(
        status=status,
        error_message=error_message,
        metadata=metadata,
        report=cached_report,
    )


def _finalize_item_evidence(
    item: pytest.Item,
    active_harness: AssertionHarness,
    *,
    fixturenames: tuple[str, ...] | list[str] = (),
    page_ref: Any = None,
    trace_mode: _TraceMode | None = None,
    request: pytest.FixtureRequest | None = None,
    force_dropin_mode: bool = False,
) -> ZeroTrustViolationError | None:
    """Unified evidence builder & session recorder for both `harness` and drop-in zero-trust."""
    rep_setup = _stash_get(item, _STASH_REP_SETUP, None, legacy_attr="_reinwright_rep_setup")
    rep_call = _stash_get(item, _STASH_REP_CALL, None, legacy_attr="_reinwright_rep_call")
    setup_failed = rep_setup is not None and rep_setup.failed
    setup_skipped = rep_setup is not None and rep_setup.skipped
    call_failed = rep_call is not None and rep_call.failed
    call_skipped = rep_call is not None and rep_call.skipped
    verified_in_call = bool(
        _stash_get(
            item,
            _STASH_VERIFIED_IN_CALL,
            False,
            legacy_attr="_reinwright_verified_in_call",
        )
    )
    no_auto_verify = bool(item.config.getoption("--reinwright-no-auto-verify"))
    call_error = _stash_get(item, _STASH_CALL_ERROR, None, legacy_attr="_reinwright_call_error")
    cached_report = _stash_get(item, _STASH_TEARDOWN_REPORT, None)
    if verified_in_call and cached_report is None and active_harness._last_report is not None:
        cached_report = active_harness._last_report

    teardown_error = _stash_get(item, _STASH_TEARDOWN_ERROR, None)
    if (
        teardown_error is None
        and cached_report is None
        and not setup_failed
        and not setup_skipped
        and not call_failed
        and not call_skipped
        and not verified_in_call
        and not no_auto_verify
    ):
        try:
            active_harness.verify()
        except ZeroTrustViolationError as exc:
            teardown_error = exc
        if active_harness._last_report is not None:
            cached_report = active_harness._last_report

    status: TestStatus | None = None
    error_message: str | None = None
    skip_reason: str | None = None
    if setup_failed:
        status = TestStatus.ERROR
        if rep_setup is not None:
            error_message = _extract_failure_message(rep_setup)
    elif setup_skipped or call_skipped:
        status = TestStatus.SKIPPED
        skip_reason = _extract_skip_reason(rep_setup if setup_skipped else rep_call)
    elif call_failed:
        status = TestStatus.FAILED
        if call_error is not None:
            error_message = str(call_error)
        elif rep_call is not None:
            error_message = _extract_failure_message(rep_call)
    elif teardown_error is not None:
        status = TestStatus.FAILED
        error_message = str(teardown_error)

    is_dropin = (
        force_dropin_mode
        or bool(_stash_get(item, _STASH_DROPIN_MODE, False, legacy_attr="_reinwright_dropin_mode"))
        or active_harness.playwright_bridge is not None
    )
    uses_llm = (
        "ai" in fixturenames
        or "async_ai" in fixturenames
        or "ai_api" in fixturenames
        or bool(active_harness.goals)
        or active_harness.token_usage is not None
    )
    provider_label = (
        "none" if (is_dropin and not uses_llm) else _resolve_provider_name(item.config).value
    )

    platform = _resolve_platform(item.config)
    device = _resolve_device(item.config)
    metadata: dict[str, Any] = {
        "nodeid": item.nodeid,
        "provider": provider_label,
        "browser": _resolve_browser(item.config),
        "platform": platform,
    }
    if device:
        metadata["device"] = device
    if is_dropin and not uses_llm:
        metadata["mode"] = "drop-in-zero-trust"
    if skip_reason:
        metadata["skip_reason"] = skip_reason

    vp_tuple = _stash_get(item, _STASH_PAGE_VIEWPORT, None) or _read_viewport_size(page_ref)
    if vp_tuple is None and active_harness._driver is not None:
        active_driver = active_harness._driver
        driver_page = getattr(active_driver, "page", None) or getattr(active_driver, "_page", None)
        vp_tuple = _read_viewport_size(driver_page) or _read_viewport_size(active_driver)
    if vp_tuple is not None:
        metadata["viewport_width"], metadata["viewport_height"] = vp_tuple
    elif active_harness._driver is not None and active_harness.steps:
        metadata["viewport_width"] = 1280
        metadata["viewport_height"] = 720

    evidence = _build_evidence_with_cached_report(
        active_harness,
        cached_report=cached_report,
        status=status,
        error_message=error_message,
        metadata=metadata,
    )

    if request is not None and trace_mode is not None:
        verification_failed = evidence.verification is not None and not evidence.verification.passed
        test_failed = (
            status in (TestStatus.FAILED, TestStatus.ERROR)
            or teardown_error is not None
            or verification_failed
        )
        trace_rel_path = _stash_get(
            item,
            _STASH_TRACE_REL_PATH,
            None,
            legacy_attr="_reinwright_trace_rel_path",
        )
        if trace_rel_path is None:
            trace_rel_path = _finalize_trace_recording(
                request,
                trace_mode=trace_mode,
                test_failed=test_failed,
            )
        if trace_rel_path:
            evidence = evidence.model_copy(
                update={"metadata": {**evidence.metadata, "trace_path": trace_rel_path}}
            )

        screenshot_mode = _resolve_screenshot_mode(item.config)
        if screenshot_mode in ("none", "off") or (
            screenshot_mode == "on-failure"
            and evidence.status == TestStatus.PASSED
            and (evidence.verification is None or evidence.verification.passed)
        ):
            evidence = _strip_step_screenshots(evidence)

    screenshot_mode = _resolve_screenshot_mode(item.config)
    report_dir = _resolve_report_dir(item.config)
    from reinwright.harness.xdist_merge import flush_test_evidence

    if not _is_collect_only(item.config):
        evidence = flush_test_evidence(
            report_dir,
            evidence,
            worker_id=os.environ.get("PYTEST_XDIST_WORKER"),
            screenshot_mode=screenshot_mode,
        )

    evidences = _stash_get(item.config, _STASH_EVIDENCES, None, legacy_attr=_EVIDENCES_KEY)
    if evidences is None:
        evidences = []
        _stash_set(item.config, _STASH_EVIDENCES, evidences, legacy_attr=_EVIDENCES_KEY)
    evidences.append(evidence)
    return teardown_error


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_setup(item: pytest.Item) -> Generator[None, Any, None]:
    """Attach Zero-Trust observers automatically to any ``page`` fixture when ``--reinwright-zero-trust`` is enabled."""
    outcome = yield
    if outcome.excinfo is not None:
        return
    if not _resolve_zero_trust_enabled(item.config):
        return

    funcargs = getattr(item, "funcargs", None)
    if not isinstance(funcargs, Mapping) or "page" not in funcargs:
        return
    page = funcargs.get("page")
    if page is None or not callable(getattr(page, "on", None)):
        return

    existing_harness = _stash_get(item, _STASH_HARNESS, None, legacy_attr="_reinwright_harness")
    if existing_harness is not None:
        existing_bridge = existing_harness.get_playwright_bridge()
        if existing_bridge is not None and getattr(existing_bridge, "page", None) is page:
            return
        target_harness: Any = existing_harness
        async_arg = funcargs.get("async_harness")
        if async_arg is not None and getattr(async_arg, "sync_harness", None) is existing_harness:
            target_harness = async_arg
        bridge = _attach_zero_trust_page_bridge(page, target_harness)
        _stash_set(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, bridge)
        _stash_set(item, _STASH_ZERO_TRUST_OWNED_HARNESS, False)
        _stash_set(item, _STASH_DROPIN_MODE, True, legacy_attr="_reinwright_dropin_mode")
        return

    _ensure_reinwright_session_initialized(item.config)
    from reinwright.harness.assertions import AssertionHarness

    update_baselines = bool(item.config.getoption("--reinwright-update-baselines"))
    update_contracts = bool(item.config.getoption("--reinwright-update-contracts"))
    active_harness = AssertionHarness(
        driver=None,
        test_name=item.nodeid,
        update_visual_baselines=update_baselines,
        update_contract_baselines=update_contracts,
    )
    bridge = _attach_zero_trust_page_bridge(page, active_harness)
    _stash_set(item, _STASH_HARNESS, active_harness, legacy_attr="_reinwright_harness")
    _stash_set(item, _STASH_VERIFIED_IN_CALL, False, legacy_attr="_reinwright_verified_in_call")
    _stash_set(item, _STASH_CALL_ERROR, None, legacy_attr="_reinwright_call_error")
    _stash_set(item, _STASH_DROPIN_MODE, True, legacy_attr="_reinwright_dropin_mode")
    _stash_set(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, bridge)
    _stash_set(item, _STASH_ZERO_TRUST_OWNED_HARNESS, True)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, Any, None]:
    """Automatically run Zero-Trust verification at the end of passing test calls."""
    outcome = yield
    if outcome.excinfo is not None:
        return

    active_harness = _stash_get(item, _STASH_HARNESS, None, legacy_attr="_reinwright_harness")
    if active_harness is None:
        return
    if item.config.getoption("--reinwright-no-auto-verify"):
        return

    _stash_set(item, _STASH_VERIFIED_IN_CALL, True, legacy_attr="_reinwright_verified_in_call")
    try:
        funcargs = getattr(item, "funcargs", None)
        async_arg = funcargs.get("async_harness") if isinstance(funcargs, Mapping) else None
        is_bound_async = (
            async_arg is not None and getattr(async_arg, "sync_harness", None) is active_harness
        )
        has_fresh_fn = (
            getattr(async_arg, "has_fresh_async_report", None) if is_bound_async else None
        )
        async_report = (
            getattr(async_arg, "_last_async_report", None)
            if callable(has_fresh_fn) and has_fresh_fn()
            else None
        )
        if async_report is not None:
            active_harness._verify_report(async_report)
        else:
            has_invariants_fn = (
                getattr(async_arg, "has_active_async_page_invariants", None)
                if is_bound_async
                else None
            )
            needs_async_browser_eval = callable(has_invariants_fn) and bool(has_invariants_fn())
            if not needs_async_browser_eval:
                # Also catch --reinwright-zero-trust drop-in on an async `page` without `async_harness`
                auto_bridge = _stash_get(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, None)
                active_bridge = active_harness.get_playwright_bridge()
                for bridge_cand in (auto_bridge, active_bridge):
                    if bridge_cand is None or not callable(getattr(bridge_cand, "adrain", None)):
                        continue
                    queue = getattr(bridge_cand, "_body_queue", None)
                    pending = getattr(queue, "pending_tasks", None) if queue is not None else None
                    if pending and any(not t.done() for t in list(pending)):
                        needs_async_browser_eval = True
                        break
                    inv = active_harness.invariant_config
                    with active_harness._lock:
                        has_openapi = bool(active_harness._openapi_validators)
                        needs_auto_a11y = (
                            inv.no_a11y_violations and not active_harness._a11y_reports
                        )
                    if bool(
                        inv.https_only
                        or inv.secure_cookies
                        or inv.no_secret_leaks
                        or inv.no_graphql_errors
                        or inv.allowed_domains is not None
                        or inv.forbidden_url_patterns
                        or needs_auto_a11y
                        or has_openapi
                    ):
                        needs_async_browser_eval = True
                        break
            if needs_async_browser_eval:
                # First run sync verification so any already-captured network/console/assertion failures surface cleanly
                active_harness.verify()
                # Fail closed: async browser-state invariants cannot be verified synchronously after event loop exit
                from reinwright.types import InvariantViolation

                violation = InvariantViolation(
                    rule="async_teardown_unverified",
                    message=(
                        "Async browser-state invariants (https_only/secure_cookies/"
                        "no_secret_leaks/allowed_domains/forbidden_url_patterns/"
                        "no_a11y_violations) are active on async_harness, but "
                        "`await async_harness.afinalize()` (or `async with async_harness:`) "
                        "was not executed after the final state change."
                    ),
                )
                report = active_harness.evaluate()
                updated = report.model_copy(
                    update={
                        "passed": False,
                        "invariant_violations": [*report.invariant_violations, violation],
                    }
                )
                active_harness._last_report = updated
                active_harness._verify_report(updated)
            else:
                active_harness.verify()
    except ZeroTrustViolationError as exc:
        _stash_set(item, _STASH_CALL_ERROR, exc, legacy_attr="_reinwright_call_error")
        outcome.force_exception(exc)


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_teardown(
    item: pytest.Item,
    nextitem: pytest.Item | None,
) -> Generator[None, Any, None]:
    """Evaluate/detach Playwright bridges BEFORE user `page` fixtures close to prevent TargetClosedError."""
    auto_bridge = _stash_get(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, None)
    owned_harness = bool(_stash_get(item, _STASH_ZERO_TRUST_OWNED_HARNESS, False))
    _stash_set(item, _STASH_ZERO_TRUST_AUTO_BRIDGE, None)
    _stash_set(item, _STASH_ZERO_TRUST_OWNED_HARNESS, False)

    active_harness = _stash_get(item, _STASH_HARNESS, None, legacy_attr="_reinwright_harness")
    active_bridge = auto_bridge
    if active_bridge is None and active_harness is not None:
        active_bridge = active_harness.get_playwright_bridge()

    page_ref = getattr(active_bridge, "page", None) if active_bridge is not None else None
    vp_tuple = _read_viewport_size(page_ref)
    if vp_tuple is not None:
        _stash_set(item, _STASH_PAGE_VIEWPORT, vp_tuple)

    teardown_error: ZeroTrustViolationError | None = None
    if owned_harness and active_harness is not None:
        try:
            teardown_error = _finalize_item_evidence(
                item,
                active_harness,
                page_ref=page_ref,
                force_dropin_mode=True,
            )
        finally:
            if active_bridge is not None:
                with contextlib.suppress(Exception):
                    active_bridge.detach()
    elif active_harness is not None and active_bridge is not None:
        _stash_set(item, _STASH_DROPIN_MODE, True, legacy_attr="_reinwright_dropin_mode")
        rep_setup = _stash_get(item, _STASH_REP_SETUP, None, legacy_attr="_reinwright_rep_setup")
        rep_call = _stash_get(item, _STASH_REP_CALL, None, legacy_attr="_reinwright_rep_call")
        setup_failed = rep_setup is not None and rep_setup.failed
        setup_skipped = rep_setup is not None and rep_setup.skipped
        call_failed = rep_call is not None and rep_call.failed
        call_skipped = rep_call is not None and rep_call.skipped
        verified_in_call = bool(
            _stash_get(
                item,
                _STASH_VERIFIED_IN_CALL,
                False,
                legacy_attr="_reinwright_verified_in_call",
            )
        )
        no_auto_verify = bool(item.config.getoption("--reinwright-no-auto-verify"))
        existing_cached = _stash_get(item, _STASH_TEARDOWN_REPORT, None)

        if existing_cached is None and active_harness._last_report is None:
            if (
                not setup_failed
                and not setup_skipped
                and not call_failed
                and not call_skipped
                and not verified_in_call
                and not no_auto_verify
            ):
                try:
                    active_harness.verify()
                except ZeroTrustViolationError as exc:
                    _stash_set(item, _STASH_TEARDOWN_ERROR, exc)
                if active_harness._last_report is not None:
                    _stash_set(item, _STASH_TEARDOWN_REPORT, active_harness._last_report)
            else:
                with contextlib.suppress(Exception):
                    evaluated = active_harness.evaluate()
                    _stash_set(item, _STASH_TEARDOWN_REPORT, evaluated)
        elif existing_cached is None and active_harness._last_report is not None:
            _stash_set(item, _STASH_TEARDOWN_REPORT, active_harness._last_report)
        with contextlib.suppress(Exception):
            active_bridge.detach()
    elif auto_bridge is not None:
        with contextlib.suppress(Exception):
            auto_bridge.detach()

    outcome = yield
    if teardown_error is not None and outcome.excinfo is None:
        outcome.force_exception(teardown_error)


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item,
    call: pytest.CallInfo[Any],
) -> Generator[None, Any, None]:
    """Record phase outcomes on the pytest item so fixture teardown sees call status."""
    outcome = yield
    rep = outcome.get_result()
    rep_key = _STASH_REP_BY_WHEN.get(rep.when)
    if rep_key is not None:
        _stash_set(item, rep_key, rep, legacy_attr=f"_reinwright_rep_{rep.when}")


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Persist collected TestEvidence JSON and generate HTML/JUnit/SARIF reports."""
    if _is_collect_only(session.config):
        return

    evidences = _stash_get(session.config, _STASH_EVIDENCES, [], legacy_attr=_EVIDENCES_KEY)
    is_xdist_ctrl = _is_xdist_controller(session.config)
    if (
        not evidences
        and not _stash_get(session.config, _STASH_SESSION_INITIALIZED, False)
        and not _has_reinwright_config_options(session.config)
        and not is_xdist_ctrl
    ):
        return

    from reinwright.harness.xdist_merge import (
        discover_worker_shards,
        generate_merged_reports,
        save_worker_shard,
        shard_path_for_worker,
    )

    report_dir = _resolve_report_dir(session.config)
    worker_id = os.environ.get("PYTEST_XDIST_WORKER")

    if worker_id:
        if not evidences:
            return
        # When streaming JSONL already flushed per-test evidence, keep it intact
        # instead of overwriting with base64-stripped in-memory copies.
        if shard_path_for_worker(report_dir, worker_id, jsonl=True).is_file():
            return
        screenshot_mode = _resolve_screenshot_mode(session.config)
        save_worker_shard(
            evidences,
            report_dir,
            worker_id,
            also_write_legacy_workers_dir=False,
            screenshot_mode=screenshot_mode,
        )
        return

    local_jsonl = report_dir / "evidence.jsonl"
    streamed_local: list[TestEvidence] = []
    if local_jsonl.is_file():
        import json
        import logging

        _log = logging.getLogger(__name__)
        try:
            with local_jsonl.open("r", encoding="utf-8") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        streamed_local.append(TestEvidence.model_validate(json.loads(stripped)))
                    except Exception as line_exc:
                        _log.warning(
                            "Skipping corrupted line %d in %s: %s",
                            line_no,
                            local_jsonl,
                            line_exc,
                        )
        except OSError as exc:
            _log.warning("Failed reading streamed evidence %s: %s", local_jsonl, exc)

    if streamed_local:
        streamed_keys = {(ev.test_name, ev.started_at) for ev in streamed_local}
        extra_local = [ev for ev in evidences if (ev.test_name, ev.started_at) not in streamed_keys]
        effective_local = [*streamed_local, *extra_local]
    else:
        effective_local = list(evidences)

    has_worker_files = bool(discover_worker_shards(report_dir))
    if not effective_local and not has_worker_files:
        return

    screenshot_mode = _resolve_screenshot_mode(session.config)
    junit_target = _resolve_junit_path(session.config)
    sarif_target = _resolve_sarif_path(session.config)
    merged_evidences, report_paths = generate_merged_reports(
        report_dir,
        local_evidences=effective_local,
        junit_path=junit_target,
        sarif_path=sarif_target,
        screenshot_mode=screenshot_mode,
    )
    if not merged_evidences:
        return

    custom_html_path = _resolve_report_html_path(session.config)
    if (
        custom_html_path is not None
        and custom_html_path.suffix.lower() in {".html", ".htm"}
        and custom_html_path.resolve() != report_paths[1].resolve()
    ):
        from reinwright.reporter.html_report import generate_html_report

        written_custom = generate_html_report(
            merged_evidences,
            custom_html_path,
            external_assets=(screenshot_mode == "external"),
            screenshot_mode=screenshot_mode,
        )
        report_paths = (report_paths[0], written_custom, report_paths[2], report_paths[3])

    _stash_set(session.config, _STASH_EVIDENCES, merged_evidences, legacy_attr=_EVIDENCES_KEY)
    _stash_set(session.config, _STASH_REPORT_PATHS, report_paths, legacy_attr=_REPORT_PATHS_KEY)


def pytest_terminal_summary(
    terminalreporter: Any,
    exitstatus: int,
    config: pytest.Config,
) -> None:
    """Print a concise Zero-Trust evidence summary and generated report paths."""
    if os.environ.get("PYTEST_XDIST_WORKER") or _is_collect_only(config):
        return

    evidences = _stash_get(config, _STASH_EVIDENCES, [], legacy_attr=_EVIDENCES_KEY)
    if not evidences and (
        _stash_get(config, _STASH_SESSION_INITIALIZED, False)
        or _has_reinwright_config_options(config)
        or _is_xdist_controller(config)
    ):
        from reinwright.harness.xdist_merge import discover_worker_shards, merge_worker_shards

        report_dir = _resolve_report_dir(config)
        if discover_worker_shards(report_dir):
            with contextlib.suppress(Exception):
                evidences = merge_worker_shards(report_dir)

    if not evidences:
        return

    terminalreporter.section("Reinwright Zero-Trust Evidence", sep="-")
    try:
        from reinwright.reporter.summary import format_terminal_summary

        summary_text = format_terminal_summary(evidences)
    except Exception:
        passed = sum(1 for item in evidences if item.status == TestStatus.PASSED)
        skipped = sum(1 for item in evidences if item.status == TestStatus.SKIPPED)
        failed = len(evidences) - passed - skipped
        summary_text = (
            f"Tests recorded: {len(evidences)} "
            f"({passed} passed, {failed} failed, {skipped} skipped)"
        )

    for line in summary_text.splitlines():
        terminalreporter.write_line(line)

    report_paths = _stash_get(config, _STASH_REPORT_PATHS, None, legacy_attr=_REPORT_PATHS_KEY)
    if report_paths is not None:
        evidence_path, html_path, junit_path, sarif_path = report_paths
        terminalreporter.write_line(f"Evidence JSON : {evidence_path}")
        terminalreporter.write_line(f"HTML Report   : {html_path}")
        if junit_path is not None:
            terminalreporter.write_line(f"JUnit XML     : {junit_path}")
        if sarif_path is not None:
            terminalreporter.write_line(f"SARIF Report  : {sarif_path}")
