"""Synchronous Playwright implementation of the `BrowserDriver` protocol."""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from reinwright.core._agent_helpers import _run_sync
from reinwright.core._driver_actions import (
    _gen_clear_routes,
    _gen_execute_action,
    _gen_start_tracing,
    _gen_stop_tracing,
)
from reinwright.core._driver_common import (
    SSEFrame,
    _ActionContext,
    _build_mock_route_fulfillment,
    _compile_route_pattern,
    _decode_ws_frame,
    _exceeds_byte_limit,
    _extract_graphql_operation,
    _extract_request_body,
    _is_open_sse_response,
    _mark_observed_obj,
    _parse_response_body_text,
    _parse_sse_payload,
    _pop_weak_entry,
    _read_response_text_safely,
    _record_weak_entry,
    _redact_headers,
    _remove_event_listener,
    _safe_headers,
    _safe_parse_json,
    _safe_raw_headers,
    _should_capture_body,
    _WeakPageIdProxy,
    annotate_action_screenshot_bytes,
    build_failed_network_record,
    build_response_network_record,
    compute_scroll_delta,
    compute_swipe_endpoints,
    parse_sse_frames,
    resolve_action_target,
    resolve_drag_destination,
)
from reinwright.core._driver_locators import (
    _call_locator_with_timeout,
    _direct_child_frames_of,
    _gen_arm_spa_activity_tracker,
    _gen_disambiguate_locator_by_bbox,
    _gen_match_child_frame_in_tree,
    _gen_resolve_frame_scope,
    _gen_resolve_locator,
    _gen_resolve_mark_locator,
    _gen_resolve_raw_locator,
    _gen_resolve_upload_locator,
    _gen_select_option_on_locator,
    _gen_settle_after_navigation,
    _is_raw_frame_selector,
    _is_single_match_bbox_divergent,
    _segment_to_frame_locator_selector,
    _select_closest_bbox_index,
)
from reinwright.core._driver_observers import (
    _PlaywrightObserverMixin,
    _resolve_observer_secret_scan_and_lock,
)
from reinwright.core._driver_security import (
    _DISABLED_GUARDED_ACTIONS,
    _FRAME_INDEX_RE,
    _IFRAME_ATTR_RE,
    _IFRAME_ID_RE,
    _IFRAME_NTH_OF_TYPE_RE,
    _IFRAME_NTH_RE,
    _LOCAL_STORAGE_JS,
    _NO_BODY_HTTP_STATUSES,
    _PAGE_TEXT_JS,
    _SELECT_BY_POINT_JS,
    _SPA_ACTIVITY_TRACKER_JS,
    _SPA_SETTLE_JS,
    _SPA_SETTLE_MAX_WAIT_MS,
    _SPA_SETTLE_QUIET_MS,
    DEVICE_PROFILES,
    MAX_RESPONSE_BODY_BYTES,
    MAX_ROUTE_DELAY_MS,
    _default_upload_roots,
    _validate_upload_paths,
    build_device_context_options,
    resolve_device_profile,
    validate_navigate_url,
    validate_upload_paths,
)
from reinwright.core.grounding import draw_action_marker, extract_page_snapshot
from reinwright.types import (
    ActionOutcome,
    AgentAction,
    DeviceProfile,
    ElementMark,
    MockRouteConfig,
    PageSnapshot,
)

_LOGGER = logging.getLogger(__name__)


class PlaywrightDriver(_PlaywrightObserverMixin):
    """Synchronous Playwright browser driver implementing `BrowserDriver`."""

    _redact_observed_records: bool = True

    def __init__(
        self,
        page: Any,
        *,
        annotate_som: bool = True,
        max_elements: int = 120,
        include_screenshots: bool = True,
        capture_action_screenshots: bool = True,
        action_timeout_ms: int = 10_000,
        pierce_shadow_dom: bool = True,
        pierce_iframes: bool = True,
        allowed_upload_dirs: Sequence[str | Path] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
        device_profile: DeviceProfile | None = None,
        max_response_body_bytes: int = MAX_RESPONSE_BODY_BYTES,
        _owned_context: Any | None = None,
        _owned_browser: Any | None = None,
        _owned_playwright: Any | None = None,
    ) -> None:
        self._init_driver_common(
            page,
            annotate_som=annotate_som,
            max_elements=max_elements,
            include_screenshots=include_screenshots,
            capture_action_screenshots=capture_action_screenshots,
            action_timeout_ms=action_timeout_ms,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            allowed_upload_dirs=allowed_upload_dirs,
            allowed_navigate_origins=allowed_navigate_origins,
            allowed_navigate_domains=allowed_navigate_domains,
            device_profile=device_profile,
            max_response_body_bytes=max_response_body_bytes,
            _owned_context=_owned_context,
            _owned_browser=_owned_browser,
            _owned_playwright=_owned_playwright,
        )

    @classmethod
    def launch(
        cls,
        *,
        browser_type: str = "chromium",
        headless: bool = True,
        viewport: dict[str, int] | None = None,
        device: str | DeviceProfile | None = None,
        timeout_ms: int = 10_000,
        annotate_som: bool = True,
        max_elements: int = 120,
        include_screenshots: bool = True,
        capture_action_screenshots: bool = True,
        pierce_shadow_dom: bool = True,
        pierce_iframes: bool = True,
        allowed_upload_dirs: Sequence[str | Path] | None = None,
        allowed_navigate_origins: Sequence[str] | None = None,
        allowed_navigate_domains: Sequence[str] | None = None,
    ) -> PlaywrightDriver:
        """Launch a managed synchronous Playwright browser session."""
        profile = resolve_device_profile(device) if device is not None else None
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise ImportError(
                "Playwright is required to launch a managed browser via PlaywrightDriver.launch(). "
                'Install it with: pip install "reinwright[web]"'
            ) from exc

        pw = sync_playwright().start()
        try:
            browser = getattr(pw, browser_type).launch(headless=headless)
            context_kwargs = (
                build_device_context_options(profile, viewport=viewport)
                if profile is not None
                else {"viewport": viewport or {"width": 1280, "height": 720}}
            )
            context = browser.new_context(**context_kwargs)
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
        except Exception:
            pw.stop()
            raise

        return cls(
            page,
            annotate_som=annotate_som,
            max_elements=max_elements,
            include_screenshots=include_screenshots,
            capture_action_screenshots=capture_action_screenshots,
            action_timeout_ms=timeout_ms,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            allowed_upload_dirs=allowed_upload_dirs,
            allowed_navigate_origins=allowed_navigate_origins,
            allowed_navigate_domains=allowed_navigate_domains,
            device_profile=profile,
            _owned_context=context,
            _owned_browser=browser,
            _owned_playwright=pw,
        )

    def _arm_dialog_listener(self, dialog_action: str, prompt_text: str | None) -> None:
        self._clear_pending_dialog_listener()
        dialog_page = self._page
        cancelled = [False]

        def _on_dialog(dialog: Any) -> None:
            if cancelled[0]:
                return
            cancelled[0] = True
            if (
                self._pending_dialog_listener is not None
                and self._pending_dialog_listener[1] is _on_dialog
            ):
                self._pending_dialog_listener = None
            if dialog_action == "accept":
                dialog.accept(prompt_text) if prompt_text is not None else dialog.accept()
            else:
                dialog.dismiss()

        self._pending_dialog_listener = (dialog_page, _on_dialog, cancelled)
        dialog_page.once("dialog", _on_dialog)

    def _dispatch(self, effect: tuple[Any, ...]) -> Any:
        kind = effect[0]
        if kind == "call":
            return effect[1](*effect[2], **effect[3])
        if kind == "locator_call":
            return _call_locator_with_timeout(
                effect[1], *effect[2], timeout_ms=effect[4], **effect[3]
            )
        if kind == "sleep_ms":
            time.sleep(effect[1] / 1000.0)
            return None
        if kind == "goto":
            self.goto(effect[1])
            return None
        if kind == "current_url":
            return self.current_url()
        if kind == "capture_screenshot":
            return self._capture_action_screenshot(effect[1], effect[2], effect[3])
        if kind == "arm_dialog":
            self._arm_dialog_listener(effect[1], effect[2])
            return None
        raise AssertionError(f"Unknown driver effect: {kind!r}")  # pragma: no cover

    def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "load",
        timeout_ms: int | None = None,
    ) -> None:
        effective_timeout = (
            self._action_timeout_ms if timeout_ms is None else max(1, int(timeout_ms))
        )
        self._page.goto(url, wait_until=wait_until, timeout=effective_timeout)

    def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
        max_elements: int | None = None,
        pierce_shadow_dom: bool | None = None,
        pierce_iframes: bool | None = None,
        screenshot_mode: Literal["all", "on-failure", "none", "external", "off"] | None = None,
    ) -> PageSnapshot:
        kwargs = self._resolve_snapshot_kwargs(
            include_screenshot=include_screenshot,
            annotate_som=annotate_som,
            max_elements=max_elements,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            screenshot_mode=screenshot_mode,
        )
        return extract_page_snapshot(self._page, **kwargs)

    def _capture_action_screenshot(
        self, action: AgentAction, target_x: float | None, target_y: float | None
    ) -> str | None:
        if not self._include_screenshots or not self._capture_action_screenshots:
            return None
        try:
            raw_png = self._page.screenshot(type="png")
            if not isinstance(raw_png, (bytes, bytearray)):
                return None
            png_bytes = bytes(raw_png)
        except Exception:
            return None
        viewport = getattr(self._page, "viewport_size", None)
        return annotate_action_screenshot_bytes(
            png_bytes,
            action,
            target_x,
            target_y,
            viewport if isinstance(viewport, Mapping) else None,
        )

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
        timeout_s: float | None = None,
    ) -> ActionOutcome:
        """Execute a single proposed `AgentAction` on the Playwright page."""
        return _run_sync(
            _gen_execute_action(
                self, action, marks, capture_screenshot=capture_screenshot, timeout_s=timeout_s
            ),
            self._dispatch,
        )

    # Direct helpers preserved for unit tests and internal callers
    def _resolve_target(self, action: AgentAction, marks: Sequence[ElementMark]) -> Any:
        return resolve_action_target(action, marks)

    def _resolve_drag_destination(
        self, action: AgentAction, marks: Sequence[ElementMark]
    ) -> tuple[float, float]:
        return resolve_drag_destination(action, marks)

    def _direct_child_frames(self, parent_frame: Any) -> list[Any]:
        return _direct_child_frames_of(self._page, parent_frame)

    def _match_child_frame_in_tree(self, parent_frame: Any, segment: str) -> Any | None:
        return _run_sync(
            _gen_match_child_frame_in_tree(self, parent_frame, segment), self._dispatch
        )

    def _resolve_frame_scope(self, frame_path: Sequence[str] | None) -> Any:
        return _run_sync(_gen_resolve_frame_scope(self, frame_path), self._dispatch)

    def _resolve_raw_locator(self, selector: str, frame_path: Sequence[str] | None = None) -> Any:
        return _run_sync(_gen_resolve_raw_locator(self, selector, frame_path), self._dispatch)

    def _resolve_locator(self, selector: str, frame_path: Sequence[str] | None = None) -> Any:
        return _run_sync(_gen_resolve_locator(self, selector, frame_path), self._dispatch)

    def _disambiguate_locator_by_bbox(self, raw_locator: Any, mark: ElementMark) -> Any | None:
        return _run_sync(_gen_disambiguate_locator_by_bbox(raw_locator, mark), self._dispatch)

    def _resolve_mark_locator(
        self, mark: ElementMark | None, *, required_methods: tuple[str, ...]
    ) -> Any | None:
        return _run_sync(
            _gen_resolve_mark_locator(self, mark, required_methods=required_methods), self._dispatch
        )

    def _resolve_upload_locator(self, mark: ElementMark | None) -> Any:
        return _run_sync(_gen_resolve_upload_locator(self, mark), self._dispatch)

    def _select_option_on_locator(self, loc: Any, option: str) -> None:
        _run_sync(_gen_select_option_on_locator(self, loc, option), self._dispatch)

    def _select_via_locator(
        self, selector: str, option: str, *, frame_path: Sequence[str] | None = None
    ) -> None:
        self._select_option_on_locator(self._resolve_locator(selector, frame_path), option)

    def _arm_spa_activity_tracker(self) -> None:
        _run_sync(_gen_arm_spa_activity_tracker(self), self._dispatch)

    def _settle_after_navigation(self) -> None:
        _run_sync(_gen_settle_after_navigation(self), self._dispatch)

    def _delay_route_ms(self, delay_ms: int, *, target_page: Any | None = None) -> None:
        if delay_ms <= 0:
            return
        capped_ms = min(int(delay_ms), MAX_ROUTE_DELAY_MS)
        page = target_page if target_page is not None else self._page
        if callable(is_closed := getattr(page, "is_closed", None)):
            with contextlib.suppress(Exception):
                if is_closed():
                    return
        if callable(wait_fn := getattr(page, "wait_for_timeout", None)):
            try:
                wait_fn(capped_ms)
                return
            except Exception as exc:
                _LOGGER.debug("Route wait_for_timeout(%dms) interrupted: %s", capped_ms, exc)
                return
        time.sleep(capped_ms / 1000.0)

    def current_url(self) -> str:
        try:
            return str(self._page.url or "")
        except Exception:
            return ""

    def title(self) -> str:
        try:
            return str(self._page.title() or "")
        except Exception:
            return ""

    def page_text(self) -> str:
        try:
            return str(self._page.evaluate(_PAGE_TEXT_JS) or "")
        except Exception:
            return ""

    def cookies(self) -> list[dict[str, Any]]:
        try:
            return [dict(c) for c in self._page.context.cookies()]
        except Exception:
            return []

    def local_storage(self) -> dict[str, str]:
        try:
            result = self._page.evaluate(_LOCAL_STORAGE_JS)
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        except Exception as exc:
            _LOGGER.debug("Failed to read browser localStorage: %s", exc)
        return {}

    def mock_route(self, config: MockRouteConfig) -> None:
        """Register a deterministic Playwright route mock or abort rule."""
        pattern = _compile_route_pattern(config.url_pattern)
        desired_method = config.method.upper() if config.method else None
        route_page = self._page

        def _handle_route(route: Any, request: Any = None) -> None:
            req = request if request is not None else getattr(route, "request", None)
            req_method = str(getattr(req, "method", "") or "").upper()
            if desired_method and req_method and req_method != desired_method:
                fallback = getattr(route, "fallback", None)
                fallback() if callable(fallback) else route.continue_()
                return
            if config.delay_ms > 0:
                self._delay_route_ms(config.delay_ms, target_page=route_page)
            req_url = str(getattr(req, "url", "") or config.url_pattern)
            raw_req_headers = _safe_raw_headers(req)
            req_body = _extract_request_body(req, raw_req_headers)
            resource_type = str(getattr(req, "resource_type", "") or "xhr")
            started_offset_ms = max(0.0, (time.perf_counter() - self._session_start) * 1000.0)
            self._mark_request_mocked(req)

            if config.abort:
                route.abort()
                record = build_failed_network_record(
                    request=req,
                    raw_url=req_url,
                    raw_req_headers=raw_req_headers,
                    req_body=req_body,
                    raw_failure_text="Aborted by mock_route",
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    source="mock",
                    method_override=req_method or desired_method or "GET",
                    resource_type_override=resource_type,
                    redact=True,
                )
            else:
                resp_headers, body_str, resp_body, redacted_resp_headers = (
                    _build_mock_route_fulfillment(config)
                )
                route.fulfill(status=config.status, headers=resp_headers, body=body_str)
                if (
                    body_str
                    and "text/event-stream" in redacted_resp_headers.get("content-type", "").lower()
                ):
                    self._emit_sse_frames(req_url, body_str)
                record = build_response_network_record(
                    request=req,
                    raw_url=req_url,
                    status=config.status,
                    raw_req_headers=raw_req_headers,
                    raw_resp_headers=resp_headers,
                    req_body=req_body,
                    response_body=resp_body,
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    source="mock",
                    redact=True,
                ).model_copy(
                    update={
                        "method": req_method or desired_method or "GET",
                        "resource_type": resource_type,
                    }
                )
            for cb in list(self._network_callbacks):
                cb(record)

        self._page.route(pattern, _handle_route)
        self._registered_routes.append((pattern, _handle_route))
        self._registered_route_targets.append((self._page, pattern, _handle_route))

    def clear_routes(self) -> None:
        _run_sync(_gen_clear_routes(self), self._dispatch)

    def _handle_request_finished(self, request: Any) -> None:
        response = self._pop_pending_sse_response(request)
        if response is None or not self._ws_callbacks:
            return
        with contextlib.suppress(Exception):
            response._reinwright_finished = True
        try:
            resp_headers = _safe_headers(response)
            resp_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            sse_raw = _read_response_text_safely(
                response, resp_headers=resp_headers, max_bytes=self._max_response_body_bytes
            )
            if sse_raw:
                self._emit_sse_frames(resp_url, sse_raw)
        except Exception as exc:
            _LOGGER.debug("Ignoring error while finalizing deferred SSE response: %s", exc)

    def _handle_response(self, response: Any) -> None:
        if not self._network_callbacks and not self._ws_callbacks:
            return
        try:
            request = getattr(response, "request", None)
            if request is not None and self._consume_mocked_request(request):
                self._pop_request_start(request)
                return
            raw_resp_headers = _safe_raw_headers(response)
            content_type = raw_resp_headers.get("content-type", "").lower()
            is_sse = "text/event-stream" in content_type
            resp_url = str(getattr(response, "url", "") or "")
            status = int(getattr(response, "status", 200))

            sse_raw_text: str | None = None
            if is_sse and status not in _NO_BODY_HTTP_STATUSES:
                if _is_open_sse_response(response, raw_resp_headers):
                    self._track_pending_sse_response(request, response)
                else:
                    sse_raw_text = _read_response_text_safely(
                        response,
                        resp_headers=raw_resp_headers,
                        max_bytes=self._max_response_body_bytes,
                    )
                    if sse_raw_text and self._ws_callbacks:
                        self._emit_sse_frames(resp_url, sse_raw_text)

            if not self._network_callbacks:
                return

            now = time.perf_counter()
            start = self._pop_request_start(request)
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(
                0.0, ((start if start is not None else now) - self._session_start) * 1000.0
            )
            raw_req_headers = _safe_raw_headers(request) if request is not None else {}

            scan_secrets, _ = _resolve_observer_secret_scan_and_lock(self._network_callbacks)
            response_body: Any = None
            if is_sse:
                response_body = sse_raw_text[:4000] if sse_raw_text else None
            elif status not in _NO_BODY_HTTP_STATUSES and _should_capture_body(
                status, content_type, scan_secrets=scan_secrets
            ):
                raw_text = _read_response_text_safely(
                    response, resp_headers=raw_resp_headers, max_bytes=self._max_response_body_bytes
                )
                if raw_text is not None:
                    response_body = _parse_response_body_text(raw_text, content_type)

            req_body = (
                _extract_request_body(
                    request, raw_req_headers, max_bytes=self._max_response_body_bytes
                )
                if request is not None
                else None
            )
            record = build_response_network_record(
                request=request,
                raw_url=resp_url,
                status=status,
                raw_req_headers=raw_req_headers,
                raw_resp_headers=raw_resp_headers,
                req_body=req_body,
                response_body=response_body,
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                redact=True,
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording Playwright response: %s", exc)
            return

        for cb in list(self._network_callbacks):
            cb(record)

    def start_tracing(
        self, *, screenshots: bool = True, snapshots: bool = True, sources: bool = False
    ) -> bool:
        return _run_sync(
            _gen_start_tracing(self, screenshots=screenshots, snapshots=snapshots, sources=sources),
            self._dispatch,
        )

    def stop_tracing(self, output_path: str | Path | None = None) -> Path | None:
        return _run_sync(_gen_stop_tracing(self, output_path), self._dispatch)

    def close(self) -> None:
        """Release browser resources cleanly (idempotent)."""
        if self._closed:
            return
        self._closed = True
        self.detach_listeners()
        self._clear_pending_dialog_listener()
        self._detach_sse_finish_listeners()
        if self._tracing_active:
            self.stop_tracing(None)
        if self._owned_context is not None or self._owned_browser is not None:
            for resource in (self._page, self._owned_context, self._owned_browser):
                if resource is not None:
                    with contextlib.suppress(Exception):
                        resource.close()
            if self._owned_playwright is not None:
                with contextlib.suppress(Exception):
                    self._owned_playwright.stop()


__all__ = [
    "DEVICE_PROFILES",
    "MAX_RESPONSE_BODY_BYTES",
    "MAX_ROUTE_DELAY_MS",
    "PlaywrightDriver",
    "SSEFrame",
    "_ActionContext",
    "_DISABLED_GUARDED_ACTIONS",
    "_FRAME_INDEX_RE",
    "_IFRAME_ATTR_RE",
    "_IFRAME_ID_RE",
    "_IFRAME_NTH_OF_TYPE_RE",
    "_IFRAME_NTH_RE",
    "_LOCAL_STORAGE_JS",
    "_NO_BODY_HTTP_STATUSES",
    "_PAGE_TEXT_JS",
    "_SELECT_BY_POINT_JS",
    "_SPA_ACTIVITY_TRACKER_JS",
    "_SPA_SETTLE_JS",
    "_SPA_SETTLE_MAX_WAIT_MS",
    "_SPA_SETTLE_QUIET_MS",
    "_WeakPageIdProxy",
    "_build_mock_route_fulfillment",
    "_call_locator_with_timeout",
    "_compile_route_pattern",
    "_decode_ws_frame",
    "_default_upload_roots",
    "_direct_child_frames_of",
    "_exceeds_byte_limit",
    "_extract_graphql_operation",
    "_extract_request_body",
    "_is_open_sse_response",
    "_is_raw_frame_selector",
    "_is_single_match_bbox_divergent",
    "_mark_observed_obj",
    "_parse_response_body_text",
    "_parse_sse_payload",
    "_pop_weak_entry",
    "_read_response_text_safely",
    "_record_weak_entry",
    "_redact_headers",
    "_remove_event_listener",
    "_safe_headers",
    "_safe_parse_json",
    "_safe_raw_headers",
    "_segment_to_frame_locator_selector",
    "_select_closest_bbox_index",
    "_validate_upload_paths",
    "annotate_action_screenshot_bytes",
    "build_device_context_options",
    "compute_scroll_delta",
    "compute_swipe_endpoints",
    "draw_action_marker",
    "extract_page_snapshot",
    "parse_sse_frames",
    "resolve_action_target",
    "resolve_device_profile",
    "resolve_drag_destination",
    "validate_navigate_url",
    "validate_upload_paths",
]
