"""Native asynchronous Playwright implementation of `AsyncBrowserDriver`.

Built on ``playwright.async_api`` and shares all locator-first target builders,
Set-of-Mark grounding, secret redaction, device profiles, and network / WebSocket /
GraphQL / SSE parsers with ``PlaywrightDriver`` with zero code duplication.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import inspect
import logging
import time
import warnings
import weakref
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, ClassVar, Literal, Self
from urllib.parse import urlparse

from reinwright.core.driver import (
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
    MAX_RESPONSE_BODY_BYTES,
    MAX_ROUTE_DELAY_MS,
    _ActionContext,
    _build_mock_route_fulfillment,
    _compile_route_pattern,
    _decode_ws_frame,
    _direct_child_frames_of,
    _exceeds_byte_limit,
    _extract_graphql_operation,
    _extract_request_body,
    _is_open_sse_response,
    _is_raw_frame_selector,
    _is_single_match_bbox_divergent,
    _mark_observed_obj,
    _parse_response_body_text,
    _parse_sse_payload,
    _pop_weak_entry,
    _record_weak_entry,
    _redact_headers,
    _remove_event_listener,
    _safe_raw_headers,
    _segment_to_frame_locator_selector,
    _select_closest_bbox_index,
    annotate_action_screenshot_bytes,
    build_device_context_options,
    compute_scroll_delta,
    compute_swipe_endpoints,
    parse_sse_frames,
    resolve_action_target,
    resolve_device_profile,
    resolve_drag_destination,
    validate_navigate_url,
    validate_upload_paths,
)
from reinwright.core.grounding import extract_page_snapshot_async
from reinwright.redaction import (
    redact_body,
    redact_headers,
    redact_inline_secrets,
    redact_text,
    redact_url,
)
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    DeviceProfile,
    ElementMark,
    MockRouteConfig,
    NetworkRecord,
    PageSnapshot,
    WebSocketMessageRecord,
)

_LOGGER = logging.getLogger(__name__)


async def _maybe_await(value: Any) -> Any:
    """Await *value* if awaitable, otherwise return it directly."""
    if inspect.isawaitable(value):
        return await value
    return value


async def _acall_locator_with_timeout(
    fn: Callable[..., Any],
    *args: Any,
    timeout_ms: int,
    **kwargs: Any,
) -> Any:
    """Invoke an async Playwright Locator action passing `timeout=timeout_ms` when supported."""
    try:
        return await _maybe_await(fn(*args, timeout=timeout_ms, **kwargs))
    except TypeError as exc:
        if "timeout" in str(exc):
            return await _maybe_await(fn(*args, **kwargs))
        raise


class AsyncPlaywrightDriver:
    """Native asynchronous Playwright browser driver implementing `AsyncBrowserDriver`."""

    def __init__(
        self,
        page: Any | None = None,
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
        _launch_config: dict[str, Any] | None = None,
    ) -> None:
        if page is None and _launch_config is None:
            raise ValueError(
                "AsyncPlaywrightDriver requires a Playwright async Page or use "
                "AsyncPlaywrightDriver.launch() / AsyncPlaywrightDriver.lazy()."
            )
        self._page: Any = page
        self._launch_config: dict[str, Any] | None = _launch_config
        self._started: bool = page is not None
        self._start_lock: asyncio.Lock | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

        self._annotate_som = annotate_som
        self._max_elements = max_elements
        self._include_screenshots = include_screenshots
        self._capture_action_screenshots = capture_action_screenshots
        self._action_timeout_ms = action_timeout_ms
        self._pierce_shadow_dom = pierce_shadow_dom
        self._pierce_iframes = pierce_iframes
        self._device_profile = device_profile
        self._max_response_body_bytes = max(1, int(max_response_body_bytes))
        self._allowed_upload_dirs: tuple[Path, ...] | None = (
            tuple(Path(d) for d in allowed_upload_dirs) if allowed_upload_dirs is not None else None
        )
        self._allowed_navigate_origins: tuple[str, ...] | None = (
            tuple(allowed_navigate_origins) if allowed_navigate_origins is not None else None
        )
        self._allowed_navigate_domains: tuple[str, ...] | None = (
            tuple(allowed_navigate_domains) if allowed_navigate_domains is not None else None
        )
        self._owned_context = _owned_context
        self._owned_browser = _owned_browser
        self._owned_playwright = _owned_playwright
        self._closed = False
        self._tracing_active = False
        self._session_start = time.perf_counter()

        self._network_callbacks: list[Callable[[NetworkRecord], None]] = []
        self._console_callbacks: list[Callable[[str], None]] = []
        self._page_error_callbacks: list[Callable[[str], None]] = []
        self._ws_callbacks: list[Callable[[WebSocketMessageRecord], None]] = []
        self._listeners_attached = False
        self._listeners_requested = False

        self._observed_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._observed_pages_fallback: dict[int, Any] = {}
        self._observed_websockets: weakref.WeakSet[Any] = weakref.WeakSet()
        self._observed_websockets_fallback: dict[int, Any] = {}
        self._ws_listeners: list[tuple[Any, bool, str, Callable[[Any], None]]] = []
        self._request_start_times: weakref.WeakKeyDictionary[Any, float] = (
            weakref.WeakKeyDictionary()
        )
        self._request_start_times_fallback: dict[int, tuple[Any, float]] = {}
        self._mocked_requests: weakref.WeakSet[Any] = weakref.WeakSet()
        self._mocked_requests_fallback: dict[int, Any] = {}
        self._pending_sse_responses: weakref.WeakKeyDictionary[Any, Any] = (
            weakref.WeakKeyDictionary()
        )
        self._pending_sse_responses_fallback: dict[int, tuple[Any, Any]] = {}
        self._sse_finish_listener_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._sse_finish_listener_pages_fallback: dict[int, Any] = {}
        self._spa_init_script_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._spa_init_script_pages_fallback: dict[int, Any] = {}
        self._pending_dialog_listener: tuple[Any, Callable[[Any], None], list[bool]] | None = None
        self._registered_routes: list[tuple[Any, Any]] = []
        self._registered_route_targets: list[tuple[Any, Any, Any]] = []
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    @classmethod
    def lazy(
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
    ) -> AsyncPlaywrightDriver:
        """Create a lazy async driver that launches Playwright on first `await` or `async with`."""
        profile = resolve_device_profile(device) if device is not None else None
        return cls(
            page=None,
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
            _launch_config={
                "browser_type": browser_type,
                "headless": headless,
                "viewport": dict(viewport) if viewport is not None else None,
                "timeout_ms": timeout_ms,
            },
        )

    @classmethod
    async def launch(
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
    ) -> AsyncPlaywrightDriver:
        """Launch and start a managed asynchronous Playwright browser session."""
        driver = cls.lazy(
            browser_type=browser_type,
            headless=headless,
            viewport=viewport,
            device=device,
            timeout_ms=timeout_ms,
            annotate_som=annotate_som,
            max_elements=max_elements,
            include_screenshots=include_screenshots,
            capture_action_screenshots=capture_action_screenshots,
            pierce_shadow_dom=pierce_shadow_dom,
            pierce_iframes=pierce_iframes,
            allowed_upload_dirs=allowed_upload_dirs,
            allowed_navigate_origins=allowed_navigate_origins,
            allowed_navigate_domains=allowed_navigate_domains,
        )
        await driver.start()
        return driver

    @property
    def page(self) -> Any:
        """Underlying async Playwright Page object (``None`` until started on lazy drivers)."""
        return self._page

    @property
    def device_profile(self) -> DeviceProfile | None:
        """Active mobile/tablet emulation `DeviceProfile`, if configured with `device=`."""
        return self._device_profile

    @property
    def started(self) -> bool:
        """Return ``True`` once the underlying Playwright page is active."""
        return self._started and self._page is not None

    @property
    def closed(self) -> bool:
        """Return ``True`` once :meth:`aclose` has completed."""
        return self._closed

    async def start(self) -> AsyncPlaywrightDriver:
        """Idempotently start the managed Playwright browser session on the active event loop."""
        with contextlib.suppress(RuntimeError):
            self._loop = asyncio.get_running_loop()

        if self._started and self._page is not None:
            if self._listeners_requested and not self._listeners_attached:
                self._listeners_attached = True
                self._attach_page_listeners(self._page)
            return self

        if self._closed:
            raise RuntimeError("Cannot start an AsyncPlaywrightDriver that has already been closed")

        if self._start_lock is None:
            self._start_lock = asyncio.Lock()

        async with self._start_lock:
            if self._started and self._page is not None:
                return self

            cfg = self._launch_config or {}
            browser_type = str(cfg.get("browser_type") or "chromium")
            headless = bool(cfg.get("headless", True))
            viewport = cfg.get("viewport")
            timeout_ms = int(cfg.get("timeout_ms") or self._action_timeout_ms)

            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise ImportError(
                    "Playwright is required to launch a managed async browser via "
                    "AsyncPlaywrightDriver.launch(). "
                    'Install it with: pip install "reinwright[web]"'
                ) from exc

            pw = await async_playwright().start()
            browser: Any = None
            context: Any = None
            try:
                launcher = getattr(pw, browser_type)
                browser = await launcher.launch(headless=headless)
                if self._device_profile is not None:
                    context_kwargs = build_device_context_options(
                        self._device_profile, viewport=viewport
                    )
                    context = await browser.new_context(**context_kwargs)
                else:
                    context = await browser.new_context(
                        viewport=viewport or {"width": 1280, "height": 720}
                    )
                page = await context.new_page()
                set_timeout = getattr(page, "set_default_timeout", None)
                if callable(set_timeout):
                    set_timeout(timeout_ms)
            except Exception:
                for res in (context, browser):
                    if res is not None:
                        with contextlib.suppress(Exception):
                            await _maybe_await(res.close())
                with contextlib.suppress(Exception):
                    await _maybe_await(pw.stop())
                raise

            self._page = page
            self._owned_context = context
            self._owned_browser = browser
            self._owned_playwright = pw
            self._started = True
            self._session_start = time.perf_counter()

            if self._listeners_requested and not self._listeners_attached:
                self._listeners_attached = True
                self._attach_page_listeners(page)
            return self

    async def _ensure_started(self) -> Any:
        """Ensure the async Playwright page is available, lazily launching if needed."""
        with contextlib.suppress(RuntimeError):
            self._loop = asyncio.get_running_loop()
        if not self._started or self._page is None:
            await self.start()
        return self._page

    async def __aenter__(self) -> Self:
        await self._ensure_started()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        await self.aclose()
        return False

    # ------------------------------------------------------------------
    # Core AsyncBrowserDriver navigation & observation API
    # ------------------------------------------------------------------

    async def goto(
        self,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "load",
        timeout_ms: int | None = None,
    ) -> None:
        """Asynchronously navigate the active page to `url`."""
        page = await self._ensure_started()
        effective_timeout = (
            self._action_timeout_ms if timeout_ms is None else max(1, int(timeout_ms))
        )
        await _maybe_await(page.goto(url, wait_until=wait_until, timeout=effective_timeout))

    async def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
        max_elements: int | None = None,
        pierce_shadow_dom: bool | None = None,
        pierce_iframes: bool | None = None,
        screenshot_mode: Literal["all", "on-failure", "none", "external", "off"] | None = None,
    ) -> PageSnapshot:
        """Capture current URL, title, Set-of-Mark elements, text, and screenshots."""
        page = await self._ensure_started()
        resolved_screenshot = (
            self._include_screenshots if include_screenshot is None else include_screenshot
        )
        if screenshot_mode in ("none", "off") and include_screenshot is None:
            resolved_screenshot = False
        resolved_som = self._annotate_som if annotate_som is None else annotate_som
        if not resolved_screenshot and annotate_som is None:
            resolved_som = False
        resolved_max_elements = (
            self._max_elements if max_elements is None else max(1, int(max_elements))
        )
        resolved_shadow = (
            self._pierce_shadow_dom if pierce_shadow_dom is None else bool(pierce_shadow_dom)
        )
        resolved_iframes = (
            self._pierce_iframes if pierce_iframes is None else bool(pierce_iframes)
        )
        return await extract_page_snapshot_async(
            page,
            annotate_som=resolved_som,
            max_elements=resolved_max_elements,
            include_screenshot=resolved_screenshot,
            pierce_shadow_dom=resolved_shadow,
            pierce_iframes=resolved_iframes,
        )

    async def current_url(self) -> str:
        """Return the current page URL."""
        if self._page is None and not self._started:
            return ""
        page = await self._ensure_started()
        try:
            return str(page.url or "")
        except Exception:
            return ""

    async def title(self) -> str:
        """Return the current page title."""
        page = await self._ensure_started()
        try:
            return str((await _maybe_await(page.title())) or "")
        except Exception:
            return ""

    async def page_text(self) -> str:
        """Return visible body text of the current page."""
        page = await self._ensure_started()
        try:
            result = await _maybe_await(page.evaluate(_PAGE_TEXT_JS))
            return str(result or "")
        except Exception:
            return ""

    async def cookies(self) -> list[dict[str, Any]]:
        """Return current browser context cookies."""
        page = await self._ensure_started()
        try:
            context = getattr(page, "context", None)
            if context is None:
                return []
            raw = await _maybe_await(context.cookies())
            return [dict(c) for c in raw]
        except Exception:
            return []

    async def local_storage(self) -> dict[str, str]:
        """Return key/value pairs from `window.localStorage`."""
        page = await self._ensure_started()
        try:
            result = await _maybe_await(page.evaluate(_LOCAL_STORAGE_JS))
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        except Exception as exc:
            _LOGGER.debug("Failed to read async browser localStorage: %s", exc)
        return {}

    # ------------------------------------------------------------------
    # Action execution & locator-first resolution
    # ------------------------------------------------------------------

    async def _capture_action_screenshot(
        self,
        action: AgentAction,
        target_x: float | None,
        target_y: float | None,
    ) -> str | None:
        """Capture post-action screenshot and annotate with action marker if coordinates exist."""
        if not self._include_screenshots or not self._capture_action_screenshots:
            return None
        if self._page is None:
            return None
        try:
            raw_png = await _maybe_await(self._page.screenshot(type="png"))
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

    async def _match_child_frame_in_tree(self, parent_frame: Any, segment: str) -> Any | None:
        """Async resolution of a single `frame_path` segment among `parent_frame`'s children."""
        children = _direct_child_frames_of(self._page, parent_frame)
        if not children:
            return None

        idx_match = _FRAME_INDEX_RE.match(segment)
        if idx_match:
            idx = int(idx_match.group(1)) - 1
            return children[idx] if 0 <= idx < len(children) else None

        nth_match = _IFRAME_NTH_RE.match(segment)
        if nth_match:
            idx = int(nth_match.group(1))
            return children[idx] if 0 <= idx < len(children) else None

        nth_type_match = _IFRAME_NTH_OF_TYPE_RE.match(segment)
        if nth_type_match:
            idx = int(nth_type_match.group(1)) - 1
            return children[idx] if 0 <= idx < len(children) else None

        id_match = _IFRAME_ID_RE.match(segment)
        if id_match:
            target_id = id_match.group(1).strip()
            for child in children:
                if (
                    str(getattr(child, "id", "") or getattr(child, "frame_id", "") or "").strip()
                    == target_id
                ):
                    return child
                frame_el_fn = getattr(child, "frame_element", None)
                if callable(frame_el_fn):
                    with contextlib.suppress(Exception):
                        el = await _maybe_await(frame_el_fn())
                        get_attr = getattr(el, "get_attribute", None)
                        if (
                            callable(get_attr)
                            and str((await _maybe_await(get_attr("id"))) or "").strip()
                            == target_id
                        ):
                            return child
            return None

        attr_match = _IFRAME_ATTR_RE.match(segment)
        if attr_match:
            attr_name, attr_val = attr_match.group(1), attr_match.group(2)
            for child in children:
                if (
                    attr_name == "name"
                    and str(getattr(child, "name", "") or "").strip() == attr_val
                ):
                    return child
                if (
                    attr_name == "src"
                    and str(getattr(child, "url", "") or "").strip() == attr_val
                ):
                    return child
                py_attr = attr_name.replace("-", "_")
                if str(getattr(child, py_attr, "") or "").strip() == attr_val:
                    return child
                frame_el_fn = getattr(child, "frame_element", None)
                if callable(frame_el_fn):
                    with contextlib.suppress(Exception):
                        el = await _maybe_await(frame_el_fn())
                        get_attr = getattr(el, "get_attribute", None)
                        if (
                            callable(get_attr)
                            and str((await _maybe_await(get_attr(attr_name))) or "").strip()
                            == attr_val
                        ):
                            return child
            return None

        name_matches = [
            child for child in children if str(getattr(child, "name", "") or "").strip() == segment
        ]
        if len(name_matches) == 1:
            return name_matches[0]
        if len(name_matches) > 1:
            raise ValueError(
                f"Ambiguous frame_path segment {segment!r}: matched {len(name_matches)} "
                "sibling frames with the same name"
            )

        url_matches = [
            child for child in children if str(getattr(child, "url", "") or "").strip() == segment
        ]
        if len(url_matches) == 1:
            return url_matches[0]
        if len(url_matches) > 1:
            raise ValueError(
                f"Ambiguous frame_path segment {segment!r}: matched {len(url_matches)} "
                "sibling frames with the same URL"
            )

        return None

    async def _resolve_frame_scope(self, frame_path: Sequence[str] | None) -> Any:
        """Walk `frame_path` segment-by-segment from `self._page` to a `Frame` or `FrameLocator`."""
        if not frame_path:
            return self._page

        segments = [str(seg or "").strip() for seg in frame_path]
        if any(not seg for seg in segments):
            raise ValueError(f"Invalid empty segment in frame_path={list(frame_path)!r}")

        current: Any = self._page
        current_frame: Any | None = getattr(self._page, "main_frame", None) or self._page

        for seg in segments:
            if current_frame is not None:
                if _is_raw_frame_selector(seg) or _FRAME_INDEX_RE.match(seg):
                    fl_fn = getattr(current, "frame_locator", None)
                    if callable(fl_fn):
                        current = fl_fn(_segment_to_frame_locator_selector(seg))
                        current_frame = None
                        continue
                    matched = await self._match_child_frame_in_tree(current_frame, seg)
                    if matched is None:
                        raise ValueError(
                            f"Could not resolve iframe segment {seg!r} in frame_path={list(frame_path)!r}"
                        )
                    current = matched
                    current_frame = matched
                    continue

                matched = await self._match_child_frame_in_tree(current_frame, seg)
                if matched is not None:
                    current = matched
                    current_frame = matched
                    continue

                fl_fn = getattr(current, "frame_locator", None)
                if callable(fl_fn):
                    current = fl_fn(_segment_to_frame_locator_selector(seg))
                    current_frame = None
                    continue

                raise ValueError(
                    f"Could not resolve iframe segment {seg!r} in frame_path={list(frame_path)!r}"
                )

            fl_fn = getattr(current, "frame_locator", None)
            if not callable(fl_fn):
                raise ValueError(
                    f"Cannot chain nested iframe segment {seg!r} on {type(current).__name__} "
                    f"for frame_path={list(frame_path)!r}"
                )
            current = fl_fn(_segment_to_frame_locator_selector(seg))

        return current

    async def _resolve_raw_locator(
        self,
        selector: str,
        frame_path: Sequence[str] | None = None,
    ) -> Any:
        scope = await self._resolve_frame_scope(frame_path)
        locator_fn = getattr(scope, "locator", None)
        if not callable(locator_fn):
            raise ValueError(f"Resolved scope {type(scope).__name__} does not expose .locator()")
        return locator_fn(selector)

    async def _resolve_locator(
        self,
        selector: str,
        frame_path: Sequence[str] | None = None,
    ) -> Any:
        return (await self._resolve_raw_locator(selector, frame_path)).first

    async def _disambiguate_locator_by_bbox(
        self, raw_locator: Any, mark: ElementMark
    ) -> Any | None:
        count_fn = getattr(raw_locator, "count", None)
        if not callable(count_fn):
            return raw_locator.first
        try:
            total = await _maybe_await(count_fn())
        except Exception as exc:
            _LOGGER.debug("Async locator count() failed for %r: %s", mark.selector, exc)
            return raw_locator.first
        if type(total) is not int:
            return raw_locator.first
        if total == 0:
            return raw_locator.first

        if total == 1:
            cand = raw_locator.first
            if (
                mark.bbox.width > 0.0
                and mark.bbox.height > 0.0
                and not (mark.bbox.x == 0.0 and mark.bbox.y == 0.0)
            ):
                bbox_fn = getattr(cand, "bounding_box", None)
                if callable(bbox_fn):
                    box: Any = None
                    with contextlib.suppress(Exception):
                        box = await _maybe_await(bbox_fn())
                    if isinstance(box, dict) and _is_single_match_bbox_divergent(box, mark):
                        return None
            return cand

        nth_fn = getattr(raw_locator, "nth", None)
        if not callable(nth_fn):
            return None

        indexed_boxes: list[tuple[int, Mapping[str, Any]]] = []
        for idx in range(min(total, 25)):
            cand = nth_fn(idx)
            bbox_fn = getattr(cand, "bounding_box", None)
            if not callable(bbox_fn):
                continue
            try:
                box = await _maybe_await(bbox_fn())
            except Exception:
                continue
            if isinstance(box, dict):
                indexed_boxes.append((idx, box))

        chosen_idx = _select_closest_bbox_index(indexed_boxes, mark)
        if chosen_idx is None:
            return None
        return nth_fn(chosen_idx)

    async def _resolve_mark_locator(
        self,
        mark: ElementMark | None,
        *,
        required_methods: tuple[str, ...],
    ) -> Any | None:
        if mark is None or not (mark.selector or "").strip():
            return None
        if not callable(getattr(self._page, "locator", None)):
            return None

        raw_locator = await self._resolve_raw_locator(mark.selector, mark.frame_path)
        has_required = any(callable(getattr(raw_locator, m, None)) for m in required_methods)
        if not has_required:
            return None

        return await self._disambiguate_locator_by_bbox(raw_locator, mark)

    async def _resolve_upload_locator(self, mark: ElementMark | None) -> Any:
        if mark is not None and mark.selector:
            return await self._resolve_locator(mark.selector, mark.frame_path)
        return self._page.locator('input[type="file"]').first

    async def _select_option_on_locator(self, loc: Any, option: str) -> None:
        label_timeout_ms = min(self._action_timeout_ms, 2_000)
        try:
            await _maybe_await(loc.select_option(label=option, timeout=label_timeout_ms))
        except Exception:
            await _maybe_await(loc.select_option(value=option, timeout=self._action_timeout_ms))

    async def _arm_spa_activity_tracker(self) -> None:
        if self._pending_dialog_listener is not None or self._page is None:
            return
        add_init = getattr(self._page, "add_init_script", None)
        if callable(add_init) and _mark_observed_obj(
            self._page,
            self._spa_init_script_pages,
            self._spa_init_script_pages_fallback,
        ):
            with contextlib.suppress(Exception):
                await _maybe_await(add_init(_SPA_ACTIVITY_TRACKER_JS))

        tracker_timeout_ms = max(50, min(250, int(self._action_timeout_ms)))
        wait_fn = getattr(self._page, "wait_for_function", None)
        if callable(wait_fn):
            try:
                await _maybe_await(wait_fn(_SPA_ACTIVITY_TRACKER_JS, timeout=tracker_timeout_ms))
                return
            except Exception as exc:
                _LOGGER.debug("Ignoring bounded async SPA tracker install error: %s", exc)
                return

        eval_fn = getattr(self._page, "evaluate", None)
        if callable(eval_fn):
            with contextlib.suppress(Exception):
                await _maybe_await(eval_fn(_SPA_ACTIVITY_TRACKER_JS))

    async def _settle_after_navigation(self) -> None:
        if self._pending_dialog_listener is not None or self._page is None:
            return

        budget_ms = max(50, min(_SPA_SETTLE_MAX_WAIT_MS, int(self._action_timeout_ms)))
        deadline = time.perf_counter() + (budget_ms / 1000.0)

        wait_load = getattr(self._page, "wait_for_load_state", None)
        if callable(wait_load):
            with contextlib.suppress(Exception):
                await _maybe_await(wait_load("domcontentloaded", timeout=min(budget_ms, 1_000)))

        wait_fn = getattr(self._page, "wait_for_function", None)
        eval_fn = getattr(self._page, "evaluate", None)
        if not callable(wait_fn) and not callable(eval_fn):
            return

        for attempt in range(2):
            remaining_ms = int((deadline - time.perf_counter()) * 1000.0)
            if remaining_ms < 20:
                return
            settle_opts = {
                "quietMs": min(_SPA_SETTLE_QUIET_MS, remaining_ms),
                "maxWaitMs": remaining_ms,
            }
            try:
                if callable(wait_fn):
                    await _maybe_await(
                        wait_fn(
                            _SPA_SETTLE_JS,
                            arg=settle_opts,
                            timeout=max(50, remaining_ms + 150),
                        )
                    )
                elif callable(eval_fn):
                    await _maybe_await(eval_fn(_SPA_SETTLE_JS, settle_opts))
                return
            except Exception as exc:
                msg = str(exc).lower()
                if attempt == 0 and ("execution context" in msg or "navigat" in msg):
                    if callable(wait_load):
                        with contextlib.suppress(Exception):
                            await _maybe_await(
                                wait_load(
                                    "domcontentloaded",
                                    timeout=max(50, min(remaining_ms, 500)),
                                )
                            )
                    continue
                _LOGGER.debug("Ignoring async SPA settle evaluation error: %s", exc)
                return

    # ------------------------------------------------------------------
    # Async action dispatch handlers
    # ------------------------------------------------------------------

    async def _action_click(self, ctx: _ActionContext) -> str | None:
        loc = await self._resolve_mark_locator(ctx.mark, required_methods=("click",))
        if loc is not None:
            await self._arm_spa_activity_tracker()
            await _acall_locator_with_timeout(loc.click, timeout_ms=self._action_timeout_ms)
            await self._settle_after_navigation()
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("CLICK action requires a valid mark_id or (x, y) coordinates")
        await self._arm_spa_activity_tracker()
        await _maybe_await(self._page.mouse.click(ctx.target_x, ctx.target_y))
        await self._settle_after_navigation()
        return None

    async def _action_fill(self, ctx: _ActionContext) -> str | None:
        text = "" if ctx.action.text is None else ctx.action.text
        loc = await self._resolve_mark_locator(ctx.mark, required_methods=("fill",))
        if loc is not None:
            await _acall_locator_with_timeout(loc.fill, text, timeout_ms=self._action_timeout_ms)
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("FILL action requires a valid mark_id or (x, y) coordinates")
        await _maybe_await(self._page.mouse.click(ctx.target_x, ctx.target_y))
        await _maybe_await(self._page.keyboard.press("ControlOrMeta+a"))
        await _maybe_await(self._page.keyboard.press("Backspace"))
        if text:
            await _maybe_await(self._page.keyboard.type(text, delay=0))
        return None

    async def _action_type(self, ctx: _ActionContext) -> str | None:
        text = "" if ctx.action.text is None else ctx.action.text
        loc = await self._resolve_mark_locator(
            ctx.mark, required_methods=("press_sequentially", "type", "click")
        )
        if loc is not None:
            if text:
                press_seq = getattr(loc, "press_sequentially", None)
                if callable(press_seq):
                    await _acall_locator_with_timeout(
                        press_seq, text, delay=0, timeout_ms=self._action_timeout_ms
                    )
                    return None
                type_fn = getattr(loc, "type", None)
                if callable(type_fn):
                    await _acall_locator_with_timeout(
                        type_fn, text, delay=0, timeout_ms=self._action_timeout_ms
                    )
                    return None
            else:
                click_fn = getattr(loc, "click", None)
                if callable(click_fn):
                    await _acall_locator_with_timeout(click_fn, timeout_ms=self._action_timeout_ms)
                    return None
        if ctx.target_x is not None and ctx.target_y is not None:
            await _maybe_await(self._page.mouse.click(ctx.target_x, ctx.target_y))
        if text:
            await _maybe_await(self._page.keyboard.type(text, delay=0))
        return None

    async def _action_select(self, ctx: _ActionContext) -> str | None:
        option = "" if ctx.action.text is None else ctx.action.text
        if not option:
            raise ValueError("SELECT action requires `text` specifying the option to select")
        loc = await self._resolve_mark_locator(ctx.mark, required_methods=("select_option",))
        if loc is not None:
            await self._select_option_on_locator(loc, option)
            return None
        if ctx.target_x is not None and ctx.target_y is not None:
            res = await _maybe_await(
                self._page.evaluate(_SELECT_BY_POINT_JS, [ctx.target_x, ctx.target_y, option])
            )
            if not isinstance(res, dict) or not res.get("ok"):
                err_msg = (
                    res.get("error")
                    if isinstance(res, dict)
                    else "Failed to select option at coordinates"
                )
                raise ValueError(str(err_msg))
            return None
        raise ValueError("SELECT action requires a valid mark_id or (x, y) coordinates")

    async def _action_press(self, ctx: _ActionContext) -> str | None:
        key = ctx.action.key or "Enter"
        await self._arm_spa_activity_tracker()
        if ctx.mark is not None and ctx.mark.selector:
            loc = await self._resolve_mark_locator(ctx.mark, required_methods=("press", "click"))
            if loc is not None:
                press_fn = getattr(loc, "press", None)
                if callable(press_fn):
                    await _acall_locator_with_timeout(
                        press_fn, key, timeout_ms=self._action_timeout_ms
                    )
                    await self._settle_after_navigation()
                    return None
        if ctx.target_x is not None and ctx.target_y is not None:
            await _maybe_await(self._page.mouse.click(ctx.target_x, ctx.target_y))
        await _maybe_await(self._page.keyboard.press(key))
        await self._settle_after_navigation()
        return None

    async def _action_scroll(self, ctx: _ActionContext) -> str | None:
        dx, dy = compute_scroll_delta(ctx.action)
        await _maybe_await(self._page.mouse.wheel(dx, dy))
        return None

    async def _action_navigate(self, ctx: _ActionContext) -> str | None:
        if not ctx.action.url:
            raise ValueError("NAVIGATE action requires `url`")
        safe_url = validate_navigate_url(
            ctx.action.url,
            allowed_origins=self._allowed_navigate_origins,
            allowed_domains=self._allowed_navigate_domains,
        )
        await self.goto(safe_url)
        return None

    async def _action_wait(self, ctx: _ActionContext) -> str | None:
        ms = max(0, int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 500))
        ms = min(ms, self._action_timeout_ms)
        wait_fn = getattr(self._page, "wait_for_timeout", None)
        if callable(wait_fn):
            await _maybe_await(wait_fn(ms))
        else:
            await asyncio.sleep(ms / 1000.0)
        return None

    async def _action_hover(self, ctx: _ActionContext) -> str | None:
        loc = await self._resolve_mark_locator(ctx.mark, required_methods=("hover",))
        if loc is not None:
            await _acall_locator_with_timeout(loc.hover, timeout_ms=self._action_timeout_ms)
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("HOVER action requires a valid mark_id or (x, y) coordinates")
        await _maybe_await(self._page.mouse.move(ctx.target_x, ctx.target_y))
        return None

    async def _action_double_click(self, ctx: _ActionContext) -> str | None:
        loc = await self._resolve_mark_locator(ctx.mark, required_methods=("dblclick",))
        if loc is not None:
            await self._arm_spa_activity_tracker()
            await _acall_locator_with_timeout(loc.dblclick, timeout_ms=self._action_timeout_ms)
            await self._settle_after_navigation()
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("DOUBLE_CLICK action requires a valid mark_id or (x, y) coordinates")
        await self._arm_spa_activity_tracker()
        await _maybe_await(self._page.mouse.dblclick(ctx.target_x, ctx.target_y))
        await self._settle_after_navigation()
        return None

    async def _action_right_click(self, ctx: _ActionContext) -> str | None:
        loc = await self._resolve_mark_locator(ctx.mark, required_methods=("click",))
        if loc is not None:
            await _acall_locator_with_timeout(
                loc.click, button="right", timeout_ms=self._action_timeout_ms
            )
            return None
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("RIGHT_CLICK action requires a valid mark_id or (x, y) coordinates")
        await _maybe_await(self._page.mouse.click(ctx.target_x, ctx.target_y, button="right"))
        return None

    async def _action_drag_and_drop(self, ctx: _ActionContext) -> str | None:
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError(
                "DRAG_AND_DROP action requires a valid source mark_id or (x, y) coordinates"
            )
        dest_x, dest_y = resolve_drag_destination(ctx.action, ctx.marks)
        await _maybe_await(self._page.mouse.move(ctx.target_x, ctx.target_y))
        await _maybe_await(self._page.mouse.down())
        try:
            await _maybe_await(self._page.mouse.move(dest_x, dest_y, steps=10))
        except TypeError:
            await _maybe_await(self._page.mouse.move(dest_x, dest_y))
        await _maybe_await(self._page.mouse.up())
        return None

    async def _action_upload_file(self, ctx: _ActionContext) -> str | None:
        if not ctx.action.file_paths:
            raise ValueError("UPLOAD_FILE action requires non-empty `file_paths`")
        safe_paths = validate_upload_paths(ctx.action.file_paths, self._allowed_upload_dirs)
        locator = await self._resolve_upload_locator(ctx.mark)
        await _maybe_await(locator.set_input_files(safe_paths))
        return None

    async def _action_handle_dialog(self, ctx: _ActionContext) -> str | None:
        dialog_action = (ctx.action.dialog_action or "accept").strip().lower()
        if dialog_action not in ("accept", "dismiss"):
            raise ValueError(
                f"Unsupported dialog_action={ctx.action.dialog_action!r}; "
                "expected 'accept' or 'dismiss'"
            )
        prompt_text = ctx.action.dialog_prompt_text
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
                res = (
                    dialog.accept(prompt_text) if prompt_text is not None else dialog.accept()
                )
            else:
                res = dialog.dismiss()
            if inspect.isawaitable(res):
                self._spawn_awaitable(res)

        self._pending_dialog_listener = (dialog_page, _on_dialog, cancelled)
        dialog_page.once("dialog", _on_dialog)
        return ctx.target_desc or f"handle_dialog:{dialog_action}"

    async def _action_switch_tab(self, ctx: _ActionContext) -> str | None:
        if ctx.action.tab_index is None:
            raise ValueError("SWITCH_TAB action requires `tab_index`")
        context = getattr(self._page, "context", None)
        pages = list(getattr(context, "pages", []) or [])
        if ctx.action.tab_index < 0 or ctx.action.tab_index >= len(pages):
            raise ValueError(
                f"tab_index={ctx.action.tab_index} out of range (open tabs: {len(pages)})"
            )
        target_page = pages[ctx.action.tab_index]
        self._page = target_page
        if self._listeners_attached or self._listeners_requested:
            self._listeners_attached = True
            self._attach_page_listeners(target_page)
        bring_to_front = getattr(target_page, "bring_to_front", None)
        if callable(bring_to_front):
            await _maybe_await(bring_to_front())
        return ctx.target_desc or f"switch_tab[{ctx.action.tab_index}]"

    async def _action_tap(self, ctx: _ActionContext) -> str | None:
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("TAP action requires a valid mark_id or (x, y) coordinates")
        touchscreen = getattr(self._page, "touchscreen", None)
        tap_fn = getattr(touchscreen, "tap", None)
        tapped = False
        if callable(tap_fn):
            try:
                await _maybe_await(tap_fn(ctx.target_x, ctx.target_y))
                tapped = True
            except Exception:
                tapped = False
        if not tapped:
            await _maybe_await(self._page.mouse.click(ctx.target_x, ctx.target_y))
        await self._settle_after_navigation()
        return None

    async def _action_long_press(self, ctx: _ActionContext) -> str | None:
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("LONG_PRESS action requires a valid mark_id or (x, y) coordinates")
        hold_ms = max(
            50, int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 800)
        )
        await _maybe_await(self._page.mouse.move(ctx.target_x, ctx.target_y))
        await _maybe_await(self._page.mouse.down())
        wait_fn = getattr(self._page, "wait_for_timeout", None)
        if callable(wait_fn):
            await _maybe_await(wait_fn(hold_ms))
        else:
            await asyncio.sleep(hold_ms / 1000.0)
        await _maybe_await(self._page.mouse.up())
        return None

    async def _action_swipe(self, ctx: _ActionContext) -> str | None:
        viewport = getattr(self._page, "viewport_size", None)
        sx, sy, ex, ey, direction = compute_swipe_endpoints(
            ctx.action,
            ctx.marks,
            ctx.target_x,
            ctx.target_y,
            viewport if isinstance(viewport, Mapping) else None,
        )
        await _maybe_await(self._page.mouse.move(sx, sy))
        await _maybe_await(self._page.mouse.down())
        try:
            await _maybe_await(self._page.mouse.move(ex, ey, steps=10))
        except TypeError:
            await _maybe_await(self._page.mouse.move(ex, ey))
        await _maybe_await(self._page.mouse.up())
        return ctx.target_desc or f"swipe:{direction}"

    async def _action_press_back(self, ctx: _ActionContext) -> str | None:
        go_back = getattr(self._page, "go_back", None)
        if not callable(go_back):
            raise ValueError("PRESS_BACK is not supported on this page")
        try:
            await _maybe_await(go_back(timeout=self._action_timeout_ms))
        except TypeError:
            await _maybe_await(go_back())
        await self._settle_after_navigation()
        return ctx.target_desc or "press_back"

    async def _action_deep_link(self, ctx: _ActionContext) -> str | None:
        url = (ctx.action.url or ctx.action.text or "").strip()
        if not url:
            raise ValueError("DEEP_LINK action requires `url`")
        parsed_dl = urlparse(url)
        if parsed_dl.scheme.lower() not in ("http", "https"):
            raise ValueError(
                "DEEP_LINK action only permits http/https URLs on web driver, "
                f"got scheme {parsed_dl.scheme!r}"
            )
        validate_navigate_url(
            url,
            allowed_origins=self._allowed_navigate_origins,
            allowed_domains=self._allowed_navigate_domains,
        )
        await self.goto(url)
        return ctx.target_desc or f"deep_link:{redact_url(url)}"

    async def _action_hide_keyboard(self, ctx: _ActionContext) -> str | None:
        eval_fn = getattr(self._page, "evaluate", None)
        if callable(eval_fn):
            with contextlib.suppress(Exception):
                await _maybe_await(
                    eval_fn(
                        "() => { if (document.activeElement && "
                        "typeof document.activeElement.blur === 'function') "
                        "document.activeElement.blur(); }"
                    )
                )
        return ctx.target_desc or "hide_keyboard"

    async def _action_pinch(self, ctx: _ActionContext) -> str | None:
        direction = (ctx.action.direction or ctx.action.text or "out").strip().lower()
        delta_y = -120 if direction in ("in", "zoom_in", "expand") else 120
        with contextlib.suppress(Exception):
            await _maybe_await(self._page.mouse.wheel(0, delta_y))
        return ctx.target_desc or f"pinch:{direction}"

    async def _action_background_app(self, ctx: _ActionContext) -> str | None:
        ms = max(
            0,
            min(
                int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 200),
                5000,
            ),
        )
        wait_fn = getattr(self._page, "wait_for_timeout", None)
        if callable(wait_fn):
            await _maybe_await(wait_fn(ms))
        elif ms > 0:
            await asyncio.sleep(ms / 1000.0)
        return ctx.target_desc or f"background_app:{ms}ms"

    _ACTION_HANDLERS: ClassVar[
        dict[ActionType, Callable[[AsyncPlaywrightDriver, _ActionContext], Any]]
    ] = {
        ActionType.CLICK: _action_click,
        ActionType.FILL: _action_fill,
        ActionType.TYPE: _action_type,
        ActionType.SELECT: _action_select,
        ActionType.PRESS: _action_press,
        ActionType.SCROLL: _action_scroll,
        ActionType.NAVIGATE: _action_navigate,
        ActionType.WAIT: _action_wait,
        ActionType.HOVER: _action_hover,
        ActionType.DOUBLE_CLICK: _action_double_click,
        ActionType.RIGHT_CLICK: _action_right_click,
        ActionType.DRAG_AND_DROP: _action_drag_and_drop,
        ActionType.UPLOAD_FILE: _action_upload_file,
        ActionType.HANDLE_DIALOG: _action_handle_dialog,
        ActionType.SWITCH_TAB: _action_switch_tab,
        ActionType.TAP: _action_tap,
        ActionType.LONG_PRESS: _action_long_press,
        ActionType.SWIPE: _action_swipe,
        ActionType.PRESS_BACK: _action_press_back,
        ActionType.DEEP_LINK: _action_deep_link,
        ActionType.HIDE_KEYBOARD: _action_hide_keyboard,
        ActionType.PINCH: _action_pinch,
        ActionType.BACKGROUND_APP: _action_background_app,
    }

    async def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
        timeout_s: float | None = None,
    ) -> ActionOutcome:
        """Asynchronously execute a single proposed `AgentAction` on the Playwright page."""
        await self._ensure_started()
        start = time.perf_counter()
        mark, target_x, target_y, target_desc, resolve_error = resolve_action_target(action, marks)

        if action.action == ActionType.DONE:
            return ActionOutcome(
                success=True,
                target_description="done",
                url_after=await self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if action.action == ActionType.FAIL:
            return ActionOutcome(
                success=False,
                error=action.reason or "AI reported failure",
                target_description="fail",
                url_after=await self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if resolve_error is not None:
            return ActionOutcome(
                success=False,
                error=resolve_error,
                target_description=target_desc,
                url_after=await self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if (
            mark is not None
            and mark.disabled
            and action.action in _DISABLED_GUARDED_ACTIONS
        ):
            return ActionOutcome(
                success=False,
                error=(
                    f"Cannot execute {action.action.value.upper()} on disabled element "
                    f"{target_desc or f'mark_id={mark.mark_id}'}"
                ),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=await self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if timeout_s is not None and timeout_s <= 0.0:
            return ActionOutcome(
                success=False,
                error="Action timed out: remaining goal timeout budget exhausted",
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=await self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        prev_timeout_ms = self._action_timeout_ms
        timeout_overridden = False
        set_default_timeout_fn = getattr(self._page, "set_default_timeout", None)
        if timeout_s is not None:
            budget_ms = max(1, int(timeout_s * 1000.0))
            if budget_ms < self._action_timeout_ms:
                self._action_timeout_ms = budget_ms
                timeout_overridden = True
                if callable(set_default_timeout_fn):
                    with contextlib.suppress(Exception):
                        set_default_timeout_fn(budget_ms)

        prior_dialog_listener = self._pending_dialog_listener
        try:
            handler = self._ACTION_HANDLERS.get(action.action)
            if handler is None:
                raise ValueError(f"Unsupported action type: {action.action}")
            ctx = _ActionContext(
                action=action,
                marks=marks,
                mark=mark,
                target_x=target_x,
                target_y=target_y,
                target_desc=target_desc,
            )
            updated_desc = await handler(self, ctx)
            if updated_desc is not None:
                target_desc = updated_desc
        except Exception as exc:
            shot = (
                None
                if capture_screenshot is False
                else await self._capture_action_screenshot(action, target_x, target_y)
            )
            return ActionOutcome(
                success=False,
                error=redact_inline_secrets(str(exc)),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=await self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
                screenshot_b64=shot,
            )
        finally:
            if timeout_overridden:
                self._action_timeout_ms = prev_timeout_ms
                if callable(set_default_timeout_fn):
                    with contextlib.suppress(Exception):
                        set_default_timeout_fn(prev_timeout_ms)
            if (
                action.action != ActionType.HANDLE_DIALOG
                and prior_dialog_listener is not None
                and self._pending_dialog_listener is prior_dialog_listener
            ):
                self._clear_pending_dialog_listener()

        shot = (
            None
            if capture_screenshot is False
            else await self._capture_action_screenshot(action, target_x, target_y)
        )
        return ActionOutcome(
            success=True,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=await self.current_url(),
            duration_ms=(time.perf_counter() - start) * 1000.0,
            screenshot_b64=shot,
        )

    # ------------------------------------------------------------------
    # Async route mocking
    # ------------------------------------------------------------------

    async def mock_route(self, config: MockRouteConfig) -> None:
        """Register a deterministic async Playwright route mock or abort rule."""
        page = await self._ensure_started()
        pattern = _compile_route_pattern(config.url_pattern)
        desired_method = config.method.upper() if config.method else None

        async def _handle_route(route: Any, request: Any = None) -> None:
            req = request if request is not None else getattr(route, "request", None)
            req_method = str(getattr(req, "method", "") or "").upper()
            if desired_method and req_method and req_method != desired_method:
                fallback = getattr(route, "fallback", None)
                if callable(fallback):
                    await _maybe_await(fallback())
                else:
                    await _maybe_await(route.continue_())
                return

            if config.delay_ms > 0:
                capped_ms = min(int(config.delay_ms), MAX_ROUTE_DELAY_MS)
                await asyncio.sleep(capped_ms / 1000.0)

            raw_url = str(getattr(req, "url", "") or config.url_pattern)
            raw_req_headers = _safe_raw_headers(req)
            req_headers = redact_headers(raw_req_headers, lowercase_keys=True)
            req_body = _extract_request_body(req, max_bytes=self._max_response_body_bytes)
            resource_type = str(getattr(req, "resource_type", "") or "xhr")
            gql_op = _extract_graphql_operation(req_body, raw_url)
            started_offset_ms = max(0.0, (time.perf_counter() - self._session_start) * 1000.0)
            self._mark_request_mocked(req)

            if config.abort:
                await _maybe_await(route.abort())
                record = NetworkRecord(
                    method=req_method or desired_method or "GET",
                    url=redact_url(raw_url),
                    status=None,
                    resource_type=resource_type,
                    request_headers=req_headers,
                    response_headers={},
                    request_body=redact_body(req_body),
                    response_body=None,
                    failed=True,
                    failure_text="Aborted by mock_route",
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    graphql_operation=gql_op,
                    source="mock",
                ).with_raw_snapshot(
                    url=raw_url,
                    request_headers=raw_req_headers,
                    response_headers={},
                    request_body=copy.deepcopy(req_body) if req_body is not None else None,
                    response_body=None,
                    failure_text="Aborted by mock_route",
                    has_request_body=True,
                    has_response_body=True,
                    has_failure_text=True,
                )
            else:
                resp_headers, body_str, resp_body, redacted_resp_headers = (
                    _build_mock_route_fulfillment(config)
                )
                await _maybe_await(
                    route.fulfill(
                        status=config.status,
                        headers=resp_headers,
                        body=body_str,
                    )
                )
                if (
                    body_str
                    and "text/event-stream" in redacted_resp_headers.get("content-type", "").lower()
                ):
                    self._emit_sse_frames(raw_url, body_str)
                raw_resp_headers = {str(k).lower(): str(v) for k, v in resp_headers.items()}
                record = NetworkRecord(
                    method=req_method or desired_method or "GET",
                    url=redact_url(raw_url),
                    status=config.status,
                    resource_type=resource_type,
                    request_headers=req_headers,
                    response_headers=redacted_resp_headers,
                    request_body=redact_body(req_body),
                    response_body=redact_body(resp_body),
                    failed=False,
                    failure_text=None,
                    duration_ms=float(config.delay_ms),
                    started_offset_ms=started_offset_ms,
                    graphql_operation=gql_op,
                    source="mock",
                ).with_raw_snapshot(
                    url=raw_url,
                    request_headers=raw_req_headers,
                    response_headers=raw_resp_headers,
                    request_body=copy.deepcopy(req_body) if req_body is not None else None,
                    response_body=copy.deepcopy(resp_body) if resp_body is not None else None,
                    has_request_body=True,
                    has_response_body=True,
                )

            for cb in list(self._network_callbacks):
                cb(record)

        await _maybe_await(page.route(pattern, _handle_route))
        self._registered_routes.append((pattern, _handle_route))
        self._registered_route_targets.append((page, pattern, _handle_route))

    async def clear_routes(self) -> None:
        """Remove registered mock routes without disturbing external routes."""
        fallback_pages: list[Any] = []
        seen_fallback_ids: set[int] = set()
        for target_page, pattern, handler in list(self._registered_route_targets):
            unroute = getattr(target_page, "unroute", None)
            if callable(unroute):
                try:
                    await _maybe_await(unroute(pattern, handler))
                except TypeError:
                    with contextlib.suppress(Exception):
                        await _maybe_await(unroute(pattern))
                except Exception as exc:
                    _LOGGER.debug("Failed to async-unroute pattern %r: %s", pattern, exc)
            elif id(target_page) not in seen_fallback_ids:
                seen_fallback_ids.add(id(target_page))
                fallback_pages.append(target_page)

        for target_page in fallback_pages:
            unroute_all = getattr(target_page, "unroute_all", None)
            if callable(unroute_all):
                try:
                    await _maybe_await(unroute_all(behavior="ignoreErrors"))
                except TypeError:
                    await _maybe_await(unroute_all())

        self._registered_routes.clear()
        self._registered_route_targets.clear()

    # ------------------------------------------------------------------
    # Observers, background task tracking, and event listeners
    # ------------------------------------------------------------------

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[WebSocketMessageRecord], None] | None = None,
    ) -> None:
        """Register deterministic runtime observers (works both before and after `start()`)."""
        if on_network is not None:
            self._network_callbacks.append(on_network)
        if on_console_error is not None:
            self._console_callbacks.append(on_console_error)
        if on_page_error is not None:
            self._page_error_callbacks.append(on_page_error)
        if on_ws_message is not None:
            self._ws_callbacks.append(on_ws_message)

        self._listeners_requested = True
        if self._listeners_attached or self._page is None:
            return
        self._listeners_attached = True
        self._attach_page_listeners(self._page)

    def detach_observer(
        self,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
        on_ws_message: Callable[[WebSocketMessageRecord], None] | None = None,
        *,
        remove_listeners: bool = False,
    ) -> None:
        """Unregister previously attached observer callbacks and optionally detach page listeners."""
        if on_network is not None:
            self._network_callbacks[:] = [cb for cb in self._network_callbacks if cb != on_network]
        if on_console_error is not None:
            self._console_callbacks[:] = [
                cb for cb in self._console_callbacks if cb != on_console_error
            ]
        if on_page_error is not None:
            self._page_error_callbacks[:] = [
                cb for cb in self._page_error_callbacks if cb != on_page_error
            ]
        if on_ws_message is not None:
            self._ws_callbacks[:] = [cb for cb in self._ws_callbacks if cb != on_ws_message]
        if remove_listeners:
            self.detach_listeners()

    def _spawn_task(self, coro: Any) -> asyncio.Task[Any] | None:
        """Schedule *coro* on the running event loop and track it for clean `adrain`/`aclose`."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            close_fn = getattr(coro, "close", None)
            if callable(close_fn):
                close_fn()
            return None

        task = loop.create_task(coro)
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    def _spawn_awaitable(self, awaitable: Any) -> asyncio.Task[Any] | None:
        """Run an arbitrary awaitable inside a tracked background task."""

        async def _runner() -> None:
            with contextlib.suppress(Exception):
                await awaitable

        return self._spawn_task(_runner())

    async def adrain(self, *, timeout_s: float = 0.5) -> None:
        """Await in-flight background response/SSE/dialog tasks with a bounded timeout."""
        if not self._pending_tasks:
            return
        tasks = [task for task in list(self._pending_tasks) if not task.done()]
        if not tasks:
            self._pending_tasks.clear()
            return
        done, pending = await asyncio.wait(tasks, timeout=max(0.01, float(timeout_s)))
        for task in done:
            with contextlib.suppress(BaseException):
                task.exception()
            self._pending_tasks.discard(task)
        for task in pending:
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
            self._pending_tasks.discard(task)

    def detach_listeners(self) -> None:
        """Idempotently detach all page, WebSocket, SSE, and dialog listeners cleanly."""
        pages: list[Any] = []
        seen_page_ids: set[int] = set()
        for candidate in (
            self._page,
            *list(self._observed_pages),
            *list(self._observed_pages_fallback.values()),
        ):
            if candidate is None:
                continue
            page_id = id(candidate)
            if page_id not in seen_page_ids:
                seen_page_ids.add(page_id)
                pages.append(candidate)

        page_listener_pairs: tuple[tuple[str, Callable[[Any], None]], ...] = (
            ("request", self._handle_request),
            ("response", self._handle_response),
            ("requestfailed", self._handle_request_failed),
            ("console", self._handle_console),
            ("pageerror", self._handle_page_error),
            ("websocket", self._handle_websocket),
        )
        for page in pages:
            for event_name, handler in page_listener_pairs:
                _remove_event_listener(page, event_name, handler)

        ws_listeners = list(self._ws_listeners)
        self._ws_listeners.clear()
        for ws_ref, is_weak, event_name, handler in ws_listeners:
            ws_obj = ws_ref() if is_weak else ws_ref
            if ws_obj is not None:
                _remove_event_listener(ws_obj, event_name, handler)

        self._detach_sse_finish_listeners()
        self._pending_sse_responses.clear()
        self._pending_sse_responses_fallback.clear()
        self._clear_pending_dialog_listener()

        for task in list(self._pending_tasks):
            if not task.done():
                task.cancel()
        self._pending_tasks.clear()

        self._listeners_attached = False
        self._observed_pages.clear()
        self._observed_pages_fallback.clear()
        self._observed_websockets.clear()
        self._observed_websockets_fallback.clear()
        self._request_start_times.clear()
        self._request_start_times_fallback.clear()
        self._mocked_requests.clear()
        self._mocked_requests_fallback.clear()

    def _mark_request_mocked(self, request: Any) -> None:
        if request is None:
            return
        _mark_observed_obj(request, self._mocked_requests, self._mocked_requests_fallback)

    def _consume_mocked_request(self, request: Any) -> bool:
        if request is None:
            return False
        try:
            if request in self._mocked_requests:
                self._mocked_requests.discard(request)
                return True
            return False
        except TypeError:
            entry = self._mocked_requests_fallback.get(id(request))
            if entry is request:
                self._mocked_requests_fallback.pop(id(request), None)
                return True
            return False

    def _clear_pending_dialog_listener(self) -> None:
        pending = self._pending_dialog_listener
        self._pending_dialog_listener = None
        if pending is None:
            return
        dialog_page, handler, cancelled = pending
        cancelled[0] = True
        _remove_event_listener(dialog_page, "dialog", handler)

    def _ensure_sse_finish_listener(self, page: Any) -> None:
        if page is None or not callable(getattr(page, "on", None)):
            return
        if _mark_observed_obj(
            page,
            self._sse_finish_listener_pages,
            self._sse_finish_listener_pages_fallback,
        ):
            page.on("requestfinished", self._handle_request_finished)

    def _detach_sse_finish_listeners(self) -> None:
        pages = list(self._sse_finish_listener_pages) + list(
            self._sse_finish_listener_pages_fallback.values()
        )
        self._sse_finish_listener_pages.clear()
        self._sse_finish_listener_pages_fallback.clear()
        for page in pages:
            _remove_event_listener(page, "requestfinished", self._handle_request_finished)

    def _resolve_response_page(self, response: Any, request: Any) -> Any:
        for obj in (response, request):
            if obj is None:
                continue
            try:
                frame = getattr(obj, "frame", None)
                if callable(frame) and not inspect.iscoroutinefunction(frame):
                    frame = frame()
                page = getattr(frame, "page", None) if frame is not None else None
                if callable(page) and not inspect.iscoroutinefunction(page):
                    page = page()
                if page is not None:
                    return page
            except Exception:
                continue
        return self._page

    def _track_pending_sse_response(self, request: Any, response: Any) -> None:
        if request is None or not self._ws_callbacks:
            return
        _record_weak_entry(
            request, response, self._pending_sse_responses, self._pending_sse_responses_fallback
        )
        target_page = self._resolve_response_page(response, request)
        self._ensure_sse_finish_listener(target_page)

    def _pop_pending_sse_response(self, request: Any) -> Any | None:
        res = _pop_weak_entry(
            request, self._pending_sse_responses, self._pending_sse_responses_fallback
        )
        if not self._pending_sse_responses and not self._pending_sse_responses_fallback:
            self._detach_sse_finish_listeners()
        return res

    def _attach_page_listeners(self, page: Any) -> None:
        if not _mark_observed_obj(page, self._observed_pages, self._observed_pages_fallback):
            return
        on_fn = getattr(page, "on", None)
        if not callable(on_fn):
            return
        on_fn("request", self._handle_request)
        on_fn("response", self._handle_response)
        on_fn("requestfailed", self._handle_request_failed)
        on_fn("console", self._handle_console)
        on_fn("pageerror", self._handle_page_error)
        on_fn("websocket", self._handle_websocket)

    def _handle_request(self, request: Any) -> None:
        _record_weak_entry(
            request,
            time.perf_counter(),
            self._request_start_times,
            self._request_start_times_fallback,
        )

    def _emit_sse_frames(self, url: str, raw_text: str) -> None:
        if not self._ws_callbacks or not raw_text:
            return
        safe_url = redact_url(url)
        for frame in parse_sse_frames(raw_text):
            parsed = _parse_sse_payload(frame.data)
            record = WebSocketMessageRecord(
                url=safe_url,
                direction="received",
                payload=redact_body(parsed),
                raw_text=redact_inline_secrets(frame.data),
                event_type=frame.event or "sse",
            )
            for cb in list(self._ws_callbacks):
                cb(record)

    def _apply_body_to_record(
        self,
        raw_val: Any,
        record: NetworkRecord,
        content_type: str,
        *,
        is_sse: bool = False,
        sse_url: str = "",
    ) -> None:
        if isinstance(raw_val, (bytes, bytearray)):
            if _exceeds_byte_limit(raw_val, self._max_response_body_bytes):
                return
            raw_text = bytes(raw_val).decode("utf-8", errors="replace")
        elif isinstance(raw_val, str):
            if _exceeds_byte_limit(raw_val, self._max_response_body_bytes):
                return
            raw_text = raw_val
        else:
            return

        if is_sse:
            if raw_text and self._ws_callbacks:
                self._emit_sse_frames(sse_url, raw_text)
            parsed: Any = raw_text[:4000] if raw_text else None
        else:
            parsed = _parse_response_body_text(raw_text, content_type)

        record.response_body = redact_body(parsed)
        if record._raw_snapshot is not None:
            record._raw_snapshot["response_body"] = (
                copy.deepcopy(parsed) if parsed is not None else None
            )

    def _schedule_body_capture(
        self,
        response: Any,
        record: NetworkRecord | None,
        content_type: str,
        resp_headers: Mapping[str, str],
        *,
        is_sse: bool = False,
        sse_url: str = "",
    ) -> None:
        raw_cl = resp_headers.get("content-length", "").strip()
        if raw_cl.isdigit() and int(raw_cl) > self._max_response_body_bytes:
            return
        text_fn = getattr(response, "text", None)
        if not callable(text_fn):
            return

        def _handle_raw(raw_val: Any) -> None:
            if record is not None:
                self._apply_body_to_record(
                    raw_val, record, content_type, is_sse=is_sse, sse_url=sse_url
                )
            elif is_sse:
                if isinstance(raw_val, (bytes, bytearray)):
                    if _exceeds_byte_limit(raw_val, self._max_response_body_bytes):
                        return
                    raw_text = bytes(raw_val).decode("utf-8", errors="replace")
                elif isinstance(raw_val, str):
                    if _exceeds_byte_limit(raw_val, self._max_response_body_bytes):
                        return
                    raw_text = raw_val
                else:
                    return
                if raw_text and self._ws_callbacks:
                    self._emit_sse_frames(sse_url, raw_text)

        if not inspect.iscoroutinefunction(text_fn):
            try:
                raw_val = text_fn()
            except Exception:
                return
            if inspect.isawaitable(raw_val):

                async def _consume_awaitable() -> None:
                    try:
                        resolved = await raw_val
                    except Exception:
                        return
                    _handle_raw(resolved)

                self._spawn_task(_consume_awaitable())
                return
            _handle_raw(raw_val)
            return

        async def _read_body() -> None:
            try:
                resolved = await text_fn()
            except Exception:
                return
            _handle_raw(resolved)

        self._spawn_task(_read_body())

    def _handle_request_finished(self, request: Any) -> None:
        response = self._pop_pending_sse_response(request)
        if response is None or not self._ws_callbacks:
            return
        with contextlib.suppress(Exception):
            response._reinwright_finished = True
        try:
            raw_resp_headers = _safe_raw_headers(response)
            resp_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            self._schedule_body_capture(
                response,
                None,
                raw_resp_headers.get("content-type", "").lower(),
                raw_resp_headers,
                is_sse=True,
                sse_url=resp_url,
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error finalizing deferred async SSE response: %s", exc)

    def _handle_response(self, response: Any) -> None:
        if not self._network_callbacks and not self._ws_callbacks:
            return
        try:
            request = getattr(response, "request", None)
            if request is not None and self._consume_mocked_request(request):
                _pop_weak_entry(
                    request, self._request_start_times, self._request_start_times_fallback
                )
                return

            raw_resp_headers = _safe_raw_headers(response)
            content_type = raw_resp_headers.get("content-type", "").lower()
            is_sse = "text/event-stream" in content_type
            raw_url = str(getattr(response, "url", "") or getattr(request, "url", "") or "")
            status = int(getattr(response, "status", 200))

            should_capture_sse_now = False
            if is_sse and status not in _NO_BODY_HTTP_STATUSES:
                if _is_open_sse_response(response, raw_resp_headers):
                    self._track_pending_sse_response(request, response)
                else:
                    should_capture_sse_now = True

            record: NetworkRecord | None = None
            if self._network_callbacks:
                now = time.perf_counter()
                start = _pop_weak_entry(
                    request, self._request_start_times, self._request_start_times_fallback
                )
                duration_ms = (now - start) * 1000.0 if start is not None else 0.0
                started_offset_ms = max(
                    0.0, ((start if start is not None else now) - self._session_start) * 1000.0
                )
                raw_req_headers = _safe_raw_headers(request) if request is not None else {}
                req_body = (
                    _extract_request_body(request, max_bytes=self._max_response_body_bytes)
                    if request is not None
                    else None
                )
                record = NetworkRecord(
                    method=str(getattr(request, "method", "GET") or "GET").upper(),
                    url=redact_url(raw_url),
                    status=status,
                    resource_type=str(getattr(request, "resource_type", "") or ""),
                    request_headers=_redact_headers(raw_req_headers),
                    response_headers=_redact_headers(raw_resp_headers),
                    request_body=redact_body(req_body),
                    response_body=None,
                    failed=False,
                    failure_text=None,
                    duration_ms=duration_ms,
                    started_offset_ms=started_offset_ms,
                    graphql_operation=_extract_graphql_operation(req_body, raw_url),
                    source="browser",
                ).with_raw_snapshot(
                    url=raw_url,
                    request_headers=raw_req_headers,
                    response_headers=raw_resp_headers,
                    request_body=copy.deepcopy(req_body) if req_body is not None else None,
                    response_body=None,
                    has_request_body=True,
                    has_response_body=True,
                )

            if should_capture_sse_now:
                self._schedule_body_capture(
                    response,
                    record,
                    content_type,
                    raw_resp_headers,
                    is_sse=True,
                    sse_url=raw_url,
                )
            elif (
                record is not None
                and not is_sse
                and status not in _NO_BODY_HTTP_STATUSES
                and (
                    "json" in content_type
                    or "text/plain" in content_type
                    or (status >= 400 and any(t in content_type for t in ("text/html", "xml", "javascript", "ecmascript")))
                )
            ):
                self._schedule_body_capture(response, record, content_type, raw_resp_headers)
        except Exception as exc:
            _LOGGER.debug("Ignoring error while recording async Playwright response: %s", exc)
            return

        if record is not None:
            for cb in list(self._network_callbacks):
                cb(record)

    def _handle_request_failed(self, request: Any) -> None:
        self._pop_pending_sse_response(request)
        if not self._network_callbacks:
            return
        try:
            if self._consume_mocked_request(request):
                _pop_weak_entry(
                    request, self._request_start_times, self._request_start_times_fallback
                )
                return
            now = time.perf_counter()
            start = _pop_weak_entry(
                request, self._request_start_times, self._request_start_times_fallback
            )
            duration_ms = (now - start) * 1000.0 if start is not None else 0.0
            started_offset_ms = max(
                0.0, ((start if start is not None else now) - self._session_start) * 1000.0
            )
            failure = getattr(request, "failure", None)
            raw_failure_text = str(failure) if failure else "request failed"
            raw_url = str(getattr(request, "url", "") or "")
            raw_req_headers = _safe_raw_headers(request)
            req_body = _extract_request_body(request, max_bytes=self._max_response_body_bytes)
            record = NetworkRecord(
                method=str(getattr(request, "method", "GET") or "GET").upper(),
                url=redact_url(raw_url),
                status=None,
                resource_type=str(getattr(request, "resource_type", "") or ""),
                request_headers=_redact_headers(raw_req_headers),
                response_headers={},
                request_body=redact_body(req_body),
                response_body=None,
                failed=True,
                failure_text=redact_text(raw_failure_text),
                duration_ms=duration_ms,
                started_offset_ms=started_offset_ms,
                graphql_operation=_extract_graphql_operation(req_body, raw_url),
                source="browser",
            ).with_raw_snapshot(
                url=raw_url,
                request_headers=raw_req_headers,
                response_headers={},
                request_body=copy.deepcopy(req_body) if req_body is not None else None,
                response_body=None,
                failure_text=raw_failure_text,
                has_request_body=True,
                has_response_body=True,
                has_failure_text=True,
            )
        except Exception as exc:
            _LOGGER.debug("Ignoring error recording failed async Playwright request: %s", exc)
            return

        for cb in list(self._network_callbacks):
            cb(record)

    def _handle_console(self, message: Any) -> None:
        if not self._console_callbacks:
            return
        try:
            msg_type = message.type
            if callable(msg_type):
                msg_type = msg_type()
            if str(msg_type).lower() != "error":
                return
            text = message.text
            if callable(text):
                text = text()
            rendered = redact_inline_secrets(str(text))
        except Exception as exc:
            _LOGGER.debug("Ignoring error recording async Playwright console message: %s", exc)
            return

        for cb in list(self._console_callbacks):
            cb(rendered)

    def _handle_page_error(self, error: Any) -> None:
        if not self._page_error_callbacks:
            return
        rendered = redact_inline_secrets(str(error))
        for cb in list(self._page_error_callbacks):
            cb(rendered)

    def _track_ws_listener(
        self,
        ws: Any,
        event_name: str,
        handler: Callable[[Any], None],
    ) -> None:
        if len(self._ws_listeners) >= 2000:
            self._ws_listeners = [
                entry for entry in self._ws_listeners if not (entry[1] and entry[0]() is None)
            ]
        try:
            self._ws_listeners.append((weakref.ref(ws), True, event_name, handler))
        except TypeError:
            self._ws_listeners.append((ws, False, event_name, handler))

    def _handle_websocket(self, ws: Any) -> None:
        if not _mark_observed_obj(ws, self._observed_websockets, self._observed_websockets_fallback):
            return
        ws_url = redact_url(str(getattr(ws, "url", "") or ""))

        def _emit(direction: str, raw_frame: Any) -> None:
            if not self._ws_callbacks:
                return
            raw_text, parsed = _decode_ws_frame(raw_frame)
            record = WebSocketMessageRecord(
                url=ws_url,
                direction=direction,
                payload=redact_body(parsed),
                raw_text=redact_inline_secrets(raw_text),
                event_type="websocket",
            )
            for cb in list(self._ws_callbacks):
                cb(record)

        def _on_framesent(frame: Any) -> None:
            _emit("sent", frame)

        def _on_framereceived(frame: Any) -> None:
            _emit("received", frame)

        ws_on = getattr(ws, "on", None)
        if callable(ws_on):
            ws_on("framesent", _on_framesent)
            ws_on("framereceived", _on_framereceived)
            self._track_ws_listener(ws, "framesent", _on_framesent)
            self._track_ws_listener(ws, "framereceived", _on_framereceived)

    # ------------------------------------------------------------------
    # Async tracing & lifecycle teardown
    # ------------------------------------------------------------------

    async def start_tracing(
        self,
        *,
        screenshots: bool = True,
        snapshots: bool = True,
        sources: bool = False,
    ) -> bool:
        """Start Playwright tracing on the active browser context (safe, idempotent)."""
        if self._tracing_active:
            return False
        page = await self._ensure_started()
        context = self._owned_context or getattr(page, "context", None)
        tracing = getattr(context, "tracing", None)
        start_fn = getattr(tracing, "start", None)
        if not callable(start_fn):
            return False
        try:
            await _maybe_await(
                start_fn(screenshots=screenshots, snapshots=snapshots, sources=sources)
            )
        except Exception:
            return False
        self._tracing_active = True
        return True

    async def stop_tracing(self, output_path: str | Path | None = None) -> Path | None:
        """Stop Playwright tracing, saving to *output_path* or discarding when ``None``."""
        if not self._tracing_active:
            return None
        self._tracing_active = False
        context = self._owned_context or getattr(self._page, "context", None)
        tracing = getattr(context, "tracing", None)
        stop_fn = getattr(tracing, "stop", None)
        if not callable(stop_fn):
            return None
        if output_path is not None:
            out = Path(output_path)
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                await _maybe_await(stop_fn(path=str(out)))
                return out
            except Exception:
                return None
        with contextlib.suppress(Exception):
            await _maybe_await(stop_fn())
        return None

    async def aclose(self) -> None:
        """Drain tasks, detach listeners, and release managed browser resources cleanly."""
        if self._closed:
            return
        self._closed = True

        with contextlib.suppress(Exception):
            await self.adrain()
        self.detach_listeners()

        if self._tracing_active:
            with contextlib.suppress(Exception):
                await self.stop_tracing(None)

        if self._owned_context is not None or self._owned_browser is not None:
            for resource in (self._page, self._owned_context, self._owned_browser):
                if resource is None:
                    continue
                with contextlib.suppress(Exception):
                    await _maybe_await(resource.close())
            if self._owned_playwright is not None:
                with contextlib.suppress(Exception):
                    await _maybe_await(self._owned_playwright.stop())

        self._owned_context = None
        self._owned_browser = None
        self._owned_playwright = None
        self._started = False

    def _close_sync_fallback(self) -> None:
        """Synchronous teardown fallback used when no usable event loop remains."""
        if self._closed:
            return
        self._closed = True
        self.detach_listeners()
        for resource in (self._page, self._owned_context, self._owned_browser):
            if resource is None:
                continue
            close_fn = getattr(resource, "close", None)
            if callable(close_fn) and not inspect.iscoroutinefunction(close_fn):
                with contextlib.suppress(Exception):
                    res = close_fn()
                    if inspect.iscoroutine(res):
                        res.close()
        if self._owned_playwright is not None:
            stop_fn = getattr(self._owned_playwright, "stop", None)
            if callable(stop_fn) and not inspect.iscoroutinefunction(stop_fn):
                with contextlib.suppress(Exception):
                    if inspect.iscoroutine(res := stop_fn()):
                        res.close()
            else:
                warnings.warn(
                    "AsyncPlaywrightDriver was dropped after its event loop closed; "
                    "use `async with AsyncPlaywrightDriver.launch(...)` or `await driver.aclose()`.",
                    ResourceWarning, stacklevel=2,
                )
        self._owned_context = None
        self._owned_browser = None
        self._owned_playwright = None
        self._started = False


__all__ = ["AsyncPlaywrightDriver"]
