"""100% offline P1 hardening tests for PlaywrightDriver, grounding, and AppiumW3CDriver."""

from __future__ import annotations

import base64
import gc
import json
import sys
import types
import weakref
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright.core.chaos import simulate_network
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.grounding import _DOM_EXTRACT_JS, extract_page_snapshot
from reinwright.core.mobile.appium_driver import AppiumW3CDriver
from reinwright.types import (
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    MobileDeviceConfig,
    MobilePlatform,
    MockRouteConfig,
    NetworkRecord,
)
from tests.conftest import make_png_bytes

# ---------------------------------------------------------------------------
# Minimal offline Playwright fakes
# ---------------------------------------------------------------------------


class _FakeLocator:
    def __init__(self, selector: str, owner: _FakePage) -> None:
        self.selector = selector
        self.owner = owner

    @property
    def first(self) -> _FakeLocator:
        return self

    def set_input_files(self, files: list[str]) -> None:
        self.owner.uploaded_files.append((self.selector, list(files)))


class _FakeRouteObj:
    def __init__(self, method: str, url: str) -> None:
        self.request = _FakeRequest(method=method, url=url)
        self.fulfilled: dict[str, Any] | None = None
        self.aborted = False
        self.abort_reason: str | None = None
        self.continued = False
        self.fell_back = False

    def fulfill(
        self,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        content_type: str | None = None,
        body: str | bytes = "",
    ) -> None:
        self.fulfilled = {
            "status": status,
            "headers": headers or {},
            "content_type": content_type,
            "body": body,
        }

    def abort(self, reason: str = "failed") -> None:
        self.aborted = True
        self.abort_reason = reason

    def continue_(self) -> None:
        self.continued = True

    def fallback(self) -> None:
        self.fell_back = True


class _FakeRequest:
    def __init__(
        self,
        *,
        method: str = "GET",
        url: str = "https://app.example.test/api/items",
        resource_type: str = "fetch",
        headers: dict[str, str] | None = None,
        post_data: str | None = None,
        failure: str | None = None,
    ) -> None:
        self.method = method
        self.url = url
        self.resource_type = resource_type
        self.headers = headers or {}
        self.post_data = post_data
        self.failure = failure


class _FakeResponse:
    def __init__(
        self,
        request: Any,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: str = '{"ok": true}',
    ) -> None:
        self.request = request
        self.url = getattr(request, "url", "https://app.example.test/api/items")
        self.status = status
        self.headers = headers or {"content-type": "application/json"}
        self._body = body

    def text(self) -> str:
        return self._body


class _FakePage:
    def __init__(
        self,
        *,
        url: str = "https://app.example.test/",
        title: str = "App",
        elements: list[dict[str, Any]] | None = None,
        text_excerpt: str = "Main page body",
        has_unroute: bool = True,
    ) -> None:
        self.url = url
        self._title = title
        self._elements = elements or []
        self._text_excerpt = text_excerpt
        self.main_frame = self
        self.frames: list[Any] = [self]
        self.viewport_size = {"width": 1280, "height": 720}
        self.uploaded_files: list[tuple[str, list[str]]] = []
        self.routes: list[tuple[Any, Callable[..., None]]] = []
        self.unrouted: list[tuple[Any, Any]] = []
        self.unroute_all_calls = 0
        self.listeners: dict[str, list[Callable[..., None]]] = {}
        self._default_timeout = 10_000
        if not has_unroute:
            # Shadow unroute lookup cleanly on instances configured without unroute
            self._disable_unroute = True
        else:
            self._disable_unroute = False

    def __getattribute__(self, name: str) -> Any:
        if name == "unroute" and object.__getattribute__(self, "_disable_unroute"):
            raise AttributeError("unroute not supported on this fake page")
        return object.__getattribute__(self, name)

    def title(self) -> str:
        return self._title

    def set_default_timeout(self, ms: int) -> None:
        self._default_timeout = ms

    def evaluate(self, script: str, arg: Any = None) -> dict[str, Any]:
        return {
            "viewportWidth": 1280,
            "viewportHeight": 720,
            "textExcerpt": self._text_excerpt,
            "elements": list(self._elements),
        }

    def screenshot(self, *, type: str = "png") -> bytes:
        return make_png_bytes(width=1280, height=720)

    def locator(self, selector: str) -> _FakeLocator:
        return _FakeLocator(selector, self)

    def on(self, event: str, handler: Callable[..., None]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def emit(self, event: str, *args: Any) -> None:
        for handler in list(self.listeners.get(event, [])):
            handler(*args)

    def route(self, pattern: Any, handler: Callable[..., None]) -> None:
        self.routes.append((pattern, handler))

    def unroute(self, pattern: Any, handler: Any = None) -> None:
        self.unrouted.append((pattern, handler))
        self.routes = [
            (p, h)
            for (p, h) in self.routes
            if not (p == pattern and (handler is None or h is handler))
        ]

    def unroute_all(self, *, behavior: str = "ignoreErrors") -> None:
        self.unroute_all_calls += 1
        self.routes.clear()

    def close(self) -> None:
        return None


class _FakeFrameElement:
    def __init__(self, x: float, y: float) -> None:
        self._box = {"x": x, "y": y, "width": 400.0, "height": 300.0}

    def bounding_box(self) -> dict[str, float]:
        return dict(self._box)


class _FakeFrame:
    def __init__(
        self,
        *,
        name: str,
        url: str,
        text_excerpt: str = "",
        elements: list[dict[str, Any]] | None = None,
        offset: tuple[float, float] = (0.0, 0.0),
        parent_frame: Any = None,
        fail_evaluate: bool = False,
    ) -> None:
        self.name = name
        self.url = url
        self._text_excerpt = text_excerpt
        self._elements = elements or []
        self._offset = offset
        self.parent_frame = parent_frame
        self._fail_evaluate = fail_evaluate
        self.evaluate_calls: list[Any] = []

    def frame_element(self) -> _FakeFrameElement:
        return _FakeFrameElement(self._offset[0], self._offset[1])

    def evaluate(self, script: str, arg: Any = None) -> dict[str, Any]:
        self.evaluate_calls.append(arg)
        if self._fail_evaluate:
            raise RuntimeError("Cross-origin frame evaluation failed")
        return {
            "viewportWidth": 400,
            "viewportHeight": 300,
            "textExcerpt": self._text_excerpt,
            "elements": list(self._elements),
        }


def _file_input_mark() -> list[ElementMark]:
    return [
        ElementMark(
            mark_id=1,
            tag="input",
            input_type="file",
            name="Upload",
            selector="#upload-input",
            bbox=BoundingBox(x=10.0, y=10.0, width=100.0, height=30.0),
        )
    ]


# ---------------------------------------------------------------------------
# 1. PlaywrightDriver upload hardening & launch(allowed_upload_dirs=...)
# ---------------------------------------------------------------------------


class TestPlaywrightDriverUploadHardening:
    def test_launch_exposes_and_forwards_allowed_upload_dirs(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        fake_page = _FakePage()
        closed_resources: list[str] = []

        class _FakeContext:
            def new_page(self) -> _FakePage:
                return fake_page

            def close(self) -> None:
                closed_resources.append("context")

        class _FakeBrowser:
            def new_context(self, **kwargs: Any) -> _FakeContext:
                return _FakeContext()

            def close(self) -> None:
                closed_resources.append("browser")

        class _FakeLauncher:
            def launch(self, *, headless: bool = True) -> _FakeBrowser:
                return _FakeBrowser()

        class _FakePW:
            chromium = _FakeLauncher()

            def stop(self) -> None:
                closed_resources.append("pw")

        class _FakeSyncPWManager:
            def start(self) -> _FakePW:
                return _FakePW()

        fake_sync_api = types.ModuleType("playwright.sync_api")
        fake_sync_api.sync_playwright = lambda: _FakeSyncPWManager()  # type: ignore[attr-defined]
        fake_playwright_pkg = types.ModuleType("playwright")
        fake_playwright_pkg.sync_api = fake_sync_api  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "playwright", fake_playwright_pkg)
        monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

        upload_dir = tmp_path / "uploads"
        upload_dir.mkdir()
        good_file = upload_dir / "invoice.pdf"
        good_file.write_bytes(b"%PDF-1.4")

        driver = PlaywrightDriver.launch(
            headless=True,
            include_screenshots=False,
            allowed_upload_dirs=[upload_dir],
        )
        try:
            assert driver._allowed_upload_dirs == (upload_dir,)
            ok = driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(good_file)]),
                _file_input_mark(),
            )
            assert ok.success is True
            assert fake_page.uploaded_files == [("#upload-input", [str(good_file.resolve())])]

            blocked = driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=["/etc/passwd"]),
                _file_input_mark(),
            )
            assert blocked.success is False
            assert blocked.error is not None
            assert "outside" in blocked.error.lower()
        finally:
            driver.close()
        assert "pw" in closed_resources

    def test_default_none_blocks_arbitrary_system_paths_and_directories(
        self,
        tmp_path: Path,
    ) -> None:
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)  # allowed_upload_dirs=None
        marks = _file_input_mark()

        # Arbitrary system paths outside cwd/tempdir MUST be blocked
        for forbidden in ("/etc/passwd", "/etc/hosts", "/var/log/syslog", "../escape.txt", "a\x00b"):
            out = driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[forbidden]),
                marks,
            )
            assert out.success is False, f"Expected {forbidden!r} to be blocked"
        assert page.uploaded_files == []

        # Existing directory inside tempdir MUST be blocked (not a regular file)
        subdir = tmp_path / "folder"
        subdir.mkdir()
        dir_out = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(subdir)]),
            marks,
        )
        assert dir_out.success is False
        assert dir_out.error is not None
        assert "regular file" in dir_out.error.lower()

        # Symlink escaping to /etc/passwd MUST be blocked
        escape_link = tmp_path / "escape_link"
        escape_link.symlink_to("/etc/passwd")
        link_out = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(escape_link)]),
            marks,
        )
        assert link_out.success is False

        # Broken symlink MUST be blocked
        broken_link = tmp_path / "broken_link"
        broken_link.symlink_to(tmp_path / "does_not_exist.txt")
        broken_out = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(broken_link)]),
            marks,
        )
        assert broken_out.success is False

        # Existing regular file inside tempdir succeeds
        valid_file = tmp_path / "avatar.png"
        valid_file.write_bytes(b"PNG")
        ok_out = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(valid_file)]),
            marks,
        )
        assert ok_out.success is True
        assert page.uploaded_files == [("#upload-input", [str(valid_file.resolve())])]

    def test_explicit_allowed_upload_dirs_enforces_is_file_and_empty_disables(
        self,
        tmp_path: Path,
    ) -> None:
        allowed_dir = tmp_path / "allowed"
        allowed_dir.mkdir()
        subdir = allowed_dir / "nested_dir"
        subdir.mkdir()
        missing = allowed_dir / "missing.txt"
        real_file = allowed_dir / "real.txt"
        real_file.write_text("hello", encoding="utf-8")
        outside_file = tmp_path / "secret.txt"
        outside_file.write_text("secret", encoding="utf-8")
        symlink_out = allowed_dir / "sneaky.txt"
        symlink_out.symlink_to(outside_file)

        page = _FakePage()
        driver = PlaywrightDriver(
            page,
            include_screenshots=False,
            allowed_upload_dirs=[allowed_dir],
        )
        marks = _file_input_mark()

        # Non-existent file rejected by Path.is_file()
        out_missing = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(missing)]),
            marks,
        )
        assert out_missing.success is False
        assert out_missing.error is not None
        assert "regular file" in out_missing.error.lower()

        # Directory rejected by Path.is_file()
        out_dir = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(subdir)]),
            marks,
        )
        assert out_dir.success is False

        # Outside file & escaping symlink rejected
        for bad in (outside_file, symlink_out):
            out_bad = driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(bad)]),
                marks,
            )
            assert out_bad.success is False

        # Valid regular file inside allowed_dir succeeds
        out_ok = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(real_file)]),
            marks,
        )
        assert out_ok.success is True
        assert page.uploaded_files == [("#upload-input", [str(real_file.resolve())])]

        # Empty allowed_upload_dirs=[] disables UPLOAD_FILE entirely
        disabled_driver = PlaywrightDriver(page, include_screenshots=False, allowed_upload_dirs=[])
        out_disabled = disabled_driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(real_file)]),
            marks,
        )
        assert out_disabled.success is False
        assert "disabled" in (out_disabled.error or "").lower()


# ---------------------------------------------------------------------------
# 2. Grounding iframe textExcerpt inclusion
# ---------------------------------------------------------------------------


class TestGroundingIframeTextExcerpt:
    def test_dom_extract_js_includes_same_origin_iframe_text_collection(self) -> None:
        assert "querySelectorAll('iframe')" in _DOM_EXTRACT_JS
        assert "contentDocument" in _DOM_EXTRACT_JS

    def test_extract_page_snapshot_merges_iframe_text_and_respects_max_elements(self) -> None:
        main_el = {
            "tag": "button",
            "name": "Continue",
            "text": "Continue",
            "selector": "#continue",
            "bbox": {"x": 10.0, "y": 10.0, "width": 100.0, "height": 30.0},
        }
        page = _FakePage(
            elements=[main_el],
            text_excerpt="Order Summary",
        )
        payment_frame = _FakeFrame(
            name="stripe_card",
            url="https://js.stripe.com/card",
            text_excerpt="Total Due: $149.99\nCard Ending 4242",
            elements=[
                {
                    "tag": "input",
                    "name": "Card",
                    "selector": "#card",
                    "bbox": {"x": 5.0, "y": 5.0, "width": 120.0, "height": 28.0},
                }
            ],
            offset=(100.0, 200.0),
            parent_frame=page,
        )
        broken_frame = _FakeFrame(
            name="blocked_ad",
            url="https://ads.example.net/frame",
            fail_evaluate=True,
            parent_frame=page,
        )
        dup_frame = _FakeFrame(
            name="echo_frame",
            url="https://app.example.test/echo",
            text_excerpt="Order Summary",  # already present in main textExcerpt
            parent_frame=page,
        )
        page.frames = [page, payment_frame, broken_frame, dup_frame]

        # Even when max_elements=1 is already exhausted by main page, iframe text is still extracted
        snap = extract_page_snapshot(
            page,
            max_elements=1,
            include_screenshot=False,
            pierce_iframes=True,
        )
        assert len(snap.marks) == 1
        assert "Order Summary" in snap.text_excerpt
        assert "[iframe: stripe_card]" in snap.text_excerpt
        assert "Total Due: $149.99" in snap.text_excerpt
        assert "Card Ending 4242" in snap.text_excerpt
        # Duplicate text from echo_frame was not duplicated
        assert snap.text_excerpt.count("Order Summary") == 1
        # Child frame received maxElements=0 since mark budget was full
        assert payment_frame.evaluate_calls[-1]["maxElements"] == 0

    def test_extract_page_snapshot_empty_main_text_uses_iframe_text(self) -> None:
        page = _FakePage(text_excerpt="")
        child = _FakeFrame(
            name="app_embed",
            url="https://embed.example.test/",
            text_excerpt="Embedded Dashboard Balance: $42.00",
            parent_frame=page,
        )
        page.frames = [page, child]

        snap = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=True)
        assert "Embedded Dashboard Balance: $42.00" in snap.text_excerpt
        assert "[iframe: app_embed]" in snap.text_excerpt

        # pierce_iframes=False skips child frames
        snap_no_pierce = extract_page_snapshot(page, include_screenshot=False, pierce_iframes=False)
        assert snap_no_pierce.text_excerpt == ""


# ---------------------------------------------------------------------------
# 3. clear_routes() preserves NetworkChaosController routes
# ---------------------------------------------------------------------------


class TestClearRoutesPreservesChaos:
    def test_clear_routes_removes_only_mock_routes_leaving_chaos_intact(self) -> None:
        page = _FakePage(has_unroute=True)
        driver = PlaywrightDriver(page, include_screenshots=False)

        with simulate_network(driver, profile="offline", url_pattern="**/api/chaos**") as chaos:
            assert chaos.active is True
            assert len(page.routes) == 1
            chaos_route_entry = page.routes[0]

            driver.mock_route(
                MockRouteConfig(
                    url_pattern="**/api/mocked",
                    status=200,
                    json_body={"mocked": True},
                )
            )
            driver.mock_route(
                MockRouteConfig(
                    url_pattern="**/api/other",
                    status=201,
                    json_body={"other": True},
                )
            )
            assert len(page.routes) == 3

            # clear_routes MUST remove ONLY the 2 mock routes and NEVER call unroute_all()
            driver.clear_routes()
            assert page.unroute_all_calls == 0
            assert page.routes == [chaos_route_entry]

            # Verify the remaining chaos route still intercepts & aborts traffic
            probe = _FakeRouteObj("GET", "https://app.example.test/api/chaos/ping")
            page.routes[0][1](probe)
            assert probe.aborted is True
            assert chaos.aborted_count == 1

        # Exiting chaos context cleanly unroutes the chaos route
        assert page.routes == []

    def test_clear_routes_falls_back_to_unroute_all_when_page_lacks_unroute(self) -> None:
        page = _FakePage(has_unroute=False)
        driver = PlaywrightDriver(page, include_screenshots=False)
        driver.mock_route(MockRouteConfig(url_pattern="**/api/fallback", status=200, body="ok"))
        assert len(page.routes) == 1

        driver.clear_routes()
        assert page.unroute_all_calls == 1
        assert page.routes == []


# ---------------------------------------------------------------------------
# 4. WeakKeyDictionary / WeakSet request tracking (no id() GC-reuse bugs)
# ---------------------------------------------------------------------------


class TestWeakrefRequestTracking:
    def test_request_tracking_uses_weakrefs_and_reaps_gc_requests(self) -> None:
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        observed: list[NetworkRecord] = []
        driver.attach_observer(on_network=observed.append)

        assert isinstance(driver._request_start_times, weakref.WeakKeyDictionary)
        assert isinstance(driver._mocked_requests, weakref.WeakSet)

        driver.mock_route(
            MockRouteConfig(url_pattern="**/api/ephemeral", status=200, json_body={"ok": True})
        )
        _, route_handler = page.routes[0]

        # Create a request that gets recorded in both _request_start_times and _mocked_requests,
        # then dropped without firing a matching response event.
        req_a = _FakeRequest(url="https://app.example.test/api/ephemeral")
        page.emit("request", req_a)
        route_handler(_FakeRouteObj("GET", "https://app.example.test/api/ephemeral"), req_a)
        assert len(driver._request_start_times) == 1
        assert len(driver._mocked_requests) == 1

        del req_a
        gc.collect()

        # Weak references automatically reaped the dead request -> zero stale entries
        assert len(driver._request_start_times) == 0
        assert len(driver._mocked_requests) == 0

        # A subsequent real browser request (even if Python recycles the memory address)
        # is NOT falsely swallowed as mocked and records cleanly.
        req_b = _FakeRequest(url="https://app.example.test/api/real")
        page.emit("request", req_b)
        page.emit("response", _FakeResponse(req_b, status=200, body='{"live": true}'))
        assert len(observed) == 2
        assert observed[-1].source == "browser"
        assert observed[-1].url == "https://app.example.test/api/real"
        assert observed[-1].response_body == {"live": True}

    def test_many_live_inflight_requests_are_never_wiped_by_threshold(self) -> None:
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        observed: list[NetworkRecord] = []
        driver.attach_observer(on_network=observed.append)

        # Keep 2,200 requests alive simultaneously (previously >2000 called .clear()!)
        live_requests = [
            _FakeRequest(url=f"https://app.example.test/api/item/{i}") for i in range(2200)
        ]
        for req in live_requests:
            page.emit("request", req)

        assert len(driver._request_start_times) == 2200
        # The very first live request is STILL tracked
        assert live_requests[0] in driver._request_start_times
        page.emit("response", _FakeResponse(live_requests[0], status=200, body='{"id": 0}'))
        assert len(observed) == 1
        assert observed[0].duration_ms >= 0.0
        assert len(driver._request_start_times) == 2199

        # Bridge-compatible .clear() continues to work
        driver._request_start_times.clear()
        assert len(driver._request_start_times) == 0

    def test_non_weakrefable_request_stub_uses_safe_fallback(self) -> None:
        class _SlottedRequest:
            __slots__ = ("method", "url", "resource_type", "headers", "post_data", "failure")

            def __init__(self, url: str) -> None:
                self.method = "GET"
                self.url = url
                self.resource_type = "xhr"
                self.headers: dict[str, str] = {}
                self.post_data = None
                self.failure = "net::ERR_FAILED"

        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        observed: list[NetworkRecord] = []
        driver.attach_observer(on_network=observed.append)

        slotted = _SlottedRequest("https://app.example.test/api/slotted")
        page.emit("request", slotted)
        page.emit("requestfailed", slotted)
        assert len(observed) == 1
        assert observed[0].failed is True
        assert observed[0].url == "https://app.example.test/api/slotted"


# ---------------------------------------------------------------------------
# 5-9. AppiumW3CDriver WebView, local_storage, device_logs, open_deep_link, FILL
# ---------------------------------------------------------------------------


def _build_appium_server(
    *,
    initial_context: str = "NATIVE_APP",
    expose_get_context: bool = True,
    webview_dom: dict[str, Any] | None = None,
    webview_storage: dict[str, Any] | None = None,
    webview_url: str = "https://shop.example.test/checkout",
    webview_title: str = "Mobile Checkout",
    html_source: str = "<!DOCTYPE html><html><body><br><input id='x'></body></html>",
    fail_deep_link: bool = False,
    fail_post_url: bool = False,
    enable_element_lookup: bool = True,
    logs_provider: Callable[[], list[dict[str, Any]]] | None = None,
) -> tuple[httpx.MockTransport, list[tuple[str, str, Any]], dict[str, Any]]:
    png_b64 = base64.b64encode(make_png_bytes(width=390, height=844)).decode("ascii")
    recorded: list[tuple[str, str, Any]] = []
    state: dict[str, Any] = {
        "context": initial_context,
        "url": webview_url,
        "title": webview_title,
        "source_calls": 0,
    }

    default_dom = {
        "viewportWidth": 390,
        "viewportHeight": 844,
        "textExcerpt": "Checkout Total: $89.50\nFree shipping unlocked",
        "offscreenSummary": ['OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Place Order"'],
        "elements": [
            {
                "tag": "input",
                "role": "textbox",
                "name": "Promo Code",
                "text": "",
                "placeholder": "Enter code",
                "aria_label": "Promo Code",
                "input_type": "text",
                "selector": "#promo-code",
                "bbox": {"x": 20.0, "y": 140.0, "width": 350.0, "height": 44.0},
                "disabled": False,
                "visible": True,
            },
            {
                "tag": "button",
                "role": "button",
                "name": "Pay Now",
                "text": "Pay Now",
                "selector": "#pay-btn",
                "bbox": {"x": 20.0, "y": 220.0, "width": 350.0, "height": 48.0},
                "disabled": False,
                "visible": True,
            },
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, request.url.path, body))
        path = request.url.path

        if request.method == "POST" and path == "/session":
            return httpx.Response(200, json={"value": {"sessionId": "s-p1", "capabilities": {}}})
        if request.method == "DELETE" and path == "/session/s-p1":
            return httpx.Response(200, json={"value": None})
        if request.method == "GET" and path == "/session/s-p1/context":
            if not expose_get_context:
                return httpx.Response(404, json={"value": {"error": "unknown command"}})
            return httpx.Response(200, json={"value": state["context"]})
        if request.method == "POST" and path == "/session/s-p1/context":
            state["context"] = body["name"]
            return httpx.Response(200, json={"value": None})
        if request.method == "GET" and path == "/session/s-p1/contexts":
            return httpx.Response(200, json={"value": ["NATIVE_APP", "WEBVIEW_com.example.shop"]})
        if request.method == "GET" and path == "/session/s-p1/source":
            state["source_calls"] += 1
            if state["context"].upper().startswith("WEBVIEW"):
                return httpx.Response(200, json={"value": html_source})
            return httpx.Response(200, json={"value": '<hierarchy rotation="0"></hierarchy>'})
        if request.method == "GET" and path == "/session/s-p1/screenshot":
            return httpx.Response(200, json={"value": png_b64})
        if request.method == "GET" and path == "/session/s-p1/url":
            return httpx.Response(200, json={"value": state["url"]})
        if request.method == "GET" and path == "/session/s-p1/title":
            return httpx.Response(200, json={"value": state["title"]})
        if request.method == "POST" and path == "/session/s-p1/url":
            if fail_post_url:
                return httpx.Response(500, json={"value": {"error": "navigation failed"}})
            if isinstance(body, dict) and body.get("url"):
                state["url"] = str(body["url"])
            return httpx.Response(200, json={"value": None})
        if request.method == "POST" and path == "/session/s-p1/execute/sync":
            script = str((body or {}).get("script") or "")
            if script == "mobile: deepLink":
                if fail_deep_link:
                    return httpx.Response(500, json={"value": {"error": "activity not found"}})
                return httpx.Response(200, json={"value": None})
            if "localStorage" in script:
                return httpx.Response(
                    200,
                    json={
                        "value": (
                            webview_storage
                            if webview_storage is not None
                            else {"theme": "dark", "cart_count": 3}
                        )
                    },
                )
            if "document.body.innerText" in script and "INTERACTIVE_SELECTOR" not in script:
                return httpx.Response(
                    200, json={"value": "Checkout Total: $89.50\nFree shipping unlocked"}
                )
            if "INTERACTIVE_SELECTOR" in script:
                return httpx.Response(
                    200, json={"value": webview_dom if webview_dom is not None else default_dom}
                )
            return httpx.Response(200, json={"value": None})
        if request.method == "POST" and path == "/session/s-p1/element":
            if not enable_element_lookup:
                return httpx.Response(404, json={"value": {"error": "no such element"}})
            return httpx.Response(
                200,
                json={"value": {"element-6066-11e4-a52e-4f735466cecf": "el-web-1"}},
            )
        if request.method == "POST" and path in (
            "/session/s-p1/element/el-web-1/click",
            "/session/s-p1/element/el-web-1/clear",
            "/session/s-p1/element/el-web-1/value",
            "/session/s-p1/actions",
        ):
            return httpx.Response(200, json={"value": None})
        if request.method == "POST" and path == "/session/s-p1/se/log":
            entries = logs_provider() if logs_provider is not None else []
            return httpx.Response(200, json={"value": entries})
        return httpx.Response(404, json={"value": {"error": f"unhandled {request.method} {path}"}})

    return httpx.MockTransport(handler), recorded, state


class TestAppiumW3CDriverWebViewAndHardening:
    def test_webview_snapshot_uses_js_dom_extraction_without_xml_crash(self) -> None:
        transport, recorded, state = _build_appium_server(initial_context="NATIVE_APP")
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
            app_activity=".MainActivity",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            driver.switch_context("WEBVIEW_com.example.shop")
            snap = driver.snapshot()

            # Must NOT have called GET /source or crashed trying ET.fromstring on unclosed HTML
            assert state["source_calls"] == 0
            assert snap.url == "https://shop.example.test/checkout"
            assert snap.title == "Mobile Checkout"
            assert snap.viewport_width == 390
            assert snap.viewport_height == 844
            assert "Checkout Total: $89.50" in snap.text_excerpt
            assert len(snap.marks) == 2
            assert snap.marks[0].tag == "input"
            assert snap.marks[0].selector == "#promo-code"
            assert snap.marks[1].tag == "button"
            assert snap.marks[1].name == "Pay Now"
            assert snap.offscreen_summary == [
                'OFF-SCREEN BELOW VIEWPORT: <button> [CTA] "Place Order"'
            ]
            assert snap.screenshot_b64 is not None
            assert snap.annotated_screenshot_b64 is not None
            assert snap.annotated_screenshot_b64 != snap.screenshot_b64

            # page_text() in WebView also uses execute/sync rather than XML parsing
            assert "Free shipping unlocked" in driver.page_text()
            assert state["source_calls"] == 0

            # WebView TAP locates element by CSS selector
            tap_out = driver.execute_action(
                AgentAction(action=ActionType.TAP, mark_id=2),
                snap.marks,
            )
            assert tap_out.success is True
            el_lookups = [b for _, p, b in recorded if p == "/session/s-p1/element"]
            assert el_lookups[-1] == {"using": "css selector", "value": "#pay-btn"}

    def test_webview_context_autodetected_via_get_context_endpoint(self) -> None:
        # Simulate Appium starting directly in WEBVIEW (e.g., autoWebview=True) without switch_context()
        transport, _recorded, state = _build_appium_server(
            initial_context="WEBVIEW_com.example.shop",
            expose_get_context=True,
        )
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            assert driver.current_context == "NATIVE_APP"  # before first refresh
            snap = driver.snapshot()
            assert driver.current_context == "WEBVIEW_com.example.shop"
            assert state["source_calls"] == 0
            assert len(snap.marks) == 2
            assert snap.title == "Mobile Checkout"
            assert snap.url == "https://shop.example.test/checkout"

    def test_local_storage_native_vs_webview(self) -> None:
        transport, recorded, _state = _build_appium_server(
            initial_context="NATIVE_APP",
            webview_storage={"auth_mode": "oauth", "items": 5},
        )
        cfg = MobileDeviceConfig(
            platform=MobilePlatform.IOS,
            device_name="iPhone 15",
            bundle_id="com.example.shop",
        )
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            # Native context returns {} without executing JS
            assert driver.local_storage() == {}
            exec_before = [p for _, p, _ in recorded if p == "/session/s-p1/execute/sync"]
            assert exec_before == []

            # WebView context executes JS via /execute/sync and stringifies values
            driver.switch_context("WEBVIEW_12345")
            storage = driver.local_storage()
            assert storage == {"auth_mode": "oauth", "items": "5"}
            exec_after = [b for _, p, b in recorded if p == "/session/s-p1/execute/sync"]
            assert len(exec_after) == 1
            assert "localStorage" in exec_after[0]["script"]

    def test_device_logs_clear_true_flushes_buffer_for_non_draining_and_draining_servers(
        self,
    ) -> None:
        # Case A: Non-draining server that keeps returning historical log entries
        server_logs: list[dict[str, Any]] = [
            {
                "timestamp": "1001",
                "level": "ERROR",
                "tag": "Shop",
                "message": "Network timeout",
            }
        ]
        transport, _recorded, _state = _build_appium_server(
            logs_provider=lambda: list(server_logs),
        )
        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, device_name="Pixel 8")
        with AppiumW3CDriver(cfg, transport=transport) as driver:
            first = driver.device_logs(clear=False)
            assert len(first) == 1
            assert first[0].message == "Network timeout"

            # Repeated clear=False preserves buffer without duplicating
            second = driver.device_logs(clear=False)
            assert len(second) == 1

            # clear=True returns buffered entries and flushes internal buffer
            cleared = driver.device_logs(clear=True)
            assert len(cleared) == 1
            assert cleared[0].message == "Network timeout"

            # Next call returns [] even though the server still returns the old entry
            assert driver.device_logs() == []

            # When a genuinely new log arrives, only the new entry is returned
            server_logs.append(
                {
                    "timestamp": "1002",
                    "level": "WARN",
                    "tag": "Shop",
                    "message": "Retrying request",
                }
            )
            after_new = driver.device_logs()
            assert len(after_new) == 1
            assert after_new[0].message == "Retrying request"

        # Case B: Draining server (returns entries once, then [])
        queue: list[list[dict[str, Any]]] = [
            [{"timestamp": "2001", "level": "INFO", "tag": "App", "message": "Booted"}],
            [],
            [{"timestamp": "2002", "level": "ERROR", "tag": "App", "message": "Crash"}],
            [],
        ]

        def _drain() -> list[dict[str, Any]]:
            return queue.pop(0) if queue else []

        transport_b, _, _ = _build_appium_server(logs_provider=_drain)
        with AppiumW3CDriver(cfg, transport=transport_b) as driver_b:
            assert [r.message for r in driver_b.device_logs(clear=False)] == ["Booted"]
            # Second clear=False retains buffered log even though server returned []
            assert [r.message for r in driver_b.device_logs(clear=False)] == ["Booted"]
            # clear=True merges newly arrived "Crash", returns both, and clears buffer
            assert [r.message for r in driver_b.device_logs(clear=True)] == ["Booted", "Crash"]
            # Subsequent read is empty
            assert driver_b.device_logs() == []

    def test_open_deep_link_only_updates_last_url_after_http_success(self) -> None:
        # Android mobile: deepLink failure -> _last_url MUST NOT change
        transport_fail, _, _ = _build_appium_server(fail_deep_link=True)
        cfg_android = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
            app_activity=".MainActivity",
        )
        with AppiumW3CDriver(cfg_android, transport=transport_fail) as driver:
            initial_url = driver.current_url()
            assert initial_url == "android://com.example.shop/.MainActivity"
            with pytest.raises(httpx.HTTPStatusError):
                driver.open_deep_link("shop://broken/route")
            assert driver.current_url() == initial_url

        # POST /url failure (iOS & WebView) -> _last_url MUST NOT change
        transport_url_fail, _, _ = _build_appium_server(fail_post_url=True)
        cfg_ios = MobileDeviceConfig(
            platform=MobilePlatform.IOS,
            device_name="iPhone 15",
            bundle_id="com.example.shop",
        )
        with AppiumW3CDriver(cfg_ios, transport=transport_url_fail) as ios_driver:
            initial_ios_url = ios_driver.current_url()
            assert initial_ios_url == "ios://com.example.shop"
            with pytest.raises(httpx.HTTPStatusError):
                ios_driver.open_deep_link("shop://checkout/fail")
            assert ios_driver.current_url() == initial_ios_url

        # HTTP success updates _last_url
        transport_ok, _, _ = _build_appium_server(fail_deep_link=False, fail_post_url=False)
        with AppiumW3CDriver(cfg_android, transport=transport_ok) as ok_driver:
            ok_driver.open_deep_link("shop://product/99")
            assert ok_driver.current_url() == "shop://product/99"

    def test_fill_fallback_clears_existing_text_before_typing_android_and_ios(self) -> None:
        # Android fallback (element lookup 404): tap -> Ctrl+a + Backspace -> send keys
        transport_android, recorded_android, _ = _build_appium_server(enable_element_lookup=False)
        cfg_android = MobileDeviceConfig(
            platform=MobilePlatform.ANDROID,
            device_name="Pixel 8",
            app_package="com.example.shop",
        )
        mark = ElementMark(
            mark_id=1,
            tag="input",
            name="Search",
            accessibility_id="search_box",
            bbox=BoundingBox(x=40.0, y=100.0, width=300.0, height=50.0),
        )
        with AppiumW3CDriver(cfg_android, transport=transport_android) as driver:
            out_fill = driver.execute_action(
                AgentAction(action=ActionType.FILL, mark_id=1, text="shoes"),
                [mark],
            )
            assert out_fill.success is True
            action_payloads = [b for _, p, b in recorded_android if p == "/session/s-p1/actions"]
            # 1: pointer tap, 2: clear (Ctrl+a + Backspace), 3: type "shoes"
            assert len(action_payloads) == 3
            assert action_payloads[0]["actions"][0]["type"] == "pointer"

            clear_keys = action_payloads[1]["actions"][0]["actions"]
            clear_values = [(step["type"], step["value"]) for step in clear_keys]
            assert ("keyDown", "\uE009") in clear_values  # Ctrl
            assert ("keyDown", "a") in clear_values
            assert ("keyDown", "\uE003") in clear_values  # Backspace

            typed_keys = action_payloads[2]["actions"][0]["actions"]
            typed_chars = "".join(step["value"] for step in typed_keys if step["type"] == "keyDown")
            assert typed_chars == "shoes"

            # TYPE fallback does NOT send select-all + backspace
            recorded_android.clear()
            out_type = driver.execute_action(
                AgentAction(action=ActionType.TYPE, mark_id=1, text="more"),
                [mark],
            )
            assert out_type.success is True
            type_payloads = [b for _, p, b in recorded_android if p == "/session/s-p1/actions"]
            assert len(type_payloads) == 2  # pointer tap + send keys only

        # iOS fallback uses Meta (Command \uE03D) + a + Backspace
        transport_ios, recorded_ios, _ = _build_appium_server(enable_element_lookup=False)
        cfg_ios = MobileDeviceConfig(
            platform=MobilePlatform.IOS,
            device_name="iPhone 15",
            bundle_id="com.example.shop",
        )
        with AppiumW3CDriver(cfg_ios, transport=transport_ios) as ios_driver:
            out_ios = ios_driver.execute_action(
                AgentAction(action=ActionType.FILL, x=150.0, y=200.0, text="boots"),
                [],
            )
            assert out_ios.success is True
            ios_payloads = [b for _, p, b in recorded_ios if p == "/session/s-p1/actions"]
            assert len(ios_payloads) == 3
            ios_clear_values = [
                (step["type"], step["value"]) for step in ios_payloads[1]["actions"][0]["actions"]
            ]
            assert ("keyDown", "\uE03D") in ios_clear_values  # Meta/Cmd
            assert ("keyDown", "a") in ios_clear_values
            assert ("keyDown", "\uE003") in ios_clear_values  # Backspace
