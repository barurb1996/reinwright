"""100% offline P1 hardening tests for PlaywrightDriver, grounding, and AppiumW3CDriver."""

from __future__ import annotations

import gc
import sys
import types
import weakref
from pathlib import Path
from typing import Any

import pytest

from reinwright.core.chaos import simulate_network
from reinwright.core.driver import PlaywrightDriver
from reinwright.core.grounding import _DOM_EXTRACT_JS, extract_page_snapshot
from reinwright.types import (
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    MockRouteConfig,
    NetworkRecord,
)

# ---------------------------------------------------------------------------
# Minimal offline Playwright fakes
# ---------------------------------------------------------------------------
from tests.fakes import (
    FakeContext,
    FakeRoute,
)
from tests.fakes import FakeFrame as _FakeFrame
from tests.fakes import FakePage as _BaseFakePage
from tests.fakes import FakeRequest as _FakeRequest
from tests.fakes import FakeResponse as _FakeResponse


class _FakeRouteObj(FakeRoute):
    def __init__(self, method: str, url: str) -> None:
        super().__init__(url, method=method)


class _FakePage(_BaseFakePage):
    def __init__(
        self,
        *,
        url: str = "https://app.example.test/",
        title: str = "App",
        elements: list[dict[str, Any]] | None = None,
        text_excerpt: str = "Main page body",
        has_unroute: bool = True,
    ) -> None:
        super().__init__(
            url=url,
            title=title,
            elements=elements,
            body_text=text_excerpt,
            has_unroute=has_unroute,
        )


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

        class _TrackingContext(FakeContext):
            def new_page(self) -> _FakePage:
                return fake_page

            def close(self) -> None:
                super().close()
                closed_resources.append("context")

        class _FakeBrowser:
            def new_context(self, **kwargs: Any) -> _TrackingContext:
                return _TrackingContext()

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
        driver = PlaywrightDriver(page, include_screenshots=False)  # allowed_upload_dirs=None (fail-closed)
        marks = _file_input_mark()

        # Fail-closed by default: even an existing regular file in tempdir is blocked when allowed_upload_dirs is unset
        valid_file = tmp_path / "avatar.png"
        valid_file.write_bytes(b"PNG")
        default_blocked = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(valid_file)]),
            marks,
        )
        assert default_blocked.success is False
        assert "allowed_upload_dirs" in (default_blocked.error or "")
        assert page.uploaded_files == []

        # With explicit allowed_upload_dirs=[tmp_path], traversal/system/dirs/symlinks are blocked and valid file succeeds
        scoped_driver = PlaywrightDriver(
            page, include_screenshots=False, allowed_upload_dirs=[tmp_path]
        )
        for forbidden in ("/etc/passwd", "/etc/hosts", "/var/log/syslog", "../escape.txt", "a\x00b"):
            out = scoped_driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[forbidden]),
                marks,
            )
            assert out.success is False, f"Expected {forbidden!r} to be blocked"

        subdir = tmp_path / "folder"
        subdir.mkdir()
        dir_out = scoped_driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(subdir)]),
            marks,
        )
        assert dir_out.success is False
        assert dir_out.error is not None
        assert "regular file" in dir_out.error.lower()

        escape_link = tmp_path / "escape_link"
        escape_link.symlink_to("/etc/passwd")
        link_out = scoped_driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(escape_link)]),
            marks,
        )
        assert link_out.success is False

        broken_link = tmp_path / "broken_link"
        broken_link.symlink_to(tmp_path / "does_not_exist.txt")
        broken_out = scoped_driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(broken_link)]),
            marks,
        )
        assert broken_out.success is False

        ok_out = scoped_driver.execute_action(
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


