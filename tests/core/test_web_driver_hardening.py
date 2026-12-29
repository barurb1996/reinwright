"""Comprehensive 100% offline Stage 1 (P0 Hardening) regression tests for:
- `reinwright.core.mobile.grounding`
- `reinwright.core.mobile.appium_driver`
- `reinwright.core.driver`
- `reinwright.core.chaos`
- `reinwright.core.visual`
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
from typing import Any

import pytest

from reinwright.core._driver_security import _default_upload_roots
from reinwright.core.chaos import simulate_network
from reinwright.core.driver import (
    MAX_RESPONSE_BODY_BYTES,
    PlaywrightDriver,
)
from reinwright.core.visual import compare_screenshots
from reinwright.types import (
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    MaskRegion,
    MockRouteConfig,
    NetworkRecord,
)
from tests.fakes import FakeDialog as _FakeDialog
from tests.fakes import FakePage as _FakePage
from tests.fakes import FakeRoute as _FakeRouteObj

# 3. PlaywrightDriver & NetworkChaosController (`driver.py` & `chaos.py`)
# ---------------------------------------------------------------------------


class TestDriverAndChaosP0Hardening:
    def test_chunked_sse_response_does_not_call_text(self) -> None:
        class _ChunkedSSEResp:
            url = "https://api.example.test/live"
            status = 200
            headers = {
                "content-type": "text/event-stream",
                "transfer-encoding": "chunked",
            }
            request = type(
                "R",
                (),
                {
                    "url": "https://api.example.test/live",
                    "method": "GET",
                    "resource_type": "eventsource",
                    "headers": {},
                    "post_data": None,
                },
            )()

            def text(self) -> str:
                raise AssertionError("response.text() must not be called on chunked open SSE")

        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        net_records: list[NetworkRecord] = []
        driver.attach_observer(on_network=net_records.append)
        page.emit("response", _ChunkedSSEResp())
        assert len(net_records) == 1
        assert net_records[0].response_body is None

    def test_network_record_hard_body_size_limit_prevents_oom(self) -> None:
        assert MAX_RESPONSE_BODY_BYTES == 1024 * 1024

        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        records: list[NetworkRecord] = []
        driver.attach_observer(on_network=records.append)

        def _make_req(url: str) -> Any:
            return type(
                "Req",
                (),
                {
                    "url": url,
                    "method": "GET",
                    "resource_type": "fetch",
                    "headers": {},
                    "post_data": None,
                },
            )()

        # 1. Oversized Content-Length skips calling response.text() altogether
        class _HugeContentLengthResp:
            request = _make_req("https://api.example.test/huge-cl")
            url = "https://api.example.test/huge-cl"
            status = 200
            headers = {
                "content-type": "application/json",
                "content-length": str(MAX_RESPONSE_BODY_BYTES + 1),
            }

            def text(self) -> str:
                raise AssertionError("text() must not be called when Content-Length > 1 MiB")

        page.emit("response", _HugeContentLengthResp())
        assert len(records) == 1
        assert records[-1].response_body is None

        # 2. Oversized body without Content-Length is discarded instead of JSON-parsed
        oversized_json = json.dumps({"blob": "x" * (MAX_RESPONSE_BODY_BYTES + 64)})

        class _HugeNoCLResp:
            request = _make_req("https://api.example.test/huge-nocl")
            url = "https://api.example.test/huge-nocl"
            status = 200
            headers = {"content-type": "application/json"}

            def text(self) -> str:
                return oversized_json

        page.emit("response", _HugeNoCLResp())
        assert len(records) == 2
        assert records[-1].response_body is None

        # 3. Normal JSON response under 1 MiB is still captured and parsed cleanly
        class _SmallResp:
            request = _make_req("https://api.example.test/small")
            url = "https://api.example.test/small"
            status = 200
            headers = {"content-type": "application/json", "content-length": "15"}

            def text(self) -> str:
                return '{"status":"ok"}'

        page.emit("response", _SmallResp())
        assert len(records) == 3
        assert records[-1].response_body == {"status": "ok"}

    def test_chaos_deactivate_preserves_unrelated_mock_routes_on_same_pattern(self) -> None:
        # Case 1: Standard page with 2-arg unroute(pattern, handler)
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        driver.mock_route(
            MockRouteConfig(
                url_pattern="**/api/**",
                status=200,
                json_body={"from": "mock_route"},
            )
        )
        assert len(page.routes) == 1
        mock_entry = page.routes[0]

        with simulate_network(driver, profile="offline", url_pattern="**/api/**") as ctrl:
            assert ctrl.active is True
            assert len(page.routes) == 2

        # Only chaos's handler was removed; mock_route on the exact same pattern survives!
        assert page.routes == [mock_entry]
        probe = _FakeRouteObj("https://app.example.test/api/items")
        page.routes[0][1](probe)
        assert probe.fulfilled is not None
        assert json.loads(probe.fulfilled["body"]) == {"from": "mock_route"}

        # Case 2: Page whose unroute raises TypeError on 2 args must NOT wipe all handlers via 1-arg unroute
        class _OneArgUnroutePage(_FakePage):
            def __init__(self) -> None:
                super().__init__()
                self.one_arg_unroute_calls = 0

            def unroute(self, pattern: Any) -> None:  # type: ignore[override]
                self.one_arg_unroute_calls += 1
                self.routes = [(p, h) for (p, h) in self.routes if p != pattern]

        page2 = _OneArgUnroutePage()
        driver2 = PlaywrightDriver(page2, include_screenshots=False)
        driver2.mock_route(
            MockRouteConfig(url_pattern="**/api/**", status=200, json_body={"alive": True})
        )
        with simulate_network(driver2, profile="offline", url_pattern="**/api/**") as ctrl2:
            assert len(page2.routes) == 2
            chaos_handler = page2.routes[1][1]

        assert page2.one_arg_unroute_calls == 0
        # mock_route handler is still registered; even if chaos handler is triggered, it falls back cleanly
        assert any(h is not chaos_handler for _, h in page2.routes)
        fallback_probe = _FakeRouteObj("https://app.example.test/api/items")
        chaos_handler(fallback_probe)
        assert fallback_probe.aborted is False
        assert fallback_probe.fell_back is True
        assert ctrl2.aborted_count == 0

    def test_select_via_locator_uses_reduced_timeout_for_first_label_probe(self) -> None:
        page = _FakePage()
        page.fail_select_labels.add("us")
        driver = PlaywrightDriver(page, include_screenshots=False, action_timeout_ms=10_000)

        # Selecting by value fails label probe quickly at 2_000ms, then uses full 10_000ms for value
        driver._select_via_locator("#country", "us")
        assert page.select_calls == [
            ("#country", {"label": "us", "value": None, "timeout": 2_000}),
            ("#country", {"label": None, "value": "us", "timeout": 10_000}),
        ]

        # When action_timeout_ms < 2_000, respects the smaller action_timeout_ms
        page.select_calls.clear()
        fast_driver = PlaywrightDriver(page, include_screenshots=False, action_timeout_ms=750)
        fast_driver._select_via_locator("#country", "us")
        assert page.select_calls == [
            ("#country", {"label": "us", "value": None, "timeout": 750}),
            ("#country", {"label": None, "value": "us", "timeout": 750}),
        ]

    def test_handle_dialog_cleans_up_dangling_listener_across_actions_errors_and_close(
        self,
    ) -> None:
        # 1. Subsequent action with no dialog removes the dangling listener
        page = _FakePage()
        driver = PlaywrightDriver(page, include_screenshots=False)
        marks = [
            ElementMark(
                mark_id=1,
                tag="button",
                name="Save",
                selector="#save",
                bbox=BoundingBox(x=10.0, y=10.0, width=80.0, height=30.0),
            )
        ]

        res_arm = driver.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
            marks,
        )
        assert res_arm.success is True
        assert len(page.once_listeners.get("dialog", [])) == 1

        res_click = driver.execute_action(AgentAction(action=ActionType.CLICK, mark_id=1), marks)
        assert res_click.success is True
        assert page.once_listeners.get("dialog", []) == []
        assert len(page.removed_listeners) == 1

        # A later unexpected dialog must NOT be handled by the expired listener
        late_dialog = _FakeDialog()
        page.emit("dialog", late_dialog)
        assert late_dialog.accepted == 0
        assert late_dialog.dismissed == 0

        # 2. Failed/timed-out action STILL cleans up the armed dialog listener
        page_err = _FakePage(fail_click=True)
        driver_err = PlaywrightDriver(page_err, include_screenshots=False)
        driver_err.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="dismiss"),
            marks,
        )
        failed_click = driver_err.execute_action(
            AgentAction(action=ActionType.CLICK, mark_id=1), marks
        )
        assert failed_click.success is False
        assert page_err.once_listeners.get("dialog", []) == []

        # 3. Re-arming HANDLE_DIALOG replaces the previous listener instead of stacking
        page_rearm = _FakePage()
        driver_rearm = PlaywrightDriver(page_rearm, include_screenshots=False)
        driver_rearm.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
            marks,
        )
        driver_rearm.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="dismiss"),
            marks,
        )
        assert len(page_rearm.once_listeners.get("dialog", [])) == 1
        dlg = _FakeDialog()
        page_rearm.emit("dialog", dlg)
        assert dlg.accepted == 0
        assert dlg.dismissed == 1

        # 4. close() cleans up any still-pending dialog listener
        page_close = _FakePage()
        driver_close = PlaywrightDriver(page_close, include_screenshots=False)
        driver_close.execute_action(
            AgentAction(action=ActionType.HANDLE_DIALOG, dialog_action="accept"),
            marks,
        )
        assert len(page_close.once_listeners.get("dialog", [])) == 1
        driver_close.close()
        assert page_close.once_listeners.get("dialog", []) == []

    def test_upload_hardening_allows_posix_tmp_and_blocks_sensitive_or_traversal_paths(
        self,
        tmp_path: Path,
    ) -> None:
        page = _FakePage()
        marks = [
            ElementMark(
                mark_id=1,
                tag="input",
                input_type="file",
                name="File",
                selector="#file",
                bbox=BoundingBox(x=0.0, y=0.0, width=100.0, height=30.0),
            )
        ]

        # Default roots helper still never includes filesystem root or user home directory
        roots = _default_upload_roots()
        assert all(r != r.parent for r in roots)
        assert Path.home().resolve() not in roots

        # Unified fail-closed default: allowed_upload_dirs=None blocks uploads
        default_driver = PlaywrightDriver(page, include_screenshots=False)
        safe_file = tmp_path / "ok.png"
        safe_file.write_bytes(b"PNG")
        assert (
            default_driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(safe_file)]),
                marks,
            ).success
            is False
        )

        # With explicit allowed_upload_dirs=[tmp_path], nonexistent, sensitive, traversal, and outside paths are blocked
        driver = PlaywrightDriver(page, include_screenshots=False, allowed_upload_dirs=[tmp_path])
        env_file = tmp_path / ".env"
        env_file.write_text("SECRET=1", encoding="utf-8")
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        ssh_key = ssh_dir / "id_rsa"
        ssh_key.write_text("PRIVATE KEY", encoding="utf-8")

        for forbidden in (
            "/etc/passwd",
            "~/.ssh/id_rsa",
            "/tmp/../etc/passwd",
            "..\\etc\\passwd",
            str(tmp_path / "nonexistent_stage1_avatar.png"),
            str(env_file),
            str(ssh_key),
        ):
            out = driver.execute_action(
                AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[forbidden]),
                marks,
            )
            assert out.success is False, f"Expected {forbidden!r} to be blocked"

        # Valid regular file inside allowed_upload_dirs succeeds
        out_ok = driver.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(safe_file)]),
            marks,
        )
        assert out_ok.success is True

        # Explicit allowed_upload_dirs=[] disables uploads completely
        disabled = PlaywrightDriver(page, include_screenshots=False, allowed_upload_dirs=[])
        out_dis = disabled.execute_action(
            AgentAction(action=ActionType.UPLOAD_FILE, mark_id=1, file_paths=[str(safe_file)]),
            marks,
        )
        assert out_dis.success is False
        assert "disabled" in (out_dis.error or "").lower()


# ---------------------------------------------------------------------------
# 4. Visual Regression Diffing (`reinwright.core.visual`)
# ---------------------------------------------------------------------------


def _solid_png(
    width: int,
    height: int,
    color: tuple[int, int, int],
    *,
    box: tuple[int, int, int, int] | None = None,
    box_color: tuple[int, int, int] = (200, 40, 40),
) -> bytes:
    pil_img = pytest.importorskip("PIL.Image", reason="optional pillow dependency not installed")
    pil_draw = pytest.importorskip(
        "PIL.ImageDraw", reason="optional pillow dependency not installed"
    )
    img = pil_img.new("RGB", (width, height), color=color)
    if box is not None:
        draw = pil_draw.Draw(img)
        draw.rectangle(list(box), fill=box_color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestVisualDiffP0Hardening:
    def test_masked_pixels_excluded_from_total_pixels_denominator(self, tmp_path: Path) -> None:
        base_png = _solid_png(100, 100, (240, 240, 240))
        # 500 differing pixels in unmasked region: x=0..49, y=0..9 -> 50 * 10 = 500 px
        actual_png = _solid_png(100, 100, (240, 240, 240), box=(0, 0, 49, 9), box_color=(10, 10, 10))
        baseline = tmp_path / "masked_ratio.png"
        baseline.write_bytes(base_png)

        # Mask bottom half (5000 px) with two overlapping masks covering the exact same 5000 px
        masks = [
            MaskRegion(x=0, y=50, width=100, height=50),
            MaskRegion(x=0, y=60, width=100, height=40),  # overlaps first mask -> must not double count
        ]
        result = compare_screenshots(
            actual_png,
            baseline,
            name="masked_ratio",
            threshold=0.08,
            mask_regions=masks,
        )
        assert result.diff_pixels == 500
        assert result.total_pixels == 5_000
        # 500 / 5000 = 10% (> 8% threshold) -> fails, whereas buggy 500 / 10000 = 5% would have passed!
        assert result.mismatch_ratio == pytest.approx(0.10)
        assert result.passed is False

        # Fully masked image produces 0 total_pixels and 0.0 ratio without ZeroDivisionError
        full_mask_res = compare_screenshots(
            actual_png,
            baseline,
            name="all_masked",
            threshold=0.0,
            mask_regions=[MaskRegion(x=0, y=0, width=100, height=100)],
        )
        assert full_mask_res.total_pixels == 0
        assert full_mask_res.diff_pixels == 0
        assert full_mask_res.mismatch_ratio == 0.0
        assert full_mask_res.passed is True

    def test_channel_tolerance_ignores_minor_channel_delta_and_preserves_default_zero(
        self,
        tmp_path: Path,
    ) -> None:
        base_png = _solid_png(40, 40, (100, 100, 100))
        actual_delta3 = _solid_png(40, 40, (103, 98, 101))
        actual_delta4 = _solid_png(40, 40, (104, 100, 100))
        baseline = tmp_path / "tol.png"
        baseline.write_bytes(base_png)

        # Default channel_tolerance=0 treats 3-unit difference as 100% mismatch
        strict = compare_screenshots(actual_delta3, baseline, threshold=0.0)
        assert strict.passed is False
        assert strict.diff_pixels == 1600

        # channel_tolerance=3 passes on 3-unit difference
        tolerant_ok = compare_screenshots(
            actual_delta3, baseline, threshold=0.0, channel_tolerance=3
        )
        assert tolerant_ok.passed is True
        assert tolerant_ok.diff_pixels == 0
        assert tolerant_ok.diff_image_b64 is None

        # channel_tolerance=3 fails on 4-unit difference
        tolerant_fail = compare_screenshots(
            actual_delta4, baseline, threshold=0.0, channel_tolerance=3
        )
        assert tolerant_fail.passed is False
        assert tolerant_fail.diff_pixels == 1600

        # Out-of-range channel_tolerance raises ValueError
        with pytest.raises(ValueError, match="channel_tolerance"):
            compare_screenshots(actual_delta3, baseline, channel_tolerance=-1)
        with pytest.raises(ValueError, match="channel_tolerance"):
            compare_screenshots(actual_delta3, baseline, channel_tolerance=256)

    def test_passed_comparison_skips_diff_png_base64_encoding(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        base_png = _solid_png(100, 100, (240, 240, 240))
        # 5x5 changed box = 25 / 10000 = 0.25% <= 1% threshold -> passes with non-zero diff_pixels
        actual_png = _solid_png(100, 100, (240, 240, 240), box=(10, 10, 14, 14))
        baseline = tmp_path / "minor_pass.png"
        baseline.write_bytes(base_png)

        render_calls = 0

        def _fail_if_called(*args: Any, **kwargs: Any) -> str:
            nonlocal render_calls
            render_calls += 1
            raise AssertionError("_render_diff_png_b64 must not run when passed=True")

        monkeypatch.setattr("reinwright.core.visual._render_diff_png_b64", _fail_if_called)

        result = compare_screenshots(actual_png, baseline, threshold=0.01)
        assert result.passed is True
        assert result.diff_pixels == 25
        assert result.diff_image_b64 is None
        assert render_calls == 0

    def test_update_baseline_writes_atomically_via_same_dir_temp_and_os_replace(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        initial_png = _solid_png(20, 20, (10, 20, 30))
        updated_png = _solid_png(20, 20, (40, 50, 60))
        baseline = tmp_path / "baselines" / "home.png"

        replace_calls: list[tuple[Path, Path]] = []
        real_replace = os.replace

        def _spy_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            src_p, dst_p = Path(src), Path(dst)
            replace_calls.append((src_p, dst_p))
            assert src_p.parent == dst_p.parent
            assert src_p.exists()
            real_replace(src, dst)

        monkeypatch.setattr("reinwright.core.visual.os.replace", _spy_replace)

        res = compare_screenshots(initial_png, baseline, update_baseline=True)
        assert res.passed is True
        assert res.baseline_updated is True
        assert baseline.read_bytes() == initial_png
        assert len(replace_calls) == 1
        assert replace_calls[0][1] == baseline
        # No leftover temp files in baseline directory
        assert [p.name for p in baseline.parent.iterdir()] == ["home.png"]

        # If os.replace fails mid-write, existing baseline stays intact and temp file is removed
        def _failing_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            raise OSError("simulated disk error")

        monkeypatch.setattr("reinwright.core.visual.os.replace", _failing_replace)
        with pytest.raises(OSError, match="simulated disk error"):
            compare_screenshots(updated_png, baseline, update_baseline=True)

        assert baseline.read_bytes() == initial_png
        assert [p.name for p in baseline.parent.iterdir()] == ["home.png"]


def test_sync_and_async_execute_action_degrade_gracefully_when_page_closes_mid_action() -> None:
    """Strict current_url() stays fail-closed for oracles, while execute_action returns url_after=''."""
    import asyncio

    from reinwright.core.async_driver import AsyncPlaywrightDriver
    from reinwright.core.driver import PlaywrightDriver
    from reinwright.types import ActionType, AgentAction

    class _ClosingMouse:
        def __init__(self, page: Any, *, fail: bool) -> None:
            self._page = page
            self._fail = fail

        def click(self, _x: float, _y: float, **_kw: Any) -> None:
            self._page._closed = True
            if self._fail:
                raise RuntimeError("target crashed during click")

    class _ClosingSyncPage:
        def __init__(self, *, fail: bool) -> None:
            self.url = "https://app.example.test/start"
            self._closed = False
            self.mouse = _ClosingMouse(self, fail=fail)

        def is_closed(self) -> bool:
            return self._closed

        def wait_for_timeout(self, _ms: int) -> None:
            pass

    class _ClosingAsyncMouse:
        def __init__(self, page: Any, *, fail: bool) -> None:
            self._page = page
            self._fail = fail

        async def click(self, _x: float, _y: float, **_kw: Any) -> None:
            self._page._closed = True
            if self._fail:
                raise RuntimeError("async target crashed during click")

    class _ClosingAsyncPage:
        def __init__(self, *, fail: bool) -> None:
            self.url = "https://app.example.test/start"
            self._closed = False
            self.mouse = _ClosingAsyncMouse(self, fail=fail)

        def is_closed(self) -> bool:
            return self._closed

        async def wait_for_timeout(self, _ms: int) -> None:
            pass

    click_action = AgentAction(action=ActionType.CLICK, x=20.0, y=30.0, reason="click")

    # Sync: failure + page closed mid-action -> ActionOutcome(success=False, url_after="")
    sync_fail_page = _ClosingSyncPage(fail=True)
    sync_fail_drv = PlaywrightDriver(sync_fail_page, include_screenshots=False)
    sync_fail_out = sync_fail_drv.execute_action(click_action, [])
    assert sync_fail_out.success is False
    assert sync_fail_out.url_after == ""
    assert "target crashed" in (sync_fail_out.error or "")
    with pytest.raises(RuntimeError, match="Page is closed"):
        sync_fail_drv.current_url()

    # Sync: successful click closes tab -> ActionOutcome(success=True, url_after="")
    sync_ok_drv = PlaywrightDriver(_ClosingSyncPage(fail=False), include_screenshots=False)
    sync_ok_out = sync_ok_drv.execute_action(click_action, [])
    assert sync_ok_out.success is True
    assert sync_ok_out.url_after == ""

    async def _run_async() -> None:
        async_fail_drv = AsyncPlaywrightDriver(
            _ClosingAsyncPage(fail=True), include_screenshots=False
        )
        async_fail_out = await async_fail_drv.execute_action(click_action, [])
        assert async_fail_out.success is False
        assert async_fail_out.url_after == ""
        assert "async target crashed" in (async_fail_out.error or "")
        with pytest.raises(RuntimeError, match="Page is closed"):
            await async_fail_drv.current_url()

        async_ok_drv = AsyncPlaywrightDriver(
            _ClosingAsyncPage(fail=False), include_screenshots=False
        )
        async_ok_out = await async_ok_drv.execute_action(click_action, [])
        assert async_ok_out.success is True
        assert async_ok_out.url_after == ""

    asyncio.run(_run_async())

