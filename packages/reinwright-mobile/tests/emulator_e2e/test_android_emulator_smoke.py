"""Real Android Emulator + Appium 2 UIAutomator2 E2E smoke tests for ``reinwright-mobile``.

Run against a booted Android emulator and Appium 2 server with ``ApiDemos-debug.apk``::

    REINWRIGHT_RUN_EMULATOR_E2E=1 \\
    REINWRIGHT_APP=/path/to/ApiDemos-debug.apk \\
    pytest --rootdir=packages/reinwright-mobile \\
        packages/reinwright-mobile/tests/emulator_e2e -m emulator -v
"""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from reinwright_mobile.appium_driver import AppiumW3CDriver
from reinwright_mobile.plugin import audit_mobile_a11y, get_mobile_a11y_reports
from reinwright_mobile.types import MobilePlatform

from reinwright import (
    ActionType,
    AgentAction,
    AssertionHarness,
    ElementMark,
    HTMLReportSink,
    SARIFSink,
)

pytestmark = pytest.mark.emulator

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _find_mark_by_label(marks: list[ElementMark], *labels: str) -> ElementMark | None:
    """Return the first ``ElementMark`` matching *labels* in preference order."""
    for label in labels:
        target = label.strip().lower()
        for mark in marks:
            for candidate in (mark.text, mark.name, mark.aria_label):
                if candidate and candidate.strip().lower() == target:
                    return mark
    return None


def _wait_for_mark(
    driver: AppiumW3CDriver,
    *labels: str,
    timeout_s: float = 8.0,
) -> tuple[list[ElementMark], ElementMark | None]:
    """Poll ``driver.snapshot()`` until any target label appears or *timeout_s* expires."""
    deadline = time.monotonic() + timeout_s
    last_marks: list[ElementMark] = []
    while time.monotonic() < deadline:
        snap = driver.snapshot(include_screenshot=False, annotate_som=False)
        last_marks = list(snap.marks)
        found = _find_mark_by_label(last_marks, *labels)
        if found is not None:
            return last_marks, found
        time.sleep(0.4)
    return last_marks, None


@contextmanager
def _local_smoke_api_server() -> Iterator[str]:
    """Start a deterministic stdlib HTTP API server for reverse-proxy E2E verification."""

    class _SmokeAPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/api/health"):
                body = json.dumps({"status": "ok", "service": "mobile-smoke"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                self.rfile.read(length)
            if self.path.startswith("/api/orders"):
                body = json.dumps(
                    {"order_id": "ord_emu_001", "status": "confirmed", "total": 29.99}
                ).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SmokeAPIHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def test_session_device_info_and_dynamic_url(emulator_driver: AppiumW3CDriver) -> None:
    """Verify Appium 2 session startup, ``mobile: deviceInfo`` density, and dynamic URL."""
    assert emulator_driver.session_id is not None

    density = emulator_driver.display_density
    assert density is not None and density > 0, (
        f"Expected positive display_density from mobile: deviceInfo, got {density!r}"
    )

    current_url = emulator_driver.current_url()
    assert current_url.startswith("android://"), f"Unexpected native URL: {current_url!r}"
    assert "apis" in current_url.lower(), (
        f"Expected ApiDemos package/activity in dynamic URL, got {current_url!r}"
    )


def test_grounding_v2_snapshot_and_som_screenshot(emulator_driver: AppiumW3CDriver) -> None:
    """Verify Grounding v2 XML parsing produces interactive marks, bounds, and SoM screenshot."""
    snapshot = emulator_driver.snapshot(include_screenshot=True, annotate_som=True)

    assert snapshot.url.startswith("android://")
    assert snapshot.viewport_width > 0 and snapshot.viewport_height > 0
    assert len(snapshot.marks) >= 3, f"Expected ApiDemos menu marks, got {len(snapshot.marks)}"
    for mark in snapshot.marks:
        assert mark.bbox.width > 0 and mark.bbox.height > 0

    assert snapshot.screenshot_b64 is not None
    assert snapshot.annotated_screenshot_b64 is not None
    raw_png = base64.b64decode(snapshot.screenshot_b64)
    som_png = base64.b64decode(snapshot.annotated_screenshot_b64)
    assert raw_png.startswith(_PNG_MAGIC)
    assert som_png.startswith(_PNG_MAGIC)

    app_or_views = _find_mark_by_label(snapshot.marks, "App", "Views")
    assert app_or_views is not None, (
        "Expected 'App' or 'Views' menu entry on ApiDemos home screen; "
        f"found {[m.text or m.name for m in snapshot.marks[:12]]}"
    )


def test_w3c_tap_and_swipe_navigation_changes_current_url(
    emulator_driver: AppiumW3CDriver,
) -> None:
    """Verify W3C tap + swipe gestures navigate screens and update dynamic ``current_url()``."""
    url_home = emulator_driver.current_url()
    assert url_home.startswith("android://")

    # 1. Tap into the 'Views' or 'App' category menu
    home_marks, category_mark = _wait_for_mark(emulator_driver, "Views", "App")
    assert category_mark is not None, "Could not locate 'Views' or 'App' on ApiDemos home screen"
    used_views = (category_mark.text or category_mark.name or "").strip().lower() == "views"

    tap_cat = emulator_driver.execute_action(
        AgentAction(
            action=ActionType.TAP,
            mark_id=category_mark.mark_id,
            reason=f"Open {category_mark.text or category_mark.name} menu",
        ),
        home_marks,
    )
    assert tap_cat.success, f"W3C tap failed: {tap_cat.error}"

    # 2. Exercise W3C viewport-origin swipe gestures (scroll down then back up)
    swipe_up = emulator_driver.execute_action(
        AgentAction(action=ActionType.SWIPE, direction="up", amount=320, reason="Scroll list down"),
        [],
    )
    assert swipe_up.success, f"W3C swipe up failed: {swipe_up.error}"

    swipe_down = emulator_driver.execute_action(
        AgentAction(action=ActionType.SWIPE, direction="down", amount=320, reason="Scroll back up"),
        [],
    )
    assert swipe_down.success, f"W3C swipe down failed: {swipe_down.error}"

    # 3. Tap a leaf activity screen so Android switches Activity and dynamic current_url() changes
    leaf_candidates = (
        ("Buttons", "Chronometer", "Date Widgets", "Animation")
        if used_views
        else ("Alert Dialogs", "Dialog", "Search", "Notification")
    )
    sub_marks, leaf_mark = _wait_for_mark(emulator_driver, *leaf_candidates)
    assert leaf_mark is not None, (
        f"Expected one of {leaf_candidates} in submenu; "
        f"found {[m.text or m.name for m in sub_marks[:15]]}"
    )

    tap_leaf = emulator_driver.execute_action(
        AgentAction(
            action=ActionType.TAP,
            mark_id=leaf_mark.mark_id,
            reason=f"Open {leaf_mark.text or leaf_mark.name} screen",
        ),
        sub_marks,
    )
    assert tap_leaf.success, f"W3C leaf tap failed: {tap_leaf.error}"

    deadline = time.monotonic() + 8.0
    url_after = emulator_driver.current_url()
    while url_after == url_home and time.monotonic() < deadline:
        time.sleep(0.3)
        url_after = emulator_driver.current_url()

    assert url_after.startswith("android://")
    assert url_after != url_home, (
        f"Expected dynamic current_url() to change after activity transition, stayed at {url_after!r}"
    )

    # Return cleanly toward ApiDemos home via native back navigation
    for _ in range(2):
        back_res = emulator_driver.execute_action(
            AgentAction(action=ActionType.PRESS_BACK, reason="Navigate back"),
            [],
        )
        assert back_res.success, f"press_back failed: {back_res.error}"
        time.sleep(0.3)


def test_zero_trust_oracles_a11y_logcat_network_proxy_and_reports(
    emulator_driver: AppiumW3CDriver,
    emulator_report_dir: Path,
) -> None:
    """Verify mobile a11y, logcat crash/ANR oracles, MobileNetworkProxy, and HTML5/SARIF output."""
    from reinwright_mobile.network_proxy import MobileNetworkProxy

    # 1. Deterministic mobile accessibility audit on the live view hierarchy
    a11y_harness = AssertionHarness(
        emulator_driver,
        test_name="emulator_e2e::test_mobile_a11y_and_logcat",
    )
    a11y_report = audit_mobile_a11y(a11y_harness, fail_on_violation=False)
    assert a11y_report.platform == MobilePlatform.ANDROID
    assert a11y_report.total_elements > 0
    assert len(get_mobile_a11y_reports(a11y_harness)) == 1

    # 2. Drain device logs via Appium 2 (mobile: getLogs) and verify zero crashes / zero ANR
    drained_logs = emulator_driver.device_logs(clear=False)
    assert isinstance(drained_logs, list)

    # 3. Live MobileNetworkProxy reverse-proxy capture + deterministic API/Zero-Trust verification
    net_harness = AssertionHarness(
        emulator_driver,
        test_name="emulator_e2e::test_network_proxy_and_zero_trust",
    )
    net_harness.invariants(no_5xx=True, no_secret_leaks=True)
    net_harness.expect_network("/api/health", method="GET", status=200)
    net_harness.expect_network("/api/orders", method="POST", status=201)

    with (
        _local_smoke_api_server() as upstream_url,
        MobileNetworkProxy(
            harness=net_harness,
            target_base_url=upstream_url,
        ) as proxy,
    ):
        assert proxy.port > 0
        assert proxy.proxy_url == f"http://127.0.0.1:{proxy.port}"
        assert proxy.android_emulator_url == f"http://10.0.2.2:{proxy.port}"

        with httpx.Client(base_url=proxy.proxy_url, timeout=10.0) as client:
            health_resp = client.get("/api/health")
            assert health_resp.status_code == 200
            order_resp = client.post("/api/orders", json={"item": "backpack", "qty": 1})
            assert order_resp.status_code == 201

        assert len(proxy.records) >= 2

    # Full Zero-Trust verification: network contracts + no_5xx + no_secret_leaks + no_app_crashes + no_anr
    net_report = net_harness.verify()
    assert net_report.passed

    # Also verify no crash/ANR violations on the a11y harness evaluation
    a11y_eval = a11y_harness.evaluate()
    crash_or_anr = [
        v for v in a11y_eval.invariant_violations if v.rule in ("no_app_crashes", "no_anr")
    ]
    assert not crash_or_anr, f"Unexpected crash/ANR violations: {crash_or_anr}"

    # 4. Generate and verify HTML5 + SARIF 2.1.0 evidence reports on disk
    evidences = [
        net_harness.build_evidence(metadata={"platform": "android"}, report=net_report),
        a11y_harness.build_evidence(metadata={"platform": "android"}, report=a11y_eval),
    ]
    html_path = HTMLReportSink().write(
        evidences,
        emulator_report_dir / "emulator-smoke-report.html",
    )
    sarif_path = SARIFSink().write(
        evidences,
        emulator_report_dir / "emulator-smoke.sarif",
    )

    assert html_path.exists()
    html_content = html_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_content
    assert "Mobile A11y" in html_content
    assert "https://cdn" not in html_content

    assert sarif_path.exists()
    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert isinstance(sarif_doc.get("runs"), list) and len(sarif_doc["runs"]) == 1
