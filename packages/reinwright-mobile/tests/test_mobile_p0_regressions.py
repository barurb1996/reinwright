"""Regression tests covering every P0/P1 security, fail-closed, grounding, and driver fix."""

from __future__ import annotations

import base64
import io
import json
from email.message import Message
from typing import Any

import httpx
import pytest
from reinwright_mobile.appium_driver import AppiumW3CDriver
from reinwright_mobile.cli_doctor import run_mobile_doctor
from reinwright_mobile.fakes import FakeMobileDriver
from reinwright_mobile.grounding import extract_webview_bounds_from_xml, parse_mobile_xml
from reinwright_mobile.invariants import _ANDROID_CRASH_MARKERS, _IOS_CRASH_MARKERS
from reinwright_mobile.network_proxy import (
    MitmproxyNetworkAddon,
    MobileNetworkProxy,
    _BodyTooLargeError,
    _filter_forward_request_headers,
    _ProxyTargetError,
    _read_incoming_body,
    build_mobile_network_record,
)
from reinwright_mobile.plugin import (
    MobilePlugin,
    _sanitize_log_dump,
    audit_mobile_a11y,
)
from reinwright_mobile.reporter import _classify_mobile_log, _render_mobile_logs_section
from reinwright_mobile.types import AppLogRecord, MobileDeviceConfig, MobilePlatform

from conftest import make_png_bytes
from reinwright.harness.assertions import AssertionHarness
from reinwright.plugins import clear_registered_plugins, register_plugin
from reinwright.reporter.html_report import render_html_report
from reinwright.types import ActionType, AgentAction, BoundingBox, ElementMark


def test_device_logs_fails_closed_on_500_invalid_session_and_connect_error() -> None:
    """P0: live device_logs failures must propagate so MobilePlugin fails closed."""
    clear_registered_plugins()
    register_plugin(MobilePlugin())

    for mode in ("http_500", "invalid_session", "connect_error"):
        def handler(request: httpx.Request, *, _mode: str = mode) -> httpx.Response:
            if request.url.path == "/session" and request.method == "POST":
                return httpx.Response(200, json={"value": {"sessionId": "sid-fc", "capabilities": {}}})
            if request.url.path.endswith("/execute/sync"):
                if _mode == "http_500":
                    return httpx.Response(500, json={"value": {"error": "unknown error", "message": "adb died"}})
                if _mode == "invalid_session":
                    return httpx.Response(
                        404,
                        json={"value": {"error": "invalid session id", "message": "session crashed"}},
                    )
                raise httpx.ConnectError("connection reset", request=request)
            return httpx.Response(200, json={"value": None})

        cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, appium_url="http://127.0.0.1:4723")
        with AppiumW3CDriver(
            cfg,
            transport=httpx.MockTransport(handler),
            max_retries=0,
            retry_backoff_s=0.0,
        ) as drv:
            harness = AssertionHarness(drv, test_name=f"test_fail_closed_{mode}")
            report = harness.evaluate()
            assert not report.passed, f"Expected fail-closed for {mode}"
            rules = {v.rule for v in report.invariant_violations}
            assert {"no_app_crashes", "no_anr"} <= rules


def test_device_logs_preserves_crash_across_noisy_logcat_burst() -> None:
    """P1: a noisy burst > max_log_buffer must never evict an earlier FATAL EXCEPTION."""
    burst = [{"level": "FATAL", "tag": "AndroidRuntime", "message": "FATAL EXCEPTION: main"}] + [
        {"level": "INFO", "tag": "Noise", "message": f"routine line {i}"} for i in range(60)
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/session" and request.method == "POST":
            return httpx.Response(200, json={"value": {"sessionId": "sid-burst", "capabilities": {}}})
        if request.url.path.endswith("/execute/sync"):
            return httpx.Response(200, json={"value": burst})
        return httpx.Response(200, json={"value": None})

    cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, appium_url="http://127.0.0.1:4723")
    with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler), max_log_buffer=20) as drv:
        logs = drv.device_logs(clear=True)
        assert any("FATAL EXCEPTION" in rec.message for rec in logs)


def test_shared_driver_across_two_harnesses_detects_identical_crash_both_times() -> None:
    """P0: module-scoped shared driver must not silence an identical crash on test #2."""
    clear_registered_plugins()
    register_plugin(MobilePlugin())

    driver = FakeMobileDriver(platform=MobilePlatform.ANDROID)
    crash = AppLogRecord(
        platform=MobilePlatform.ANDROID,
        level="FATAL",
        tag="AndroidRuntime",
        message="FATAL EXCEPTION: main",
    )

    driver.add_log(crash)
    h1 = AssertionHarness(driver, test_name="test_shared_1")
    r1 = h1.evaluate()
    assert not r1.passed
    assert "no_app_crashes" in {v.rule for v in r1.invariant_violations}

    # Test 2 reuses the same driver and hits an identical crash
    driver.add_log(crash)
    h2 = AssertionHarness(driver, test_name="test_shared_2")
    r2 = h2.evaluate()
    assert not r2.passed
    assert "no_app_crashes" in {v.rule for v in r2.invariant_violations}


def test_network_proxy_blocks_ssrf_metadata_host_injection_and_self_loop() -> None:
    """P0: forward/reverse proxy rejects cloud metadata SSRF, unsafe Host, and self-loops."""
    proxy = MobileNetworkProxy(target_base_url=None, host="127.0.0.1")
    proxy._bound_port = 45678

    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
    ):
        with pytest.raises(_ProxyTargetError) as exc_info:
            proxy._resolve_upstream_url(bad_url, {})
        assert exc_info.value.status_code == 403

    for bad_host in ("user:pass@169.254.169.254#", "evil.com/path", "evil.com?x=1"):
        with pytest.raises(_ProxyTargetError) as exc_info:
            proxy._resolve_upstream_url("/api/v1", {"Host": bad_host})
        assert exc_info.value.status_code == 400

    for loop_url in (
        "http://127.0.0.1:45678/loop",
        "http://0.0.0.0:45678/loop",
        "http://[::1]:45678/loop",
    ):
        with pytest.raises(_ProxyTargetError) as exc_info:
            proxy._resolve_upstream_url(loop_url, {})
        assert exc_info.value.status_code == 400


def test_network_proxy_redacts_graphql_operation_and_truncated_json_secret() -> None:
    """P0: graphql_operation and truncated JSON bodies must never leak secrets on disk."""
    rec = build_mobile_network_record(
        method="POST",
        url="https://api.example.com/graphql",
        status=200,
        request_headers={"content-type": "application/json"},
        response_headers={"content-type": "application/json"},
        request_body=b'{"operationName": "Login api_key=sk-proj-secret1234567890abcdef", "query": "mutation { login }"}',
        response_body=b'{"password": "SuperSecretPassword12345", "padding": "xxxxxxxxxxxxxxxxxxxx"}',
        max_body_bytes=32,
    )
    dumped = rec.model_dump_json()
    assert "sk-proj-secret1234567890abcdef" not in dumped
    assert "SuperSecretPass" not in dumped


def test_network_proxy_accept_encoding_framing_and_mitmproxy_corrupt_content() -> None:
    """P1: Accept-Encoding strips br/zstd, framing rejects smuggling/truncation, mitmproxy handles ValueError."""
    filtered = _filter_forward_request_headers(
        [("Accept-Encoding", "gzip, deflate, br, zstd"), ("X-Custom", "1")]
    )
    ae = dict(filtered).get("Accept-Encoding")
    assert ae == "gzip, deflate"

    # Conflicting Content-Length -> ValueError
    msg_cl = Message()
    msg_cl.add_header("Content-Length", "5")
    msg_cl.add_header("Content-Length", "10")
    with pytest.raises(ValueError, match="Conflicting Content-Length"):
        _read_incoming_body(io.BytesIO(b"hello"), msg_cl)

    # Multi-header Transfer-Encoding: gzip + chunked -> parsed cleanly
    msg_te = Message()
    msg_te.add_header("Transfer-Encoding", "gzip")
    msg_te.add_header("Transfer-Encoding", "chunked")
    assert _read_incoming_body(io.BytesIO(b"5\r\nhello\r\n0\r\n\r\n"), msg_te) == b"hello"

    # Truncated chunked EOF -> ValueError
    msg_chunk = Message()
    msg_chunk.add_header("Transfer-Encoding", "chunked")
    with pytest.raises(ValueError, match="Truncated"):
        _read_incoming_body(io.BytesIO(b"10\r\nhi"), msg_chunk)

    # Non-hex prefix 0x5 -> ValueError
    with pytest.raises(ValueError, match="Invalid HTTP chunk size"):
        _read_incoming_body(io.BytesIO(b"0x5\r\nhello\r\n0\r\n\r\n"), msg_chunk)

    # Oversized body -> _BodyTooLargeError
    msg_big = Message()
    msg_big.add_header("Content-Length", "1024")
    with pytest.raises(_BodyTooLargeError):
        _read_incoming_body(io.BytesIO(b"x" * 1024), msg_big, max_read_bytes=64)

    # Mitmproxy flow whose message.content raises ValueError falls back to raw_content
    class _BrokenMsg:
        headers = {"content-type": "text/plain"}
        raw_content = b"fallback-payload"

        @property
        def content(self) -> bytes:
            raise ValueError("corrupt gzip stream")

    class _FakeReq:
        method = "GET"
        url = "https://api.example.com/items"
        headers: dict[str, str] = {}
        content = b""
        timestamp_start = 1.0

    class _FakeResp(_BrokenMsg):
        status_code = 200
        timestamp_end = 1.05

    class _FakeFlow:
        request = _FakeReq()
        response = _FakeResp()
        error = None

    captured: list[Any] = []
    addon = MitmproxyNetworkAddon(on_record=captured.append)
    addon.response(_FakeFlow())
    assert len(captured) == 1
    assert captured[0].response_body == "fallback-payload"


def test_credential_redaction_in_driver_doctor_fakes_a11y_and_log_level() -> None:
    """P0/P2: secrets in appium_url, deep links, a11y screen URIs, and log levels are redacted."""
    secret_url = "https://bstackuser:BSTACK_SECRET_KEY_99@hub-cloud.example.com/wd/hub"

    def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            json={"value": {"error": "unknown error", "message": "auth failed api_key=sk-proj-abc1234567890"}},
        )

    cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, appium_url=secret_url)
    with pytest.raises(httpx.HTTPStatusError) as exc_info:
        AppiumW3CDriver(cfg, transport=httpx.MockTransport(err_handler), max_retries=0)
    err_str = str(exc_info.value)
    assert "BSTACK_SECRET_KEY_99" not in err_str
    assert "sk-proj-abc1234567890" not in err_str

    doc = run_mobile_doctor(appium_url=secret_url, appium_transport=httpx.MockTransport(err_handler))
    assert "BSTACK_SECRET_KEY_99" not in doc["appium"][1]

    fake = FakeMobileDriver(platform=MobilePlatform.ANDROID)
    out = fake.execute_action(
        AgentAction(
            action=ActionType.DEEP_LINK,
            url="myapp://user:supersecretpw@host/cb?session_id=SESS_SECRET_123",
        ),
        [],
    )
    assert "supersecretpw" not in out.target_description
    assert "SESS_SECRET_123" not in out.target_description

    # A11y screen URI redaction in stored extension, HTML, and SARIF
    clear_registered_plugins()
    plugin = MobilePlugin()
    register_plugin(plugin)
    harness = AssertionHarness(test_name="test_a11y_uri_redaction")
    bad_xml = (
        '<hierarchy><android.widget.ImageButton bounds="[0,0][40,40]" '
        'clickable="true" enabled="true"/></hierarchy>'
    )
    audit_mobile_a11y(
        harness,
        bad_xml,
        screen="myapp://u:secretpw99@host/cb?session_id=s999&api%5Fkey=k888",
        fail_on_violation=False,
    )
    ev = harness.build_evidence(report=harness.evaluate())
    html_out = render_html_report([ev])
    sarif_entries = plugin.map_sarif_results(ev)
    for secret in ("secretpw99", "s999", "k888"):
        assert secret not in html_out
        assert all(secret not in e.uri for e in sarif_entries)

    # AppLogRecord.level redaction
    secret_log = AppLogRecord(
        level="ERROR api_key=sk-proj-levelsecret123456",
        tag="App",
        message="hello",
        platform=MobilePlatform.ANDROID,
    )
    assert "sk-proj-levelsecret123456" not in _sanitize_log_dump(secret_log)["level"]
    ev_with_log = ev.model_copy(
        update={"extensions": {"mobile": {"app_logs": [secret_log.model_dump(mode="json")]}}}
    )
    assert "sk-proj-levelsecret123456" not in _render_mobile_logs_section(ev_with_log)


def test_stale_webview_html_does_not_crash_snapshot_or_poison_ios_url() -> None:
    """P0: switching WEBVIEW -> NATIVE -> WEBVIEW with <!DOCTYPE html> must not crash."""
    assert extract_webview_bounds_from_xml("<!DOCTYPE html><html><body>hi</body></html>") is None

    png_b64 = base64.b64encode(make_png_bytes(400, 600)).decode("ascii")
    ctx_state = {"name": "NATIVE_APP"}
    native_xml = (
        '<AppiumAUT><XCUIElementTypeApplication name="App" x="0" y="0" width="390" height="844">'
        '<XCUIElementTypeWindow x="0" y="0" width="390" height="844">'
        '<XCUIElementTypeWebView x="0" y="100" width="390" height="744" visible="true"/>'
        "</XCUIElementTypeWindow></XCUIElementTypeApplication></AppiumAUT>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body: Any = json.loads(request.content.decode("utf-8")) if request.content else None
        if request.method == "POST" and path == "/session":
            return httpx.Response(200, json={"value": {"sessionId": "sid-wv-html", "capabilities": {"bundleId": "com.ex.app"}}})
        if path.endswith("/context") and request.method == "GET":
            return httpx.Response(200, json={"value": ctx_state["name"]})
        if path.endswith("/context") and request.method == "POST":
            ctx_state["name"] = body["name"]
            return httpx.Response(200, json={"value": None})
        if path.endswith("/source"):
            src = "<!DOCTYPE html><html><body>Web</body></html>" if ctx_state["name"].startswith("WEBVIEW") else native_xml
            return httpx.Response(200, json={"value": src})
        if path.endswith("/screenshot"):
            return httpx.Response(200, json={"value": png_b64})
        if path.endswith("/url"):
            return httpx.Response(200, json={"value": "https://example.test/wv"})
        if path.endswith("/execute/sync"):
            script = body.get("script", "") if isinstance(body, dict) else ""
            if script == "mobile: activeAppInfo":
                return httpx.Response(200, json={"value": {"bundleId": "com.ex.app"}})
            if "document.querySelector" in script:
                return httpx.Response(200, json={"value": False})
            return httpx.Response(
                200,
                json={"value": {"viewportWidth": 400, "viewportHeight": 600, "elements": []}},
            )
        return httpx.Response(200, json={"value": None})

    cfg = MobileDeviceConfig(platform=MobilePlatform.IOS, appium_url="http://127.0.0.1:4723")
    with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as drv:
        drv.page_source()
        drv.switch_context("WEBVIEW_1")
        drv.page_source()  # Stores <!DOCTYPE html> in _last_source
        drv.switch_context("NATIVE_APP")
        # iOS current_url must use _last_native_source, not stale HTML
        assert drv.current_url().startswith("ios://com.ex.app/")
        drv.switch_context("WEBVIEW_1")
        # Must NOT raise ValueError from DTD rejection
        snap = drv.snapshot()
        assert snap.url == "https://example.test/wv"
        # WebView <select> returning False must fail ActionOutcome
        sel_mark = ElementMark(
            mark_id=1,
            tag="select",
            selector="#missing-select",
            bbox=BoundingBox(x=10, y=10, width=100, height=40),
        )
        sel_out = drv.execute_action(
            AgentAction(action=ActionType.SELECT, mark_id=1, text="US"),
            [sel_mark],
        )
        assert sel_out.success is False


def test_grounding_ios_header_skip_subtrees_offscreen_disambiguation_and_reporter_parity() -> None:
    """P1: iOS header+hittable, StatusBar/Keyboard/hidden Window, offscreen dup IDs, reporter parity."""
    ios_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <AppiumAUT>
      <XCUIElementTypeApplication name="Shop" x="0" y="0" width="390" height="844" visible="true">
        <XCUIElementTypeWindow x="0" y="0" width="390" height="844" visible="true">
          <XCUIElementTypeStatusBar x="0" y="0" width="390" height="44" visible="true">
            <XCUIElementTypeButton name="status_wifi" label="Wi-Fi" x="300" y="10" width="40" height="20" visible="true" enabled="true"/>
          </XCUIElementTypeStatusBar>
          <XCUIElementTypeStaticText name="Settings" label="Settings" traits="Header" hittable="true" x="20" y="60" width="200" height="32" visible="true" enabled="true"/>
          <XCUIElementTypeTable x="0" y="100" width="390" height="700" visible="true">
            <XCUIElementTypeCell x="0" y="-120" width="390" height="80" visible="true">
              <XCUIElementTypeButton name="buy_btn" label="Buy" x="250" y="-100" width="100" height="44" visible="true" enabled="true"/>
            </XCUIElementTypeCell>
            <XCUIElementTypeCell x="0" y="120" width="390" height="80" visible="true">
              <XCUIElementTypeButton name="buy_btn" label="Buy" x="250" y="140" width="100" height="44" visible="true" enabled="true"/>
            </XCUIElementTypeCell>
          </XCUIElementTypeTable>
          <XCUIElementTypeKeyboard x="0" y="550" width="390" height="294" visible="true">
            <XCUIElementTypeButton name="key_a" label="A" x="20" y="600" width="32" height="42" visible="true" enabled="true"/>
          </XCUIElementTypeKeyboard>
        </XCUIElementTypeWindow>
        <XCUIElementTypeWindow x="0" y="0" width="390" height="844" visible="false">
          <XCUIElementTypeButton name="hidden_win_btn" label="HiddenWin" x="20" y="200" width="100" height="44" visible="true" enabled="true"/>
        </XCUIElementTypeWindow>
      </XCUIElementTypeApplication>
    </AppiumAUT>
    """
    marks = parse_mobile_xml(ios_xml, platform=MobilePlatform.IOS, viewport_width=390, viewport_height=844)
    names = [m.name for m in marks]
    assert "Wi-Fi" not in names
    assert "Settings" not in names
    assert "A" not in names
    assert "HiddenWin" not in names

    buy_marks = [m for m in marks if m.text == "Buy"]
    assert len(buy_marks) == 1
    # Must be disambiguated because offscreen Row 1 also has name="buy_btn"!
    assert buy_marks[0].accessibility_id is None
    assert buy_marks[0].selector == buy_marks[0].platform_xpath

    # Reporter crash classification parity across every Android & iOS marker
    for marker in (*_ANDROID_CRASH_MARKERS, *_IOS_CRASH_MARKERS):
        rec = AppLogRecord(
            platform=MobilePlatform.IOS if marker in _IOS_CRASH_MARKERS else MobilePlatform.ANDROID,
            level="FATAL",
            tag="CrashReporter",
            message=f"Process crashed: {marker} in app",
        )
        assert _classify_mobile_log(rec) == "CRASH", f"Missing reporter CRASH parity for {marker!r}"
