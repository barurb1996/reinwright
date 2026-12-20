"""Regression tests for post-Swarm-5.5 polish fixes."""

from __future__ import annotations

import asyncio
import io
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from PIL import Image

from reinwright.contracts.openapi import OpenAPIValidator
from reinwright.core.compiler import _extract_test_id_attr, _unescape_css_ident
from reinwright.core.mobile.appium_driver import AppiumW3CDriver
from reinwright.exceptions import AIOracleForbiddenError
from reinwright.harness.async_harness import AsyncAssertionHarness
from reinwright.harness.mcp.ssrf import _install_ssrf_route_guard
from reinwright.harness.plugin import (
    _STASH_EVIDENCES,
    _STASH_SESSION_INITIALIZED,
    _is_xdist_controller,
    pytest_sessionfinish,
    pytest_terminal_summary,
)
from reinwright.harness.xdist_merge import save_worker_shard
from reinwright.oracle_guard import validate_no_ai_oracle
from reinwright.redaction import mask_inline_secrets, redact_inline_secrets
from reinwright.types import (
    MobileDeviceConfig,
    MobilePlatform,
    NetworkRecord,
    TestEvidence,
    TestStatus,
)


def _blank_png(width: int, height: int) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color=(255, 255, 255)).save(buf, format="PNG")
    return buf.getvalue()


class _FakeConfig:
    def __init__(self, report_dir: Path, *, numprocesses: Any = None) -> None:
        self.stash: dict[Any, Any] = {
            _STASH_EVIDENCES: [],
            _STASH_SESSION_INITIALIZED: False,
        }
        self._report_dir = report_dir
        self._numprocesses = numprocesses
        self.option = SimpleNamespace(
            collectonly=False,
            numprocesses=numprocesses,
        )

    def getoption(self, name: str, default: Any = None) -> Any:
        mapping = {
            "numprocesses": self._numprocesses,
            "collectonly": False,
            "--reinwright-report-dir": None,
            "--reinwright-screenshots": None,
            "--reinwright-junit": None,
            "--reinwright-sarif": None,
            "--reinwright-report-html": None,
            "--reinwright-provider": None,
            "--reinwright-model": None,
            "--reinwright-cache": None,
            "--reinwright-trace": None,
            "--reinwright-platform": None,
            "--reinwright-device": None,
            "--reinwright-zero-trust": False,
            "--reinwright-oracle-guard": None,
            "--reinwright-api-base-url": None,
        }
        return mapping.get(name, default)

    def getini(self, name: str) -> Any:
        return ""


def test_xdist_controller_merges_worker_shards_without_cli_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    for var in (
        "REINWRIGHT_PROVIDER",
        "REINWRIGHT_MODEL",
        "REINWRIGHT_CACHE",
        "REINWRIGHT_TRACE",
        "REINWRIGHT_PLATFORM",
        "REINWRIGHT_DEVICE",
        "REINWRIGHT_ZERO_TRUST",
        "REINWRIGHT_ORACLE_GUARD",
        "REINWRIGHT_API_BASE_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    report_dir = tmp_path / ".reinwright-report"
    save_worker_shard(
        [TestEvidence(test_name="tests/test_api.py::test_ok", status=TestStatus.PASSED)],
        report_dir,
        "gw0",
    )

    cfg = _FakeConfig(report_dir, numprocesses="2")
    monkeypatch.chdir(tmp_path)
    assert _is_xdist_controller(cfg) is True  # type: ignore[arg-type]

    pytest_sessionfinish(SimpleNamespace(config=cfg), 0)  # type: ignore[arg-type]
    assert (tmp_path / ".reinwright-report" / "evidence.json").exists()
    assert (tmp_path / ".reinwright-report" / "report.html").exists()


def test_terminal_summary_ignores_stale_shards_on_non_reinwright_single_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    for var in (
        "REINWRIGHT_PROVIDER",
        "REINWRIGHT_MODEL",
        "REINWRIGHT_CACHE",
        "REINWRIGHT_TRACE",
        "REINWRIGHT_PLATFORM",
        "REINWRIGHT_DEVICE",
        "REINWRIGHT_ZERO_TRUST",
        "REINWRIGHT_ORACLE_GUARD",
        "REINWRIGHT_API_BASE_URL",
    ):
        monkeypatch.delenv(var, raising=False)

    report_dir = tmp_path / ".reinwright-report"
    save_worker_shard(
        [TestEvidence(test_name="tests/test_old.py::test_old", status=TestStatus.PASSED)],
        report_dir,
        "gw0",
    )
    monkeypatch.chdir(tmp_path)

    cfg = _FakeConfig(Path(".reinwright-report"), numprocesses=None)
    sections: list[str] = []
    tr = SimpleNamespace(
        section=lambda title, **_: sections.append(title),
        write_line=lambda *a, **kw: None,
    )
    pytest_terminal_summary(tr, 0, cfg)  # type: ignore[arg-type]
    assert sections == []


def test_async_harness_evidence_preserves_aevaluate_violations() -> None:
    class _FakeAsyncPage:
        url = "http://insecure.example.com/checkout"

        def on(self, event: str, cb: Any) -> None:
            return

        def remove_listener(self, event: str, cb: Any) -> None:
            return

        async def evaluate(self, script: str, *args: Any) -> Any:
            return {}

        @property
        def context(self) -> Any:
            async def _cookies() -> list[dict[str, Any]]:
                return []

            return SimpleNamespace(cookies=_cookies)

    async def _run() -> None:
        h = AsyncAssertionHarness(test_name="test_async_https")
        h.invariants(https_only=True)
        h.attach_async_page(_FakeAsyncPage(), default_invariants=False)
        report = await h.aevaluate()
        assert report.passed is False
        assert any(v.rule == "https_only" for v in report.invariant_violations)

        ev = h.evidence
        assert ev.verification is not None
        assert ev.verification.passed is False
        assert any(v.rule == "https_only" for v in ev.verification.invariant_violations)

    asyncio.run(_run())


def test_redaction_no_double_masking_and_token_auth_scheme() -> None:
    url = "https://api.example.com/v1?api_key=1234567890123456789012345"
    masked_url = mask_inline_secrets(url)
    assert "1234***2345" in masked_url
    assert "[REDACTED]" not in masked_url

    masked_json = mask_inline_secrets('{"api_key": "sk-proj-1234567890123456789012345"}')
    assert "sk-p***2345" in masked_json

    auth_token = redact_inline_secrets("Authorization: Token supersecretvalue123")
    assert "supersecretvalue123" not in auth_token
    assert "Token [REDACTED]" in auth_token

    auth_apikey = redact_inline_secrets("Authorization: ApiKey mykey999999")
    assert "mykey999999" not in auth_apikey
    assert "ApiKey [REDACTED]" in auth_apikey


def test_mcp_ssrf_cross_origin_redirect_strips_sensitive_headers_and_post_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    captured_calls: list[dict[str, Any]] = []
    registered: list[Any] = []

    class _FakePage:
        def route(self, pattern: str, handler: Any) -> None:
            registered.append(handler)

    _install_ssrf_route_guard(SimpleNamespace(page=_FakePage()), allow_private_network=False)
    guard = registered[0]

    def _fake_fetch(**kwargs: Any) -> Any:
        captured_calls.append(kwargs)
        if len(captured_calls) == 1:
            return SimpleNamespace(
                status=302,
                headers={"location": "https://other.example.org/final"},
            )
        return SimpleNamespace(status=200, headers={})

    fulfilled: list[Any] = []
    route = SimpleNamespace(
        request=SimpleNamespace(
            url="https://origin.example.com/submit",
            method="POST",
            headers={
                "Authorization": "Bearer secret-tok",
                "Cookie": "sid=abc",
                "Accept": "application/json",
            },
        ),
        fetch=_fake_fetch,
        fulfill=lambda **kw: fulfilled.append(kw),
        abort=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not abort")),
    )
    guard(route)
    assert len(captured_calls) == 2
    second = captured_calls[1]
    assert second["method"] == "GET"
    assert second["post_data"] == ""
    assert "Authorization" not in second["headers"]
    assert "Cookie" not in second["headers"]
    assert second["headers"]["Accept"] == "application/json"
    assert len(fulfilled) == 1


@pytest.mark.parametrize(
    "prompt",
    [
        "Click and verify",
        "Click then verify",
        "Click and assert",
        "Click submit then verify",
        "Click submit and verify on the page",
        "Click Pay and verify total in the banner",
    ],
)
def test_oracle_guard_blocks_conjunction_verdict_bypasses(prompt: str) -> None:
    with pytest.raises(AIOracleForbiddenError):
        validate_no_ai_oracle(prompt=prompt, mode="strict")


@pytest.mark.parametrize(
    "prompt",
    [
        "Click Verify",
        "Fill in the Verify Password input with secret123",
        "Select Pass or Fail from the grade filter dropdown",
    ],
)
def test_oracle_guard_allows_legitimate_ui_prompts(prompt: str) -> None:
    validate_no_ai_oracle(prompt=prompt, mode="strict")


def test_compiler_single_pass_css_unescape_and_raw_test_id() -> None:
    assert _unescape_css_ident(r"foo\\bar") == r"foo\bar"
    assert _unescape_css_ident(r"\5c x") == r"\x"
    assert _unescape_css_ident(r"user\.email") == "user.email"
    assert _extract_test_id_attr({"test_id": r"path\to\node"}) == (
        "data-testid",
        r"path\to\node",
    )


def test_openapi_nullable_readonly_ref_hoisted_on_request() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1.0"},
        "components": {
            "schemas": {
                "User": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                }
            }
        },
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name", "createdBy"],
                                    "properties": {
                                        "name": {"type": "string"},
                                        "createdBy": {
                                            "$ref": "#/components/schemas/User",
                                            "nullable": True,
                                            "readOnly": True,
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    validator = OpenAPIValidator(spec)

    # Omitting readOnly nullable $ref on request must PASS
    ok_rec = NetworkRecord(
        method="POST",
        url="https://api.test/items",
        status=200,
        request_headers={"content-type": "application/json"},
        request_body={"name": "Widget"},
    )
    assert validator.validate_record(ok_rec) == []

    # Explicitly sending null for readOnly nullable $ref on request must FAIL
    bad_rec = NetworkRecord(
        method="POST",
        url="https://api.test/items",
        status=200,
        request_headers={"content-type": "application/json"},
        request_body={"name": "Widget", "createdBy": None},
    )
    viols = validator.validate_record(bad_rec)
    assert any(v.kind == "openapi_read_only" for v in viols)


def test_appium_driver_android_landscape_and_ios_turbo_replay_viewport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Android landscape screenshot overrides startup portrait deviceScreenSize
    android = AppiumW3CDriver(
        MobileDeviceConfig(platform=MobilePlatform.ANDROID),
        auto_start=False,
    )
    android._session_id = "sid-android"
    android._device_screen_size = (1080, 1920)
    android._pixel_ratio = 2.0
    landscape_xml = (
        '<hierarchy><android.widget.Button text="Landscape CTA" clickable="true" '
        'enabled="true" displayed="true" bounds="[1400,200][1800,320]" /></hierarchy>'
    )
    monkeypatch.setattr(android, "_is_webview_context", lambda refresh=False: False)
    monkeypatch.setattr(android, "page_source", lambda: landscape_xml)
    monkeypatch.setattr(android, "_capture_raw_screenshot", lambda: _blank_png(1920, 1080))
    monkeypatch.setattr(android, "current_url", lambda: "android://app")
    monkeypatch.setattr(android, "title", lambda: "App")
    snap_android = android.snapshot(include_screenshot=True, annotate_som=False)
    assert (snap_android.viewport_width, snap_android.viewport_height) == (1920, 1080)
    assert len(snap_android.marks) == 1
    assert snap_android.marks[0].text == "Landscape CTA"

    # 2. iOS Turbo Replay (include_screenshot=False) scales physical deviceScreenSize by pixel_ratio
    ios = AppiumW3CDriver(
        MobileDeviceConfig(platform=MobilePlatform.IOS),
        auto_start=False,
    )
    ios._session_id = "sid-ios"
    ios._device_screen_size = (1170, 2532)
    ios._pixel_ratio = 3.0
    ios_xml = (
        '<XCUIElementTypeApplication name="Demo" x="0" y="0" width="390" height="844">'
        '<XCUIElementTypeButton name="Continue" label="Continue" enabled="true" visible="true" '
        'x="20" y="700" width="350" height="50" />'
        "</XCUIElementTypeApplication>"
    )
    monkeypatch.setattr(ios, "_is_webview_context", lambda refresh=False: False)
    monkeypatch.setattr(ios, "page_source", lambda: ios_xml)
    monkeypatch.setattr(ios, "current_url", lambda: "ios://app")
    monkeypatch.setattr(ios, "title", lambda: "Demo")
    snap_ios = ios.snapshot(include_screenshot=False, annotate_som=False)
    assert (snap_ios.viewport_width, snap_ios.viewport_height) == (390, 844)
    assert len(snap_ios.marks) == 1
