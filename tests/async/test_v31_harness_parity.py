"""v3.1 sync/async AssertionHarness parity and chaos unification tests."""

from __future__ import annotations

import base64
import inspect
from pathlib import Path
from typing import Any

import pytest

from reinwright.exceptions import VisualRegressionError, ZeroTrustViolationError
from reinwright.harness.async_harness import AsyncAssertionHarness, AsyncNetworkChaosController
from reinwright.types import MockRouteConfig, PageSnapshot, VerificationReport

# 1x1 dark-blue PNG
_PNG_BLUE = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)
# 1x1 red PNG
_PNG_RED = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)


class _StubAsyncPage:
    def __init__(self, url: str, title: str, text: str = "Hello world", png: bytes = _PNG_BLUE) -> None:
        self.url = url
        self._title = title
        self._text = text
        self._png = png

    async def title(self) -> str:
        return self._title

    async def inner_text(self, selector: str) -> str:
        return self._text

    async def screenshot(self, *, type: str = "png") -> bytes:
        return self._png


class _StubAsyncDriver:
    def __init__(self, png: bytes = _PNG_BLUE) -> None:
        self._png = png
        self.mocked: list[MockRouteConfig] = []
        self.cleared: int = 0
        self.page = _StubAsyncPage("https://shop.example.test/orders/42", "Order #42 - Shop", "Receipt #42", png)

    def attach_observer(self, **kwargs: Any) -> None:
        return None

    def detach_observer(self, **kwargs: Any) -> None:
        return None

    async def mock_route(self, config: MockRouteConfig) -> None:
        self.mocked.append(config)

    async def clear_routes(self) -> None:
        self.cleared += 1
        self.mocked.clear()

    async def snapshot(self) -> PageSnapshot:
        return PageSnapshot(
            url=self.page.url,
            title=self.page._title,
            text_excerpt=self.page._text,
            screenshot_b64=base64.b64encode(self._png).decode("ascii"),
        )


def test_async_network_chaos_controller_lives_in_core_chaos_and_reexports() -> None:
    """AsyncNetworkChaosController must live in reinwright.core.chaos and stay re-exported from async_harness."""
    from reinwright.core.chaos import AsyncNetworkChaosController as CoreAsyncChaos

    assert CoreAsyncChaos is AsyncNetworkChaosController
    assert CoreAsyncChaos.__module__ == "reinwright.core.chaos"


@pytest.mark.asyncio
async def test_async_expect_url_and_title_default_substring_and_deprecated_assert_exact() -> None:
    """v3.1 Decision #1: expect_url/expect_title default to substring match; deprecated assert_* keep exact match."""
    page = _StubAsyncPage("https://shop.example.test/orders/42?ref=abc", "Order #42 - Reinwright Shop")
    harness = AsyncAssertionHarness(test_name="test_url_title_parity")
    harness._page = page

    # Default substring match on expect_url & expect_title (matches sync AssertionHarness)
    r_url = await harness.expect_url("/orders/42", name="order_url")
    assert r_url.passed is True
    assert r_url.name == "order_url"

    r_regex = await harness.expect_url(r"/orders/\d+", regex=True)
    assert r_regex.passed is True

    r_title = await harness.expect_title("Order #42", name="order_title")
    assert r_title.passed is True
    assert r_title.name == "order_title"

    # Explicit exact=True or contains=False enforces strict equality; fail_fast=True raises immediately
    with pytest.raises(ZeroTrustViolationError):
        await harness.expect_url("/orders/42", exact=True, fail_fast=True)
    with pytest.raises(ZeroTrustViolationError):
        await harness.expect_title("Order #42", exact=True, fail_fast=True)
    with pytest.raises(ZeroTrustViolationError):
        await harness.expect_url("/orders/42", contains=False, fail_fast=True)

    # expect_text supports explicit `name=`
    r_txt = await harness.expect_text("Hello world", name="greeting")
    assert r_txt.passed is True
    assert r_txt.name == "greeting"


@pytest.mark.asyncio
async def test_async_harness_mock_network_clear_and_visual_match(tmp_path: Path) -> None:
    """AsyncAssertionHarness must support mock_network, clear_network_mocks, expect_visual_match, and build_evidence(report=)."""
    pytest.importorskip("PIL", reason="optional pillow dependency not installed")
    driver = _StubAsyncDriver(png=_PNG_BLUE)
    harness = AsyncAssertionHarness(test_name="test_mock_and_visual")
    harness.attach_async_driver(driver)

    # mock_network / clear_network_mocks delegate cleanly to async_driver
    ret = await harness.mock_network("/api/checkout", method="post", status=201, json_body={"id": 1})
    assert ret is harness
    assert len(driver.mocked) == 1
    assert driver.mocked[0].method == "POST"
    assert driver.mocked[0].status == 201

    ret2 = await harness.clear_network_mocks()
    assert ret2 is harness
    assert driver.cleared == 1
    assert driver.mocked == []

    # expect_visual_match creates baseline on first run, passes on match, raises VisualRegressionError on diff
    baseline_dir = tmp_path / "baselines"
    first = await harness.expect_visual_match("hero", baseline_dir=baseline_dir, update_baseline=True)
    assert first.passed is True
    assert len(harness.visual_diffs) == 1

    second = await harness.expect_visual_match("hero", baseline_dir=baseline_dir)
    assert second.passed is True

    driver._png = _PNG_RED
    driver.page._png = _PNG_RED
    with pytest.raises(VisualRegressionError):
        await harness.expect_visual_match(
            "hero", baseline_dir=baseline_dir, threshold=0.0, fail_fast=True
        )

    # build_evidence accepts explicit report=
    custom_report = VerificationReport(passed=True)
    ev = harness.build_evidence(report=custom_report)
    assert ev.test_name == "test_mock_and_visual"


def test_async_harness_typed_signatures_for_invariants_and_expect_network() -> None:
    """invariants() and expect_network() must expose explicit typed parameters, not bare **kwargs."""
    inv_params = inspect.signature(AsyncAssertionHarness.invariants).parameters
    assert "no_5xx" in inv_params
    assert "no_secret_leaks" in inv_params
    assert "ignore_http_urls" in inv_params

    net_params = inspect.signature(AsyncAssertionHarness.expect_network).parameters
    assert "method" in net_params
    assert "status" in net_params
    assert "response_schema" in net_params
    assert "min_calls" in net_params


@pytest.mark.asyncio
async def test_audit_security_forwards_min_severity_and_require_httponly_all_sync_and_async() -> (
    None
):
    """Both harnesses must forward min_severity and require_httponly_all live to run_security_audit."""
    from reinwright.exceptions import SecurityViolationError
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.types import NetworkRecord, SecuritySeverity

    headers_missing_referrer = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
    }
    non_auth_cookie = {
        "name": "ui_theme",
        "value": "dark",
        "secure": True,
        "httpOnly": False,
        "sameSite": "Lax",
    }
    doc_record = NetworkRecord(
        method="GET",
        url="https://app.example.test/",
        status=200,
        resource_type="document",
        response_headers=headers_missing_referrer,
    )

    class _SecSyncDriver:
        def attach_observer(self, **_kw: Any) -> None:
            pass

        def current_url(self) -> str:
            return "https://app.example.test/"

        def cookies(self) -> list[dict[str, Any]]:
            return [dict(non_auth_cookie)]

        def local_storage(self) -> dict[str, str]:
            return {}

    class _SecAsyncPage:
        url = "https://app.example.test/"

        def on(self, *_a: Any, **_kw: Any) -> None:
            pass

        def remove_listener(self, *_a: Any, **_kw: Any) -> None:
            pass

        async def cookies(self) -> list[dict[str, Any]]:
            return [dict(non_auth_cookie)]

    sh = AssertionHarness(_SecSyncDriver(), test_name="sync_sec_fwd")  # type: ignore[arg-type]
    sh.record_network(doc_record)
    assert sh.audit_security().passed is True
    low_sync = sh.audit_security(min_severity=SecuritySeverity.LOW)
    assert low_sync.passed is False
    assert any(f.severity == SecuritySeverity.LOW for f in low_sync.findings)
    with pytest.raises(SecurityViolationError) as sync_low_exc:
        sh.audit_security(min_severity=SecuritySeverity.LOW, fail_on=SecuritySeverity.LOW)
    assert any(f.severity == SecuritySeverity.LOW for f in sync_low_exc.value.findings)
    http_sync = sh.audit_security(require_httponly_all=True)
    assert http_sync.passed is False
    assert any("ui_theme" in f.location for f in http_sync.findings)
    with pytest.raises(SecurityViolationError) as sync_http_exc:
        sh.audit_security(require_httponly_all=True, fail_on=SecuritySeverity.MEDIUM)
    assert any("ui_theme" in f.location for f in sync_http_exc.value.findings)

    ah = AsyncAssertionHarness(test_name="async_sec_fwd")
    ah._page = _SecAsyncPage()
    ah.record_network(doc_record)
    assert (await ah.audit_security()).passed is True
    low_async = await ah.audit_security(min_severity=SecuritySeverity.LOW)
    assert low_async.passed is False
    assert any(f.severity == SecuritySeverity.LOW for f in low_async.findings)
    with pytest.raises(SecurityViolationError) as async_low_exc:
        await ah.audit_security(min_severity=SecuritySeverity.LOW, fail_on=SecuritySeverity.LOW)
    assert any(f.severity == SecuritySeverity.LOW for f in async_low_exc.value.findings)
    http_async = await ah.audit_security(require_httponly_all=True)
    assert http_async.passed is False
    assert any("ui_theme" in f.location for f in http_async.findings)
    with pytest.raises(SecurityViolationError) as async_http_exc:
        await ah.audit_security(require_httponly_all=True, fail_on=SecuritySeverity.MEDIUM)
    assert any("ui_theme" in f.location for f in async_http_exc.value.findings)


@pytest.mark.asyncio
async def test_audit_security_defaults_to_check_storage_true_and_sync_methods_reject_async() -> (
    None
):
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.types import NetworkRecord

    sync_default = inspect.signature(AssertionHarness.audit_security).parameters["check_storage"].default
    async_default = inspect.signature(AsyncAssertionHarness.audit_security).parameters["check_storage"].default
    assert sync_default is True
    assert async_default is True

    secret = "AKIAIOSFODNN7EXAMPLE"
    headers_ok = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin",
    }
    doc = NetworkRecord(
        method="GET",
        url="https://app.example.test/",
        status=200,
        resource_type="document",
        response_headers=headers_ok,
    )

    class _LeakSyncDriver:
        def attach_observer(self, **_kw: Any) -> None:
            pass

        def current_url(self) -> str:
            return "https://app.example.test/"

        def cookies(self) -> list[dict[str, Any]]:
            return []

        def local_storage(self) -> dict[str, str]:
            return {"aws": secret}

        def session_storage(self) -> dict[str, str]:
            return {}

    class _LeakAsyncPage:
        url = "https://app.example.test/"

        def on(self, *_a: Any, **_kw: Any) -> None:
            pass

        def remove_listener(self, *_a: Any, **_kw: Any) -> None:
            pass

        async def cookies(self) -> list[dict[str, Any]]:
            return []

        async def evaluate(self, js: str) -> dict[str, str]:
            return {"aws": secret} if "sessionStorage" in js else {}

    sh = AssertionHarness(_LeakSyncDriver(), test_name="sync_default_storage")  # type: ignore[arg-type]
    sh.record_network(doc)
    srep = sh.audit_security()
    assert srep.passed is False
    assert any("localStorage" in f.location for f in srep.findings)

    ah = AsyncAssertionHarness(test_name="async_default_storage")
    ah.attach_async_page(_LeakAsyncPage(), default_invariants=False)
    ah.record_network(doc)
    arep = await ah.audit_security()
    assert arep.passed is False
    assert any("sessionStorage" in f.location for f in arep.findings)

    for method in (ah.verify, ah.evaluate, ah.finalize):
        with pytest.raises(RuntimeError, match="averify|aevaluate"):
            method()
    ah._detach_sync()

