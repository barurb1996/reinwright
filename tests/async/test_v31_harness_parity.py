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

    # Explicit exact=True or contains=False enforces strict equality
    with pytest.raises(ZeroTrustViolationError):
        await harness.expect_url("/orders/42", exact=True)
    with pytest.raises(ZeroTrustViolationError):
        await harness.expect_title("Order #42", exact=True)
    with pytest.raises(ZeroTrustViolationError):
        await harness.expect_url("/orders/42", contains=False)

    # Deprecated assert_url / assert_title preserve v3.0 exact-match default
    with pytest.warns(DeprecationWarning), pytest.raises(ZeroTrustViolationError):
        await harness.assert_url("/orders/42")
    with pytest.warns(DeprecationWarning), pytest.raises(ZeroTrustViolationError):
        await harness.assert_title("Order #42")

    # expect_text supports explicit `name=`
    r_txt = await harness.expect_text("Hello world", name="greeting")
    assert r_txt.passed is True
    assert r_txt.name == "greeting"


@pytest.mark.asyncio
async def test_async_harness_mock_network_clear_and_visual_match(tmp_path: Path) -> None:
    """AsyncAssertionHarness must support mock_network, clear_network_mocks, expect_visual_match, and build_evidence(report=)."""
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
        await harness.expect_visual_match("hero", baseline_dir=baseline_dir, threshold=0.0)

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
