"""Tests for deterministic network chaos simulation (`reinwright.core.chaos`)."""

from __future__ import annotations

import http.server
import json
import re
import threading
from dataclasses import dataclass, field
from typing import Any

import pytest
from pydantic import ValidationError

from reinwright.core.chaos import (
    ChaosConfig,
    NetworkChaosController,
    simulate_network,
)


@dataclass
class FakeRequest:
    url: str
    method: str = "GET"


@dataclass
class FakeRoute:
    request: FakeRequest
    aborted: bool = False
    abort_reason: str | None = None
    continued: bool = False
    fulfilled: dict[str, Any] | None = None

    def abort(self, error_code: str = "failed") -> None:
        self.aborted = True
        self.abort_reason = error_code

    def continue_(self) -> None:
        self.continued = True

    def fulfill(
        self,
        *,
        status: int = 200,
        content_type: str | None = None,
        body: str | bytes = "",
    ) -> None:
        self.fulfilled = {
            "status": status,
            "content_type": content_type,
            "body": body,
        }


class ZeroArgAbortRoute(FakeRoute):
    """Route mock whose `abort()` accepts no arguments."""

    def abort(self) -> None:  # type: ignore[override]
        self.aborted = True
        self.abort_reason = None


class FakeCDPSession:
    def __init__(self) -> None:
        self.commands: list[tuple[str, dict[str, Any]]] = []
        self.detached: bool = False

    def send(self, method: str, params: dict[str, Any] | None = None) -> None:
        self.commands.append((method, dict(params or {})))

    def detach(self) -> None:
        self.detached = True


class FakeContext:
    def __init__(self, cdp_session: FakeCDPSession | None = None, *, fail_cdp: bool = False) -> None:
        self._cdp_session = cdp_session
        self._fail_cdp = fail_cdp
        self.cdp_requests: list[Any] = []

    def new_cdp_session(self, page: Any) -> FakeCDPSession:
        self.cdp_requests.append(page)
        if self._fail_cdp or self._cdp_session is None:
            raise RuntimeError("CDP unavailable")
        return self._cdp_session


@dataclass
class FakePage:
    context: Any = None
    routes: list[tuple[Any, Any]] = field(default_factory=list)
    unrouted: list[tuple[Any, Any]] = field(default_factory=list)

    def route(self, pattern: Any, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def unroute(self, pattern: Any, handler: Any = None) -> None:
        self.unrouted.append((pattern, handler))
        self.routes = [
            (p, h) for (p, h) in self.routes if not (p == pattern and (handler is None or h is handler))
        ]

    def dispatch(self, route: FakeRoute) -> None:
        """Invoke the most recently registered route handler (LIFO like Playwright)."""
        if not self.routes:
            return
        _pattern, handler = self.routes[-1]
        handler(route)


class FakeDriver:
    """Minimal BrowserDriver-like wrapper exposing `.page`."""

    def __init__(self, page: FakePage) -> None:
        self.page = page


class PrivatePageDriver:
    """Minimal driver wrapper exposing only `._page`."""

    def __init__(self, page: FakePage) -> None:
        self._page = page


# ---------------------------------------------------------------------------
# Offline profile & lifecycle tests
# ---------------------------------------------------------------------------


def test_offline_profile_aborts_routes_and_unroutes_on_exit() -> None:
    page = FakePage()
    driver = FakeDriver(page)

    with simulate_network(driver, profile="offline", url_pattern="**/api/**") as ctrl:
        assert ctrl.active is True
        assert len(page.routes) == 1
        assert page.routes[0][0] == "**/api/**"

        r1 = FakeRoute(FakeRequest("https://app.test/api/orders"))
        r2 = ZeroArgAbortRoute(FakeRequest("https://app.test/api/cart"))
        page.dispatch(r1)
        page.dispatch(r2)

        assert r1.aborted is True
        assert r1.abort_reason == "internetdisconnected"
        assert r2.aborted is True
        assert r2.abort_reason is None
        assert ctrl.intercepted_count == 2
        assert ctrl.aborted_count == 2
        assert ctrl.failed_count == 0
        assert ctrl.delayed_count == 0
        assert len(ctrl.decisions) == 2
        assert ctrl.decisions[0] == {
            "url": "https://app.test/api/orders",
            "action": "abort",
            "status": None,
            "delay_ms": 0,
        }

    assert ctrl.active is False
    assert page.routes == []
    assert len(page.unrouted) == 1
    # Calling deactivate again is strictly idempotent.
    ctrl.deactivate()
    assert len(page.unrouted) == 1


def test_offline_profile_unroutes_even_when_exception_raised_inside_context() -> None:
    page = FakePage()
    driver = PrivatePageDriver(page)

    ctrl = simulate_network(driver, profile="offline", url_pattern="/checkout")
    with pytest.raises(RuntimeError, match="boom"), ctrl:
        assert ctrl.active is True
        assert len(page.routes) == 1
        assert page.routes[0][0] == "**/checkout*"
        raise RuntimeError("boom")

    assert ctrl.active is False
    assert page.routes == []
    assert len(page.unrouted) == 1


# ---------------------------------------------------------------------------
# Flaky 503 determinism & edge cases
# ---------------------------------------------------------------------------


def _run_flaky_sequence(*, seed: int, failure_rate: float, status_code: int = 503, count: int = 20) -> tuple[list[bool], list[FakeRoute], NetworkChaosController]:
    page = FakePage()
    routes: list[FakeRoute] = []
    outcomes: list[bool] = []

    with simulate_network(
        page,
        profile="flaky_503",
        url_pattern="**/api/**",
        seed=seed,
        failure_rate=failure_rate,
        status_code=status_code,
    ) as ctrl:
        for i in range(count):
            route = FakeRoute(FakeRequest(f"https://app.test/api/item/{i}"))
            page.dispatch(route)
            routes.append(route)
            outcomes.append(route.fulfilled is not None)

    return outcomes, routes, ctrl


def test_flaky_503_is_deterministic_for_identical_seed_and_varies_across_seeds() -> None:
    seq_a, routes_a, ctrl_a = _run_flaky_sequence(seed=42, failure_rate=0.5, count=20)
    seq_b, _routes_b, ctrl_b = _run_flaky_sequence(seed=42, failure_rate=0.5, count=20)
    seq_other, _routes_other, _ctrl_other = _run_flaky_sequence(seed=999, failure_rate=0.5, count=20)

    assert seq_a == seq_b
    assert seq_a != seq_other
    assert any(seq_a) and not all(seq_a)
    assert ctrl_a.intercepted_count == 20
    assert ctrl_a.failed_count == sum(seq_a)
    assert ctrl_b.failed_count == ctrl_a.failed_count

    for route, failed in zip(routes_a, seq_a, strict=True):
        if failed:
            assert route.fulfilled is not None
            assert route.fulfilled["status"] == 503
            assert route.fulfilled["content_type"] == "application/json"
            payload = json.loads(route.fulfilled["body"])
            assert payload["status"] == 503
            assert payload["profile"] == "flaky_503"
            assert route.continued is False
        else:
            assert route.fulfilled is None
            assert route.continued is True


def test_flaky_503_boundary_rates_and_custom_status_code() -> None:
    never_fail, routes_zero, ctrl_zero = _run_flaky_sequence(seed=42, failure_rate=0.0, count=15)
    assert never_fail == [False] * 15
    assert ctrl_zero.failed_count == 0
    assert all(r.continued for r in routes_zero)

    always_fail, routes_one, ctrl_one = _run_flaky_sequence(
        seed=42, failure_rate=1.0, status_code=502, count=10
    )
    assert always_fail == [True] * 10
    assert ctrl_one.failed_count == 10
    for r in routes_one:
        assert r.fulfilled is not None
        assert r.fulfilled["status"] == 502
        payload = json.loads(r.fulfilled["body"])
        assert payload["status"] == 502


# ---------------------------------------------------------------------------
# Jitter determinism tests
# ---------------------------------------------------------------------------


def _run_jitter_sequence(*, seed: int, min_ms: int = 50, max_ms: int = 250, count: int = 15) -> tuple[list[int], NetworkChaosController]:
    page = FakePage()
    recorded_ms: list[int] = []

    def capture_sleep(seconds: float) -> None:
        recorded_ms.append(round(seconds * 1000))

    with simulate_network(
        page,
        profile="jitter",
        url_pattern="**/api/**",
        seed=seed,
        min_ms=min_ms,
        max_ms=max_ms,
        sleep_fn=capture_sleep,
    ) as ctrl:
        for i in range(count):
            route = FakeRoute(FakeRequest(f"https://app.test/api/jitter/{i}"))
            page.dispatch(route)
            assert route.continued is True

    return recorded_ms, ctrl


def test_jitter_is_deterministic_and_within_configured_bounds() -> None:
    delays_a, ctrl_a = _run_jitter_sequence(seed=123, min_ms=50, max_ms=250, count=15)
    delays_b, ctrl_b = _run_jitter_sequence(seed=123, min_ms=50, max_ms=250, count=15)
    delays_other, _ = _run_jitter_sequence(seed=321, min_ms=50, max_ms=250, count=15)

    assert delays_a == delays_b
    assert delays_a != delays_other
    assert all(50 <= d <= 250 for d in delays_a)
    assert ctrl_a.intercepted_count == 15
    assert ctrl_a.delayed_count == 15
    assert [d["delay_ms"] for d in ctrl_a.decisions] == delays_a
    assert [d["delay_ms"] for d in ctrl_b.decisions] == delays_b


# ---------------------------------------------------------------------------
# Slow 3G tests (with CDP and fallback without CDP)
# ---------------------------------------------------------------------------


def test_slow_3g_uses_cdp_when_available_and_resets_on_exit() -> None:
    cdp = FakeCDPSession()
    ctx = FakeContext(cdp_session=cdp)
    page = FakePage(context=ctx)
    sleeps: list[float] = []

    with simulate_network(
        page,
        profile="slow_3g",
        latency_ms=450,
        download_kbps=400.0,
        upload_kbps=150.0,
        sleep_fn=sleeps.append,
    ) as ctrl:
        assert len(cdp.commands) == 1
        cmd_name, params = cdp.commands[0]
        assert cmd_name == "Network.emulateNetworkConditions"
        assert params == {
            "offline": False,
            "latency": 450,
            "downloadThroughput": 400.0 * 1024.0 / 8.0,
            "uploadThroughput": 150.0 * 1024.0 / 8.0,
        }

        route = FakeRoute(FakeRequest("https://app.test/assets/app.js"))
        page.dispatch(route)
        assert route.continued is True
        # When CDP handles throttling natively, route handler must not double-sleep.
        assert sleeps == []
        assert ctrl.intercepted_count == 1
        assert ctrl.decisions[0]["action"] == "cdp_throttle"

    assert len(cdp.commands) == 2
    reset_name, reset_params = cdp.commands[1]
    assert reset_name == "Network.emulateNetworkConditions"
    assert reset_params == {
        "offline": False,
        "latency": 0,
        "downloadThroughput": -1,
        "uploadThroughput": -1,
    }
    assert cdp.detached is True
    assert page.routes == []


def test_slow_3g_falls_back_to_route_latency_when_cdp_unavailable() -> None:
    # Case 1: Page without context
    page_no_ctx = FakePage(context=None)
    sleeps_a: list[int] = []

    with simulate_network(
        page_no_ctx,
        profile="slow_3g",
        latency_ms=350,
        sleep_fn=lambda s: sleeps_a.append(round(s * 1000)),
    ) as ctrl_a:
        r1 = FakeRoute(FakeRequest("https://app.test/api/data"))
        r2 = FakeRoute(FakeRequest("https://app.test/api/more"))
        page_no_ctx.dispatch(r1)
        page_no_ctx.dispatch(r2)
        assert r1.continued is True
        assert r2.continued is True

    assert sleeps_a == [350, 350]
    assert ctrl_a.delayed_count == 2
    assert [d["delay_ms"] for d in ctrl_a.decisions] == [350, 350]

    # Case 2: Context exists but `new_cdp_session` raises (e.g., Firefox/WebKit)
    page_fail_cdp = FakePage(context=FakeContext(fail_cdp=True))
    sleeps_b: list[int] = []

    with simulate_network(
        page_fail_cdp,
        profile="slow_3g",
        latency_ms=275,
        sleep_fn=lambda s: sleeps_b.append(round(s * 1000)),
    ) as ctrl_b:
        r = FakeRoute(FakeRequest("https://app.test/api/feed"))
        page_fail_cdp.dispatch(r)
        assert r.continued is True

    assert sleeps_b == [275]
    assert ctrl_b.delayed_count == 1


# ---------------------------------------------------------------------------
# Pattern compilation & config/target validation tests
# ---------------------------------------------------------------------------


def test_url_pattern_compilation_variants() -> None:
    page = FakePage()

    regex_ctrl = simulate_network(page, profile="offline", url_pattern=r"regex:^https://.*/v\d+/")
    assert isinstance(regex_ctrl.pattern, re.Pattern)
    assert regex_ctrl.pattern.search("https://api.example.com/v2/users") is not None

    glob_ctrl = simulate_network(page, profile="offline", url_pattern="**/api/**")
    assert glob_ctrl.pattern == "**/api/**"

    path_ctrl = simulate_network(page, profile="offline", url_pattern="/api/v1")
    assert path_ctrl.pattern == "**/api/v1*"

    sub_ctrl = simulate_network(page, profile="offline", url_pattern="payments")
    assert sub_ctrl.pattern == "**/*payments*"


def test_validation_rejects_invalid_config_and_invalid_targets() -> None:
    with pytest.raises(ValidationError):
        ChaosConfig(profile="invalid_profile")  # type: ignore[arg-type]

    with pytest.raises(ValidationError, match="max_ms"):
        ChaosConfig(profile="jitter", min_ms=500, max_ms=100)

    with pytest.raises(ValidationError):
        ChaosConfig(profile="flaky_503", failure_rate=1.5)

    with pytest.raises(ValidationError):
        ChaosConfig(profile="flaky_503", failure_rate=-0.1)

    with pytest.raises(ValidationError):
        ChaosConfig(profile="flaky_503", status_code=200)

    with pytest.raises(ValidationError):
        ChaosConfig(profile="offline", unknown_flag=True)  # type: ignore[call-arg]

    with pytest.raises(ValueError, match="route"):
        NetworkChaosController(object(), ChaosConfig(profile="offline"))

    with pytest.raises(ValueError, match="route"):
        simulate_network(None, profile="offline")

    class BrokenDriver:
        page = object()

    with pytest.raises(ValueError, match="route"):
        simulate_network(BrokenDriver(), profile="offline")


# ---------------------------------------------------------------------------
# Optional live Chromium integration test
# ---------------------------------------------------------------------------


def test_live_chromium_flaky_503_restores_200_after_exit() -> None:
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"Playwright unavailable: {exc}")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.startswith("/api/"):
                body = json.dumps({"ok": True, "source": "live"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            html = b"<!doctype html><html><body><h1>Chaos Test</h1></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    pw = None
    browser = None
    try:
        pw = sync_playwright().start()
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception as exc:
            pytest.skip(f"Chromium unavailable: {exc}")

        context = browser.new_context()
        page = context.new_page()
        base_url = f"http://127.0.0.1:{port}"
        page.goto(base_url)

        fetch_js = """async (url) => {
            const res = await fetch(url);
            const data = await res.json();
            return { status: res.status, data };
        }"""

        with simulate_network(
            page,
            profile="flaky_503",
            url_pattern="**/api/**",
            seed=42,
            failure_rate=1.0,
        ) as ctrl:
            during = page.evaluate(fetch_js, f"{base_url}/api/ping")
            assert during["status"] == 503
            assert during["data"]["profile"] == "flaky_503"
            assert ctrl.failed_count == 1

        after = page.evaluate(fetch_js, f"{base_url}/api/ping")
        assert after["status"] == 200
        assert after["data"] == {"ok": True, "source": "live"}
    finally:
        if browser is not None:
            browser.close()
        if pw is not None:
            pw.stop()
        server.shutdown()
        server.server_close()
