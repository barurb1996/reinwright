"""Comprehensive 100% offline tests for `reinwright.perf`."""

from __future__ import annotations

import ast
import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright import (
    LoadRunner as RootLoadRunner,
)
from reinwright import (
    SLAGate as RootSLAGate,
)
from reinwright import (
    compare_perf_baselines as root_compare_perf_baselines,
)
from reinwright.exceptions import ReinwrightError
from reinwright.perf import (
    WEB_VITALS_JS,
    LoadRunner,
    SLAGate,
    collect_web_vitals,
    compare_perf_baselines,
    compute_percentile,
    parse_web_vitals,
    records_to_load_targets,
)
from reinwright.types import (
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    LoadTestResult,
    NetworkRecord,
    SLABudget,
)


class _FakePage:
    def __init__(self, payload: dict[str, Any], url: str = "https://app.test/dashboard") -> None:
        self._payload = payload
        self.url = url
        self.evaluated_scripts: list[str] = []

    def evaluate(self, js: str) -> dict[str, Any]:
        self.evaluated_scripts.append(js)
        return dict(self._payload)


class _FakeDriverWithPage:
    def __init__(self, page: _FakePage, url: str = "https://app.test/driver") -> None:
        self.page = page
        self._url = url

    def current_url(self) -> str:
        return self._url


class _FakeDriverWithPrivatePage:
    def __init__(self, page: _FakePage) -> None:
        self._page = page


# ---------------------------------------------------------------------------
# Percentile tests
# ---------------------------------------------------------------------------


def test_compute_percentile_edge_and_interpolation() -> None:
    assert compute_percentile([], 50.0) == 0.0
    assert compute_percentile([42.0], 95.0) == 42.0

    values = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert compute_percentile(values, 0.0) == 10.0
    assert compute_percentile(values, 25.0) == 20.0
    assert compute_percentile(values, 50.0) == 30.0
    assert compute_percentile(values, 75.0) == 40.0
    assert compute_percentile(values, 100.0) == 50.0

    # Linear interpolation between index 2 (30.0) and 3 (40.0): rank = 0.6 * 4 = 2.4 -> 34.0
    assert compute_percentile(values, 60.0) == pytest.approx(34.0)

    with pytest.raises(ValueError):
        compute_percentile(values, -0.1)
    with pytest.raises(ValueError):
        compute_percentile(values, 100.1)


# ---------------------------------------------------------------------------
# LoadRunner profile tests
# ---------------------------------------------------------------------------


def test_load_runner_fixed_iterations_and_round_robin() -> None:
    lock = threading.Lock()
    seen: list[tuple[str, str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body: Any = None
        if request.content:
            try:
                body = json.loads(request.content.decode("utf-8"))
            except Exception:
                body = request.content.decode("utf-8")
        with lock:
            seen.append((request.method, str(request.url), body))
        if request.url.path == "/items":
            return httpx.Response(201, json={"created": True})
        return httpx.Response(200, json={"ok": True})

    runner = LoadRunner(transport=httpx.MockTransport(handler))
    targets = [
        LoadTarget(method="GET", url="https://api.test/health", headers={"X-Test": "1"}),
        LoadTarget(method="POST", url="https://api.test/items", json_body={"sku": "ABC"}),
    ]
    cfg = LoadTestConfig(
        profile=LoadProfile.FIXED_ITERATIONS,
        vus=3,
        iterations=10,
        duration_s=1.0,
    )
    result = runner.run(targets, cfg, name="fixed_suite")

    assert result.name == "fixed_suite"
    assert result.profile == LoadProfile.FIXED_ITERATIONS
    assert result.total_requests == 10
    assert result.success_count == 10
    assert result.error_count == 0
    assert result.error_rate == 0.0
    assert result.rps > 0.0
    assert (
        result.min_ms
        <= result.p50_ms
        <= result.p90_ms
        <= result.p95_ms
        <= result.p99_ms
        <= result.max_ms
    )
    assert sum(result.status_counts.values()) == 10
    assert result.status_counts.get("200", 0) > 0
    assert result.status_counts.get("201", 0) > 0
    assert any(m == "POST" and b == {"sku": "ABC"} for m, _, b in seen)


@pytest.mark.parametrize(
    "profile",
    [
        LoadProfile.CONSTANT_VUS,
        LoadProfile.RAMP_UP,
        LoadProfile.SPIKE,
    ],
)
def test_load_runner_time_based_profiles(profile: LoadProfile) -> None:
    counter_lock = threading.Lock()
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        time.sleep(0.002)
        with counter_lock:
            call_count += 1
        return httpx.Response(200, json={"path": request.url.path})

    runner = LoadRunner(transport=httpx.MockTransport(handler))
    target = LoadTarget(method="GET", url="https://api.test/ping")
    cfg = LoadTestConfig(
        profile=profile,
        vus=4,
        duration_s=0.12,
        ramp_up_s=0.05 if profile == LoadProfile.RAMP_UP else 0.0,
    )
    result = runner.run(target, cfg)

    assert result.profile == profile
    assert result.total_requests == call_count
    assert result.total_requests >= 4
    assert result.success_count == result.total_requests
    assert result.error_count == 0
    assert result.status_counts == {"200": result.total_requests}
    assert result.duration_ms > 0.0
    assert result.rps > 0.0


def test_load_runner_error_counting_and_transport_exceptions() -> None:
    lock = threading.Lock()
    idx = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal idx
        with lock:
            current = idx
            idx += 1
        mod = current % 4
        if mod == 0:
            return httpx.Response(200)
        if mod == 1:
            return httpx.Response(404)
        if mod == 2:
            return httpx.Response(503)
        raise httpx.ConnectError("offline transport failure", request=request)

    runner = LoadRunner(transport=httpx.MockTransport(handler))
    result = runner.run(
        LoadTarget(method="GET", url="https://api.test/flaky"),
        LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=2, iterations=8),
    )

    assert result.total_requests == 8
    assert result.success_count == 2
    assert result.error_count == 6
    assert result.error_rate == pytest.approx(0.75)
    assert result.status_counts == {"200": 2, "404": 2, "503": 2, "error": 2}


def test_load_runner_empty_targets_raises() -> None:
    runner = LoadRunner(transport=httpx.MockTransport(lambda req: httpx.Response(200)))
    with pytest.raises(ValueError, match="LoadTarget"):
        runner.run([])


# ---------------------------------------------------------------------------
# SLAGate & Baseline comparison tests
# ---------------------------------------------------------------------------


def test_sla_gate_pass_and_fail_and_load_runner_integration() -> None:
    base_result = LoadTestResult(
        name="checkout",
        total_requests=100,
        success_count=96,
        error_count=4,
        error_rate=0.04,
        rps=45.0,
        p50_ms=12.0,
        p90_ms=30.0,
        p95_ms=55.0,
        p99_ms=120.0,
    )
    gate = SLAGate()

    passing_budget = SLABudget(
        max_p50_ms=20.0,
        max_p90_ms=40.0,
        max_p95_ms=60.0,
        max_p99_ms=150.0,
        max_error_rate=0.05,
        min_rps=40.0,
    )
    passed = gate.evaluate(base_result, passing_budget)
    assert passed.sla_passed is True
    assert passed.sla_violations == []

    strict_budget = SLABudget(
        max_p50_ms=10.0,
        max_p90_ms=25.0,
        max_p95_ms=50.0,
        max_p99_ms=100.0,
        max_error_rate=0.01,
        min_rps=50.0,
    )
    failed = gate.evaluate(base_result, strict_budget)
    assert failed.sla_passed is False
    assert len(failed.sla_violations) == 6
    assert base_result.sla_passed is True  # original model is untouched

    # Direct integration via LoadRunner.run(..., sla=...)
    runner = LoadRunner(transport=httpx.MockTransport(lambda req: httpx.Response(500)))
    run_res = runner.run(
        LoadTarget(url="https://api.test/fail"),
        LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=2, iterations=4),
        sla=SLABudget(max_error_rate=0.0),
    )
    assert run_res.sla_passed is False
    assert any("error rate" in v for v in run_res.sla_violations)


def test_compare_perf_baselines() -> None:
    baseline = LoadTestResult(p95_ms=100.0, rps=200.0, error_rate=0.01)

    ok_current = LoadTestResult(p95_ms=110.0, rps=185.0, error_rate=0.02)
    ok_diff = compare_perf_baselines(baseline, ok_current)
    assert ok_diff.regressed is False
    assert ok_diff.reasons == []
    assert ok_diff.p95_delta_pct == pytest.approx(10.0)
    assert ok_diff.rps_delta_pct == pytest.approx(-7.5)

    regressed_current = LoadTestResult(p95_ms=145.0, rps=120.0, error_rate=0.08)
    bad_diff = compare_perf_baselines(baseline, regressed_current)
    assert bad_diff.regressed is True
    assert len(bad_diff.reasons) == 3
    assert any("p95" in r for r in bad_diff.reasons)
    assert any("throughput" in r for r in bad_diff.reasons)
    assert any("error rate" in r for r in bad_diff.reasons)

    zero_base = LoadTestResult(p95_ms=0.0, rps=0.0, error_rate=0.0)
    zero_diff = compare_perf_baselines(zero_base, zero_base)
    assert zero_diff.regressed is False
    assert zero_diff.p95_delta_pct == 0.0
    assert zero_diff.rps_delta_pct == 0.0


# ---------------------------------------------------------------------------
# Web Vitals tests
# ---------------------------------------------------------------------------


def test_parse_and_collect_web_vitals() -> None:
    assert "largest-contentful-paint" in WEB_VITALS_JS
    assert "layout-shift" in WEB_VITALS_JS
    assert "first-contentful-paint" in WEB_VITALS_JS

    parsed = parse_web_vitals(
        {
            "url": "https://app.test/home",
            "lcp_ms": 1420.5,
            "cls": 0.04,
            "inp_ms": 88,
            "fcp_ms": 710.2,
            "ttfb_ms": 120.0,
            "dom_nodes": 340,
            "js_heap_mb": 14.25,
            "transfer_kb": 512.8,
        }
    )
    assert parsed.url == "https://app.test/home"
    assert parsed.lcp_ms == 1420.5
    assert parsed.cls == 0.04
    assert parsed.inp_ms == 88.0
    assert parsed.fcp_ms == 710.2
    assert parsed.ttfb_ms == 120.0
    assert parsed.dom_nodes == 340
    assert parsed.js_heap_mb == 14.25
    assert parsed.transfer_kb == 512.8

    # Invalid / NaN / bool values safely become None; alias keys work
    sanitized = parse_web_vitals(
        {
            "lcp": "950.5",
            "cls": float("nan"),
            "dom_nodes": True,
            "ttfb": float("inf"),
        },
        url="https://override.test/",
    )
    assert sanitized.url == "https://override.test/"
    assert sanitized.lcp_ms == 950.5
    assert sanitized.cls is None
    assert sanitized.dom_nodes is None
    assert sanitized.ttfb_ms is None

    # collect_web_vitals with Page, Driver(.page), and Driver(._page)
    page = _FakePage({"lcp_ms": 800.0, "cls": 0.01, "dom_nodes": 55})
    r1 = collect_web_vitals(page)
    assert r1.url == "https://app.test/dashboard"
    assert r1.lcp_ms == 800.0
    assert page.evaluated_scripts == [WEB_VITALS_JS]

    driver = _FakeDriverWithPage(
        _FakePage({"ttfb_ms": 45.0}, url=""), url="https://app.test/driver"
    )
    r2 = collect_web_vitals(driver)
    assert r2.url == "https://app.test/driver"
    assert r2.ttfb_ms == 45.0

    priv_driver = _FakeDriverWithPrivatePage(
        _FakePage({"fcp_ms": 300.0, "url": "https://priv.test"})
    )
    r3 = collect_web_vitals(priv_driver)
    assert r3.url == "https://priv.test"
    assert r3.fcp_ms == 300.0

    with pytest.raises(ReinwrightError):
        collect_web_vitals(object())


# ---------------------------------------------------------------------------
# Journey bridge tests
# ---------------------------------------------------------------------------


def test_records_to_load_targets_filtering_and_deduplication() -> None:
    records = [
        NetworkRecord(
            method="get",
            url="https://app.test/api/orders?page=1",
            resource_type="fetch",
            request_headers={"Authorization": "Bearer tok", "Host": "app.test"},
        ),
        NetworkRecord(
            method="GET",
            url="https://app.test/api/orders?page=1",
            resource_type="xhr",
        ),
        NetworkRecord(
            method="POST",
            url="https://app.test/api/orders",
            resource_type="fetch",
            request_body={"item": "widget", "qty": 2},
            request_headers={"Content-Type": "application/json", "Content-Length": "28"},
        ),
        NetworkRecord(
            method="GET",
            url="https://app.test/static/app.js",
            resource_type="",
        ),
        NetworkRecord(
            method="GET",
            url="https://app.test/assets/logo",
            resource_type="image",
        ),
        NetworkRecord(
            method="OPTIONS",
            url="https://app.test/api/orders",
            resource_type="fetch",
        ),
        NetworkRecord(
            method="GET",
            url="https://metrics.other.test/collect",
            resource_type="fetch",
        ),
    ]

    targets = records_to_load_targets(records, url_filter=r"https://app\.test/")
    assert len(targets) == 2
    assert targets[0].method == "GET"
    assert targets[0].url == "https://app.test/api/orders?page=1"
    assert targets[0].headers == {"Authorization": "Bearer tok"}
    assert targets[0].name == "GET /api/orders"

    assert targets[1].method == "POST"
    assert targets[1].json_body == {"item": "widget", "qty": 2}
    assert targets[1].headers == {"Content-Type": "application/json"}

    with_static = records_to_load_targets(
        records,
        include_methods=("GET", "OPTIONS"),
        exclude_static=False,
    )
    urls_with_static = [t.url for t in with_static]
    assert "https://app.test/static/app.js" in urls_with_static
    assert "https://app.test/assets/logo" in urls_with_static
    assert any(t.method == "OPTIONS" for t in with_static)

    # End-to-end offline bridge -> LoadRunner
    runner = LoadRunner(transport=httpx.MockTransport(lambda req: httpx.Response(200)))
    res = runner.run(
        targets,
        LoadTestConfig(profile=LoadProfile.FIXED_ITERATIONS, vus=2, iterations=6),
    )
    assert res.total_requests == 6
    assert res.success_count == 6


# ---------------------------------------------------------------------------
# Exports and Acyclicity guard check
# ---------------------------------------------------------------------------


def test_root_lazy_exports_and_perf_acyclic_imports() -> None:
    assert RootLoadRunner is LoadRunner
    assert RootSLAGate is SLAGate
    assert root_compare_perf_baselines is compare_perf_baselines

    forbidden_prefixes = (
        "reinwright.core",
        "reinwright.api",
        "reinwright.contracts",
        "reinwright.audits",
        "reinwright.reporter",
        "reinwright.harness",
    )
    perf_dir = Path(__file__).resolve().parents[1] / "src" / "reinwright" / "perf"
    for py_file in perf_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"{py_file.name} imported forbidden module {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden_prefixes), (
                    f"{py_file.name} imported forbidden module {node.module}"
                )
