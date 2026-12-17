"""Integration tests for Wave 3 facades in AssertionHarness and `reinwright trends` CLI."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import main as cli_main
from reinwright.reporter.summary import save_evidence
from reinwright.types import TestEvidence, TestStatus, TokenUsage


class _FakeRoute:
    def __init__(self, url: str) -> None:
        self.request = type("_Req", (), {"url": url, "method": "GET"})()
        self.fulfilled: list[dict[str, Any]] = []
        self.continued = 0
        self.aborted = 0

    def fulfill(self, **kwargs: Any) -> None:
        self.fulfilled.append(kwargs)

    def continue_(self) -> None:
        self.continued += 1

    def abort(self, *_args: Any) -> None:
        self.aborted += 1


class _FakePage:
    def __init__(self) -> None:
        self.routes: list[tuple[Any, Any]] = []
        self.unrouted: list[tuple[Any, Any]] = []

    def route(self, pattern: Any, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def unroute(self, pattern: Any, handler: Any) -> None:
        self.unrouted.append((pattern, handler))
        self.routes = [(p, h) for p, h in self.routes if not (p == pattern and h == handler)]


class _FakeDriver:
    def __init__(self) -> None:
        self.page = _FakePage()

    def attach_observer(self, **_kwargs: Any) -> None:
        pass

    def current_url(self) -> str:
        return "https://example.test/"

    def cookies(self) -> list[dict[str, Any]]:
        return []

    def local_storage(self) -> dict[str, str]:
        return {}


class _OrderWebhook(BaseModel):
    order_id: str
    total: float


def test_harness_expect_sql_row_pass_and_zero_trust_fail() -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE orders (id TEXT, status TEXT, amount REAL)")
    conn.execute("INSERT INTO orders VALUES ('ord-1', 'paid', 49.99)")
    conn.commit()

    harness = AssertionHarness(test_name="test_sql_oracle_pass")
    res = harness.expect_sql_row(
        conn,
        "SELECT id, status, amount FROM orders WHERE id = ?",
        ("ord-1",),
        expected={"status": "paid", "amount": 49.99},
    )
    assert res.passed is True
    assert res.category == "state"
    report = harness.verify()
    assert report.passed is True

    bad_harness = AssertionHarness(test_name="test_sql_oracle_fail")
    bad_res = bad_harness.expect_sql_row(
        conn,
        "SELECT id, status FROM orders WHERE id = ?",
        ("missing-order",),
        min_rows=1,
    )
    assert bad_res.passed is False
    with pytest.raises(ZeroTrustViolationError):
        bad_harness.verify()
    conn.close()


def test_harness_capture_webhooks_pass_and_fail() -> None:
    harness = AssertionHarness(test_name="test_webhook_oracle")
    with harness.capture_webhooks() as wh:
        resp = httpx.post(
            wh.url_for("/hooks/order"),
            json={"order_id": "ord-99", "total": 19.5},
            headers={"Authorization": "Bearer secret-token-xyz"},
            timeout=5.0,
        )
        assert resp.status_code == 200
        res = wh.expect_webhook(
            "/hooks/order",
            method="POST",
            schema=_OrderWebhook,
            predicate=lambda c: c.body["order_id"] == "ord-99",
        )
        assert res.passed is True
        assert wh.calls[0].headers["authorization"] == "[REDACTED]"
    assert harness.verify().passed is True

    failing_harness = AssertionHarness(test_name="test_webhook_oracle_missing")
    with failing_harness.capture_webhooks() as wh:
        miss = wh.expect_webhook("/hooks/never-called", method="POST", min_calls=1)
        assert miss.passed is False
    with pytest.raises(ZeroTrustViolationError):
        failing_harness.verify()


def test_harness_simulate_network_context_manager() -> None:
    driver = _FakeDriver()
    harness = AssertionHarness(driver=driver, test_name="test_chaos_facade")
    with harness.simulate_network(
        profile="flaky_503",
        url_pattern="**/api/**",
        seed=42,
        failure_rate=1.0,
    ) as ctrl:
        assert len(driver.page.routes) == 1
        _pat, handler = driver.page.routes[0]
        route = _FakeRoute("https://example.test/api/orders")
        handler(route)
        assert len(route.fulfilled) == 1
        assert route.fulfilled[0]["status"] == 503
        assert ctrl.failed_count == 1

    assert driver.page.routes == []
    assert len(driver.page.unrouted) == 1


def test_cli_trends_formats_and_ci_gates(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    history_dir = tmp_path / "history"
    history_dir.mkdir()

    from datetime import UTC, datetime, timedelta

    t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=UTC)
    run1 = [
        TestEvidence(
            test_name="tests/test_checkout.py::test_buy",
            status=TestStatus.PASSED,
            started_at=t0,
            duration_ms=1000.0,
            token_usage=TokenUsage(prompt_tokens=100, completion_tokens=50, total_tokens=150, cost_usd=0.01),
        )
    ]
    run2 = [
        TestEvidence(
            test_name="tests/test_checkout.py::test_buy",
            status=TestStatus.FAILED,
            started_at=t0 + timedelta(hours=1),
            duration_ms=1400.0,
            token_usage=TokenUsage(prompt_tokens=150, completion_tokens=75, total_tokens=225, cost_usd=0.02),
        )
    ]
    run3 = [
        TestEvidence(
            test_name="tests/test_checkout.py::test_buy",
            status=TestStatus.PASSED,
            started_at=t0 + timedelta(hours=2),
            duration_ms=1300.0,
            token_usage=TokenUsage(prompt_tokens=200, completion_tokens=100, total_tokens=300, cost_usd=0.03),
        )
    ]
    save_evidence(run1, history_dir / "run_01.json")
    save_evidence(run2, history_dir / "run_02.json")
    save_evidence(run3, history_dir / "run_03.json")

    # Markdown output, no gate -> exit 0
    rc = cli_main(["trends", "--history", str(history_dir), "--format", "markdown"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "test_buy" in out
    assert "Flaky" in out or "flaky" in out.lower()

    # JSON output
    rc_json = cli_main(["trends", "--history", str(history_dir), "--format", "json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["run_count"] == 3
    assert payload["flaky_tests"] == ["tests/test_checkout.py::test_buy"]

    # HTML output to file
    html_out = tmp_path / "trends.html"
    rc_html = cli_main(
        ["trends", "--history", str(history_dir), "--format", "html", "-o", str(html_out)]
    )
    assert rc_html == 0
    html_text = html_out.read_text(encoding="utf-8")
    assert "<svg" in html_text
    assert "test_buy" in html_text

    # Gate: --fail-on-flaky -> exit 1
    rc_flaky = cli_main(["trends", "--history", str(history_dir), "--fail-on-flaky"])
    assert rc_flaky == 1

    # Gate: --max-cost-increase-pct 50 -> 200% increase -> exit 1
    rc_cost = cli_main(
        ["trends", "--history", str(history_dir), "--max-cost-increase-pct", "50"]
    )
    assert rc_cost == 1
