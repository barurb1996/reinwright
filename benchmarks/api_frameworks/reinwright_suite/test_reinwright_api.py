"""Reinwright v1.5.0 Zero-Trust API Suite (Live HTTP & In-Process ASGI modes)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from benchmarks.api_frameworks.target_server import (
    OPENAPI_SPEC,
    OrdersBackend,
    build_asgi_app,
)

from reinwright import (
    AssertionHarness,
    AuthMatrixCase,
    ReinwrightAPIClient,
    save_traffic_schema_snapshot,
)
from reinwright.api.client import bearer_auth
from reinwright.reporter.sarif import render_sarif_report

ROLES = {
    "anonymous": {},
    "user_a": bearer_auth("bench-tok-alice"),
    "user_b": bearer_auth("bench-tok-bob"),
    "admin": bearer_auth("bench-tok-admin"),
}

AUTH_CASES = [
    AuthMatrixCase(
        name="read_alice_order",
        method="GET",
        path="/orders/ord-100",
        expected_statuses={
            "anonymous": {401},
            "user_a": {200},
            "user_b": {403, 404},
            "admin": {200},
        },
    )
]


def _run_zero_trust_suite(
    api: ReinwrightAPIClient,
    *,
    db_path: Path,
    baseline_path: Path,
    harness: AssertionHarness,
) -> dict[str, object]:
    t0 = time.perf_counter()
    harness.invariants(no_5xx=True, no_secret_leaks=True)

    auth_rep = harness.expect_auth_matrix(api, roles=ROLES, cases=AUTH_CASES)
    fuzz_rep = harness.fuzz_openapi(
        api,
        OPENAPI_SPEC,
        seed=42,
        max_cases_per_endpoint=12,
        headers=ROLES["user_a"],
    )
    idem_rep = harness.expect_idempotent(
        api,
        "POST",
        "/payments",
        concurrency=5,
        json_body={"amount_cents": 4900},
        idempotency_key="bench-idem-key-1",
        id_json_path="id",
    )

    create_resp = api.post(
        "/orders",
        json={"item": "enterprise-seat", "amount_cents": 4900, "currency": "USD"},
        headers=ROLES["user_a"],
    )
    create_resp.expect_status(201)
    created_id = create_resp.body["id"]

    sql_res = harness.expect_sql_row(
        db_path,
        "SELECT id, item, amount_cents, status FROM orders WHERE id = ?",
        (created_id,),
        expected={"item": "enterprise-seat", "amount_cents": 4900, "status": "paid"},
        timeout_s=2.0,
        poll_interval_ms=25,
    )

    drift = harness.expect_schema_snapshot(baseline_path, update_baseline=False)
    verdict = harness.evaluate()
    sarif = render_sarif_report(harness.build_evidence())
    sarif_rules = sorted({res["ruleId"] for res in sarif["runs"][0]["results"]})

    caught = {
        "bola_idor": not auth_rep.passed,
        "fuzz_5xx_traceback": (
            not fuzz_rep.passed and fuzz_rep.server_errors >= 1 and fuzz_rep.stack_trace_leaks >= 1
        ),
        "idempotency_race": (not idem_rep.passed and idem_rep.duplicate_ids_detected),
        "breaking_schema_drift": any(
            item.breaking and item.field_path == "$.currency" for item in drift
        ),
        "async_db_corruption": not sql_res.passed,
    }
    return {
        "inner_duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "verdict_passed": verdict.passed,
        "bugs_caught": caught,
        "bugs_caught_count": sum(1 for v in caught.values() if v),
        "sarif_rule_ids": sarif_rules,
        "sarif_result_count": len(sarif["runs"][0]["results"]),
        "tokens_leaked_in_sarif": (
            "bench-tok-alice" in json.dumps(sarif) or "bench-tok-bob" in json.dumps(sarif)
        ),
    }


def test_reinwright_live_http_api(harness: AssertionHarness) -> None:
    """Run Reinwright v1.5.0 Zero-Trust suite against live HTTP `API_BASE_URL`."""
    base_url = os.environ["API_BASE_URL"]
    db_path = Path(os.environ["API_DB_PATH"])
    baseline_path = Path(os.environ["API_BASELINE_PATH"])
    mode = os.environ.get("API_MODE", "clean")

    active_harness = harness if mode == "clean" else AssertionHarness(test_name="reinwright_http_buggy")
    with ReinwrightAPIClient(
        base_url=base_url,
        on_record=active_harness.record_network,
        on_assertion=active_harness.record_assertion_result,
    ) as api:
        summary = _run_zero_trust_suite(
            api,
            db_path=db_path,
            baseline_path=baseline_path,
            harness=active_harness,
        )

    out_path = os.environ.get("BENCH_METRICS_OUT")
    if out_path:
        Path(out_path).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if mode == "clean":
        assert summary["verdict_passed"] is True
        assert summary["bugs_caught_count"] == 0
    else:
        assert summary["verdict_passed"] is False
        assert summary["bugs_caught_count"] == 5


def test_reinwright_inprocess_asgi_api(harness: AssertionHarness, tmp_path: Path) -> None:
    """Run Reinwright v1.5.0 Zero-Trust suite in-process via `from_asgi` (0 TCP, 0 browsers)."""
    mode = os.environ.get("API_MODE", "clean")
    baseline_path = tmp_path / "asgi_baseline.json"
    clean_backend = OrdersBackend(db_path=tmp_path / "base.db", buggy=False)
    with ReinwrightAPIClient.from_asgi(build_asgi_app(clean_backend)) as base_api:
        base_api.get("/orders/ord-100", headers=ROLES["user_a"]).expect_status(200)
        save_traffic_schema_snapshot(base_api.records, baseline_path)

    db_path = tmp_path / f"{mode}.db"
    backend = OrdersBackend(db_path=db_path, buggy=(mode == "buggy"))
    active_harness = harness if mode == "clean" else AssertionHarness(test_name="reinwright_asgi_buggy")
    with ReinwrightAPIClient.from_asgi(
        build_asgi_app(backend),
        on_record=active_harness.record_network,
        on_assertion=active_harness.record_assertion_result,
    ) as api:
        summary = _run_zero_trust_suite(
            api,
            db_path=db_path,
            baseline_path=baseline_path,
            harness=active_harness,
        )

    out_path = os.environ.get("BENCH_METRICS_OUT")
    if out_path:
        Path(out_path).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if mode == "clean":
        assert summary["verdict_passed"] is True
        assert summary["bugs_caught_count"] == 0
    else:
        assert summary["verdict_passed"] is False
        assert summary["bugs_caught_count"] == 5
