"""Scenario S9 (Reinwright v1.5.0) — Full-Stack Backend & API Zero-Trust Powerhouse ($0.00).

Exercises Reinwright v1.5.0's browserless, zero-LLM backend verification stack
against the exact same S9 ASGI application (clean + buggy variants):
- `ReinwrightAPIClient.from_asgi(app)` (0 browser launches)
- `harness.expect_auth_matrix(...)` (OWASP API #1 BOLA/IDOR + SARIF 2.1.0)
- `harness.fuzz_openapi(...)` ($0.00 deterministic OpenAPI fuzzer + 5xx/stack-trace detection)
- `harness.expect_idempotent(...)` (synchronized 5-way concurrent race probe)
- `harness.mock_upstream(profile="flaky_503", seed=7)` (stdlib upstream chaos server)
- `harness.expect_sql_row(..., timeout_s=2.0)` (eventual consistency SQL polling)
- `harness.expect_schema_snapshot(...)` (breaking schema drift gate)
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from benchmarks.s9_app import S9_OPENAPI_SPEC, build_s9_asgi_app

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
    "user_a": bearer_auth("s9-tok-alice"),
    "user_b": bearer_auth("s9-tok-bob"),
    "admin": bearer_auth("s9-tok-admin"),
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


def test_s9_reinwright_clean_backend(harness: AssertionHarness, tmp_path: Path) -> None:
    """Clean backend passes every Zero-Trust backend gate with 0 browsers and $0.00 LLM."""
    db_path = tmp_path / "clean.db"
    baseline_path = tmp_path / "s9_baseline.json"
    harness.invariants(no_5xx=True, no_secret_leaks=True)

    with harness.mock_upstream(profile="flaky_503", seed=7, failure_rate=0.5) as up:
        up.route("POST", "/charges", status=200, json_body={"id": "chg-s9-ok"})
        app, state = build_s9_asgi_app(db_path=db_path, upstream_url=up.url, buggy=False)

        with ReinwrightAPIClient.from_asgi(
            app,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        ) as api:
            assert harness.expect_auth_matrix(api, roles=ROLES, cases=AUTH_CASES).passed
            assert harness.fuzz_openapi(
                api, S9_OPENAPI_SPEC, seed=42, max_cases_per_endpoint=12, headers=ROLES["user_a"]
            ).passed
            assert harness.expect_idempotent(
                api,
                "POST",
                "/payments",
                concurrency=5,
                json_body={"amount_cents": 4900},
                idempotency_key="s9-idem-clean",
                id_json_path="id",
                state_check=lambda: state["payment_count"] == 1,
            ).passed

            resp = api.post(
                "/orders",
                json={"item": "enterprise-seat", "amount_cents": 4900, "currency": "USD"},
                headers=ROLES["user_a"],
            )
            resp.expect_status(201).expect_json_path("charge_id", "chg-s9-ok")
            created_id = resp.body["id"]

            assert up.faults_injected >= 1
            assert up.succeeded_requests >= 1

            sql_res = harness.expect_sql_row(
                db_path,
                "SELECT id, item, amount_cents, status FROM orders WHERE id = ?",
                (created_id,),
                expected={"item": "enterprise-seat", "amount_cents": 4900, "status": "paid"},
                timeout_s=2.0,
                poll_interval_ms=25,
            )
            assert sql_res.passed

            assert harness.expect_schema_snapshot(baseline_path, update_baseline=True) == []
            assert harness.expect_schema_snapshot(baseline_path, update_baseline=False) == []

    assert harness.verify().passed


def test_s9_reinwright_buggy_backend_catches_all_4_bugs(tmp_path: Path) -> None:
    """Buggy backend: Reinwright v1.5.0 deterministically catches 4/4 bugs & emits SARIF 2.1.0."""
    baseline_path = tmp_path / "s9_baseline.json"
    clean_app, _ = build_s9_asgi_app(db_path=tmp_path / "base.db", buggy=False)
    with ReinwrightAPIClient.from_asgi(clean_app) as base_api:
        base_api.get("/orders/ord-100", headers=ROLES["user_a"]).expect_status(200)
        save_traffic_schema_snapshot(base_api.records, baseline_path)

    buggy_app, state = build_s9_asgi_app(db_path=tmp_path / "buggy.db", buggy=True)
    probe_harness = AssertionHarness(test_name="s9_buggy_probe")
    probe_harness.invariants(no_5xx=True)

    with ReinwrightAPIClient.from_asgi(
        buggy_app,
        on_record=probe_harness.record_network,
        on_assertion=probe_harness.record_assertion_result,
    ) as api:
        auth_rep = probe_harness.expect_auth_matrix(api, roles=ROLES, cases=AUTH_CASES)
        fuzz_rep = probe_harness.fuzz_openapi(
            api, S9_OPENAPI_SPEC, seed=42, max_cases_per_endpoint=12, headers=ROLES["user_a"]
        )
        idem_rep = probe_harness.expect_idempotent(
            api,
            "POST",
            "/payments",
            concurrency=5,
            json_body={"amount_cents": 4900},
            idempotency_key="s9-idem-race",
            id_json_path="id",
            state_check=lambda: state["payment_count"] == 1,
        )
        drift_items = probe_harness.expect_schema_snapshot(baseline_path, update_baseline=False)

    verdict = probe_harness.evaluate()
    evidence = probe_harness.build_evidence()
    sarif = render_sarif_report(evidence)
    sarif_rules = sorted({res["ruleId"] for res in sarif["runs"][0]["results"]})

    caught = {
        "bola_idor": not auth_rep.passed,
        "fuzz_5xx_traceback": (
            not fuzz_rep.passed and fuzz_rep.server_errors >= 1 and fuzz_rep.stack_trace_leaks >= 1
        ),
        "idempotency_race": (not idem_rep.passed and idem_rep.duplicate_ids_detected),
        "breaking_schema_drift": any(
            item.breaking and item.field_path == "$.currency" for item in drift_items
        ),
    }

    metrics_out = os.environ.get("S9_METRICS_OUT")
    if metrics_out:
        Path(metrics_out).write_text(
            json.dumps(
                {
                    "bugs_caught": caught,
                    "bugs_caught_count": sum(1 for v in caught.values() if v),
                    "bugs_total": len(caught),
                    "verdict_passed": verdict.passed,
                    "sarif_rule_ids": sarif_rules,
                    "sarif_result_count": len(sarif["runs"][0]["results"]),
                    "fuzz_total_cases": fuzz_rep.total_cases,
                    "race_unique_ids": len(idem_rep.unique_ids),
                    "tokens_leaked_in_sarif": (
                        "s9-tok-alice" in json.dumps(sarif) or "s9-tok-bob" in json.dumps(sarif)
                    ),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    assert verdict.passed is False
    assert all(caught.values()), f"Expected all 4 bugs caught, got: {caught}"
    assert "security/bola-idor-access-violation" in sarif_rules
    assert "security/openapi-fuzz-5xx" in sarif_rules
    assert "security/openapi-fuzz-stack-trace" in sarif_rules
    assert "contract/schema_drift" in sarif_rules
