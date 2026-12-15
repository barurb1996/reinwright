"""End-to-end offline integration tests for Reinwright v1.5.0 Zero-Trust Backend & API."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from reinwright.api.client import ReinwrightAPIClient, bearer_auth
from reinwright.contracts.snapshot import save_traffic_schema_snapshot
from reinwright.exceptions import ZeroTrustViolationError
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import main as cli_main
from reinwright.reporter.sarif import render_sarif_report
from reinwright.reporter.summary import save_evidence
from reinwright.types import AuthMatrixCase, SecuritySeverity

ORDER_OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Orders API", "version": "1.5.0"},
    "paths": {
        "/orders": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["item", "amount_cents", "currency"],
                                "properties": {
                                    "item": {"type": "string"},
                                    "amount_cents": {"type": "integer", "minimum": 1},
                                    "currency": {"type": "string", "enum": ["USD", "EUR"]},
                                },
                            }
                        }
                    },
                },
                "responses": {"201": {"description": "Created"}},
            }
        },
        "/orders/{id}": {
            "get": {
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
    },
}


def _build_asgi_order_app(
    *,
    db_path: Path,
    upstream_url: str | None = None,
    webhook_url: str | None = None,
    buggy_bola: bool = False,
    buggy_fuzz_500: bool = False,
    buggy_race: bool = False,
    drop_currency_field: bool = False,
) -> tuple[Any, dict[str, Any]]:
    """Build a pure ASGI 3.0 backend app (zero external framework dependencies)."""
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS orders ("
        "id TEXT PRIMARY KEY, owner TEXT NOT NULL, item TEXT NOT NULL, "
        "amount_cents INTEGER NOT NULL, status TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()

    tokens = {
        "Bearer tok-user-a-secret": "user_a",
        "Bearer tok-user-b-secret": "user_b",
        "Bearer tok-admin-secret": "admin",
    }
    state: dict[str, Any] = {
        "orders": {
            "ord-1": {
                "id": "ord-1",
                "owner": "user_a",
                "item": "widget",
                "amount_cents": 2500,
                "currency": "USD",
                "status": "paid",
            }
        },
        "payments_by_key": {},
        "payment_count": 0,
        "async_lock": None,
    }

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return

        method = scope["method"].upper()
        path = scope["path"]
        raw_headers = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
        }

        chunks: list[bytes] = []
        while True:
            msg = await receive()
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                break
        raw_body = b"".join(chunks)

        async def _send_json(status: int, payload: Any) -> None:
            body_bytes = json.dumps(payload).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body_bytes)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body_bytes})

        async def _send_text(status: int, text: str) -> None:
            body_bytes = text.encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"text/plain; charset=utf-8"),
                        (b"content-length", str(len(body_bytes)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body_bytes})

        auth_header = raw_headers.get("authorization", "")
        actor = tokens.get(auth_header)

        # GET /orders/{id} — BOLA / IDOR target
        if method == "GET" and path.startswith("/orders/"):
            order_id = path.removeprefix("/orders/")
            if actor is None:
                await _send_json(401, {"error": "unauthorized"})
                return
            order = state["orders"].get(order_id)
            if order is None:
                await _send_json(404, {"error": "not_found"})
                return
            if not buggy_bola and actor not in (order["owner"], "admin"):
                await _send_json(403, {"error": "forbidden"})
                return
            payload = dict(order)
            if drop_currency_field:
                payload.pop("currency", None)
            await _send_json(200, payload)
            return

        # POST /orders — fuzz target + async DB persistence + upstream retry + webhook
        if method == "POST" and path == "/orders":
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else None
            except ValueError:
                await _send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(body, dict):
                await _send_json(422, {"error": "body must be object"})
                return

            item = body.get("item")
            amount = body.get("amount_cents")
            currency = body.get("currency")

            if buggy_fuzz_500 and (
                amount is None or (isinstance(amount, (int, float)) and amount < 0)
            ):
                await _send_text(
                    500,
                    "Traceback (most recent call last):\n"
                    '  File "orders.py", line 42, in create_order\n'
                    "ValueError: amount_cents must be positive\n",
                )
                return

            if (
                not isinstance(item, str)
                or not item
                or len(item) > 200
                or not isinstance(amount, int)
                or isinstance(amount, bool)
                or amount <= 0
                or amount > 10_000_000
                or currency not in ("USD", "EUR")
            ):
                await _send_json(422, {"error": "validation_failed"})
                return

            charge_id = "chg-local"
            if upstream_url:
                with httpx.Client(timeout=2.0) as up_client:
                    succeeded = False
                    for _ in range(10):
                        up_resp = up_client.post(
                            f"{upstream_url}/charges",
                            json={"amount_cents": amount, "currency": currency},
                            headers={"X-API-Key": "upstream-live-secret"},
                        )
                        if up_resp.status_code == 200:
                            charge_id = up_resp.json()["id"]
                            succeeded = True
                            break
                    if not succeeded:
                        await _send_json(502, {"error": "upstream_failed"})
                        return

            order_id = f"ord-{len(state['orders']) + 1}"
            record = {
                "id": order_id,
                "owner": actor or "user_a",
                "item": item,
                "amount_cents": amount,
                "currency": currency,
                "status": "paid",
                "charge_id": charge_id,
            }
            state["orders"][order_id] = record

            def _async_side_effects() -> None:
                time.sleep(0.08)
                db = sqlite3.connect(db_path)
                db.execute(
                    "INSERT OR REPLACE INTO orders (id, owner, item, amount_cents, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (order_id, record["owner"], item, amount, "paid"),
                )
                db.commit()
                db.close()
                if webhook_url:
                    with contextlib.suppress(Exception):
                        httpx.post(
                            f"{webhook_url}/hooks/orders",
                            json={
                                "event": "order.paid",
                                "order_id": order_id,
                                "amount_cents": amount,
                            },
                            headers={"X-Webhook-Secret": "whsec-super-secret"},
                            timeout=2.0,
                        )

            threading.Thread(target=_async_side_effects, daemon=True).start()
            response_payload = dict(record)
            if drop_currency_field:
                response_payload.pop("currency", None)
            await _send_json(201, response_payload)
            return

        # POST /payments — idempotency / concurrency race target
        if method == "POST" and path == "/payments":
            idem_key = raw_headers.get("idempotency-key", "")
            if buggy_race:
                existing = state["payments_by_key"].get(idem_key)
                if existing is not None:
                    await _send_json(200, existing)
                    return
                await asyncio.sleep(0.03)
                state["payment_count"] += 1
                payment = {"id": f"pay-{state['payment_count']}", "status": "captured"}
                if idem_key:
                    state["payments_by_key"][idem_key] = payment
                await _send_json(201, payment)
                return

            if state["async_lock"] is None:
                state["async_lock"] = asyncio.Lock()
            async with state["async_lock"]:
                if idem_key and idem_key in state["payments_by_key"]:
                    await _send_json(200, state["payments_by_key"][idem_key])
                    return
                await asyncio.sleep(0.01)
                state["payment_count"] += 1
                payment = {"id": f"pay-{state['payment_count']}", "status": "captured"}
                if idem_key:
                    state["payments_by_key"][idem_key] = payment
                await _send_json(201, payment)
                return

        await _send_json(404, {"error": "not_found"})

    return app, state


def test_v150_end_to_end_zero_trust_backend_passing_flow(tmp_path: Path) -> None:
    """Full offline backend flow: ASGI + BOLA + Fuzz + Idempotency + Chaos + SQL/Webhook polling + Snapshot."""
    db_path = tmp_path / "orders.db"
    baseline_path = tmp_path / "api_snapshot.json"
    harness = AssertionHarness(test_name="test_v150_backend_pass")
    harness.invariants(no_5xx=True, no_secret_leaks=True)

    with (
        harness.mock_upstream(profile="flaky_503", seed=7, failure_rate=0.5) as up,
        harness.capture_webhooks() as wh,
    ):
        up.route("POST", "/charges", status=200, json_body={"id": "chg-ok-1"})
        app, state = _build_asgi_order_app(
            db_path=db_path,
            upstream_url=up.url,
            webhook_url=wh.url,
        )

        with ReinwrightAPIClient.from_asgi(
            app,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        ) as api:
            # 1. OWASP API #1 BOLA / IDOR matrix
            roles = {
                "anonymous": {},
                "user_a": bearer_auth("tok-user-a-secret"),
                "user_b": bearer_auth("tok-user-b-secret"),
                "admin": bearer_auth("tok-admin-secret"),
            }
            cases = [
                AuthMatrixCase(
                    name="get_user_a_order",
                    method="GET",
                    path="/orders/ord-1",
                    expected_statuses={
                        "anonymous": {401},
                        "user_a": {200},
                        "user_b": {403, 404},
                        "admin": {200},
                    },
                )
            ]
            auth_report = harness.expect_auth_matrix(api, roles=roles, cases=cases)
            assert auth_report.passed is True

            # 2. Deterministic OpenAPI Fuzzing ($0.00)
            fuzz_report = harness.fuzz_openapi(
                api,
                ORDER_OPENAPI_SPEC,
                seed=42,
                max_cases_per_endpoint=8,
                headers=bearer_auth("tok-user-a-secret"),
            )
            assert fuzz_report.passed is True
            assert fuzz_report.total_cases > 0

            # 3. Concurrent Idempotency Probe
            idem_report = harness.expect_idempotent(
                api,
                "POST",
                "/payments",
                concurrency=5,
                json_body={"amount_cents": 2500},
                idempotency_key="idem-order-1",
                id_json_path="id",
                state_check=lambda: state["payment_count"] == 1,
            )
            assert idem_report.passed is True
            assert len(idem_report.unique_ids) == 1

            # 4. Trigger order creation hitting flaky upstream + async DB + async webhook
            create_resp = api.post(
                "/orders",
                json={"item": "pro-license", "amount_cents": 4900, "currency": "USD"},
                headers=bearer_auth("tok-user-a-secret"),
            )
            create_resp.expect_status(201).expect_json_path("charge_id", "chg-ok-1")
            created_id = create_resp.body["id"]

            # Upstream chaos injected at least one 503 and retries recovered
            assert up.faults_injected >= 1
            assert up.succeeded_requests >= 1
            assert all(req.headers.get("x-api-key") == "[REDACTED]" for req in up.requests)

            # 5. Eventual consistency SQL + Webhook polling
            sql_res = harness.expect_sql_row(
                db_path,
                "SELECT id, item, amount_cents, status FROM orders WHERE id = ?",
                (created_id,),
                expected={"item": "pro-license", "amount_cents": 4900, "status": "paid"},
                timeout_s=2.0,
                poll_interval_ms=25,
            )
            assert sql_res.passed is True

            wh_res = wh.expect_webhook(
                "/hooks/orders",
                method="POST",
                predicate=lambda call: isinstance(call.body, dict)
                and call.body.get("order_id") == created_id,
                timeout_s=2.0,
                poll_interval_ms=25,
            )
            assert wh_res.passed is True

            # 6. Traffic schema snapshot baseline + verification
            drift_update = harness.expect_schema_snapshot(baseline_path, update_baseline=True)
            assert drift_update == []
            assert baseline_path.exists()

            drift_check = harness.expect_schema_snapshot(baseline_path, update_baseline=False)
            assert drift_check == []

    report = harness.verify()
    assert report.passed is True
    assert len(report.auth_matrix_reports) == 1
    assert len(report.fuzz_reports) == 1
    assert len(report.idempotency_reports) == 1


def test_v150_end_to_end_buggy_backend_triggers_zero_trust_and_sarif(tmp_path: Path) -> None:
    """Buggy backend triggers BOLA, Fuzz 5xx/traceback, Idempotency race, Drift & SARIF 2.1.0."""
    db_path = tmp_path / "buggy.db"
    baseline_path = tmp_path / "baseline.json"

    # Build clean baseline first
    clean_app, _ = _build_asgi_order_app(db_path=tmp_path / "clean.db")
    with ReinwrightAPIClient.from_asgi(clean_app) as clean_api:
        clean_api.get("/orders/ord-1", headers=bearer_auth("tok-user-a-secret")).expect_status(200)
        save_traffic_schema_snapshot(clean_api.records, baseline_path)

    buggy_app, state = _build_asgi_order_app(
        db_path=db_path,
        buggy_bola=True,
        buggy_fuzz_500=True,
        buggy_race=True,
        drop_currency_field=True,
    )
    harness = AssertionHarness(test_name="test_v150_buggy_backend")
    harness.invariants(no_5xx=True)

    with ReinwrightAPIClient.from_asgi(
        buggy_app,
        on_record=harness.record_network,
        on_assertion=harness.record_assertion_result,
    ) as api:
        roles = {
            "anonymous": {},
            "user_a": bearer_auth("tok-user-a-secret"),
            "user_b": bearer_auth("tok-user-b-secret"),
        }
        cases = [
            AuthMatrixCase(
                name="get_user_a_order",
                method="GET",
                path="/orders/ord-1",
                expected_statuses={"anonymous": {401}, "user_a": {200}, "user_b": {403, 404}},
            )
        ]
        auth_report = harness.expect_auth_matrix(api, roles=roles, cases=cases)
        assert auth_report.passed is False
        assert auth_report.security_findings[0].rule_id == "bola-idor-access-violation"
        assert auth_report.security_findings[0].severity == SecuritySeverity.CRITICAL

        fuzz_report = harness.fuzz_openapi(
            api,
            ORDER_OPENAPI_SPEC,
            seed=42,
            max_cases_per_endpoint=12,
            headers=bearer_auth("tok-user-a-secret"),
        )
        assert fuzz_report.passed is False
        assert fuzz_report.server_errors >= 1
        assert fuzz_report.stack_trace_leaks >= 1

        idem_report = harness.expect_idempotent(
            api,
            "POST",
            "/payments",
            concurrency=5,
            json_body={"amount_cents": 2500},
            idempotency_key="idem-race-1",
            id_json_path="id",
            state_check=lambda: state["payment_count"] == 1,
        )
        assert idem_report.passed is False
        assert idem_report.duplicate_ids_detected is True

        drift = harness.expect_schema_snapshot(baseline_path, update_baseline=False)
        assert any(item.breaking and item.field_path == "$.currency" for item in drift)

    with pytest.raises(ZeroTrustViolationError):
        harness.verify()

    evidence = harness.build_evidence()
    sarif = render_sarif_report(evidence)
    rule_ids = {res["ruleId"] for res in sarif["runs"][0]["results"]}
    assert "security/bola-idor-access-violation" in rule_ids
    assert "security/openapi-fuzz-5xx" in rule_ids
    assert "security/openapi-fuzz-stack-trace" in rule_ids
    assert "contract/schema_drift" in rule_ids

    sarif_text = json.dumps(sarif)
    assert "tok-user-a-secret" not in sarif_text
    assert "tok-user-b-secret" not in sarif_text

    # CLI `reinwright api-diff` against saved evidence.json
    evidence_file = tmp_path / "evidence.json"
    save_evidence([evidence], evidence_file)

    exit_ok = cli_main(["api-diff", str(baseline_path), str(baseline_path), "--fail-on-breaking"])
    assert exit_ok == 0

    exit_break = cli_main(
        ["api-diff", str(baseline_path), str(evidence_file), "--fail-on-breaking"]
    )
    assert exit_break == 1


def test_cli_api_diff_json_and_missing_files(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `reinwright api-diff --format json` output and missing-file exit code 2."""
    base_app, _ = _build_asgi_order_app(db_path=tmp_path / "b1.db")
    drifted_app, _ = _build_asgi_order_app(db_path=tmp_path / "b2.db", drop_currency_field=True)

    baseline_file = tmp_path / "baseline.json"
    current_file = tmp_path / "current.json"
    with ReinwrightAPIClient.from_asgi(base_app) as c1:
        c1.get("/orders/ord-1", headers=bearer_auth("tok-user-a-secret"))
        save_traffic_schema_snapshot(c1.records, baseline_file)
    with ReinwrightAPIClient.from_asgi(drifted_app) as c2:
        c2.get("/orders/ord-1", headers=bearer_auth("tok-user-a-secret"))
        save_traffic_schema_snapshot(c2.records, current_file)

    rc = cli_main(
        [
            "api-diff",
            str(baseline_file),
            str(current_file),
            "--format",
            "json",
            "--fail-on-breaking",
        ]
    )
    assert rc == 1
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["breaking_changes"] >= 1
    assert any(item["field_path"] == "$.currency" for item in parsed["items"])

    rc_missing = cli_main(["api-diff", str(tmp_path / "nope.json"), str(current_file)])
    assert rc_missing == 2


def test_pytest_plugin_asgi_fixture_and_update_contracts_flag(
    tmp_path: Path,
) -> None:
    """Verify `reinwright_asgi_app` fixture + `--reinwright-update-contracts` with 0 Playwright."""
    (tmp_path / "conftest.py").write_text(
        """
import json
import pytest

async def _demo_asgi_app(scope, receive, send):
    if scope["type"] != "http":
        return
    body = json.dumps({"id": 1, "status": "ok"}).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": 200,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ],
    })
    await send({"type": "http.response.body", "body": body})

@pytest.fixture
def reinwright_asgi_app():
    return _demo_asgi_app
""".lstrip(),
        encoding="utf-8",
    )
    (tmp_path / "test_inprocess_sample.py").write_text(
        """
from pathlib import Path

def test_inprocess_asgi_and_snapshot(api, harness):
    snap = Path("api_baseline.json")
    resp = api.get("/health")
    resp.expect_status(200).expect_json_path("status", "ok")
    drift = harness.expect_schema_snapshot(snap)
    assert drift == []
""".lstrip(),
        encoding="utf-8",
    )

    report_dir = tmp_path / ".rw-report"
    r1 = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--reinwright-update-contracts",
            f"--reinwright-report-dir={report_dir}",
            "-q",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r1.returncode == 0, f"stdout:\n{r1.stdout}\nstderr:\n{r1.stderr}"
    assert (tmp_path / "api_baseline.json").exists()

    r2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            f"--reinwright-report-dir={report_dir}",
            "-q",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r2.returncode == 0, f"stdout:\n{r2.stdout}\nstderr:\n{r2.stderr}"
