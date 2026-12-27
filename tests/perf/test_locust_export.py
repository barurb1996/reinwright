"""Offline tests for `records_to_locust_file()` and `LoadRunner` smoke-SLA guardrails."""

from __future__ import annotations

import ast
import base64
import warnings
from pathlib import Path

import httpx
import pytest

from reinwright.api import ReinwrightAPIClient, basic_auth, bearer_auth
from reinwright.perf import (
    SMOKE_SLA_MAX_RECOMMENDED_DURATION_S,
    SMOKE_SLA_MAX_RECOMMENDED_VUS,
    LoadRunner,
    records_to_k6_script,
    records_to_locust_file,
)
from reinwright.types import (
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    NetworkRecord,
    SLABudget,
)

# ---------------------------------------------------------------------------
# 1. records_to_locust_file() Generation, AST Validity, Filtering & Bodies
# ---------------------------------------------------------------------------


class TestRecordsToLocustFile:
    def test_generates_ast_valid_locust_file_with_json_form_raw_and_status_checks(
        self, tmp_path: Path
    ) -> None:
        records = [
            NetworkRecord(
                method="GET",
                url="https://shop.example.test/api/products?page=2",
                status=200,
                resource_type="fetch",
                request_headers={"Accept": "application/json", "Host": "shop.example.test"},
            ),
            # Static asset and failed/error records should be filtered out by default
            NetworkRecord(
                method="GET",
                url="https://shop.example.test/static/bundle.js",
                status=200,
                resource_type="script",
            ),
            NetworkRecord(
                method="GET",
                url="https://shop.example.test/api/flaky",
                status=500,
                resource_type="fetch",
            ),
            NetworkRecord(
                method="GET",
                url="https://shop.example.test/api/aborted",
                failed=True,
                resource_type="fetch",
            ),
            NetworkRecord(
                method="GET",
                url="https://tracker.thirdparty.example/pixel",
                status=200,
                resource_type="fetch",
            ),
            # JSON body
            NetworkRecord(
                method="POST",
                url="https://shop.example.test/api/orders",
                status=201,
                resource_type="fetch",
                request_body={"sku": "WIDGET-1", "qty": 2},
                request_headers={"Content-Type": "application/json"},
            ),
            # Form-urlencoded body
            NetworkRecord(
                method="POST",
                url="https://shop.example.test/api/login",
                status=200,
                resource_type="fetch",
                request_body="username=ada&password=SuperSecretLoginPass99!",
                request_headers={"Content-Type": "application/x-www-form-urlencoded"},
            ),
            # Raw text body with unknown status (asserts 2xx range)
            NetworkRecord(
                method="PUT",
                url="https://shop.example.test/api/notes/1",
                status=None,
                resource_type="fetch",
                request_body="plain note payload",
                request_headers={"Content-Type": "text/plain"},
            ),
        ]

        out_file = tmp_path / "perf" / "locustfile.py"
        script = records_to_locust_file(records, output_path=out_file)

        # Must parse as valid Python AST and match file written to output_path
        tree = ast.parse(script)
        assert tree is not None
        assert out_file.read_text(encoding="utf-8") == script

        # Core Locust structure & host metadata
        assert "from locust import HttpUser, between, task" in script
        assert "# Target host: https://shop.example.test" in script
        assert "class ReinwrightJourneyUser(HttpUser):" in script
        assert "host = 'https://shop.example.test'" in script
        assert "wait_time = between(1, 3)" in script
        assert "@task" in script
        assert "catch_response=True" in script

        # Filtered records must not appear
        assert "bundle.js" not in script
        assert "/api/flaky" not in script
        assert "/api/aborted" not in script
        assert "tracker.thirdparty.example" not in script

        # Relative paths for same-origin requests, JSON/form/raw bodies, status checks
        assert "self.client.get(" in script
        assert "'/api/products?page=2'" in script
        assert "if response.status_code != 200:" in script
        assert "self.client.post(" in script
        assert "json={'sku': 'WIDGET-1', 'qty': 2}" in script
        assert "if response.status_code != 201:" in script
        assert 'data={\'username\': \'ada\', \'password\': os.environ.get("LOCUST_AUTH_TOKEN", "")}' in script
        assert "SuperSecretLoginPass99!" not in script
        assert "self.client.put(" in script
        assert "data='plain note payload'" in script
        assert "if not (200 <= response.status_code < 300):" in script

    def test_strict_secret_redaction_for_bearer_basic_api_key_cookies_query_and_body(
        self,
    ) -> None:
        raw_basic = base64.b64encode(b"alice:top-secret-basic-99").decode("ascii")
        raw_bearer = "sk-live-super-secret-bearer-token-123456"
        raw_api_key = "ak_live_super_secret_api_key_987654"
        raw_cookie = "session_id=very_secret_cookie_value_777"
        raw_query_secret = "qs_secret_token_555555"
        raw_body_secret = "body_secret_password_444444"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": True})

        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
        ) as client:
            client.get("/v1/basic", headers=basic_auth("alice", "top-secret-basic-99"))
            client.get(
                "/v1/bearer",
                params={"api_key": raw_query_secret, "page": "1"},
                headers={
                    **bearer_auth(raw_bearer),
                    "X-API-Key": raw_api_key,
                    "Cookie": raw_cookie,
                },
            )
            client.post(
                "/v1/secret-body",
                json={"user": "alice", "password": raw_body_secret},
                headers=bearer_auth(raw_bearer),
            )
            records = list(client.records)

        script = records_to_locust_file(records)
        ast.parse(script)

        assert "import os" in script
        assert '"Basic " + os.environ.get("LOCUST_BASIC_AUTH", "")' in script
        assert '"Bearer " + os.environ.get("LOCUST_AUTH_TOKEN", "")' in script
        assert 'os.environ.get("LOCUST_AUTH_TOKEN", "")' in script
        assert "Cookie" not in script
        assert "cookie" not in script.lower()

        for secret in (
            raw_basic,
            "top-secret-basic-99",
            raw_bearer,
            raw_api_key,
            raw_cookie,
            "very_secret_cookie_value_777",
            raw_query_secret,
            raw_body_secret,
        ):
            assert secret not in script

        # Custom env var overrides
        custom = records_to_locust_file(
            records,
            auth_env_var="MY_TOKEN",
            basic_auth_env_var="MY_BASIC",
        )
        ast.parse(custom)
        assert '"Basic " + os.environ.get("MY_BASIC", "")' in custom
        assert '"Bearer " + os.environ.get("MY_TOKEN", "")' in custom

        # auth_env_var=None omits auth headers and unused `import os`
        no_env = records_to_locust_file(records, auth_env_var=None)
        ast.parse(no_env)
        assert "import os" not in no_env
        assert "LOCUST_AUTH_TOKEN" not in no_env
        assert "LOCUST_BASIC_AUTH" not in no_env

    def test_deduplicate_false_preserves_stateful_sequence_and_options_work(
        self, tmp_path: Path
    ) -> None:
        records = [
            NetworkRecord(
                method="GET",
                url="https://app.example.test/api/items",
                status=200,
                resource_type="fetch",
            ),
            NetworkRecord(
                method="POST",
                url="https://app.example.test/api/items",
                status=201,
                resource_type="fetch",
                request_body={"name": "widget"},
            ),
            NetworkRecord(
                method="GET",
                url="https://app.example.test/api/items",
                status=200,
                resource_type="fetch",
            ),
        ]

        deduped = records_to_locust_file(records)
        ast.parse(deduped)
        assert deduped.count("self.client.get(") == 1
        assert deduped.count("self.client.post(") == 1

        stateful = records_to_locust_file(
            records,
            class_name="CheckoutUser",
            wait_min_s=0.0,
            wait_max_s=0.0,
            deduplicate=False,
        )
        ast.parse(stateful)
        assert "class CheckoutUser(HttpUser):" in stateful
        assert "between" not in stateful
        assert stateful.count("self.client.get(") == 2
        assert stateful.count("self.client.post(") == 1

        # Empty records still produce valid AST-parseable Python
        empty_script = records_to_locust_file([])
        ast.parse(empty_script)
        assert "No matching HTTP requests captured." in empty_script

        # Same output_path ergonomics also work on records_to_k6_script
        k6_file = tmp_path / "perf" / "load.js"
        k6_script = records_to_k6_script(records, output_path=k6_file)
        assert k6_file.read_text(encoding="utf-8") == k6_script

    def test_cross_origin_and_validation_errors(self) -> None:
        records = [
            NetworkRecord(
                method="GET",
                url="https://api.one.test/a",
                status=200,
                resource_type="fetch",
            ),
            NetworkRecord(
                method="GET",
                url="https://api.two.test/b",
                status=200,
                resource_type="fetch",
            ),
        ]
        script = records_to_locust_file(records, same_origin_only=False, host="https://api.one.test")
        ast.parse(script)
        assert "'/a'" in script
        assert "'https://api.two.test/b'" in script

        with pytest.raises(ValueError, match="class_name"):
            records_to_locust_file(records, class_name="123Bad")
        with pytest.raises(ValueError, match="class_name"):
            records_to_locust_file(records, class_name="class")
        with pytest.raises(ValueError, match="wait_min_s"):
            records_to_locust_file(records, wait_min_s=-1.0)
        with pytest.raises(ValueError, match="wait_max_s"):
            records_to_locust_file(records, wait_min_s=2.0, wait_max_s=1.0)


# ---------------------------------------------------------------------------
# 2. LoadRunner Smoke-SLA Soft Guardrails
# ---------------------------------------------------------------------------


class TestLoadRunnerSmokeSLAGuardrails:
    def test_recommended_smoke_bounds_emit_no_user_warning(self) -> None:
        assert SMOKE_SLA_MAX_RECOMMENDED_VUS == 50
        assert SMOKE_SLA_MAX_RECOMMENDED_DURATION_S == 60.0

        runner = LoadRunner(
            transport_factory=lambda: httpx.MockTransport(lambda _req: httpx.Response(200))
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            res = runner.run(
                LoadTarget(method="GET", url="https://api.test/health"),
                LoadTestConfig(
                    profile=LoadProfile.FIXED_ITERATIONS,
                    vus=4,
                    iterations=8,
                    duration_s=10.0,
                ),
                sla=SLABudget(max_error_rate=0.0),
            )
        assert res.sla_passed is True
        assert [w for w in caught if issubclass(w.category, UserWarning)] == []

    def test_exceeding_vus_threshold_warns_and_still_executes_deterministically(self) -> None:
        runner = LoadRunner(
            transport_factory=lambda: httpx.MockTransport(lambda _req: httpx.Response(500))
        )
        cfg = LoadTestConfig(
            profile=LoadProfile.FIXED_ITERATIONS,
            vus=SMOKE_SLA_MAX_RECOMMENDED_VUS + 1,
            iterations=51,
            duration_s=1.0,
        )
        with pytest.warns(UserWarning, match="records_to_k6_script.*records_to_locust_file"):
            res = runner.run(
                LoadTarget(method="GET", url="https://api.test/heavy"),
                cfg,
                sla=SLABudget(max_error_rate=0.0),
            )

        assert res.total_requests == 51
        assert res.error_count == 51
        assert res.sla_passed is False

    def test_exceeding_duration_threshold_warns_and_still_executes_deterministically(self) -> None:
        runner = LoadRunner(
            transport_factory=lambda: httpx.MockTransport(lambda _req: httpx.Response(200))
        )
        cfg = LoadTestConfig(
            profile=LoadProfile.FIXED_ITERATIONS,
            vus=2,
            iterations=4,
            duration_s=SMOKE_SLA_MAX_RECOMMENDED_DURATION_S + 1.0,
        )
        with pytest.warns(UserWarning, match="smoke-SLA"):
            res = runner.run(
                LoadTarget(method="GET", url="https://api.test/long"),
                cfg,
            )

        assert res.total_requests == 4
        assert res.success_count == 4
