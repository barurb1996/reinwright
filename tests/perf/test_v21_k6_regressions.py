"""Offline regression tests for v2.1 k6 Basic auth preservation and deduplicate=False."""

from __future__ import annotations

import base64

import httpx

from reinwright.api import ReinwrightAPIClient, basic_auth, bearer_auth
from reinwright.perf import records_to_k6_script, records_to_load_targets
from reinwright.types import NetworkRecord


class TestK6BasicAuthAndDeduplicate:
    def test_detects_basic_vs_bearer_from_unredacted_client_records_without_leaking(self) -> None:
        raw_basic_token = base64.b64encode(b"alice:super-secret-pass-999").decode("ascii")
        raw_bearer_token = "live-bearer-secret-888"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"path": request.url.path})

        with ReinwrightAPIClient(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
        ) as client:
            client.get("/v1/basic-route", headers=basic_auth("alice", "super-secret-pass-999"))
            client.get("/v1/bearer-route", headers=bearer_auth(raw_bearer_token))
            records = list(client.records)

        # Stored NetworkRecord headers are redacted on the public surface
        assert records[0].request_headers["authorization"] == "[REDACTED]"
        assert records[1].request_headers["authorization"] == "[REDACTED]"

        script = records_to_k6_script(records)

        assert "`Basic ${__ENV.API_BASIC_AUTH || ''}`" in script
        assert "`Bearer ${__ENV.API_TOKEN || ''}`" in script
        assert raw_basic_token not in script
        assert "super-secret-pass-999" not in script
        assert raw_bearer_token not in script

        # Custom basic_auth_env_var override
        custom_script = records_to_k6_script(records, basic_auth_env_var="MY_BASIC_CREDS")
        assert "`Basic ${__ENV.MY_BASIC_CREDS || ''}`" in custom_script
        assert raw_basic_token not in custom_script

        # auth_env_var=None omits both auth headers
        omitted_script = records_to_k6_script(records, auth_env_var=None)
        assert "API_BASIC_AUTH" not in omitted_script
        assert "API_TOKEN" not in omitted_script
        assert raw_basic_token not in omitted_script
        assert raw_bearer_token not in omitted_script

        # Explicit auth_headers override takes precedence over redacted snapshot scheme
        overridden = records_to_k6_script(
            [records[0]],
            auth_headers={"Authorization": "Bearer override-secret-tok"},
        )
        assert "`Bearer ${__ENV.API_TOKEN || ''}`" in overridden
        assert "API_BASIC_AUTH" not in overridden
        assert "override-secret-tok" not in overridden

    def test_deduplicate_false_preserves_stateful_get_post_get_sequence(self) -> None:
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

        # Default deduplicate=True collapses the repeated GET /api/items
        deduped_script = records_to_k6_script(records)
        assert "const res1 = http.get(" in deduped_script
        assert "const res2 = http.post(" in deduped_script
        assert "const res3 =" not in deduped_script

        # deduplicate=False preserves the full GET -> POST -> GET stateful sequence
        stateful_script = records_to_k6_script(records, deduplicate=False)
        assert "const res1 = http.get(" in stateful_script
        assert "const res2 = http.post(" in stateful_script
        assert "const res3 = http.get(" in stateful_script
        assert stateful_script.index("const res1 = http.get(") < stateful_script.index(
            "const res2 = http.post("
        )
        assert stateful_script.index("const res2 = http.post(") < stateful_script.index(
            "const res3 = http.get("
        )

        # records_to_load_targets also supports deduplicate=False consistently
        assert len(records_to_load_targets(records)) == 2
        stateful_targets = records_to_load_targets(records, deduplicate=False)
        assert [t.method for t in stateful_targets] == ["GET", "POST", "GET"]
