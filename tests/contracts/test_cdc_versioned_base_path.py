"""Regression test for CDC ContractVerifier avoiding duplicate versioned base paths."""

from __future__ import annotations

import httpx


class TestCDCVersionedBasePathRegression:
    def test_cdc_verifier_avoids_double_base_path_on_versioned_api(self) -> None:
        """Bug #19: ContractVerifier must not join `/api/v3` twice when base_url includes `/api/v3`."""
        from reinwright.contracts.cdc import ContractRecorder, ContractVerifier
        from reinwright.types import NetworkRecord

        seen_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(request.url.path)
            if request.url.path == "/api/v3/store/inventory":
                return httpx.Response(200, json={"available": 10})
            return httpx.Response(404, json={"code": 404, "message": "HTTP 404 Not Found"})

        rec = NetworkRecord(
            method="GET",
            url="https://petstore3.swagger.io/api/v3/store/inventory",
            status=200,
            response_body={"available": 10},
        )
        contract = ContractRecorder().record_from_network(
            [rec], consumer="web-portal", provider="petstore-v3"
        )
        violations = ContractVerifier(transport=httpx.MockTransport(handler)).verify(
            contract,
            base_url="https://petstore3.swagger.io/api/v3",
        )
        assert violations == []
        assert seen_paths == ["/api/v3/store/inventory"]

