"""Offline foundation tests for Reinwright v1.7.0 P1 Hardening.

Verifies:
1. Defaults and JSON round-trip of new v1.7.0 fields on `InvariantConfig`,
   `NetworkRecord`, and `APIExploreReport` (including inside `TestEvidence`).
2. Strict backward compatibility when validating v1.0–v1.6 JSON payloads that
   omit the new fields.
3. Continued `extra="forbid"` enforcement on Pydantic foundation contracts.
4. Protocol alignment for `BrowserDriver` and `MobileDriver`.
"""

from __future__ import annotations

import inspect
import json

import pytest
from pydantic import ValidationError

from reinwright.core.mobile.appium_driver import FakeMobileDriver
from reinwright.protocols import (
    APIClientProtocol,
    BrowserDriver,
    EvidenceSink,
    HarnessHook,
    LLMProvider,
    MobileDriver,
    RouteMockableDriver,
    TokenAwareProvider,
)
from reinwright.types import (
    APIExploreReport,
    InvariantConfig,
    LoadTestResult,
    NetworkRecord,
    TestEvidence,
    TestStatus,
    TokenUsage,
)


class TestInvariantConfigV170:
    """Defaults, isolation, JSON round-trip, and backward compatibility for InvariantConfig."""

    def test_defaults_and_mutable_field_isolation(self) -> None:
        cfg_a = InvariantConfig()
        cfg_b = InvariantConfig()

        assert cfg_a.ignore_http_urls == []
        assert cfg_a.ignore_console_patterns == []

        cfg_a.ignore_http_urls.append(r"/metrics$")
        cfg_a.ignore_console_patterns.append("ResizeObserver loop")
        assert cfg_b.ignore_http_urls == []
        assert cfg_b.ignore_console_patterns == []

    def test_json_round_trip_with_ignore_filters(self) -> None:
        cfg = InvariantConfig(
            no_4xx=True,
            ignore_http_urls=[r"https://analytics\.example\.com/.*", "/favicon.ico"],
            ignore_console_patterns=["Deprecated API", r"ResizeObserver.*"],
            ignore_failure_patterns=["ERR_BLOCKED_BY_CLIENT"],
        )

        raw_json = cfg.model_dump_json()
        restored = InvariantConfig.model_validate_json(raw_json)

        assert restored == cfg
        assert restored.ignore_http_urls == [
            r"https://analytics\.example\.com/.*",
            "/favicon.ico",
        ]
        assert restored.ignore_console_patterns == ["Deprecated API", r"ResizeObserver.*"]

    def test_backward_compat_v1_0_to_v1_6_payloads(self) -> None:
        v1_0_payload = json.dumps(
            {
                "no_console_errors": True,
                "no_page_errors": True,
                "no_5xx": True,
                "no_4xx": False,
                "max_failed_requests": 0,
            }
        )
        v1_6_payload = json.dumps(
            {
                "no_console_errors": True,
                "no_page_errors": True,
                "no_5xx": True,
                "no_4xx": True,
                "max_failed_requests": 0,
                "allowed_domains": ["app.example.com"],
                "forbidden_url_patterns": [r"/admin"],
                "ignore_aborted_requests": True,
                "ignore_failure_patterns": ["ERR_ABORTED"],
                "no_app_crashes": True,
                "no_anr": True,
            }
        )

        for payload in (v1_0_payload, v1_6_payload):
            cfg = InvariantConfig.model_validate_json(payload)
            assert cfg.ignore_http_urls == []
            assert cfg.ignore_console_patterns == []

    def test_extra_forbid_still_rejects_unknown_fields(self) -> None:
        with pytest.raises(ValidationError):
            InvariantConfig.model_validate({"ignore_http_url": ["/health"]})


class TestNetworkRecordV170:
    """Defaults, JSON round-trip, and backward compatibility for NetworkRecord."""

    def test_defaults(self) -> None:
        rec = NetworkRecord(method="GET", url="https://api.example.com/v1/items")

        assert rec.is_negative_probe is False
        assert rec.source_service is None
        assert rec.trace_id is None

    def test_json_round_trip_with_negative_probe_and_trace_metadata(self) -> None:
        rec = NetworkRecord(
            method="DELETE",
            url="https://api.example.com/v1/orders/42",
            status=403,
            source="api",
            duration_ms=14.5,
            is_negative_probe=True,
            source_service="orders-service",
            trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
        )

        raw_json = rec.model_dump_json()
        restored = NetworkRecord.model_validate_json(raw_json)

        assert restored == rec
        assert restored.is_negative_probe is True
        assert restored.source_service == "orders-service"
        assert restored.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"

    def test_backward_compat_v1_0_to_v1_6_payloads(self) -> None:
        v1_0_payload = json.dumps(
            {
                "method": "POST",
                "url": "https://api.example.com/v1/checkout",
                "status": 201,
            }
        )
        v1_6_payload = json.dumps(
            {
                "method": "GET",
                "url": "https://api.example.com/v1/users/1",
                "status": 200,
                "resource_type": "fetch",
                "request_headers": {"accept": "application/json"},
                "response_headers": {"content-type": "application/json"},
                "request_body": None,
                "response_body": {"id": 1},
                "failed": False,
                "failure_text": None,
                "duration_ms": 23.4,
                "timestamp": "2026-01-15T12:00:00Z",
                "graphql_operation": None,
                "source": "browser",
                "started_offset_ms": 110.0,
            }
        )

        for payload in (v1_0_payload, v1_6_payload):
            rec = NetworkRecord.model_validate_json(payload)
            assert rec.is_negative_probe is False
            assert rec.source_service is None
            assert rec.trace_id is None

    def test_extra_forbid_still_rejects_unknown_fields(self) -> None:
        with pytest.raises(ValidationError):
            NetworkRecord.model_validate(
                {
                    "method": "GET",
                    "url": "https://api.example.com/health",
                    "negative_probe": True,
                }
            )


class TestAPIExploreReportV170:
    """Defaults, JSON round-trip, and backward compatibility for APIExploreReport."""

    def test_defaults(self) -> None:
        report = APIExploreReport(goal="Discover public catalog endpoints")

        assert report.requests_sent == 0
        assert report.endpoints_probed == []
        assert report.stopped_reason == ""
        assert report.records == []
        assert report.token_usage is None

    def test_json_round_trip_with_token_usage_and_records(self) -> None:
        usage = TokenUsage(
            prompt_tokens=1200,
            completion_tokens=180,
            total_tokens=1380,
            cost_usd=0.0042,
            model="gpt-4o-mini",
            provider="openai",
        )
        probe_record = NetworkRecord(
            method="GET",
            url="https://api.example.com/v1/items?limit=5",
            status=200,
            source="api",
            is_negative_probe=False,
            source_service="catalog-api",
            trace_id="trace-abc-123",
        )
        report = APIExploreReport(
            goal="Explore catalog items",
            requests_sent=1,
            endpoints_probed=["GET /v1/items"],
            stopped_reason="completed",
            records=[probe_record],
            token_usage=usage,
        )

        raw_json = report.model_dump_json()
        restored = APIExploreReport.model_validate_json(raw_json)

        assert restored == report
        assert restored.token_usage is not None
        assert restored.token_usage.total_tokens == 1380
        assert restored.token_usage.cost_usd == pytest.approx(0.0042)
        assert restored.records[0].source_service == "catalog-api"
        assert restored.records[0].trace_id == "trace-abc-123"

    def test_backward_compat_v1_0_to_v1_6_payloads(self) -> None:
        v1_6_payload = json.dumps(
            {
                "goal": "Probe read-only status routes",
                "requests_sent": 1,
                "endpoints_probed": ["GET /status"],
                "stopped_reason": "completed",
                "records": [
                    {
                        "method": "GET",
                        "url": "https://api.example.com/status",
                        "status": 200,
                        "source": "api",
                    }
                ],
            }
        )

        report = APIExploreReport.model_validate_json(v1_6_payload)
        assert report.token_usage is None
        assert len(report.records) == 1
        assert report.records[0].is_negative_probe is False
        assert report.records[0].source_service is None
        assert report.records[0].trace_id is None

    def test_extra_forbid_still_rejects_unknown_fields(self) -> None:
        with pytest.raises(ValidationError):
            APIExploreReport.model_validate({"goal": "Test", "unknown_metric": 1})


class TestTestEvidenceV170RoundTripAndCompat:
    """End-to-end TestEvidence JSON compatibility for v1.0–v1.6 and v1.7.0 payloads."""

    def test_evidence_round_trip_preserves_new_fields(self) -> None:
        ev = TestEvidence(
            test_name="test_checkout_and_auth_matrix",
            status=TestStatus.PASSED,
            invariants=InvariantConfig(
                no_5xx=True,
                no_4xx=True,
                ignore_http_urls=[r"/favicon\.ico$"],
                ignore_console_patterns=["Third-party widget warning"],
            ),
            network=[
                NetworkRecord(
                    method="GET",
                    url="https://api.example.com/v1/admin",
                    status=403,
                    source="api",
                    is_negative_probe=True,
                    source_service="auth-gateway",
                    trace_id="trace-neg-001",
                ),
            ],
        )

        restored = TestEvidence.model_validate_json(ev.model_dump_json())

        assert restored == ev
        assert restored.invariants.ignore_http_urls == [r"/favicon\.ico$"]
        assert restored.invariants.ignore_console_patterns == ["Third-party widget warning"]
        assert restored.network[0].is_negative_probe is True
        assert restored.network[0].source_service == "auth-gateway"
        assert restored.network[0].trace_id == "trace-neg-001"

    def test_backward_compat_v1_0_to_v1_6_evidence_json(self) -> None:
        legacy_evidence_json = json.dumps(
            {
                "test_name": "test_legacy_checkout",
                "status": "passed",
                "started_at": "2025-11-01T10:00:00Z",
                "finished_at": "2025-11-01T10:00:02Z",
                "duration_ms": 2000.0,
                "goals": ["Complete checkout"],
                "steps": [],
                "extractions": [],
                "network": [
                    {
                        "method": "POST",
                        "url": "https://shop.example.com/api/orders",
                        "status": 201,
                        "resource_type": "fetch",
                        "request_headers": {},
                        "response_headers": {},
                        "failed": False,
                        "duration_ms": 45.2,
                        "timestamp": "2025-11-01T10:00:01Z",
                        "source": "browser",
                        "started_offset_ms": 500.0,
                    }
                ],
                "console_errors": [],
                "page_errors": [],
                "invariants": {
                    "no_console_errors": True,
                    "no_page_errors": True,
                    "no_5xx": True,
                    "no_4xx": False,
                    "max_failed_requests": 0,
                    "ignore_aborted_requests": True,
                    "ignore_failure_patterns": [],
                },
                "network_expectations": [],
                "metadata": {"provider": "mock"},
            }
        )

        ev = TestEvidence.model_validate_json(legacy_evidence_json)

        assert ev.test_name == "test_legacy_checkout"
        assert ev.status == TestStatus.PASSED
        assert ev.invariants.ignore_http_urls == []
        assert ev.invariants.ignore_console_patterns == []
        assert len(ev.network) == 1
        assert ev.network[0].is_negative_probe is False
        assert ev.network[0].source_service is None
        assert ev.network[0].trace_id is None


class TestLoadTestResultV170:
    """Defaults, JSON round-trip, and backward compatibility for LoadTestResult.error_buckets."""

    def test_defaults_and_round_trip(self) -> None:
        empty_a = LoadTestResult()
        empty_b = LoadTestResult()
        assert empty_a.error_buckets == {}
        empty_a.error_buckets["timeout"] = 1
        assert empty_b.error_buckets == {}

        res = LoadTestResult(
            name="checkout_load",
            total_requests=10,
            success_count=6,
            error_count=4,
            error_rate=0.4,
            status_counts={"200": 6, "503": 2, "error": 2},
            error_buckets={"timeout": 1, "connect_error": 1, "status_5xx": 2},
        )
        restored = LoadTestResult.model_validate_json(res.model_dump_json())
        assert restored == res
        assert restored.error_buckets == {"timeout": 1, "connect_error": 1, "status_5xx": 2}

    def test_backward_compat_legacy_payload_without_error_buckets(self) -> None:
        legacy_payload = json.dumps(
            {
                "name": "legacy_load",
                "profile": "constant_vus",
                "total_requests": 5,
                "success_count": 5,
                "error_count": 0,
                "error_rate": 0.0,
                "status_counts": {"200": 5},
                "sla_passed": True,
                "sla_violations": [],
            }
        )
        restored = LoadTestResult.model_validate_json(legacy_payload)
        assert restored.error_buckets == {}
        assert restored.status_counts == {"200": 5}


class TestProtocolsAlignmentV170:
    """Verify foundation protocols remain aligned and backward-compatible."""

    def test_mobile_driver_protocol_signatures_and_runtime_check(self) -> None:
        fake_mobile = FakeMobileDriver()
        assert isinstance(fake_mobile, BrowserDriver)
        assert isinstance(fake_mobile, MobileDriver)

        device_logs_sig = inspect.signature(MobileDriver.device_logs)
        assert "clear" in device_logs_sig.parameters
        assert device_logs_sig.parameters["clear"].default is False

        local_storage_sig = inspect.signature(BrowserDriver.local_storage)
        assert list(local_storage_sig.parameters) == ["self"]

    def test_all_protocols_are_runtime_checkable(self) -> None:
        for proto in (
            LLMProvider,
            BrowserDriver,
            MobileDriver,
            HarnessHook,
            EvidenceSink,
            TokenAwareProvider,
            RouteMockableDriver,
            APIClientProtocol,
        ):
            assert getattr(proto, "_is_runtime_protocol", False) is True
