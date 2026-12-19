"""OpenAPI conformance, CDC, WebSocket/SSE contracts, schema snapshots, and fuzzing subsystem."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reinwright.types import (
    CDCContract,
    ContractViolation,
    FuzzReport,
    NetworkRecord,
    SchemaDriftItem,
    SecurityReport,
    WebSocketMessageRecord,
)

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness


class ContractsSubsystem:
    """Lazily-instantiated OpenAPI, CDC, realtime, snapshot, and fuzzing contracts subsystem."""

    def __init__(self, harness: AssertionHarness) -> None:
        self._harness = harness

    @property
    def cdc_contracts(self) -> list[CDCContract]:
        """Return all recorded Consumer-Driven Contracts."""
        return self._harness.cdc_contracts

    @property
    def fuzz_reports(self) -> list[FuzzReport]:
        """Return all recorded deterministic OpenAPI fuzzing reports."""
        return self._harness.fuzz_reports

    @property
    def ws_messages(self) -> list[WebSocketMessageRecord]:
        """Return all recorded WebSocket/SSE messages."""
        return self._harness.ws_messages

    def expect_openapi_conformance(
        self,
        spec: str | Path | dict[str, Any],
        *,
        strict_paths: bool = False,
    ) -> AssertionHarness:
        """Register an OpenAPI 3.0/3.1 spec validated against recorded traffic."""
        from reinwright.contracts.openapi import OpenAPIValidator

        validator = OpenAPIValidator(spec, strict_paths=strict_paths)
        with self._harness._lock:
            self._harness._openapi_validators.append(validator)
        return self._harness

    def record_contract(
        self,
        *,
        consumer: str,
        provider: str,
        output_path: str | Path | None = None,
        version: str = "1.0.0",
        anonymize: bool = True,
        url_filter: str | None = None,
        include_statuses: Sequence[int] | None = None,
    ) -> CDCContract:
        """Record an anonymized Consumer-Driven Contract from captured traffic."""
        from reinwright.contracts.cdc import ContractRecorder

        recorder = ContractRecorder()
        with self._harness._lock:
            records_snapshot = list(self._harness._network_records)
        contract = recorder.record_from_network(
            records_snapshot,
            consumer=consumer,
            provider=provider,
            version=version,
            anonymize=anonymize,
            url_filter=url_filter,
            include_statuses=include_statuses,
        )
        with self._harness._lock:
            self._harness._cdc_contracts.append(contract)
        if output_path is not None:
            recorder.save_contract(contract, output_path)
        return contract

    def expect_ws_message(
        self,
        url_pattern: str,
        *,
        schema: Any | None = None,
        direction: str | None = None,
        event_type: str | None = None,
        min_messages: int = 1,
        max_messages: int | None = None,
        description: str = "",
    ) -> AssertionHarness:
        """Register a deterministic WebSocket or SSE message stream contract."""
        from reinwright.contracts.realtime import RealtimeContractRule

        with self._harness._lock:
            self._harness._realtime_rules.append(
                RealtimeContractRule(
                    url_pattern=url_pattern,
                    schema=schema,
                    direction=direction,
                    event_type=event_type,
                    min_messages=min_messages,
                    max_messages=max_messages,
                    description=description,
                )
            )
        return self._harness

    def expect_schema_snapshot(
        self,
        baseline_path: str | Path,
        *,
        records: Sequence[NetworkRecord] | None = None,
        update_baseline: bool | None = None,
        fail_on_breaking: bool = True,
        name: str | None = None,
    ) -> list[SchemaDriftItem]:
        """Compare observed API traffic against a committed schema snapshot baseline."""
        from reinwright.contracts.snapshot import compare_traffic_against_snapshot

        resolved_update = (
            self._harness._update_contract_baselines
            if update_baseline is None
            else update_baseline
        )
        if records is not None:
            source_records = list(records)
        else:
            with self._harness._lock:
                source_records = list(self._harness._network_records)
        drift = compare_traffic_against_snapshot(
            source_records,
            baseline_path,
            update_baseline=resolved_update,
        )
        breaking = [item for item in drift if item.breaking]
        passed = not (fail_on_breaking and breaking)

        if fail_on_breaking and breaking:
            with self._harness._lock:
                for item in breaking:
                    self._harness._contract_violations.append(
                        ContractViolation(
                            kind="schema_drift",
                            endpoint=item.endpoint,
                            method=item.method,
                            path=item.field_path,
                            message=item.message,
                            expected=item.previous,
                            actual=item.current,
                            severity="error",
                        )
                    )

        label = name or f"schema_snapshot:{Path(baseline_path).name}"
        if resolved_update:
            msg = f"Updated API schema snapshot baseline at {baseline_path}."
        elif passed:
            msg = (
                f"Traffic matched schema snapshot {baseline_path} "
                f"({len(drift)} non-breaking change(s))."
            )
        else:
            preview = "; ".join(item.message for item in breaking[:3])
            msg = f"Detected {len(breaking)} breaking schema drift change(s): {preview}"
        self._harness.record_assertion(
            label,
            passed=passed,
            message=msg,
            expected={"breaking_changes": 0},
            actual={
                "total_changes": len(drift),
                "breaking_changes": len(breaking),
            },
            category="contract",
        )
        return drift

    def fuzz_openapi(
        self,
        client: Any,
        spec: dict[str, Any] | str | Path,
        *,
        seed: int = 42,
        max_cases_per_endpoint: int = 12,
        include_methods: Sequence[str] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
        fail_on_5xx: bool = True,
        fail_on_secret_leak: bool = True,
        validate_responses: bool = True,
        fail_on_schema_violation: bool = True,
        spec_base_dir: str | Path | None = None,
        headers: Mapping[str, str] | None = None,
        name: str | None = None,
    ) -> FuzzReport:
        """Run deterministic ($0.00) OpenAPI fuzzing via *client* and record SARIF findings."""
        from reinwright.contracts.fuzzer import run_openapi_fuzz

        extra_headers = dict(headers) if headers else {}

        def _request_fn(
            method: str,
            path: str,
            req_headers: dict[str, str],
            json_body: Any,
        ) -> NetworkRecord:
            merged_headers = {**extra_headers, **req_headers}
            try:
                resp = client.request(
                    method,
                    path,
                    headers=merged_headers or None,
                    json=json_body,
                )
                return resp.record
            except Exception as exc:
                return NetworkRecord(
                    method=method.upper(),
                    url=f"{getattr(client, 'base_url', '')}{path}",
                    status=None,
                    failed=True,
                    failure_text=f"{type(exc).__name__}: {exc}",
                    source="api",
                    is_negative_probe=True,
                )

        with self._harness._negative_probe_scope():
            report = run_openapi_fuzz(
                _request_fn,
                spec,
                seed=seed,
                max_cases_per_endpoint=max_cases_per_endpoint,
                include_methods=include_methods,
                fail_on_5xx=fail_on_5xx,
                fail_on_secret_leak=fail_on_secret_leak,
                validate_responses=validate_responses,
                fail_on_schema_violation=fail_on_schema_violation,
                spec_base_dir=spec_base_dir,
            )
        with self._harness._lock:
            self._harness._fuzz_reports.append(report)

        label = name or f"openapi_fuzz (seed={seed}, {report.total_cases} case(s))"
        if report.passed:
            msg = (
                f"OpenAPI fuzzing passed ({report.total_cases} cases across "
                f"{len(report.endpoints_tested)} endpoint(s), 0 failures)."
            )
        else:
            msg = (
                f"OpenAPI fuzzing failed ({len(report.findings)} finding(s): "
                f"5xx={report.server_errors}, stack_traces={report.stack_trace_leaks}, "
                f"secret_leaks={report.secret_leaks})."
            )
        self._harness.record_assertion(
            label,
            passed=report.passed,
            message=msg,
            expected={"server_errors": 0, "stack_trace_leaks": 0, "secret_leaks": 0},
            actual={
                "total_cases": report.total_cases,
                "server_errors": report.server_errors,
                "stack_trace_leaks": report.stack_trace_leaks,
                "secret_leaks": report.secret_leaks,
            },
            category="security",
        )
        if report.security_findings:
            with self._harness._lock:
                self._harness._security_reports.append(
                    SecurityReport(
                        url=getattr(client, "base_url", "") or "api",
                        findings=list(report.security_findings),
                        passed=report.passed,
                    )
                )
        return report

    def collect_violations(self) -> list[ContractViolation]:
        """Collect all recorded, OpenAPI, and realtime contract violations."""
        with self._harness._lock:
            violations: list[ContractViolation] = list(self._harness._contract_violations)
            validators = list(self._harness._openapi_validators)
            network_snapshot = list(self._harness._network_records)
            ignore_http_urls = list(self._harness._ignore_http_urls)
            realtime_rules = list(self._harness._realtime_rules)
            ws_messages = list(self._harness._ws_messages)

        if validators:
            from reinwright.harness.invariants._common import _is_ignored

            checked_records = [
                rec for rec in network_snapshot if not _is_ignored(rec.url, ignore_http_urls)
            ]
            for validator in validators:
                for rec in checked_records:
                    violations.extend(validator.validate_record(rec))

        if realtime_rules:
            from reinwright.contracts.realtime import RealtimeContractMatcher

            violations.extend(RealtimeContractMatcher().evaluate(realtime_rules, ws_messages))

        return violations


__all__ = ["ContractsSubsystem"]
