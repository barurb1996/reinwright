"""Network chaos, upstream fault injection, and concurrent idempotency probes subsystem."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import ZeroTrustViolationError
from reinwright.redaction import redact_inline_secrets, redact_url
from reinwright.types import IdempotencyReport

if TYPE_CHECKING:
    from reinwright.core.chaos import ChaosProfile, NetworkChaosController
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.upstream_mock import UpstreamChaosProfile, UpstreamMockServer

_HARNESS_CHAOS_CONTROLLER_CLS: type[Any] | None = None


def _get_harness_chaos_controller_cls() -> type[Any]:
    """Lazily construct the NetworkChaosController subclass on first chaos use."""
    global _HARNESS_CHAOS_CONTROLLER_CLS
    if _HARNESS_CHAOS_CONTROLLER_CLS is not None:
        return _HARNESS_CHAOS_CONTROLLER_CLS

    from reinwright.core.chaos import ChaosConfig, NetworkChaosController

    class _HarnessChaosController(NetworkChaosController):
        """NetworkChaosController bound to an AssertionHarness negative-probe scope."""

        def __init__(
            self,
            target: Any,
            config: ChaosConfig,
            *,
            harness: AssertionHarness,
            sleep_fn: Callable[[float], None] | None = None,
        ) -> None:
            super().__init__(target, config, sleep_fn=sleep_fn)
            self._harness = harness
            self._probe_rule_token: int | None = None

        def activate(self) -> NetworkChaosController:
            result = super().activate()
            with self._harness._lock:
                if self.active and self._probe_rule_token is None:
                    self._probe_rule_token = self._harness._push_negative_probe_rule(
                        self.config.url_pattern
                    )
            return result

        def deactivate(self) -> None:
            try:
                super().deactivate()
            finally:
                with self._harness._lock:
                    if self._probe_rule_token is not None:
                        self._harness._pop_negative_probe_rule(self._probe_rule_token)
                        self._probe_rule_token = None

    _HARNESS_CHAOS_CONTROLLER_CLS = _HarnessChaosController
    return _HARNESS_CHAOS_CONTROLLER_CLS


class ChaosSubsystem:
    """Lazily-instantiated chaos simulation, upstream mocking, and idempotency subsystem."""

    def __init__(self, harness: AssertionHarness) -> None:
        self._harness = harness

    @property
    def idempotency_reports(self) -> list[IdempotencyReport]:
        """Return all recorded concurrent idempotency probe reports."""
        return self._harness.idempotency_reports

    def simulate_network(
        self,
        *,
        profile: ChaosProfile,
        url_pattern: str = "**/*",
        seed: int = 42,
        failure_rate: float = 0.5,
        status_code: int = 503,
        min_ms: int = 100,
        max_ms: int = 600,
        latency_ms: int = 400,
        download_kbps: float = 400.0,
        upload_kbps: float = 150.0,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> NetworkChaosController:
        """Return a deterministic network chaos context manager bound to the active browser."""
        from reinwright.core.chaos import ChaosConfig

        driver = self._harness._require_driver()
        config = ChaosConfig(
            profile=profile,
            url_pattern=url_pattern,
            seed=seed,
            failure_rate=failure_rate,
            status_code=status_code,
            min_ms=min_ms,
            max_ms=max_ms,
            latency_ms=latency_ms,
            download_kbps=download_kbps,
            upload_kbps=upload_kbps,
        )
        controller_cls = _get_harness_chaos_controller_cls()
        controller: NetworkChaosController = controller_cls(
            driver,
            config,
            harness=self._harness,
            sleep_fn=sleep_fn,
        )
        return controller

    def mock_upstream(
        self,
        *,
        profile: UpstreamChaosProfile = "ok",
        seed: int = 42,
        failure_rate: float | None = None,
        delay_ms: int = 250,
        min_ms: int = 50,
        max_ms: int = 200,
        retry_after_s: int = 1,
        status_code: int = 503,
        host: str = "127.0.0.1",
        port: int = 0,
        max_body_bytes: int = 10 * 1024 * 1024,
        socket_timeout: float = 10.0,
    ) -> UpstreamMockServer:
        """Create a local stdlib :class:`UpstreamMockServer` with deterministic chaos profiles."""
        from reinwright.harness.upstream_mock import UpstreamMockServer

        return UpstreamMockServer(
            profile=profile,
            seed=seed,
            failure_rate=failure_rate,
            delay_ms=delay_ms,
            min_ms=min_ms,
            max_ms=max_ms,
            retry_after_s=retry_after_s,
            status_code=status_code,
            host=host,
            port=port,
            max_body_bytes=max_body_bytes,
            socket_timeout=socket_timeout,
        )

    def _record_idempotency_report(
        self,
        report: IdempotencyReport,
        *,
        method: str,
        path: str,
        concurrency: int,
        name: str | None = None,
    ) -> IdempotencyReport:
        safe_path = redact_inline_secrets(redact_url(path))
        safe_report = report.model_copy(
            update={
                "path": redact_inline_secrets(redact_url(report.path)),
                "message": redact_inline_secrets(report.message),
                "unique_ids": [redact_inline_secrets(uid) for uid in report.unique_ids],
                "idempotency_key": (
                    redact_inline_secrets(report.idempotency_key)
                    if report.idempotency_key is not None
                    else None
                ),
            }
        )
        with self._harness._lock:
            self._harness._idempotency_reports.append(safe_report)
        self._harness.record_assertion(
            redact_inline_secrets(name)
            if name is not None
            else f"idempotency:{method.upper()} {safe_path}",
            passed=safe_report.passed,
            message=safe_report.message,
            expected={"concurrency": concurrency, "duplicate_ids_detected": False},
            actual={
                "statuses": safe_report.statuses,
                "unique_ids": safe_report.unique_ids,
                "duplicate_ids_detected": safe_report.duplicate_ids_detected,
                "state_check_passed": safe_report.state_check_passed,
            },
            category="api",
        )
        return safe_report

    def expect_idempotent(
        self,
        client: Any,
        method: str,
        path: str,
        *,
        concurrency: int = 5,
        json_body: Any = None,
        headers: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
        id_json_path: str | None = "id",
        state_check: Callable[[], bool] | None = None,
        allowed_statuses: set[int] | None = None,
        name: str | None = None,
        fail_fast: bool = False,
    ) -> IdempotencyReport:
        """Probe concurrent idempotency/race behavior and record the deterministic verdict."""
        from reinwright.api.security_probes import run_idempotency_probe

        with self._harness._negative_probe_scope(url_pattern=path, cross_thread=True):
            report = run_idempotency_probe(
                client,
                method,
                path,
                concurrency=concurrency,
                json_body=json_body,
                headers=headers,
                idempotency_key=idempotency_key,
                id_json_path=id_json_path,
                state_check=state_check,
                allowed_statuses=allowed_statuses,
            )
        safe_report = self._record_idempotency_report(
            report, method=method, path=path, concurrency=concurrency, name=name
        )
        if fail_fast and not safe_report.passed:
            from reinwright.harness._harness_helpers import _strip_unfired_network_results

            ver_report = _strip_unfired_network_results(self._harness.evaluate())
            raise ZeroTrustViolationError(
                self._harness._format_failure_report(ver_report), report=ver_report
            )
        return safe_report


__all__ = ["ChaosSubsystem"]
