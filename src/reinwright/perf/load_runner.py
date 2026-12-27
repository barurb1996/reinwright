"""Lightweight in-pytest HTTP smoke-SLA gate backed by ThreadPoolExecutor and httpx.Client.

``LoadRunner`` is intentionally scoped as a lightweight, deterministic, in-process
smoke-SLA gate for pytest suites (validating p50/p90/p95/p99 latency, throughput,
and error-rate budgets under modest concurrency). It is NOT intended as a distributed
or high-concurrency load generator: for heavy, sustained, or distributed load testing,
export recorded journeys to **k6** via :func:`reinwright.perf.records_to_k6_script`
or **Locust** via :func:`reinwright.perf.records_to_locust_file`.
"""

from __future__ import annotations

import logging
import math
import threading
import time
import warnings
from collections.abc import Callable, Collection, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import httpx

from reinwright.perf.sla import SLAGate
from reinwright.types import (
    LoadProfile,
    LoadTarget,
    LoadTestConfig,
    LoadTestResult,
    SLABudget,
)

DEFAULT_EXPECTED_STATUSES: frozenset[int] = frozenset(range(200, 300))
SMOKE_SLA_MAX_RECOMMENDED_VUS: int = 50
SMOKE_SLA_MAX_RECOMMENDED_DURATION_S: float = 60.0
logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class _RequestSample:
    latency_ms: float
    status_key: str
    success: bool
    error_bucket: str | None = None


def compute_percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Compute a linearly interpolated percentile in [0, 100] from sorted values."""
    if pct < 0.0 or pct > 100.0:
        raise ValueError(f"Percentile must be between 0 and 100, got {pct}")
    n = len(sorted_values)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_values[0])

    rank = (pct / 100.0) * (n - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return float(sorted_values[lower])
    weight = rank - lower
    return float(sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight)


def _classify_status_error_bucket(status_code: int) -> str:
    """Classify an unexpected HTTP status code into a deterministic error bucket."""
    if 300 <= status_code < 400:
        return "status_3xx"
    if 400 <= status_code < 500:
        return "status_4xx"
    if 500 <= status_code < 600:
        return "status_5xx"
    if 100 <= status_code < 300:
        return f"status_{status_code // 100}xx"
    return "other_error"


def _classify_exception_error_bucket(exc: httpx.HTTPError) -> str:
    """Classify an `httpx.HTTPError` into a deterministic error bucket."""
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    if isinstance(exc, httpx.ConnectError):
        return "connect_error"
    return "other_error"


def _normalize_expected_statuses(
    expected_statuses: Collection[int] | None,
) -> frozenset[int]:
    if expected_statuses is None:
        return DEFAULT_EXPECTED_STATUSES
    normalized = frozenset(int(code) for code in expected_statuses)
    if not normalized:
        raise ValueError("expected_statuses must not be empty")
    return normalized


def _execute_request(
    client: httpx.Client,
    target: LoadTarget,
    *,
    expected_statuses: frozenset[int] = DEFAULT_EXPECTED_STATUSES,
) -> _RequestSample:
    """Execute one HTTP request and record deterministic latency, status, and error bucket."""
    kwargs: dict[str, object] = {}
    if target.headers:
        kwargs["headers"] = target.headers
    if target.json_body is not None:
        kwargs["json"] = target.json_body
    elif target.body is not None:
        kwargs["content"] = target.body

    start = time.perf_counter()
    try:
        response = client.request(target.method.upper(), target.url, **kwargs)  # type: ignore[arg-type]
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        ok = response.status_code in expected_statuses
        bucket = None if ok else _classify_status_error_bucket(response.status_code)
        return _RequestSample(
            latency_ms=elapsed_ms,
            status_key=str(response.status_code),
            success=ok,
            error_bucket=bucket,
        )
    except httpx.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return _RequestSample(
            latency_ms=elapsed_ms,
            status_key="error",
            success=False,
            error_bucket=_classify_exception_error_bucket(exc),
        )


class _NonClosingTransport(httpx.BaseTransport):
    """Thread-safe proxy preventing per-worker `httpx.Client.close()` from closing a shared transport."""

    def __init__(
        self,
        inner: httpx.BaseTransport,
        lock: threading.Lock | None = None,
    ) -> None:
        self._inner = inner
        self._lock = lock

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if self._lock is not None:
            with self._lock:
                return self._inner.handle_request(request)
        return self._inner.handle_request(request)

    def close(self) -> None:
        return None


class LoadRunner:
    """Lightweight in-process pytest smoke-SLA gate backed by ``httpx.Client``.

    Designed for fast, deterministic in-pytest smoke performance & SLA assertions
    (up to :data:`SMOKE_SLA_MAX_RECOMMENDED_VUS` virtual users and
    :data:`SMOKE_SLA_MAX_RECOMMENDED_DURATION_S` seconds). For sustained, high-concurrency,
    or distributed load testing, delegate to **k6** (``records_to_k6_script()``) or
    **Locust** (``records_to_locust_file()``).
    """

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        transport_factory: Callable[[], httpx.BaseTransport] | None = None,
        expected_statuses: Collection[int] | None = None,
        lock_shared_transport: bool = True,
    ) -> None:
        if transport is not None and transport_factory is not None:
            raise ValueError("Specify either 'transport' or 'transport_factory', not both.")
        self._transport = transport
        self._transport_factory = transport_factory
        self._expected_statuses = _normalize_expected_statuses(expected_statuses)
        needs_lock = (
            transport is not None
            and lock_shared_transport
            and not isinstance(transport, httpx.HTTPTransport)
        )
        self._transport_lock: threading.Lock | None = threading.Lock() if needs_lock else None

    @property
    def serializes_requests(self) -> bool:
        """Return True when a shared-transport lock serializes worker requests to concurrency=1."""
        return self._transport_lock is not None

    def _build_client(self, timeout_s: float) -> httpx.Client:
        if self._transport_factory is not None:
            return httpx.Client(transport=self._transport_factory(), timeout=timeout_s)
        transport = (
            _NonClosingTransport(self._transport, self._transport_lock)
            if self._transport is not None
            else None
        )
        return httpx.Client(transport=transport, timeout=timeout_s)

    def _run_fixed_iterations(
        self,
        targets: Sequence[LoadTarget],
        cfg: LoadTestConfig,
        expected_statuses: frozenset[int],
    ) -> list[_RequestSample]:
        total_iters = cfg.iterations if cfg.iterations is not None else cfg.vus
        base_count, remainder = divmod(total_iters, cfg.vus)

        def _worker(worker_idx: int) -> list[_RequestSample]:
            iters = base_count + (1 if worker_idx < remainder else 0)
            if iters <= 0:
                return []
            samples: list[_RequestSample] = []
            target_idx = worker_idx % len(targets)
            with self._build_client(cfg.timeout_s) as client:
                for _ in range(iters):
                    samples.append(
                        _execute_request(
                            client,
                            targets[target_idx],
                            expected_statuses=expected_statuses,
                        )
                    )
                    target_idx = (target_idx + 1) % len(targets)
            return samples

        results: list[_RequestSample] = []
        with ThreadPoolExecutor(max_workers=cfg.vus) as pool:
            for worker_samples in pool.map(_worker, range(cfg.vus)):
                results.extend(worker_samples)
        return results

    def _run_constant_vus(
        self,
        targets: Sequence[LoadTarget],
        cfg: LoadTestConfig,
        expected_statuses: frozenset[int],
    ) -> list[_RequestSample]:
        deadline = time.perf_counter() + cfg.duration_s

        def _worker(worker_idx: int) -> list[_RequestSample]:
            samples: list[_RequestSample] = []
            target_idx = worker_idx % len(targets)
            with self._build_client(cfg.timeout_s) as client:
                while True:
                    samples.append(
                        _execute_request(
                            client,
                            targets[target_idx],
                            expected_statuses=expected_statuses,
                        )
                    )
                    target_idx = (target_idx + 1) % len(targets)
                    if time.perf_counter() >= deadline:
                        break
            return samples

        results: list[_RequestSample] = []
        with ThreadPoolExecutor(max_workers=cfg.vus) as pool:
            for worker_samples in pool.map(_worker, range(cfg.vus)):
                results.extend(worker_samples)
        return results

    def _run_ramp_up(
        self,
        targets: Sequence[LoadTarget],
        cfg: LoadTestConfig,
        expected_statuses: frozenset[int],
    ) -> list[_RequestSample]:
        start_time = time.perf_counter()
        deadline = start_time + cfg.duration_s
        ramp_window = cfg.ramp_up_s if cfg.ramp_up_s > 0.0 else cfg.duration_s * 0.5
        ramp_window = min(ramp_window, cfg.duration_s)

        def _worker(worker_idx: int) -> list[_RequestSample]:
            if cfg.vus > 1 and ramp_window > 0.0:
                delay = (worker_idx / cfg.vus) * ramp_window
                target_start = start_time + delay
                remaining_to_start = target_start - time.perf_counter()
                if remaining_to_start > 0.0:
                    time.sleep(min(remaining_to_start, max(0.0, deadline - time.perf_counter())))

            samples: list[_RequestSample] = []
            target_idx = worker_idx % len(targets)
            with self._build_client(cfg.timeout_s) as client:
                while time.perf_counter() < deadline or (worker_idx == 0 and not samples):
                    samples.append(
                        _execute_request(
                            client,
                            targets[target_idx],
                            expected_statuses=expected_statuses,
                        )
                    )
                    target_idx = (target_idx + 1) % len(targets)
                    if time.perf_counter() >= deadline:
                        break
            return samples

        results: list[_RequestSample] = []
        with ThreadPoolExecutor(max_workers=cfg.vus) as pool:
            for worker_samples in pool.map(_worker, range(cfg.vus)):
                results.extend(worker_samples)
        return results

    def _run_spike(
        self,
        targets: Sequence[LoadTarget],
        cfg: LoadTestConfig,
        expected_statuses: frozenset[int],
    ) -> list[_RequestSample]:
        start_time = time.perf_counter()
        deadline = start_time + cfg.duration_s
        base_vus = max(1, cfg.vus // 4)
        spike_start = start_time + cfg.duration_s * 0.25
        spike_end = start_time + cfg.duration_s * 0.75

        def _worker(worker_idx: int) -> list[_RequestSample]:
            is_burst = worker_idx >= base_vus
            if is_burst:
                wait_s = spike_start - time.perf_counter()
                if wait_s > 0.0:
                    time.sleep(wait_s)
                worker_deadline = spike_end
            else:
                worker_deadline = deadline

            samples: list[_RequestSample] = []
            target_idx = worker_idx % len(targets)
            with self._build_client(cfg.timeout_s) as client:
                while time.perf_counter() < worker_deadline or (
                    (worker_idx == 0 or is_burst) and not samples
                ):
                    samples.append(
                        _execute_request(
                            client,
                            targets[target_idx],
                            expected_statuses=expected_statuses,
                        )
                    )
                    target_idx = (target_idx + 1) % len(targets)
                    if time.perf_counter() >= worker_deadline:
                        break
            return samples

        results: list[_RequestSample] = []
        with ThreadPoolExecutor(max_workers=cfg.vus) as pool:
            for worker_samples in pool.map(_worker, range(cfg.vus)):
                results.extend(worker_samples)
        return results

    def run(
        self,
        targets: Sequence[LoadTarget] | LoadTarget,
        config: LoadTestConfig | None = None,
        *,
        sla: SLABudget | None = None,
        name: str = "load_test",
        expected_statuses: Collection[int] | None = None,
    ) -> LoadTestResult:
        """Run an in-process smoke-SLA check across one or more targets and return percentiles.

        Emits a :class:`UserWarning` when ``config.vus`` exceeds
        :data:`SMOKE_SLA_MAX_RECOMMENDED_VUS` or ``config.duration_s`` exceeds
        :data:`SMOKE_SLA_MAX_RECOMMENDED_DURATION_S`, recommending delegation to k6
        (``records_to_k6_script()``) or Locust (``records_to_locust_file()``), while
        still executing deterministically and failing closed on empty runs or SLA
        violations.
        """
        target_list = [targets] if isinstance(targets, LoadTarget) else list(targets)
        if not target_list:
            raise ValueError("LoadRunner.run requires at least one LoadTarget")

        resolved_expected = (
            _normalize_expected_statuses(expected_statuses)
            if expected_statuses is not None
            else self._expected_statuses
        )
        cfg = config or LoadTestConfig()
        exceeded_bounds: list[str] = []
        if cfg.vus > SMOKE_SLA_MAX_RECOMMENDED_VUS:
            exceeded_bounds.append(f"vus={cfg.vus} > {SMOKE_SLA_MAX_RECOMMENDED_VUS}")
        if cfg.duration_s > SMOKE_SLA_MAX_RECOMMENDED_DURATION_S:
            exceeded_bounds.append(
                f"duration_s={cfg.duration_s} > {SMOKE_SLA_MAX_RECOMMENDED_DURATION_S}"
            )
        if exceeded_bounds:
            smoke_warn_msg = (
                "LoadRunner is scoped as a lightweight in-pytest smoke-SLA gate "
                f"({', '.join(exceeded_bounds)} exceeds recommended smoke-SLA bounds: "
                f"vus <= {SMOKE_SLA_MAX_RECOMMENDED_VUS}, "
                f"duration_s <= {SMOKE_SLA_MAX_RECOMMENDED_DURATION_S}s). "
                "For heavy, sustained, or distributed load testing, delegate to k6 via "
                "records_to_k6_script() or Locust via records_to_locust_file()."
            )
            logger.warning(smoke_warn_msg)
            warnings.warn(smoke_warn_msg, UserWarning, stacklevel=2)
        if self._transport_lock is not None and cfg.vus > 1:
            warn_msg = (
                f"LoadRunner is configured with a shared transport and lock_shared_transport=True, "
                f"which serializes all {cfg.vus} virtual users to effective concurrency=1. "
                "Pass transport_factory=... for isolated per-worker transports or set "
                "lock_shared_transport=False if the shared transport is thread-safe."
            )
            logger.warning(warn_msg)
            warnings.warn(warn_msg, RuntimeWarning, stacklevel=2)
        wall_start = time.perf_counter()

        if cfg.profile == LoadProfile.FIXED_ITERATIONS:
            samples = self._run_fixed_iterations(target_list, cfg, resolved_expected)
        elif cfg.profile == LoadProfile.RAMP_UP:
            samples = self._run_ramp_up(target_list, cfg, resolved_expected)
        elif cfg.profile == LoadProfile.SPIKE:
            samples = self._run_spike(target_list, cfg, resolved_expected)
        else:
            samples = self._run_constant_vus(target_list, cfg, resolved_expected)

        wall_s = max(time.perf_counter() - wall_start, 1e-9)
        wall_ms = wall_s * 1000.0

        total_requests = len(samples)
        success_count = sum(1 for s in samples if s.success)
        error_count = total_requests - success_count
        error_rate = (error_count / total_requests) if total_requests > 0 else 0.0
        rps = (total_requests / wall_s) if total_requests > 0 else 0.0

        status_counts: dict[str, int] = {}
        error_buckets: dict[str, int] = {}
        for sample in samples:
            status_counts[sample.status_key] = status_counts.get(sample.status_key, 0) + 1
            if sample.error_bucket is not None:
                error_buckets[sample.error_bucket] = error_buckets.get(sample.error_bucket, 0) + 1

        latencies = sorted(s.latency_ms for s in samples)
        if latencies:
            min_ms = latencies[0]
            max_ms = latencies[-1]
            mean_ms = sum(latencies) / len(latencies)
            p50_ms = compute_percentile(latencies, 50.0)
            p90_ms = compute_percentile(latencies, 90.0)
            p95_ms = compute_percentile(latencies, 95.0)
            p99_ms = compute_percentile(latencies, 99.0)
        else:
            min_ms = max_ms = mean_ms = p50_ms = p90_ms = p95_ms = p99_ms = 0.0

        result = LoadTestResult(
            name=name,
            profile=cfg.profile,
            total_requests=total_requests,
            success_count=success_count,
            error_count=error_count,
            error_rate=error_rate,
            rps=rps,
            duration_ms=wall_ms,
            min_ms=min_ms,
            max_ms=max_ms,
            mean_ms=mean_ms,
            p50_ms=p50_ms,
            p90_ms=p90_ms,
            p95_ms=p95_ms,
            p99_ms=p99_ms,
            status_counts=status_counts,
            error_buckets=error_buckets,
        )

        if sla is not None:
            result = SLAGate().evaluate(result, sla)
        return result
