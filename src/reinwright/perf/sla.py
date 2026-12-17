"""Deterministic SLA budget evaluation and performance regression diffing."""

from __future__ import annotations

from dataclasses import dataclass

from reinwright.types import LoadTestResult, PerfRegressionDiff, SLABudget, WebVitalsReport

DEFAULT_MAX_LCP_MS: float = 2500.0
DEFAULT_MAX_CLS: float = 0.1
DEFAULT_MAX_INP_MS: float = 200.0
DEFAULT_MAX_TTFB_MS: float = 800.0


@dataclass(frozen=True, slots=True)
class WebVitalsSLAResult:
    """Deterministic SLA evaluation result for a `WebVitalsReport`."""

    passed: bool
    violations: list[str]
    checked_metrics: dict[str, float | None]
    thresholds: dict[str, float | None]


def evaluate_web_vitals(
    report: WebVitalsReport,
    *,
    max_lcp_ms: float | None = DEFAULT_MAX_LCP_MS,
    max_cls: float | None = DEFAULT_MAX_CLS,
    max_inp_ms: float | None = DEFAULT_MAX_INP_MS,
    max_ttfb_ms: float | None = DEFAULT_MAX_TTFB_MS,
    max_fcp_ms: float | None = None,
    require_metrics: bool = False,
) -> WebVitalsSLAResult:
    """Evaluate a `WebVitalsReport` against deterministic Core Web Vitals thresholds.

    Defaults follow Google's Core Web Vitals "Good" budgets:
    ``LCP <= 2500ms``, ``CLS <= 0.1``, ``INP <= 200ms``, and ``TTFB <= 800ms``.
    Pass ``None`` for any metric threshold to skip checking that metric.
    """
    violations: list[str] = []
    checks: tuple[tuple[str, float | None, float | None, str], ...] = (
        ("lcp_ms", report.lcp_ms, max_lcp_ms, "ms"),
        ("cls", report.cls, max_cls, ""),
        ("inp_ms", report.inp_ms, max_inp_ms, "ms"),
        ("ttfb_ms", report.ttfb_ms, max_ttfb_ms, "ms"),
        ("fcp_ms", report.fcp_ms, max_fcp_ms, "ms"),
    )

    checked_metrics: dict[str, float | None] = {}
    thresholds: dict[str, float | None] = {}

    for metric_name, actual, limit, unit in checks:
        if limit is None:
            continue
        checked_metrics[metric_name] = actual
        thresholds[metric_name] = limit
        if actual is None:
            if require_metrics:
                violations.append(
                    f"{metric_name} metric was missing (required <= {limit:.4g}{unit})"
                )
            continue
        if actual > limit:
            if unit:
                violations.append(
                    f"{metric_name} {actual:.2f}{unit} exceeded budget {limit:.2f}{unit}"
                )
            else:
                violations.append(f"{metric_name} {actual:.4f} exceeded budget {limit:.4f}")

    return WebVitalsSLAResult(
        passed=len(violations) == 0,
        violations=violations,
        checked_metrics=checked_metrics,
        thresholds=thresholds,
    )


class SLAGate:
    """Evaluates a `LoadTestResult` deterministically against a `SLABudget`."""

    def __init__(self, *, allow_empty: bool = False) -> None:
        self.allow_empty = allow_empty

    def evaluate(
        self,
        result: LoadTestResult,
        budget: SLABudget,
        *,
        allow_empty: bool | None = None,
    ) -> LoadTestResult:
        """Return a copy of `result` annotated with `sla_passed` and `sla_violations`."""
        effective_allow_empty = self.allow_empty if allow_empty is None else allow_empty
        violations: list[str] = []

        if result.total_requests == 0 and not effective_allow_empty:
            violations.append(
                "empty load test run: total_requests == 0 "
                "(pass allow_empty=True to permit empty runs)"
            )

        if budget.max_p50_ms is not None and result.p50_ms > budget.max_p50_ms:
            violations.append(
                f"p50 latency {result.p50_ms:.2f}ms exceeded budget {budget.max_p50_ms:.2f}ms"
            )
        if budget.max_p90_ms is not None and result.p90_ms > budget.max_p90_ms:
            violations.append(
                f"p90 latency {result.p90_ms:.2f}ms exceeded budget {budget.max_p90_ms:.2f}ms"
            )
        if budget.max_p95_ms is not None and result.p95_ms > budget.max_p95_ms:
            violations.append(
                f"p95 latency {result.p95_ms:.2f}ms exceeded budget {budget.max_p95_ms:.2f}ms"
            )
        if budget.max_p99_ms is not None and result.p99_ms > budget.max_p99_ms:
            violations.append(
                f"p99 latency {result.p99_ms:.2f}ms exceeded budget {budget.max_p99_ms:.2f}ms"
            )
        if budget.max_error_rate is not None and result.error_rate > budget.max_error_rate:
            violations.append(
                f"error rate {result.error_rate:.4f} exceeded budget {budget.max_error_rate:.4f}"
            )
        if budget.min_rps is not None and result.rps < budget.min_rps:
            violations.append(
                f"throughput {result.rps:.2f} rps fell below minimum {budget.min_rps:.2f} rps"
            )

        return result.model_copy(
            update={
                "sla_passed": len(violations) == 0,
                "sla_violations": violations,
            }
        )

    def evaluate_web_vitals(
        self,
        report: WebVitalsReport,
        *,
        max_lcp_ms: float | None = DEFAULT_MAX_LCP_MS,
        max_cls: float | None = DEFAULT_MAX_CLS,
        max_inp_ms: float | None = DEFAULT_MAX_INP_MS,
        max_ttfb_ms: float | None = DEFAULT_MAX_TTFB_MS,
        max_fcp_ms: float | None = None,
        require_metrics: bool = False,
    ) -> WebVitalsSLAResult:
        """Evaluate a `WebVitalsReport` against Core Web Vitals SLA thresholds."""
        return evaluate_web_vitals(
            report,
            max_lcp_ms=max_lcp_ms,
            max_cls=max_cls,
            max_inp_ms=max_inp_ms,
            max_ttfb_ms=max_ttfb_ms,
            max_fcp_ms=max_fcp_ms,
            require_metrics=require_metrics,
        )


def compare_perf_baselines(
    baseline: LoadTestResult,
    current: LoadTestResult,
    *,
    max_p95_regression_pct: float = 20.0,
    max_rps_drop_pct: float = 20.0,
    max_error_rate_increase: float = 0.02,
    absolute_floor_ms: float = 1.0,
) -> PerfRegressionDiff:
    """Compare current load metrics against a baseline and flag deterministic regressions.

    ``absolute_floor_ms`` prevents microsecond/sub-millisecond jitter on ultra-fast
    endpoints from triggering false percentage regressions when the absolute p95
    increase (``current.p95_ms - baseline.p95_ms``) is within the floor.
    """
    if absolute_floor_ms < 0.0:
        raise ValueError(f"absolute_floor_ms must be >= 0, got {absolute_floor_ms}")

    if baseline.p95_ms > 0.0:
        p95_delta_pct = ((current.p95_ms - baseline.p95_ms) / baseline.p95_ms) * 100.0
    elif current.p95_ms > 0.0:
        p95_delta_pct = 100.0
    else:
        p95_delta_pct = 0.0

    if baseline.rps > 0.0:
        rps_delta_pct = ((current.rps - baseline.rps) / baseline.rps) * 100.0
    elif current.rps > 0.0:
        rps_delta_pct = 100.0
    else:
        rps_delta_pct = 0.0

    p95_delta_ms = current.p95_ms - baseline.p95_ms

    reasons: list[str] = []
    if p95_delta_pct > max_p95_regression_pct and p95_delta_ms > absolute_floor_ms:
        reasons.append(
            f"p95 latency regressed by {p95_delta_pct:.2f}% "
            f"({baseline.p95_ms:.2f}ms -> {current.p95_ms:.2f}ms, "
            f"limit +{max_p95_regression_pct:.2f}%)"
        )

    if rps_delta_pct < -max_rps_drop_pct:
        reasons.append(
            f"throughput dropped by {-rps_delta_pct:.2f}% "
            f"({baseline.rps:.2f} -> {current.rps:.2f} rps, "
            f"limit -{max_rps_drop_pct:.2f}%)"
        )

    error_rate_delta = current.error_rate - baseline.error_rate
    if error_rate_delta > max_error_rate_increase:
        reasons.append(
            f"error rate increased by {error_rate_delta:.4f} "
            f"({baseline.error_rate:.4f} -> {current.error_rate:.4f}, "
            f"limit +{max_error_rate_increase:.4f})"
        )

    return PerfRegressionDiff(
        baseline_p95_ms=baseline.p95_ms,
        current_p95_ms=current.p95_ms,
        p95_delta_pct=round(p95_delta_pct, 4),
        baseline_rps=baseline.rps,
        current_rps=current.rps,
        rps_delta_pct=round(rps_delta_pct, 4),
        baseline_error_rate=baseline.error_rate,
        current_error_rate=current.error_rate,
        regressed=len(reasons) > 0,
        reasons=reasons,
    )
