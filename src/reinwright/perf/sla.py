"""Deterministic SLA budget evaluation and performance regression diffing."""

from __future__ import annotations

from reinwright.types import LoadTestResult, PerfRegressionDiff, SLABudget


class SLAGate:
    """Evaluates a `LoadTestResult` deterministically against a `SLABudget`."""

    def evaluate(self, result: LoadTestResult, budget: SLABudget) -> LoadTestResult:
        """Return a copy of `result` annotated with `sla_passed` and `sla_violations`."""
        violations: list[str] = []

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


def compare_perf_baselines(
    baseline: LoadTestResult,
    current: LoadTestResult,
    *,
    max_p95_regression_pct: float = 20.0,
    max_rps_drop_pct: float = 20.0,
    max_error_rate_increase: float = 0.02,
) -> PerfRegressionDiff:
    """Compare current load metrics against a baseline and flag deterministic regressions."""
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

    reasons: list[str] = []
    if p95_delta_pct > max_p95_regression_pct:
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
