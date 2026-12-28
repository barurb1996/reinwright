"""v3.1 regression tests for evaluator session_storage fast-path and lifecycle evidence build."""

from __future__ import annotations

from typing import Any

from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.harness.plugin.lifecycle import _build_evidence_with_cached_report
from reinwright.types import InvariantConfig, VerificationReport


def test_evaluator_scans_session_storage_and_skips_synthetic_evidence() -> None:
    """ZeroTrustEvaluator scans session_storage via security_a11y and no longer constructs TestEvidence."""
    import reinwright.harness.evaluator as eval_mod

    assert not hasattr(eval_mod, "TestEvidence")

    evaluator = ZeroTrustEvaluator()
    report = evaluator.evaluate(
        invariants=InvariantConfig(no_secret_leaks=True),
        network_records=[],
        network_rules=[],
        console_errors=[],
        page_errors=[],
        steps=[],
        assertions=[],
        session_storage={"auth_secret": "sk-proj-1234567890abcdef1234567890"},
    )
    assert report.passed is False
    assert any(v.rule == "no_secret_leaks" for v in report.invariant_violations)


def test_lifecycle_build_evidence_with_cached_report_does_not_monkeypatch_evaluate() -> None:
    """_build_evidence_with_cached_report must pass report= directly without monkey-patching harness.evaluate."""
    harness = AssertionHarness(test_name="test_no_monkeypatch")
    cached = VerificationReport(passed=True)
    saw_instance_override = False
    passed_report: Any = None
    orig_build = harness.build_evidence

    def _spy_build(*args: Any, **kwargs: Any) -> Any:
        nonlocal saw_instance_override, passed_report
        saw_instance_override = "evaluate" in harness.__dict__
        passed_report = kwargs.get("report")
        return orig_build(*args, **kwargs)

    harness.build_evidence = _spy_build  # type: ignore[method-assign]
    ev = _build_evidence_with_cached_report(
        harness,
        cached_report=cached,
        status=None,
        error_message=None,
        metadata={},
    )
    assert ev.test_name == "test_no_monkeypatch"
    assert passed_report is cached
    assert saw_instance_override is False, (
        "lifecycle must pass report= instead of monkey-patching harness.evaluate"
    )
