"""v3.1 regression tests for journey_bridge env placeholders, evaluator fast-path, and lifecycle."""

from __future__ import annotations

import ast
from typing import Any

import pytest

from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.harness.plugin.lifecycle import _build_evidence_with_cached_report
from reinwright.perf.journey_bridge import records_to_k6_script, records_to_locust_file
from reinwright.types import InvariantConfig, NetworkRecord, VerificationReport


def test_k6_and_locust_replace_redacted_placeholders_with_env_vars_and_add_correlation_todo() -> None:
    """Generated k6/Locust scripts must use env-var placeholders instead of literal '[REDACTED]' and annotate mutations."""
    records = [
        NetworkRecord(
            method="GET",
            url="https://api.shop.test/v1/orders?api_key=[REDACTED]&page=1",
            status=200,
            resource_type="fetch",
            request_headers={"authorization": "Bearer [REDACTED]"},
        ),
        NetworkRecord(
            method="POST",
            url="https://api.shop.test/v1/login",
            status=200,
            resource_type="fetch",
            request_headers={"content-type": "application/json"},
            request_body={"email": "ada@example.test", "password": "SuperSecretPassword99!"},
        ),
        NetworkRecord(
            method="POST",
            url="https://api.shop.test/v1/form-login",
            status=200,
            resource_type="fetch",
            request_headers={"content-type": "application/x-www-form-urlencoded"},
            request_body="username=ada&password=SuperSecretFormPass99!",
        ),
    ]

    k6_script = records_to_k6_script(records)
    assert "[REDACTED]" not in k6_script
    assert "SuperSecretPassword99!" not in k6_script
    assert "SuperSecretFormPass99!" not in k6_script
    assert "__ENV." in k6_script
    assert "TODO: correlate dynamic IDs" in k6_script

    locust_script = records_to_locust_file(records)
    ast.parse(locust_script)
    assert "[REDACTED]" not in locust_script
    assert "SuperSecretPassword99!" not in locust_script
    assert "SuperSecretFormPass99!" not in locust_script
    assert "import os" in locust_script
    assert "os.environ.get(" in locust_script
    assert "TODO: correlate dynamic IDs" in locust_script


def test_evaluator_scans_session_storage_and_skips_synthetic_evidence_when_no_plugins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ZeroTrustEvaluator scans session_storage via security_a11y and skips TestEvidence construction when 0 plugins."""
    constructed = 0
    import reinwright.harness.evaluator as eval_mod

    orig_cls = eval_mod.TestEvidence

    def _counting_evidence(*args: Any, **kwargs: Any) -> Any:
        nonlocal constructed
        constructed += 1
        return orig_cls(*args, **kwargs)

    monkeypatch.setattr("reinwright.plugins.get_plugins", lambda: ())
    monkeypatch.setattr(eval_mod, "TestEvidence", _counting_evidence)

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
    assert constructed == 0, "ZeroTrustEvaluator must skip synthetic TestEvidence allocation when get_plugins() is empty"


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
    assert saw_instance_override is False, "lifecycle must pass report= instead of monkey-patching harness.evaluate"
