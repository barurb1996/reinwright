"""Unit tests for the Reinwright Plugin API (`reinwright.plugins`)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from reinwright.core.providers.base import build_action_system_prompt
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.plugins import (
    PLUGIN_ENTRY_POINT_GROUP,
    BaseReinwrightPlugin,
    PluginHTMLSection,
    PluginSARIFEntry,
    ReinwrightPlugin,
    clear_registered_plugins,
    collect_plugin_extensions,
    collect_plugin_sarif_entries,
    discover_plugins,
    evaluate_plugin_invariants,
    get_platform_driver_factory,
    get_plugin_prompt_addenda,
    get_plugins,
    list_registered_platforms,
    register_plugin,
    render_plugin_html_sections,
    unregister_plugin,
)
from reinwright.reporter.html_report import render_html_report
from reinwright.reporter.sarif import render_sarif_report
from reinwright.types import (
    InvariantConfig,
    InvariantViolation,
    PageSnapshot,
    StepRecord,
    TestEvidence,
    VerificationReport,
)


class _SamplePlugin(BaseReinwrightPlugin):
    name = "sample-ext"
    version = "1.2.3"

    @property
    def platforms(self) -> Mapping[str, Callable[..., Any]]:  # type: ignore[override]
        return {"custom_os": lambda **_kw: {"driver": "custom"}}

    def collect_evidence_extensions(
        self,
        driver: Any,
        existing_extensions: Mapping[str, Any],
    ) -> dict[str, Any]:
        return {"sample": {"driver_seen": driver is not None, "count": 42}}

    def evaluate_invariants(
        self,
        evidence: TestEvidence,
        config: InvariantConfig,
    ) -> list[InvariantViolation]:
        if config.plugin_options.get("sample", {}).get("fail"):
            return [
                InvariantViolation(
                    rule="sample_rule",
                    message="sample plugin violation",
                )
            ]
        if evidence.extensions.get("sample", {}).get("trigger_fail"):
            return [
                InvariantViolation(
                    rule="sample_rule",
                    message="triggered via extension",
                )
            ]
        return []

    def render_html_sections(self, evidence: TestEvidence) -> list[PluginHTMLSection]:
        if "sample" not in evidence.extensions:
            return []
        return [
            PluginHTMLSection(
                section_id="sample-body",
                title="Sample Body",
                html='<section class="evidence-section"><p>Body Ext OK</p></section>',
                placement="body",
            ),
            PluginHTMLSection(
                section_id="sample-tab",
                title="Sample Tab",
                html='<section class="evidence-section"><p>Tab Ext OK</p></section>',
                placement="tab",
                badge_count=3,
            ),
        ]

    def map_sarif_results(self, evidence: TestEvidence) -> list[PluginSARIFEntry]:
        if "sample" not in evidence.extensions:
            return []
        return [
            PluginSARIFEntry(
                rule_id="sample/check",
                rule_name="sample_check",
                short_description="Sample plugin SARIF rule",
                message="Sample SARIF message",
                level="warning",
                tags=["sample"],
                uri="tests/test_sample.py",
                properties={"category": "sample"},
            )
        ]

    def prompt_addendum(self, snapshot: PageSnapshot | None = None) -> str | None:
        if snapshot is not None and snapshot.url.startswith("custom://"):
            return "Use custom gestures."
        return None


@pytest.fixture(autouse=True)
def _reset_plugins(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr("reinwright.plugins.entry_points", lambda **_kw: ())
    clear_registered_plugins()
    discover_plugins(reload=True)
    yield
    clear_registered_plugins()


def test_registry_register_unregister_and_protocol_conformance() -> None:
    plugin = _SamplePlugin()
    assert isinstance(plugin, ReinwrightPlugin)

    register_plugin(plugin)
    assert plugin in get_plugins()
    assert "custom_os" in list_registered_platforms()
    assert get_platform_driver_factory("CUSTOM_OS") is not None
    assert get_platform_driver_factory("nonexistent") is None

    unregister_plugin("sample-ext")
    assert get_plugins() == ()
    assert list_registered_platforms() == ()


def test_entry_point_discovery_loads_class_and_ignores_broken_plugin() -> None:
    class _GoodEP:
        name = "good"

        def load(self) -> type[_SamplePlugin]:
            return _SamplePlugin

    class _BadEP:
        name = "bad"

        def load(self) -> Any:
            raise RuntimeError("broken import")

    def _fake_entry_points(*, group: str) -> list[Any]:
        assert group == PLUGIN_ENTRY_POINT_GROUP
        return [_BadEP(), _GoodEP()]

    with patch("reinwright.plugins.entry_points", side_effect=_fake_entry_points):
        found = discover_plugins(reload=True)

    assert len(found) == 1
    assert found[0].name == "sample-ext"


def test_extensions_invariants_html_sarif_and_prompt_hooks() -> None:
    register_plugin(_SamplePlugin())

    merged = collect_plugin_extensions(object(), {"sample": {"existing": True}})
    assert merged["sample"] == {"existing": True, "driver_seen": True, "count": 42}

    ev = TestEvidence(
        test_name="tests/test_sample.py::test_plugin",
        extensions={"sample": {"trigger_fail": True}},
    )
    viols = evaluate_plugin_invariants(ev, InvariantConfig())
    assert [v.rule for v in viols] == ["sample_rule"]

    sections = render_plugin_html_sections(ev)
    assert len(sections) == 2
    html = render_html_report([ev])
    assert "Body Ext OK" in html
    assert "Tab Ext OK" in html
    assert "Sample Tab" in html

    sarif_entries = collect_plugin_sarif_entries(ev)
    assert len(sarif_entries) == 1
    sarif = render_sarif_report([ev])
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "sample/check" in rule_ids

    custom_snap = PageSnapshot(url="custom://screen/home")
    web_snap = PageSnapshot(url="https://example.com")
    assert get_plugin_prompt_addenda(custom_snap) == ["Use custom gestures."]
    assert "Use custom gestures." in build_action_system_prompt(custom_snap)
    assert "Use custom gestures." not in build_action_system_prompt(web_snap)


def test_harness_extensions_and_plugin_options_round_trip() -> None:
    register_plugin(_SamplePlugin())
    harness = AssertionHarness(test_name="tests/test_sample.py::test_harness")
    harness.set_extension("sample", {"trigger_fail": False})
    harness.invariants(plugin_options={"sample": {"fail": True}})
    assert harness.get_extension("sample") == {"trigger_fail": False}

    report = harness.evaluate()
    assert not report.passed
    assert any(v.rule == "sample_rule" for v in report.invariant_violations)

    ev = harness.build_evidence(report=report)
    assert ev.extensions["sample"] == {
        "trigger_fail": False,
        "driver_seen": False,
        "count": 42,
    }
    assert ev.invariants.plugin_options == {"sample": {"fail": True}}


def test_evaluator_runs_plugin_invariants_directly() -> None:
    register_plugin(_SamplePlugin())
    evaluator = ZeroTrustEvaluator()
    report = evaluator.evaluate(
        invariants=InvariantConfig(),
        network_records=(),
        network_rules=(),
        console_errors=(),
        page_errors=(),
        steps=(),
        assertions=(),
        extensions={"sample": {"trigger_fail": True}},
    )
    assert not report.passed
    assert [v.rule for v in report.invariant_violations] == ["sample_rule"]


def test_legacy_evidence_json_deserialization_and_strict_direct_construction() -> None:
    legacy_payload = {
        "test_name": "tests/legacy.py::test_old",
        "cdc_contracts": [{"consumer": "web"}],
        "app_logs": [{"message": "legacy log"}],
        "mobile_a11y_reports": [{"passed": True}],
        "invariants": {"no_5xx": True, "no_app_crashes": True, "no_anr": False},
        "verification": {
            "passed": True,
            "mobile_a11y_reports": [{"passed": True}],
        },
    }
    ev = TestEvidence.model_validate(legacy_payload)
    assert ev.test_name == "tests/legacy.py::test_old"
    assert ev.invariants.no_5xx is True
    assert ev.verification is not None and ev.verification.passed is True

    # Unknown non-legacy field on TestEvidence remains forbidden
    with pytest.raises(ValidationError):
        TestEvidence(test_name="bad", totally_unknown_key=123)  # type: ignore[call-arg]

    # Direct construction of InvariantConfig and VerificationReport keeps extra="forbid"
    with pytest.raises(ValidationError):
        InvariantConfig(no_app_crashes=True)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        VerificationReport(passed=True, mobile_a11y_reports=[])  # type: ignore[call-arg]


def test_step_record_has_screenshot_path_field() -> None:
    assert "screenshot_path" in StepRecord.model_fields
    assert StepRecord.model_fields["screenshot_path"].default is None


def test_html_card_shows_generic_non_web_platform_chip() -> None:
    ev = TestEvidence(
        test_name="tests/test_plat.py::test_chip",
        metadata={"platform": "custom_os"},
    )
    html = render_html_report([ev])
    assert '<span class="chip mono">custom_os</span>' in html


def test_plugin_errors_fail_closed_and_nested_typos_rejected() -> None:
    class _BrokenPlugin(BaseReinwrightPlugin):
        name = "broken-ext"

        def collect_evidence_extensions(
            self,
            driver: Any,
            existing_extensions: Mapping[str, Any],
        ) -> dict[str, Any]:
            raise RuntimeError("collector boom")

        def evaluate_invariants(
            self,
            evidence: TestEvidence,
            config: InvariantConfig,
        ) -> list[InvariantViolation]:
            raise RuntimeError("evaluator boom")

    register_plugin(_BrokenPlugin())
    collected = collect_plugin_extensions(object(), {})
    assert "broken-ext" in collected["_plugin_errors"]

    ev = TestEvidence(test_name="tests/test_fail_closed.py::t", extensions=collected)
    viols = evaluate_plugin_invariants(ev, InvariantConfig())
    assert len(viols) == 2
    assert all(v.rule == "plugin_error:broken-ext" for v in viols)

    # Nested typos must still be rejected by extra="forbid"
    with pytest.raises(ValidationError):
        TestEvidence.model_validate(
            {"test_name": "t", "invariants": {"no_console_erors": False}}
        )
    with pytest.raises(ValidationError):
        TestEvidence.model_validate(
            {"test_name": "t", "verification": {"passed": True, "bogus_ver": []}}
        )


def test_plugin_tab_section_id_and_sarif_metadata_escaped_and_redacted() -> None:
    class _UntrustedPlugin(BaseReinwrightPlugin):
        name = "untrusted-ext"

        def render_html_sections(self, evidence: TestEvidence) -> list[PluginHTMLSection]:
            return [
                PluginHTMLSection(
                    section_id='x" onclick="alert(1)',
                    title="Untrusted",
                    html="<p>ok</p>",
                    placement="tab",
                )
            ]

        def map_sarif_results(self, evidence: TestEvidence) -> list[PluginSARIFEntry]:
            return [
                PluginSARIFEntry(
                    rule_id="ext/sk-proj-1234567890abcdefghij",
                    rule_name="rule sk-proj-1234567890abcdefghij",
                    short_description="desc sk-proj-1234567890abcdefghij",
                    message="msg",
                    tags=["tag sk-proj-1234567890abcdefghij"],
                )
            ]

    register_plugin(_UntrustedPlugin())
    ev = TestEvidence(test_name="tests/test_sec.py::t")
    html = render_html_report([ev])
    assert 'onclick="alert(1)"' not in html
    assert '&quot; onclick=&quot;' in html

    import json

    sarif_str = json.dumps(render_sarif_report([ev]))
    assert "sk-proj-1234567890abcdefghij" not in sarif_str
