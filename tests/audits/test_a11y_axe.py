"""Comprehensive unit and real headless Chromium tests for axe-core a11y audits."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from reinwright.audits.a11y import (
    audit_accessibility,
    evaluate_axe_results,
    run_a11y_audit,
)
from reinwright.exceptions import ReinwrightError
from reinwright.reporter.sarif import SARIFSink
from reinwright.types import A11yImpact, TestEvidence
from tests.conftest import skip_or_fail_if_browser_required

# ---------------------------------------------------------------------------
# 1. Lazy import & optional dependency error handling
# ---------------------------------------------------------------------------


class TestLazyAxeImport:
    def test_importing_a11y_module_does_not_eagerly_import_axe(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys, reinwright.audits.a11y; "
                    "loaded = [k for k in sys.modules if k.startswith('axe_playwright_python')]; "
                    "assert loaded == [], f'Eagerly imported: {loaded}'"
                ),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout

    def test_missing_axe_dependency_raises_actionable_import_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setitem(sys.modules, "axe_playwright_python", None)
        monkeypatch.setitem(sys.modules, "axe_playwright_python.sync_playwright", None)
        dummy_page = SimpleNamespace(evaluate=lambda _script: {}, url="https://app.example.com")

        with pytest.raises(ImportError) as exc_info:
            run_a11y_audit(dummy_page)

        msg = str(exc_info.value)
        assert 'pip install "reinwright[a11y]"' in msg

    def test_minimal_engine_removed_raises_value_error_and_no_a11y_audit_js(self) -> None:
        import reinwright.audits as audits_pkg
        import reinwright.audits.a11y as a11y_mod

        assert not hasattr(a11y_mod, "A11Y_AUDIT_JS")
        assert not hasattr(audits_pkg, "A11Y_AUDIT_JS")
        page = SimpleNamespace(evaluate=lambda _script: {}, url="https://app.example.com")
        with pytest.raises(ValueError, match="Unsupported a11y engine"):
            run_a11y_audit(page, engine="minimal")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. Fail-closed target validation (no silent false-pass)
# ---------------------------------------------------------------------------


class TestNoSilentFalsePass:
    @pytest.mark.parametrize(
        "bad_target",
        [
            None,
            12345,
            SimpleNamespace(current_url=lambda: "https://app.example.com/offline"),
            SimpleNamespace(page=None, current_url=lambda: "https://app.example.com/no-page"),
            SimpleNamespace(
                page=SimpleNamespace(url="https://app.example.com/no-eval"),
                current_url=lambda: "https://app.example.com/no-eval",
            ),
        ],
    )
    def test_missing_page_or_evaluate_raises_reinwright_error(
        self,
        bad_target: Any,
    ) -> None:
        pytest.importorskip("axe_playwright_python", reason="optional a11y extra not installed")
        with pytest.raises(ReinwrightError, match="evaluate"):
            run_a11y_audit(bad_target)

    def test_invalid_engine_raises_value_error(self) -> None:
        page = SimpleNamespace(evaluate=lambda _script: {})
        with pytest.raises(ValueError, match="Unsupported a11y engine"):
            run_a11y_audit(page, engine="unknown")  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "malformed_payload",
        [None, "not-a-dict", {}, {"findings": []}, {"violations": "bad"}],
    )
    def test_malformed_axe_payload_raises_instead_of_false_pass(
        self,
        malformed_payload: Any,
    ) -> None:
        with pytest.raises(ReinwrightError):
            evaluate_axe_results(malformed_payload)


# ---------------------------------------------------------------------------
# 3. Full 1:1 axe-core JSON mapping, options forwarding & SARIF 2.1.0 output
# ---------------------------------------------------------------------------


def _sample_axe_payload() -> dict[str, Any]:
    return {
        "url": "https://shop.example.com/checkout",
        "passes": [
            {"id": "document-title", "nodes": []},
            {"id": "html-has-lang", "nodes": []},
            {"id": "aria-valid-attr-value", "nodes": []},
        ],
        "violations": [
            {
                "id": "button-name",
                "impact": "critical",
                "tags": ["cat.name-role-value", "wcag2a", "wcag412"],
                "description": "Ensure buttons have discernible text",
                "help": "Buttons must have discernible text",
                "helpUrl": "https://dequeuniversity.com/rules/axe/4.14/button-name",
                "nodes": [
                    {
                        "impact": "critical",
                        "target": [["#shadow-host", ".btn"]],
                        "html": '<button class="btn" type="button"></button>',
                        "failureSummary": (
                            "Fix any of the following:\n"
                            "  Element does not have inner text that is visible to screen readers"
                        ),
                    },
                    {
                        "impact": "critical",
                        "target": ["#checkout-frame", ["#inner-host", "button.pay"]],
                        "html": '<button class="pay">' + ("x" * 300) + "</button>",
                        "any": [{"message": "Element has no accessible name"}],
                    },
                ],
            },
            {
                "id": "target-size",
                "impact": "serious",
                "tags": ["cat.sensory-and-visual-cues", "wcag22aa", "wcag258"],
                "description": "Ensure touch targets have sufficient size and spacing",
                "help": "All touch targets must be 24px large",
                "helpUrl": "https://dequeuniversity.com/rules/axe/4.14/target-size",
                "nodes": [
                    {
                        "impact": "serious",
                        "target": ["#tiny-icon"],
                        "html": '<button id="tiny-icon">X</button>',
                        "failureSummary": "Target has insufficient size (12px by 12px).",
                    }
                ],
            },
            {
                "id": "autocomplete-valid",
                "impact": "serious",
                "tags": ["cat.forms", "wcag21aa", "wcag135"],
                "description": "Ensure the autocomplete attribute is correct",
                "help": "autocomplete attribute must be used correctly",
                "helpUrl": "https://dequeuniversity.com/rules/axe/4.14/autocomplete-valid",
                "nodes": [
                    {
                        "impact": "serious",
                        "target": ["#postal"],
                        "html": '<input id="postal" autocomplete="bogus">',
                        "failureSummary": "The autocomplete attribute is inappropriately used.",
                    }
                ],
            },
            {
                "id": "heading-order",
                "impact": "moderate",
                "tags": ["cat.semantics", "best-practice"],
                "description": "Ensure the order of headings is semantically correct",
                "help": "Heading levels should only increase by one",
                "helpUrl": "https://dequeuniversity.com/rules/axe/4.14/heading-order",
                "nodes": [
                    {
                        "impact": "moderate",
                        "target": ["main > h4"],
                        "html": "<h4>Details</h4>",
                        "failureSummary": "Heading order invalid",
                    }
                ],
            },
            {
                "id": "empty-heading",
                "impact": "minor",
                "tags": ["cat.name-role-value", "best-practice"],
                "description": "Ensure headings have discernible text",
                "help": "Headings should not be empty",
                "helpUrl": "https://dequeuniversity.com/rules/axe/4.14/empty-heading",
                "nodes": [
                    {
                        "impact": "minor",
                        "target": ["h2.spacer"],
                        "html": '<h2 class="spacer"></h2>',
                        "failureSummary": "Element does not have text visible to screen readers",
                    }
                ],
            },
        ],
    }


class TestAxeResultMappingAndSarif:
    def test_full_mapping_shadow_dom_wcag_tags_checked_rules_and_filtering(self) -> None:
        payload = _sample_axe_payload()

        all_report = evaluate_axe_results(payload, min_impact=A11yImpact.MINOR)
        assert all_report.url == "https://shop.example.com/checkout"
        assert all_report.passed is False
        assert len(all_report.violations) == 6
        assert all_report.checked_rules == sorted(
            [
                "aria-valid-attr-value",
                "autocomplete-valid",
                "button-name",
                "document-title",
                "empty-heading",
                "heading-order",
                "html-has-lang",
                "target-size",
            ]
        )

        # Shadow DOM and nested iframe+Shadow DOM selector flattening + html truncation
        btn_violations = [v for v in all_report.violations if v.rule_id == "button-name"]
        assert len(btn_violations) == 2
        assert btn_violations[0].selector == "#shadow-host >>> .btn"
        assert btn_violations[0].wcag == "2.0-A"
        assert btn_violations[0].impact == A11yImpact.CRITICAL
        assert "Buttons must have discernible text" in btn_violations[0].message
        assert "visible to screen readers" in btn_violations[0].message
        assert btn_violations[0].help_url.endswith("/button-name")

        assert btn_violations[1].selector == "#checkout-frame >>> #inner-host >>> button.pay"
        assert len(btn_violations[1].html_snippet) == 250
        assert "Element has no accessible name" in btn_violations[1].message

        # WCAG 2.2 AA, 2.1 AA, and best-practice tag mapping
        by_rule = {v.rule_id: v for v in all_report.violations}
        assert by_rule["target-size"].wcag == "2.2-AA"
        assert by_rule["autocomplete-valid"].wcag == "2.1-AA"
        assert by_rule["heading-order"].wcag == "best-practice"
        assert by_rule["empty-heading"].wcag == "best-practice"

        # Impact filtering (serious excludes moderate + minor, keeps checked_rules intact)
        serious_report = evaluate_axe_results(payload, min_impact=A11yImpact.SERIOUS)
        assert serious_report.passed is False
        assert len(serious_report.violations) == 4
        assert all(
            v.impact in (A11yImpact.SERIOUS, A11yImpact.CRITICAL)
            for v in serious_report.violations
        )
        assert serious_report.checked_rules == all_report.checked_rules

        # Critical-only filtering
        critical_report = evaluate_axe_results(payload, min_impact=A11yImpact.CRITICAL)
        assert critical_report.passed is False
        assert len(critical_report.violations) == 2
        assert all(v.impact == A11yImpact.CRITICAL for v in critical_report.violations)

        # Passing when all violations fall below min_impact
        minor_only_payload = {
            "url": "https://shop.example.com/ok",
            "passes": [{"id": "image-alt", "nodes": []}],
            "violations": [payload["violations"][-1]],  # minor only
        }
        passing_report = evaluate_axe_results(minor_only_payload, min_impact=A11yImpact.SERIOUS)
        assert passing_report.passed is True
        assert passing_report.violations == []
        assert passing_report.checked_rules == ["empty-heading", "image-alt"]

    def test_sarif_2_1_0_serialization_with_axe_report(self, tmp_path: Path) -> None:
        report = evaluate_axe_results(_sample_axe_payload(), min_impact=A11yImpact.SERIOUS)
        evidence = TestEvidence(
            test_name="tests/test_checkout.py::test_checkout_a11y",
            a11y_reports=[report],
        )

        sarif_path = SARIFSink().write([evidence], tmp_path / "axe_results.sarif")
        sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))

        assert sarif_doc["version"] == "2.1.0"
        run = sarif_doc["runs"][0]
        rules_by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        assert {
            "a11y/button-name",
            "a11y/target-size",
            "a11y/autocomplete-valid",
        } == set(rules_by_id.keys())
        assert "wcag-2.2-AA" in rules_by_id["a11y/target-size"]["properties"]["tags"]
        assert "wcag-2.1-AA" in rules_by_id["a11y/autocomplete-valid"]["properties"]["tags"]
        assert rules_by_id["a11y/button-name"]["helpUri"].endswith("/button-name")

        results = run["results"]
        assert len(results) == 4
        selectors = {r["properties"]["selector"] for r in results}
        assert "#shadow-host >>> .btn" in selectors
        assert "#checkout-frame >>> #inner-host >>> button.pay" in selectors

    def test_run_a11y_audit_forwards_tags_context_options_and_child_frame_injection(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: dict[str, Any] = {}

        class _StubAxe:
            axe_script = "window.__stubAxe = true;"

            def run(
                self,
                page: Any,
                context: Any = None,
                options: dict[str, Any] | None = None,
            ) -> Any:
                captured["page"] = page
                captured["context"] = context
                captured["options"] = options
                return SimpleNamespace(response=_sample_axe_payload())

        fake_mod = ModuleType("axe_playwright_python.sync_playwright")
        fake_mod.Axe = _StubAxe  # type: ignore[attr-defined]
        fake_pkg = ModuleType("axe_playwright_python")
        monkeypatch.setitem(sys.modules, "axe_playwright_python", fake_pkg)
        monkeypatch.setitem(sys.modules, "axe_playwright_python.sync_playwright", fake_mod)

        child_scripts: list[str] = []
        main_frame = SimpleNamespace(evaluate=lambda _s: None)
        child_frame = SimpleNamespace(evaluate=lambda s: child_scripts.append(s))
        broken_frame = SimpleNamespace(
            evaluate=lambda _s: (_ for _ in ()).throw(RuntimeError("cross-origin blocked"))
        )
        page = SimpleNamespace(
            url="https://shop.example.com/checkout",
            evaluate=lambda _s: None,
            main_frame=main_frame,
            frames=[main_frame, child_frame, broken_frame],
        )
        driver = SimpleNamespace(page=page, current_url=lambda: page.url)

        report = audit_accessibility(
            driver,
            min_impact=A11yImpact.SERIOUS,
            tags=["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"],
            context="#main-content",
            options={"resultTypes": ["incomplete"]},
        )

        assert captured["page"] is page
        assert captured["context"] == "#main-content"
        assert captured["options"]["runOnly"] == {
            "type": "tag",
            "values": ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"],
        }
        assert set(captured["options"]["resultTypes"]) == {"incomplete", "violations", "passes"}
        assert child_scripts == ["window.__stubAxe = true;"]
        assert report.passed is False
        assert len(report.violations) == 4

    def test_include_frames_false_sets_axe_iframes_false_and_skips_child_injection(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: dict[str, Any] = {}

        class _StubAxe:
            axe_script = "window.__stubAxe = true;"

            def run(
                self,
                page: Any,
                context: Any = None,
                options: dict[str, Any] | None = None,
            ) -> Any:
                captured["options"] = options
                return SimpleNamespace(response={"url": page.url, "passes": [], "violations": []})

        fake_mod = ModuleType("axe_playwright_python.sync_playwright")
        fake_mod.Axe = _StubAxe  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "axe_playwright_python", ModuleType("axe_playwright_python"))
        monkeypatch.setitem(sys.modules, "axe_playwright_python.sync_playwright", fake_mod)

        child_calls: list[str] = []
        main_frame = SimpleNamespace(evaluate=lambda _s: None)
        child_frame = SimpleNamespace(evaluate=lambda s: child_calls.append(s))
        page = SimpleNamespace(
            url="https://shop.example.com/",
            evaluate=lambda _s: None,
            main_frame=main_frame,
            frames=[main_frame, child_frame],
        )
        run_a11y_audit(page, include_frames=False)
        assert captured["options"]["iframes"] is False
        assert child_calls == []

    def test_build_axe_options_conflicts_and_rule_dict_merge(self) -> None:
        from reinwright.audits.a11y import _build_axe_options

        with pytest.raises(ValueError, match="tags.*rules"):
            _build_axe_options(tags=["wcag21aa"], rules=["image-alt"])

        opts_seq = _build_axe_options(tags=[], rules=["image-alt"])
        assert opts_seq["runOnly"] == {"type": "rule", "values": ["image-alt"]}

        opts_merged = _build_axe_options(
            options={"rules": {"color-contrast": {"enabled": False}, "region": {"enabled": False}}},
            rules={"color-contrast": {"enabled": True}, "label": {"enabled": False}},
        )
        assert opts_merged["rules"] == {
            "color-contrast": {"enabled": True},
            "region": {"enabled": False},
            "label": {"enabled": False},
        }

        with pytest.raises(ValueError, match="options\\['rules'\\]"):
            _build_axe_options(options={"rules": "invalid"}, rules={"label": {"enabled": False}})


# ---------------------------------------------------------------------------
# 4. Real headless Chromium integration tests with real axe-core
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def _axe_browser() -> Generator[Any, None, None]:
    pytest.importorskip("playwright", reason="optional web extra not installed")
    from playwright.sync_api import sync_playwright

    pw = sync_playwright().start()
    browser = None
    try:
        try:
            browser = pw.chromium.launch(headless=True)
        except Exception as exc:
            skip_or_fail_if_browser_required(f"Playwright Chromium unavailable: {exc}")
        yield browser
    finally:
        if browser is not None:
            browser.close()
        pw.stop()


@pytest.fixture
def _axe_page(_axe_browser: Any) -> Generator[Any, None, None]:
    context = _axe_browser.new_context(viewport={"width": 1280, "height": 720})
    page = context.new_page()
    try:
        yield page
    finally:
        context.close()


_DEFECTS_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Axe Real Chromium Defect Fixture</title>
  <style>
    body {
      background-color: #ffffff;
      color: #111827;
      font-family: sans-serif;
      margin: 16px;
    }
    #low-contrast-oklch {
      color: oklch(0.85 0.02 250);
      background-color: #ffffff;
      font-size: 16px;
    }
    #low-contrast-lab {
      color: lab(85% 0 0);
      background-color: #ffffff;
      font-size: 16px;
    }
    #disabled-faint-btn {
      color: #cccccc;
      background-color: #ffffff;
      border: 1px solid #dddddd;
      font-size: 16px;
    }
  </style>
</head>
<body>
  <main>
    <h1>Axe-Core Integration Defects</h1>

    <!-- Missing alt attribute -->
    <img id="missing-alt-img" src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width="32" height="32">

    <!-- Unlabeled form input -->
    <input id="unlabeled-input" type="text">

    <!-- Modern CSS color spaces with insufficient contrast -->
    <p id="low-contrast-oklch">Faint oklch paragraph text.</p>
    <p id="low-contrast-lab">Faint lab paragraph text.</p>

    <!-- Disabled button MUST be excluded from color-contrast violations by axe-core -->
    <button id="disabled-faint-btn" type="button" disabled>Disabled Action</button>

    <!-- Open Shadow DOM host -->
    <div id="shadow-host"></div>
  </main>

  <script>
    const host = document.getElementById('shadow-host');
    const root = host.attachShadow({ mode: 'open' });
    root.innerHTML = '<button class="shadow-empty-btn" type="button"></button>';
  </script>
</body>
</html>
"""

_CLEAN_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Clean Accessible Page</title>
  <style>
    body {
      background-color: #ffffff;
      color: #111827;
      font-family: sans-serif;
      margin: 16px;
    }
    button {
      background-color: #111827;
      color: #ffffff;
      padding: 8px 16px;
    }
  </style>
</head>
<body>
  <main>
    <h1>Accessible Dashboard</h1>
    <h2>Account Details</h2>
    <img id="logo" src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width="32" height="32" alt="Company Logo">
    <p>Readable high-contrast body text.</p>
    <label for="email-field">Email address</label>
    <input id="email-field" type="email" name="email">
    <button type="button">Save Changes</button>
    <a href="#top">Back to top</a>
  </main>
</body>
</html>
"""


@pytest.mark.browser
def test_real_axe_core_detects_oklch_lab_shadow_dom_and_excludes_disabled(
    _axe_page: Any,
    tmp_path: Path,
) -> None:
    _axe_page.set_content(_DEFECTS_HTML, wait_until="load")

    report = run_a11y_audit(_axe_page, min_impact=A11yImpact.SERIOUS)

    assert report.passed is False
    assert len(report.checked_rules) >= 15

    rules_found = {v.rule_id for v in report.violations}
    assert {"image-alt", "label", "color-contrast", "button-name"} <= rules_found

    # Modern CSS color spaces oklch() and lab() both flagged for color-contrast
    contrast_selectors = {
        v.selector for v in report.violations if v.rule_id == "color-contrast"
    }
    assert "#low-contrast-oklch" in contrast_selectors
    assert "#low-contrast-lab" in contrast_selectors

    # :disabled button MUST NOT be flagged for color-contrast
    assert not any("#disabled-faint-btn" in sel for sel in contrast_selectors)

    # Open Shadow DOM target flattened cleanly with " >>> "
    button_selectors = {v.selector for v in report.violations if v.rule_id == "button-name"}
    assert "#shadow-host >>> .shadow-empty-btn" in button_selectors

    # Unlabeled input & missing alt image detected
    assert any(v.rule_id == "image-alt" and "#missing-alt-img" in v.selector for v in report.violations)
    assert any(v.rule_id == "label" and "#unlabeled-input" in v.selector for v in report.violations)

    # End-to-end SARIF 2.1.0 report serialization succeeds cleanly
    evidence = TestEvidence(
        test_name="tests/audits/test_a11y_axe.py::real_axe",
        a11y_reports=[report],
    )
    sarif_path = SARIFSink().write([evidence], tmp_path / "real_axe.sarif")
    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == len(report.violations)


@pytest.mark.browser
def test_real_axe_core_audits_same_origin_iframe(_axe_page: Any) -> None:
    def _handle_route(route: Any) -> None:
        if route.request.url.endswith("/child"):
            route.fulfill(
                status=200,
                content_type="text/html",
                body=(
                    '<!doctype html><html lang="en"><head><title>Child</title></head>'
                    '<body><img id="iframe-bad-img" '
                    'src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width="20" height="20">'
                    "</body></html>"
                ),
            )
            return
        route.fulfill(
            status=200,
            content_type="text/html",
            body=(
                '<!doctype html><html lang="en"><head><title>Host</title></head>'
                '<body><main><h1>Host</h1>'
                '<iframe id="embed-frame" title="Embedded Widget" width="300" height="120" '
                'src="http://a11y-local.test/child"></iframe>'
                "</main></body></html>"
            ),
        )

    _axe_page.route("http://a11y-local.test/**", _handle_route)
    _axe_page.goto("http://a11y-local.test/", wait_until="load")

    report = run_a11y_audit(_axe_page, min_impact=A11yImpact.SERIOUS)
    assert report.passed is False
    assert any(
        v.rule_id == "image-alt" and v.selector == "#embed-frame >>> #iframe-bad-img"
        for v in report.violations
    )


@pytest.mark.browser
def test_real_axe_core_passes_on_clean_accessible_page(_axe_page: Any) -> None:
    _axe_page.set_content(_CLEAN_HTML, wait_until="load")

    report = run_a11y_audit(_axe_page, min_impact=A11yImpact.SERIOUS)
    assert report.passed is True
    assert report.violations == []
    assert len(report.checked_rules) >= 15
    assert "image-alt" in report.checked_rules
    assert "color-contrast" in report.checked_rules
