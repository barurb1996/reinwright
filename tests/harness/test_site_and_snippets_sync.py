"""Synchronization, snippet-validity, and benchmark-honesty tests for `site/` and docs."""

from __future__ import annotations

import ast
import inspect
import json
import re
from pathlib import Path

import reinwright
from reinwright.harness.assertions import AssertionHarness

REPO_ROOT = Path(__file__).resolve().parents[2]
SITE_DIR = REPO_ROOT / "site"
BENCHMARKS_DIR = REPO_ROOT / "benchmarks"


def _extract_js_code_snippets(app_js: str) -> dict[str, str]:
    """Extract backtick-delimited snippets from `const CODE_SNIPPETS = { ... };`."""
    match = re.search(r"const\s+CODE_SNIPPETS\s*=\s*\{(.*?)\n\};", app_js, re.DOTALL)
    assert match is not None, "Could not locate CODE_SNIPPETS block in site/app.js"
    body = match.group(1)
    snippets: dict[str, str] = {}
    for entry in re.finditer(r"(\w+)\s*:\s*`((?:\\`|[^`])*)`", body, re.DOTALL):
        snippets[entry.group(1)] = entry.group(2).replace("\\`", "`")
    assert snippets, "No snippets extracted from site/app.js"
    return snippets


def test_site_index_html_matches_current_version_and_has_no_removed_core_claims() -> None:
    """`site/index.html` must reflect current version and never advertise removed core features."""
    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    ver = f"v{reinwright.__version__}"

    assert f"Reinwright {ver}" in html, f"site/index.html missing current version {ver!r}"
    assert f'<span class="version-pill">{ver}</span>' in html

    forbidden_stale_phrases = (
        "Reinwright v2.3.0",
        "In current <code>v2.0.0</code>",
        "v2.0.0</code> core",
        "hardened XML parsing",
        "stdlib fallback server",
        "crash/ANR invariants",
        "Mobile A11y</strong>",
    )
    for phrase in forbidden_stale_phrases:
        assert phrase not in html, f"Stale/removed claim found in site/index.html: {phrase!r}"


def test_site_app_js_snippets_match_live_api_and_v3_scope() -> None:
    """Every Python snippet in `site/app.js` must parse cleanly and match live AssertionHarness API."""
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")

    for forbidden in (
        "Reinwright v2.0.0",
        "stdlib JSON-RPC 2.0",
        "8 tools",
        "no_app_crashes=",
        "no_anr=",
        "harness.audit_mobile_a11y",
        "mask_mobile_bars=",
        "harness.fuzz_openapi",
        "harness.expect_schema_snapshot",
        "harness.expect_openapi_conformance",
        "harness.expect_ws_message",
        "diff_api_contract",
        "reinwright api-diff",
        "4 tools",
    ):
        assert forbidden not in app_js, f"Broken/stale token in site/app.js: {forbidden!r}"

    snippets = _extract_js_code_snippets(app_js)
    for key in ("backend", "dropin", "e2e", "ollama"):
        code = snippets[key]
        tree = ast.parse(code, filename=f"site/app.js:{key}")
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "harness"
            ):
                method_name = node.func.attr
                method = getattr(AssertionHarness, method_name, None)
                assert method is not None, (
                    f"site/app.js snippet {key!r} calls missing AssertionHarness.{method_name}"
                )
                sig = inspect.signature(method)
                has_varkw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                )
                if not has_varkw:
                    for kw in node.keywords:
                        if kw.arg is not None:
                            assert kw.arg in sig.parameters, (
                                f"site/app.js snippet {key!r} passes invalid kwarg "
                                f"{kw.arg!r} to AssertionHarness.{method_name}"
                            )


def test_benchmarks_json_reconciles_with_raw_artifacts_and_honest_browser_use_scoring() -> None:
    """`site/data/benchmarks.json` must reconcile 1:1 with raw JSON artifacts."""
    site_data = json.loads((SITE_DIR / "data" / "benchmarks.json").read_text(encoding="utf-8"))
    assert site_data["current_release"] == reinwright.__version__
    assert site_data["version"] == reinwright.__version__

    # 1. Reconcile browser-use S2c_live scoring (agent returned is_successful=False -> TN, not FP)
    bu_raw = json.loads(
        (BENCHMARKS_DIR / "results" / "browser_use_v1_0_12.json").read_text(encoding="utf-8")
    )
    runs = bu_raw["runs"]
    s2c_live = next(r for r in runs if r["scenario"] == "S2c_live")
    assert s2c_live["browser_use_is_successful"] is False
    assert s2c_live["effective_outcome"] == "FAIL"
    assert s2c_live["ground_truth_match"] == "TN"

    gt_correct = sum(1 for r in runs if r["ground_truth_match"] in {"TP", "TN"})
    neg_runs = [r for r in runs if r["expected"] == "FAIL"]
    fp_runs = [r for r in neg_runs if r["ground_truth_match"] == "FP"]
    expected_gt_pct = round(100.0 * gt_correct / len(runs), 1)
    expected_fp_pct = round(100.0 * len(fp_runs) / len(neg_runs), 1)

    bu_site = next(c for c in site_data["e2e_contenders"] if "browser-use" in c["name"])
    assert bu_site["gt_accuracy"] == expected_gt_pct
    assert bu_site["silent_fp"] == expected_fp_pct

    # 2. Reconcile API H2H raw JSON
    api_raw = json.loads(
        (BENCHMARKS_DIR / "results" / "api_frameworks_h2h.json").read_text(encoding="utf-8")
    )
    raw_by_id = api_raw.get("contenders", {})
    site_to_raw = {
        "reinwright_asgi": "reinwright_v150_asgi",
        "reinwright_http": "reinwright_v150_http",
        "schemathesis": "schemathesis",
        "karate": "karate_dsl_1_5",
        "restassured": "rest_assured_5_5",
        "playwright_api": "playwright_api",
        "pytest_httpx": "pytest_httpx",
    }
    for contender in site_data["api_contenders"]:
        raw_id = site_to_raw.get(contender["id"])
        assert raw_id in raw_by_id
        r = raw_by_id[raw_id]
        assert contender["loc_test"] == r["loc_test"]
        assert contender["wall_ms"] == r["clean_mean_wall_ms"]
        assert contender["inner_ms"] == r["clean_mean_inner_ms"]

    # 2b. Reconcile eject_quality_v3_0_0 aggregate metrics 1:1 with raw JSON
    eject_raw = json.loads(
        (BENCHMARKS_DIR / "results" / "eject_quality_v3_0_0.json").read_text(encoding="utf-8")
    )
    eject_agg = eject_raw["aggregate"]
    eject_site = site_data["eject_quality_v3_0_0"]
    for key in (
        "scenarios",
        "compiled_artifacts",
        "total_steps_compiled",
        "ast_valid_rate",
        "ruff_clean_rate",
        "zero_secret_leakage_rate",
        "semantic_locator_ratio",
        "non_coordinate_ratio",
        "execution_pass_rate",
        "mean_compile_ms",
        "mean_execution_ms",
    ):
        assert eject_site[key] == eject_agg[key], (
            f"site/data/benchmarks.json eject_quality_v3_0_0.{key} mismatch: "
            f"{eject_site[key]!r} != {eject_agg[key]!r}"
        )

    # 3. Eject benchmark disclosure must state mocked/fake Playwright page
    env_text = (site_data.get("environment", "") + " " + site_data.get("methodology_note", "")).lower()
    assert "mock" in env_text or "fake" in env_text, (
        "site/data/benchmarks.json must disclose that offline eject_quality_v3_0_0 uses a mocked/fake Playwright Page"
    )


def test_readme_and_benchmark_report_disclose_mocked_eject_page_and_have_no_broken_links() -> None:
    """Relative links in README.md & BENCHMARK_REPORT.md must exist and eject disclosure must be explicit."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "mock" in readme.lower() or "fake" in readme.lower(), (
        "README.md eject benchmark line must disclose offline mocked/fake Playwright page"
    )

    for doc_path in (REPO_ROOT / "README.md", BENCHMARKS_DIR / "BENCHMARK_REPORT.md"):
        text = doc_path.read_text(encoding="utf-8")
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_clean = target.split("#", 1)[0]
            if not target_clean:
                continue
            resolved = (doc_path.parent / target_clean).resolve()
            assert resolved.exists(), f"Broken relative link in {doc_path.name}: {target!r}"
