#!/usr/bin/env python3
"""Validate `site/` dashboard, `CODE_SNIPPETS`, benchmark JSON parity, and doc links.

Run locally or in `.github/workflows/pages.yml` before deploying GitHub Pages.
"""

from __future__ import annotations

import ast
import inspect
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import reinwright  # noqa: E402
from reinwright.harness.assertions import AssertionHarness  # noqa: E402

SITE_DIR = REPO_ROOT / "site"
BENCHMARKS_DIR = REPO_ROOT / "benchmarks"

_SITE_TO_RAW_API_ID: dict[str, str] = {
    "reinwright_asgi": "reinwright_v150_asgi",
    "reinwright_http": "reinwright_v150_http",
    "schemathesis": "schemathesis",
    "karate": "karate_dsl_1_5",
    "restassured": "rest_assured_5_5",
    "playwright_api": "playwright_api",
    "pytest_httpx": "pytest_httpx",
}


def validate_all() -> list[str]:
    """Run all `site/` and benchmark truth checks, returning a list of errors."""
    errors: list[str] = []
    ver = f"v{reinwright.__version__}"

    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    if f"Reinwright {ver}" not in html:
        errors.append(f"site/index.html missing current version {ver!r}")
    if f'<span class="version-pill">{ver}</span>' not in html:
        errors.append(f"site/index.html version-pill mismatch (expected {ver!r})")
    for stale in (
        "Reinwright v2.3.0",
        "In current <code>v2.0.0</code>",
        "v2.0.0</code> core",
        "hardened XML parsing",
        "stdlib fallback server",
        "crash/ANR invariants",
        "Mobile A11y</strong>",
    ):
        if stale in html:
            errors.append(f"site/index.html contains stale/removed claim: {stale!r}")

    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    for stale in (
        "Reinwright v2.0.0",
        "stdlib JSON-RPC 2.0",
        "8 tools",
        "no_app_crashes=",
        "no_anr=",
        "harness.audit_mobile_a11y",
        "mask_mobile_bars=",
    ):
        if stale in app_js:
            errors.append(f"site/app.js contains broken/stale token: {stale!r}")

    m = re.search(r"const\s+CODE_SNIPPETS\s*=\s*\{(.*?)\n\};", app_js, re.DOTALL)
    if m is None:
        errors.append("Could not locate CODE_SNIPPETS in site/app.js")
    else:
        for entry in re.finditer(r"(\w+)\s*:\s*`((?:\\`|[^`])*)`", m.group(1), re.DOTALL):
            key, code = entry.group(1), entry.group(2).replace("\\`", "`")
            if key == "cli":
                continue
            try:
                tree = ast.parse(code, filename=f"site/app.js:{key}")
            except SyntaxError as exc:
                errors.append(f"site/app.js snippet {key!r} syntax error: {exc}")
                continue
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "harness"
                ):
                    method = getattr(AssertionHarness, node.func.attr, None)
                    if method is None:
                        errors.append(
                            f"site/app.js snippet {key!r} calls missing AssertionHarness.{node.func.attr}"
                        )
                        continue
                    sig = inspect.signature(method)
                    has_varkw = any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    )
                    if not has_varkw:
                        for kw in node.keywords:
                            if kw.arg is not None and kw.arg not in sig.parameters:
                                errors.append(
                                    f"site/app.js snippet {key!r} passes invalid kwarg {kw.arg!r} "
                                    f"to AssertionHarness.{node.func.attr}"
                                )

    site_data = json.loads((SITE_DIR / "data" / "benchmarks.json").read_text(encoding="utf-8"))
    if site_data.get("current_release") != reinwright.__version__:
        errors.append(
            f"site/data/benchmarks.json current_release={site_data.get('current_release')!r} "
            f"!= {reinwright.__version__!r}"
        )

    bu_raw = json.loads(
        (BENCHMARKS_DIR / "results" / "browser_use_v1_0_12.json").read_text(encoding="utf-8")
    )
    runs = bu_raw["runs"]
    gt_ok = sum(1 for r in runs if r["ground_truth_match"] in {"TP", "TN"})
    neg = [r for r in runs if r["expected"] == "FAIL"]
    fp = [r for r in neg if r["ground_truth_match"] == "FP"]
    bu_site = next(c for c in site_data["e2e_contenders"] if "browser-use" in c["name"])
    if bu_site["gt_accuracy"] != round(100.0 * gt_ok / len(runs), 1):
        errors.append(
            f"browser-use gt_accuracy mismatch: site={bu_site['gt_accuracy']} vs raw={round(100.0 * gt_ok / len(runs), 1)}"
        )
    if bu_site["silent_fp"] != round(100.0 * len(fp) / len(neg), 1):
        errors.append(
            f"browser-use silent_fp mismatch: site={bu_site['silent_fp']} vs raw={round(100.0 * len(fp) / len(neg), 1)}"
        )

    api_raw = json.loads(
        (BENCHMARKS_DIR / "results" / "api_frameworks_h2h.json").read_text(encoding="utf-8")
    )
    raw_contenders = api_raw.get("contenders", {})
    for contender in site_data["api_contenders"]:
        raw_id = _SITE_TO_RAW_API_ID.get(contender["id"])
        if raw_id and raw_id in raw_contenders:
            raw_c = raw_contenders[raw_id]
            if contender["loc_test"] != raw_c["loc_test"]:
                errors.append(
                    f"API contender {contender['id']} loc_test mismatch: "
                    f"{contender['loc_test']} vs {raw_c['loc_test']}"
                )
            if contender["wall_ms"] != raw_c["clean_mean_wall_ms"]:
                errors.append(
                    f"API contender {contender['id']} wall_ms mismatch: "
                    f"{contender['wall_ms']} vs {raw_c['clean_mean_wall_ms']}"
                )
            if contender["inner_ms"] != raw_c["clean_mean_inner_ms"]:
                errors.append(
                    f"API contender {contender['id']} inner_ms mismatch: "
                    f"{contender['inner_ms']} vs {raw_c['clean_mean_inner_ms']}"
                )

    eject_raw = json.loads(
        (BENCHMARKS_DIR / "results" / "eject_quality_v3_0_0.json").read_text(encoding="utf-8")
    )
    eject_agg = eject_raw.get("aggregate", {})
    eject_site = site_data.get("eject_quality_v3_0_0", {})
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
        if eject_site.get(key) != eject_agg.get(key):
            errors.append(
                f"eject_quality_v3_0_0.{key} mismatch: "
                f"site={eject_site.get(key)!r} vs raw={eject_agg.get(key)!r}"
            )

    for doc_path in (
        REPO_ROOT / "README.md",
        BENCHMARKS_DIR / "BENCHMARK_REPORT.md",
        BENCHMARKS_DIR / "API_FRAMEWORKS_BENCHMARK.md",
    ):
        text = doc_path.read_text(encoding="utf-8")
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            target = match.group(1).strip().split("#", 1)[0]
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            if not (doc_path.parent / target).resolve().exists():
                errors.append(f"Broken relative link in {doc_path.relative_to(REPO_ROOT)}: {target!r}")

    return errors


def main() -> int:
    errors = validate_all()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: site/ and benchmarks verified cleanly for Reinwright v{reinwright.__version__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
