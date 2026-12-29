#!/usr/bin/env python3
"""Validate `site/` dashboard, `CODE_SNIPPETS`, benchmark JSON parity, links, and path hygiene.

Run locally or in `.github/workflows/pages.yml` before deploying GitHub Pages.
"""

from __future__ import annotations

import ast
import inspect
import json
import re
import statistics
import subprocess
import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import reinwright  # noqa: E402
from reinwright.harness.assertions import AssertionHarness  # noqa: E402
from reinwright.harness.async_harness import AsyncAssertionHarness  # noqa: E402

SITE_DIR = REPO_ROOT / "site"
BENCHMARKS_DIR = REPO_ROOT / "benchmarks"

_PERSONAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"C:\\Users\\barto", re.IGNORECASE),
    re.compile(r"/home/bartosz\b"),
    re.compile(r"/Users/bartosz\b"),
    re.compile(r"wsl\.localhost\\Ubuntu\\home\\bartosz", re.IGNORECASE),
    re.compile(r"\bbartosz\s+bartosz\b"),
)


def _git_tracked_files(*patterns: str) -> list[Path]:
    cmd = ["git", "ls-files", "--", *patterns]
    out = subprocess.check_output(cmd, cwd=REPO_ROOT, text=True)
    return [REPO_ROOT / line for line in out.splitlines() if line.strip()]


def _strip_fenced_code(markdown_text: str) -> str:
    return re.sub(r"```.*?```", "", markdown_text, flags=re.DOTALL)


def _validate_markdown_links(errors: list[str]) -> None:
    md_files = _git_tracked_files("*.md")
    for doc_path in md_files:
        if not doc_path.is_file():
            continue
        text = _strip_fenced_code(doc_path.read_text(encoding="utf-8"))
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            raw_target = match.group(1).strip()
            if not raw_target or raw_target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = raw_target.split("#", 1)[0].strip()
            if not target or target.startswith("<"):
                continue
            resolved = (doc_path.parent / target).resolve()
            if not resolved.exists():
                errors.append(
                    f"Broken relative link in {doc_path.relative_to(REPO_ROOT)}: {raw_target!r}"
                )


def _validate_no_personal_paths(errors: list[str]) -> None:
    self_path = Path(__file__).resolve()
    for path in _git_tracked_files():
        if path.resolve() == self_path or not path.is_file():
            continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".zip", ".ico", ".pdf"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pat in _PERSONAL_PATH_PATTERNS:
            if pat.search(text):
                errors.append(
                    f"Leaked personal path matching {pat.pattern!r} in {path.relative_to(REPO_ROOT)}"
                )


def _check_python_snippet(code: str, label: str, errors: list[str]) -> None:
    try:
        tree = ast.parse(code, filename=label)
    except SyntaxError as exc:
        errors.append(f"{label} syntax error: {exc}")
        return
    harness_cls_map: dict[str, type[object]] = {
        "AssertionHarness": AssertionHarness,
        "AsyncAssertionHarness": AsyncAssertionHarness,
    }
    var_bindings: dict[str, type[object]] = {
        "harness": AssertionHarness,
        "async_harness": AsyncAssertionHarness,
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and isinstance(node.annotation, ast.Name):
            if (cls := harness_cls_map.get(node.annotation.id)) is not None:
                var_bindings[node.arg] = cls
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if isinstance(node.value.func, ast.Name) and (
                cls := harness_cls_map.get(node.value.func.id)
            ) is not None:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        var_bindings[tgt.id] = cls
        elif isinstance(node, ast.withitem) and isinstance(node.context_expr, ast.Call):
            if isinstance(node.context_expr.func, ast.Name) and (
                cls := harness_cls_map.get(node.context_expr.func.id)
            ) is not None and isinstance(node.optional_vars, ast.Name):
                var_bindings[node.optional_vars.id] = cls
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "reinwright":
            for alias in node.names:
                if alias.name not in reinwright.__all__:
                    errors.append(
                        f"{label} imports {alias.name!r} not in reinwright.__all__"
                    )
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and (cls := var_bindings.get(node.func.value.id)) is not None
        ):
            method = getattr(cls, node.func.attr, None)
            if method is None:
                errors.append(
                    f"{label} calls missing {cls.__name__}.{node.func.attr}"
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
                            f"{label} passes invalid kwarg {kw.arg!r} "
                            f"to {cls.__name__}.{node.func.attr}"
                        )


def _validate_doc_code_blocks(errors: list[str]) -> None:
    for doc_path in sorted((REPO_ROOT / "docs").glob("*.md")):
        text = doc_path.read_text(encoding="utf-8")
        rel = doc_path.relative_to(REPO_ROOT)
        for idx, match in enumerate(re.finditer(r"```python\n(.*?)```", text, re.DOTALL), 1):
            code = textwrap.dedent(match.group(1))
            _check_python_snippet(code, f"{rel}:block-{idx}", errors)


def validate_all() -> list[str]:
    """Run all `site/`, benchmark truth, link, and personal-path checks."""
    errors: list[str] = []
    ver = f"v{reinwright.__version__}"

    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    if f"Reinwright {ver}" not in html:
        errors.append(f"site/index.html missing current version {ver!r}")
    if f'<span class="version-pill">{ver}</span>' not in html:
        errors.append(f"site/index.html version-pill mismatch (expected {ver!r})")
    for stale in (
        'id="api-benchmark"',
        "#api-benchmark",
        "v3.1.0",
        "Reinwright v3.0.0",
        "v2.3.0",
        "v2.0.0",
        "6 Acyclic Pillars",
        "4 tools",
        "reinwright-mobile",
        "reinwright.plugins",
        "openapi",
        "contracts/",
        "LoadRunner",
        "SLAGate",
        "k6",
        "Locust",
        "hardened XML parsing",
        "stdlib fallback server",
        "crash/ANR invariants",
        "Mobile A11y</strong>",
    ):
        if stale in html:
            errors.append(f"site/index.html contains stale/removed claim: {stale!r}")
    if "42.6" not in html or "mocked" not in html.lower() or "6.51s" not in html:
        errors.append("site/index.html missing S8 SD, mocked-Page, or 6.51s wall-clock disclosure")

    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    for stale in (
        "v3.1.0",
        "v2.0.0",
        "stdlib JSON-RPC 2.0",
        "8 tools",
        "4 tools",
        "mobile:",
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
        "renderApiChart",
        "api_contenders",
    ):
        if stale in app_js:
            errors.append(f"site/app.js contains broken/stale token: {stale!r}")

    m = re.search(r"const\s+CODE_SNIPPETS\s*=\s*\{(.*?)\n\};", app_js, re.DOTALL)
    if m is None:
        errors.append("Could not locate CODE_SNIPPETS in site/app.js")
    else:
        for entry in re.finditer(r"(\w+)\s*:\s*`((?:\\`|[^`])*)`", m.group(1), re.DOTALL):
            key, code = entry.group(1), entry.group(2).replace("\\`", "`")
            if key == "mobile":
                errors.append("site/app.js CODE_SNIPPETS must not contain removed 'mobile' snippet")
            if key == "cli":
                continue
            _check_python_snippet(code, f"site/app.js snippet {key!r}", errors)

    site_data = json.loads((SITE_DIR / "data" / "benchmarks.json").read_text(encoding="utf-8"))
    if site_data.get("current_release") != reinwright.__version__:
        errors.append(
            f"site/data/benchmarks.json current_release={site_data.get('current_release')!r} "
            f"!= {reinwright.__version__!r}"
        )
    if site_data.get("version") != reinwright.__version__:
        errors.append(
            f"site/data/benchmarks.json version={site_data.get('version')!r} "
            f"!= {reinwright.__version__!r}"
        )
    if "api_contenders" in site_data or "api_defects" in site_data:
        errors.append("site/data/benchmarks.json must remove S10 api_contenders/api_defects")

    rw_raw = json.loads((BENCHMARKS_DIR / "results" / "reinwright.json").read_text(encoding="utf-8"))
    pw_raw = json.loads((BENCHMARKS_DIR / "results" / "playwright.json").read_text(encoding="utf-8"))
    rw_replay_s = round(
        statistics.mean(
            r["duration_s"]
            for r in rw_raw["runs"]
            if r.get("scenario") == "S1" and r.get("mode") == "replay"
        ),
        2,
    )
    pw_s1_s = round(
        statistics.mean(r["duration_s"] for r in pw_raw["runs"] if r.get("scenario") == "S1"),
        2,
    )
    rw_site = next(c for c in site_data["e2e_contenders"] if "Reinwright" in c["name"])
    pw_site = next(c for c in site_data["e2e_contenders"] if "Playwright" in c["name"])
    if rw_site["s1_replay_s"] != rw_replay_s:
        errors.append(
            f"Reinwright s1_replay_s mismatch (must be wall-clock): site={rw_site['s1_replay_s']} vs raw={rw_replay_s}"
        )
    if pw_site["s1_replay_s"] != pw_s1_s:
        errors.append(f"Playwright s1_replay_s mismatch: site={pw_site['s1_replay_s']} vs raw={pw_s1_s}")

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
    if bu_site["s3_heal"] is not None:
        errors.append(f"browser-use s3_heal must be null (skipped), got {bu_site['s3_heal']!r}")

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

    _validate_doc_code_blocks(errors)
    _validate_markdown_links(errors)
    _validate_no_personal_paths(errors)
    return errors


def main() -> int:
    errors = validate_all()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: site/, benchmarks, links & path hygiene verified for Reinwright v{reinwright.__version__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
