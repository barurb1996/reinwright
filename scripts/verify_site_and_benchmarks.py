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
    re.compile(r"C:[\\/]+Users[\\/]+([A-Za-z0-9._-]+)", re.IGNORECASE),
    re.compile(r"/Users/([A-Za-z0-9._-]+)"),
    re.compile(r"/home/([A-Za-z0-9._-]+)"),
    re.compile(r"wsl\.localhost[\\/]+[^\s`'\"\\/]+[\\/]+home[\\/]+([A-Za-z0-9._-]+)", re.IGNORECASE),
)
# Generic CI/documentation placeholders and synthetic redaction test fixtures.
_ALLOWED_GENERIC_USERS: frozenset[str] = frozenset({"runner", "user", "username"})
_ALLOWED_TEST_FIXTURE_USERS: dict[str, frozenset[str]] = {
    "tests/audits/test_security_redaction_mcp_hardening.py": frozenset(
        {"alice", "private-dev-alice"}
    ),
}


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
        rel = path.relative_to(REPO_ROOT).as_posix()
        allowed_users = _ALLOWED_GENERIC_USERS | _ALLOWED_TEST_FIXTURE_USERS.get(rel, frozenset())
        for pat in _PERSONAL_PATH_PATTERNS:
            for match in pat.finditer(text):
                matched_user = match.group(1) if match.groups() else ""
                if matched_user.lower() in allowed_users:
                    continue
                errors.append(
                    f"Leaked personal path matching {pat.pattern!r} ({match.group(0)!r}) in {rel}"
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
        elif (
            isinstance(node, ast.withitem)
            and isinstance(node.context_expr, ast.Call)
            and isinstance(node.context_expr.func, ast.Name)
            and (cls := harness_cls_map.get(node.context_expr.func.id)) is not None
            and isinstance(node.optional_vars, ast.Name)
        ):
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


def _check_async_test_markers(code: str, label: str, errors: list[str]) -> None:
    try:
        tree = ast.parse(code, filename=label)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef) or not node.name.startswith("test_"):
            continue
        has_asyncio_mark = False
        for dec in node.decorator_list:
            dec_src = ast.unparse(dec)
            if "pytest.mark.asyncio" in dec_src or dec_src == "mark.asyncio":
                has_asyncio_mark = True
                break
        if not has_asyncio_mark:
            errors.append(f"{label} async test {node.name!r} missing @pytest.mark.asyncio")


def _validate_doc_code_blocks(errors: list[str]) -> None:
    doc_paths = sorted((REPO_ROOT / "docs").glob("*.md")) + [
        REPO_ROOT / "README.md",
        REPO_ROOT / "MIGRATION.md",
    ]
    for doc_path in doc_paths:
        if not doc_path.is_file():
            continue
        text = doc_path.read_text(encoding="utf-8")
        rel = doc_path.relative_to(REPO_ROOT)
        for idx, match in enumerate(re.finditer(r"```python\n(.*?)```", text, re.DOTALL), 1):
            code = textwrap.dedent(match.group(1))
            label = f"{rel}:block-{idx}"
            if doc_path.name == "MIGRATION.md" and "# Before (" in code and "# After (" in code:
                # Validate syntax on the full migration snippet, and symbols/signatures on # After.
                try:
                    ast.parse(code, filename=label)
                except SyntaxError as exc:
                    errors.append(f"{label} syntax error: {exc}")
                    continue
                after_code = code.split("# After (", 1)[1]
                after_body = after_code.split("\n", 1)[1] if "\n" in after_code else ""
                _check_python_snippet(after_body, f"{label}:after", errors)
                _check_async_test_markers(after_body, f"{label}:after", errors)
            else:
                _check_python_snippet(code, label, errors)
                _check_async_test_markers(code, label, errors)


def _validate_mkdocs_nav(errors: list[str]) -> None:
    mkdocs_path = REPO_ROOT / "mkdocs.yml"
    if not mkdocs_path.is_file():
        errors.append("mkdocs.yml not found")
        return
    docs_dir = REPO_ROOT / "docs"
    section: str | None = None
    for raw_line in mkdocs_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line.startswith((" ", "\t")):
            if stripped.startswith("not_in_nav:"):
                section = "not_in_nav"
            elif stripped.startswith("nav:"):
                section = "nav"
            else:
                section = None
            continue
        if section == "not_in_nav":
            target = stripped.split("#", 1)[0].strip()
            if target and not (docs_dir / target).is_file():
                errors.append(f"mkdocs.yml not_in_nav missing file: docs/{target}")
        elif section == "nav":
            if ":" not in stripped:
                continue
            target = stripped.split(":", 1)[1].strip().strip("'\"")
            if not target or target.startswith(("http://", "https://")):
                continue
            if not (docs_dir / target).is_file():
                errors.append(f"mkdocs.yml nav missing file: docs/{target}")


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
    _validate_mkdocs_nav(errors)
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
