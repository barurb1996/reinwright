"""Synchronization, snippet-validity, link, and path-hygiene tests for `site/` and docs."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

import reinwright

REPO_ROOT = Path(__file__).resolve().parents[2]
SITE_DIR = REPO_ROOT / "site"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_site_and_benchmarks as verifier  # noqa: E402


def test_site_and_benchmarks_verifier_passes_cleanly() -> None:
    """`scripts/verify_site_and_benchmarks.py` checks site, snippets, links, and personal paths."""
    errors = verifier.validate_all()
    assert not errors, "verify_site_and_benchmarks failed:\n" + "\n".join(errors)


def test_site_v4_scope_and_honest_benchmark_disclosures() -> None:
    """Verify v4.0.0 scope removal of S10/mobile/contracts/perf and honest E2E/S8 disclosures."""
    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    ver = f"v{reinwright.__version__}"
    assert f'<span class="version-pill">{ver}</span>' in html
    assert 'id="api-benchmark"' not in html
    assert "42.6" in html and "N=9" in html
    assert "mocked" in html.lower()
    assert "Historical E2E Archive (v1.2.0 + v1.4.0; 6/19 retired, 0 live on v4.0.0)" in html

    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    assert "in-proc" in app_js
    match = re.search(r"const\s+CODE_SNIPPETS\s*=\s*\{(.*?)\n\};", app_js, re.DOTALL)
    assert match is not None
    assert "mobile:" not in match.group(1)

    site_data = json.loads((SITE_DIR / "data" / "benchmarks.json").read_text(encoding="utf-8"))
    assert site_data["current_release"] == reinwright.__version__
    assert "api_contenders" not in site_data
    assert "api_defects" not in site_data

    rw_site = next(c for c in site_data["e2e_contenders"] if "Reinwright" in c["name"])
    pw_site = next(c for c in site_data["e2e_contenders"] if "Playwright" in c["name"])
    pure_ai_site = next(c for c in site_data["e2e_contenders"] if "Pure-AI" in c["name"])
    bu_site = next(c for c in site_data["e2e_contenders"] if "browser-use" in c["name"])
    assert rw_site["s1_replay_s"] == 6.51
    assert rw_site["s1_replay_inner_s"] == 1.54
    assert pw_site["s1_replay_s"] == 2.74
    assert pure_ai_site["timing_mode"] == "in-process"
    assert bu_site["s3_heal"] is None
    assert site_data["s8_overhead"]["sd_ms"] == 42.56
    assert site_data["s8_overhead"]["n"] == 9
    assert "mock" in site_data["eject_quality_v3_0_0"]["measurement_type"].lower()
    prov = site_data["e2e_provenance"]
    assert "12/19 v1.2.0" in prov["reinwright_json_composition"]
    assert "7/19 v1.4.0" in prov["reinwright_json_composition"]
    assert prov["retired_feature_runs"] == 6
    assert prov["live_llm_e2e_runs_on_v4_0_0"] == 0
    assert "v1.1.0" in prov["reinwright_v1_0_0_archive"]

    report = (REPO_ROOT / "benchmarks" / "BENCHMARK_REPORT.md").read_text(encoding="utf-8")
    assert "12/19" in report and "7/19" in report
    assert "v1.1.0" in report and "$0.48920" in report
    assert "not committed" in report.lower()

    verifier_src = (SCRIPTS_DIR / "verify_site_and_benchmarks.py").read_text(encoding="utf-8")
    assert "bart" + "osz" not in verifier_src.lower()


def test_eject_benchmark_runner_uses_dynamic_version(tmp_path: Path) -> None:
    """Verify `run_eject_benchmark.py` derives default output path and `release_target` dynamically."""
    runner_path = REPO_ROOT / "benchmarks" / "eject_quality" / "run_eject_benchmark.py"
    spec = importlib.util.spec_from_file_location("_rw_eject_bench_test", runner_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
        expected_slug = re.sub(r"[^0-9A-Za-z]+", "_", reinwright.__version__).strip("_")
        assert mod.DEFAULT_OUTPUT_PATH.name == f"eject_quality_v{expected_slug}.json"
        payload = mod.run_benchmark(tmp_path / "eject_smoke.json")
        assert payload["release_target"] == reinwright.__version__
        assert payload["measured_runtime_version"] == reinwright.__version__
    finally:
        sys.modules.pop(spec.name, None)


def test_check_async_test_markers_behavior() -> None:
    """`_check_async_test_markers` flags unmarked async tests and accepts decorator kwargs."""
    errs: list[str] = []
    verifier._check_async_test_markers("async def test_missing():\n    pass\n", "doc.md", errs)
    assert len(errs) == 1
    assert "test_missing" in errs[0] and "@pytest.mark.asyncio" in errs[0]

    ok_errs: list[str] = []
    verifier._check_async_test_markers(
        "@pytest.mark.asyncio\n"
        "async def test_plain():\n    pass\n\n"
        '@pytest.mark.asyncio(loop_scope="function")\n'
        "async def test_kwargs():\n    pass\n\n"
        "@mark.asyncio\n"
        "async def test_short():\n    pass\n",
        "doc.md",
        ok_errs,
    )
    assert ok_errs == []


def test_validate_mkdocs_nav_behavior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`_validate_mkdocs_nav` validates local `nav:` and `not_in_nav:` targets and skips URLs."""
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "index.md").write_text("# Home\n", encoding="utf-8")
    (tmp_path / "mkdocs.yml").write_text(
        "not_in_nav: |\n"
        "  orphan_missing.md\n"
        "nav:\n"
        "  - Home: index.md\n"
        "  - Missing: missing_guide.md\n"
        "  - External: https://example.com/benchmarks/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(verifier, "REPO_ROOT", tmp_path)
    errs: list[str] = []
    verifier._validate_mkdocs_nav(errs)
    assert errs == [
        "mkdocs.yml not_in_nav missing file: docs/orphan_missing.md",
        "mkdocs.yml nav missing file: docs/missing_guide.md",
    ]


def test_validate_no_personal_paths_behavior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`_validate_no_personal_paths` catches escaped/forward-slash Windows paths and scopes allowlist."""
    allowed_doc = tmp_path / "docs" / "ci.md"
    allowed_doc.parent.mkdir(parents=True)
    allowed_doc.write_text(
        "/Users/" + "runner/work\n/home/" + "user/app\nC:\\Users\\" + "username\\repo\n",
        encoding="utf-8",
    )

    fixture_file = tmp_path / "tests" / "audits" / "test_security_redaction_mcp_hardening.py"
    fixture_file.parent.mkdir(parents=True)
    fixture_file.write_text("C:\\Users\\" + "alice\\baselines\n", encoding="utf-8")

    # Non-allowlisted files containing personal paths across POSIX, single/double backslash, and forward slash.
    bad_samples = [
        "/Users/" + "randomdev/project",
        "/home/" + "randomdev/project",
        "C:\\Users\\" + "randomdev\\project",
        "C:\\\\Users\\\\" + "randomdev\\\\project",
        "C:/Users/" + "randomdev/project",
        "\\\\wsl.localhost\\Ubuntu\\" + "home\\randomdev\\project",
        "\\\\wsl.localhost\\\\Ubuntu\\\\" + "home\\\\randomdev\\\\project",
        "C:\\Users\\" + "alice\\repo",  # allowlisted only for the redaction test fixture path
    ]
    monkeypatch.setattr(verifier, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(
        verifier,
        "_git_tracked_files",
        lambda *_args: [allowed_doc, fixture_file],
    )
    ok_errs: list[str] = []
    verifier._validate_no_personal_paths(ok_errs)
    assert ok_errs == []

    # Check each non-allowlisted sample individually so overlapping regexes cannot mask a miss.
    for idx, sample in enumerate(bad_samples):
        bad_file = tmp_path / "docs" / f"leaked_{idx}.json"
        bad_file.write_text(sample + "\n", encoding="utf-8")
        monkeypatch.setattr(verifier, "_git_tracked_files", lambda *_args, f=bad_file: [f])
        sample_errs: list[str] = []
        verifier._validate_no_personal_paths(sample_errs)
        assert sample_errs, f"Missed personal path sample: {sample!r}"
        assert all(f"docs/leaked_{idx}.json" in err for err in sample_errs)
