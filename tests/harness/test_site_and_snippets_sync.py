"""Synchronization, snippet-validity, link, and path-hygiene tests for `site/` and docs."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import reinwright

REPO_ROOT = Path(__file__).resolve().parents[2]
SITE_DIR = REPO_ROOT / "site"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verify_site_and_benchmarks import (  # noqa: E402
    _PERSONAL_PATH_PATTERNS,
    validate_all,
)


def test_site_and_benchmarks_verifier_passes_cleanly() -> None:
    """`scripts/verify_site_and_benchmarks.py` checks site, snippets, links, and personal paths."""
    errors = validate_all()
    assert not errors, "verify_site_and_benchmarks failed:\n" + "\n".join(errors)


def test_site_v4_scope_and_honest_benchmark_disclosures() -> None:
    """Verify v4.0.0 scope removal of S10/mobile/contracts/perf and honest E2E/S8 disclosures."""
    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    ver = f"v{reinwright.__version__}"
    assert f'<span class="version-pill">{ver}</span>' in html
    assert 'id="api-benchmark"' not in html
    assert "42.6" in html and "N=9" in html
    assert "mocked" in html.lower()

    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    match = re.search(r"const\s+CODE_SNIPPETS\s*=\s*\{(.*?)\n\};", app_js, re.DOTALL)
    assert match is not None
    assert "mobile:" not in match.group(1)

    site_data = json.loads((SITE_DIR / "data" / "benchmarks.json").read_text(encoding="utf-8"))
    assert site_data["current_release"] == reinwright.__version__
    assert "api_contenders" not in site_data
    assert "api_defects" not in site_data

    rw_site = next(c for c in site_data["e2e_contenders"] if "Reinwright" in c["name"])
    pw_site = next(c for c in site_data["e2e_contenders"] if "Playwright" in c["name"])
    bu_site = next(c for c in site_data["e2e_contenders"] if "browser-use" in c["name"])
    assert rw_site["s1_replay_s"] == 6.51
    assert rw_site["s1_replay_inner_s"] == 1.54
    assert pw_site["s1_replay_s"] == 2.74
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

    eject_runner = (REPO_ROOT / "benchmarks" / "eject_quality" / "run_eject_benchmark.py").read_text(
        encoding="utf-8"
    )
    assert '"release_target": "3.0.0"' not in eject_runner
    assert "eject_quality_v3_0_0.json" not in eject_runner
    assert '"release_target": __version__' in eject_runner

    verifier_src = (SCRIPTS_DIR / "verify_site_and_benchmarks.py").read_text(encoding="utf-8")
    assert "bart" + "osz" not in verifier_src.lower()
    assert "_validate_mkdocs_nav" in verifier_src
    assert "_check_async_test_markers" in verifier_src
    for sample in (
        "/Users/" + "randomdev/project",
        "/home/" + "randomdev/project",
        "C:\\Users\\" + "randomdev\\project",
        "\\\\wsl.localhost\\Ubuntu\\" + "home\\randomdev\\project",
    ):
        assert any(pat.search(sample) for pat in _PERSONAL_PATH_PATTERNS), sample
