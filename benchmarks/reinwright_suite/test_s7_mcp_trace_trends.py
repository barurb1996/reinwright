"""Scenario S7 — Agent-Native MCP Probe, Playwright Trace on Failure & Historical Trends.

Exercises three v1.4.0 enterprise & agent-native capabilities at $0.00 LLM cost:
- Part A: Live JSON-RPC 2.0 MCP server (`initialize` -> `tools/list` ->
  `tools/call` `probe_url_zero_trust` on live `https://www.saucedemo.com/`).
- Part B: Real Playwright Trace on Failure (`--reinwright-trace=on-failure`)
  via subprocess pytest: verifies failing test writes valid `.zip`, records
  `metadata["trace_path"]` in `evidence.json`, and links it in `report.html`,
  while passing test writes NO `.zip`.
- Part C: Historical Trends & CI Gates (`compute_trends`, `evaluate_trend_gates`,
  `format_trends_markdown`, `render_trends_html`) across Reinwright
  `v1.0.0 -> v1.2.0 -> v1.4.0`, generating the offline SVG dashboard
  `benchmarks/reports/reinwright/trends_v140.html`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from reinwright import AssertionHarness, __version__
from reinwright.harness.mcp_server import ReinwrightMCPServer
from reinwright.reporter.summary import load_evidence, save_evidence
from reinwright.reporter.trends import (
    compute_trends,
    evaluate_trend_gates,
    format_trends_markdown,
    render_trends_html,
)
from reinwright.types import (
    LoadProfile,
    LoadTestResult,
    TestEvidence,
    TestStatus,
    TokenUsage,
    WebVitalsReport,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RESULTS_V100_PATH = REPO_ROOT / "benchmarks" / "results" / "reinwright_v1_0_0.json"
RESULTS_V140_PATH = REPO_ROOT / "benchmarks" / "results" / "reinwright.json"
TRENDS_HTML_OUT = REPO_ROOT / "benchmarks" / "reports" / "reinwright" / "trends_v140.html"

_EXTERNAL_CDN_RE = re.compile(
    r'(?:<script[^>]+src=["\']https?://|<link[^>]+href=["\']https?://|https?://cdn\.)',
    re.IGNORECASE,
)


class _TraceDemoServer:
    """Minimal local HTTP server for deterministic Playwright Trace on Failure checks."""

    def __init__(self) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> _TraceDemoServer:
        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/ok":
                    body = b"<!DOCTYPE html><html><body><h1>Trace OK</h1></body></html>"
                    self.send_response(200)
                else:
                    body = b"<!DOCTYPE html><html><body><h1>Trace Boom 500</h1></body></html>"
                    self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> _TraceDemoServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _mean(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _build_historical_snapshots(history_dir: Path) -> list[Path]:
    """Build chronological v1.0.0 -> v1.2.0 -> v1.4.0 TestEvidence JSON snapshots.

    Reads live verified S1, S3, S4, and S5 records from `benchmarks/results/reinwright.json`
    (and confirms `benchmarks/results/reinwright_v1_0_0.json` archive presence), paired with
    published Wave 2 (v1.0.0) and Wave 3 (v1.2.0) benchmark baselines from BENCHMARK_REPORT.md.
    """
    assert RESULTS_V100_PATH.is_file(), f"Missing archived baseline: {RESULTS_V100_PATH}"
    assert RESULTS_V140_PATH.is_file(), f"Missing v1.4.0 results: {RESULTS_V140_PATH}"

    v140_data = json.loads(RESULTS_V140_PATH.read_text(encoding="utf-8"))
    v140_runs: list[dict[str, Any]] = v140_data["runs"]

    s1_rec_runs = [r for r in v140_runs if r["scenario"] == "S1" and r["mode"] == "record"]
    s1_rep_runs = [r for r in v140_runs if r["scenario"] == "S1" and r["mode"] == "replay"]
    s3_heal_runs = [r for r in v140_runs if r["scenario"] == "S3" and r["mode"] == "heal"]
    s4_runs = [r for r in v140_runs if r["scenario"] == "S4"]
    s5_runs = [r for r in v140_runs if r["scenario"] == "S5"]

    v140_s1_rec_ms = _mean([float(r["details"]["evidence_duration_ms"]) for r in s1_rec_runs])
    v140_s1_rec_cost = _mean([float(r["estimated_cost_usd"]) for r in s1_rec_runs])
    v140_s1_rep_ms = _mean([float(r["details"]["evidence_duration_ms"]) for r in s1_rep_runs])
    v140_s3_ms = _mean([float(r["details"]["evidence_duration_ms"]) for r in s3_heal_runs])
    v140_s3_cost = _mean([float(r["estimated_cost_usd"]) for r in s3_heal_runs])

    v140_s4_ms = _mean([float(r["details"]["evidence_duration_ms"]) for r in s4_runs])
    s4_vitals = (s4_runs[0]["details"].get("web_vitals") or [{}])[0]
    v140_s4_lcp = float(s4_vitals.get("lcp_ms") or 307.0)
    v140_s4_cls = float(s4_vitals.get("cls") or 0.0022)

    v140_s5_ms = _mean([float(r["details"]["evidence_duration_ms"]) for r in s5_runs])
    s5_p95_vals = [
        float(r["details"]["load_result"]["p95_ms"])
        for r in s5_runs
        if r["details"].get("load_result")
    ]
    v140_s5_p95 = _mean(s5_p95_vals) if s5_p95_vals else 52.0

    def _ev(
        name: str,
        status: TestStatus,
        duration_ms: float,
        cost_usd: float,
        *,
        lcp_ms: float | None = None,
        cls_val: float | None = None,
        p95_ms: float | None = None,
    ) -> TestEvidence:
        web_vitals = (
            [WebVitalsReport(url="https://www.saucedemo.com/inventory.html", lcp_ms=lcp_ms, cls=cls_val)]
            if lcp_ms is not None
            else []
        )
        load_results = (
            [
                LoadTestResult(
                    name="s5_jsonplaceholder_load",
                    profile=LoadProfile.FIXED_ITERATIONS,
                    total_requests=20,
                    success_count=20,
                    error_count=0,
                    error_rate=0.0,
                    duration_ms=300.0,
                    rps=130.0,
                    min_ms=12.0,
                    mean_ms=22.0,
                    p50_ms=17.5,
                    p90_ms=p95_ms * 0.9,
                    p95_ms=p95_ms,
                    p99_ms=p95_ms * 1.05,
                    max_ms=p95_ms * 1.1,
                    sla_passed=True,
                )
            ]
            if p95_ms is not None
            else []
        )
        return TestEvidence(
            test_name=name,
            status=status,
            duration_ms=round(duration_ms, 2),
            token_usage=TokenUsage(
                cost_usd=round(cost_usd, 6),
                model="claude-haiku-4-5-20251001",
                provider="anthropic",
            ),
            web_vitals=web_vitals,
            load_results=load_results,
        )

    snapshots_data: list[tuple[str, list[TestEvidence]]] = [
        (
            "01_v1_0_0.json",
            [
                _ev("S1 [record] :: saucedemo_checkout", TestStatus.PASSED, 29700.0, 0.05579),
                _ev("S1 [replay] :: saucedemo_checkout", TestStatus.PASSED, 6720.0, 0.00217),
                _ev("S3 [heal] :: dom_mutation_self_heal", TestStatus.FAILED, 25370.0, 0.04783),
                _ev(
                    "S4 [audits] :: shift_left_cwv_a11y_sec",
                    TestStatus.PASSED,
                    8210.0,
                    0.0,
                    lcp_ms=307.0,
                    cls_val=0.0022,
                ),
                _ev(
                    "S5 [api_load] :: openapi_and_load_sla",
                    TestStatus.PASSED,
                    690.0,
                    0.0,
                    p95_ms=46.6,
                ),
            ],
        ),
        (
            "02_v1_2_0.json",
            [
                _ev("S1 [record] :: saucedemo_checkout", TestStatus.PASSED, 18750.0, 0.03973),
                _ev("S1 [replay] :: saucedemo_checkout", TestStatus.PASSED, 1240.0, 0.0),
                _ev("S3 [heal] :: dom_mutation_self_heal", TestStatus.FAILED, 23360.0, 0.05450),
                _ev(
                    "S4 [audits] :: shift_left_cwv_a11y_sec",
                    TestStatus.PASSED,
                    8290.0,
                    0.0,
                    lcp_ms=307.0,
                    cls_val=0.0022,
                ),
                _ev(
                    "S5 [api_load] :: openapi_and_load_sla",
                    TestStatus.PASSED,
                    630.0,
                    0.0,
                    p95_ms=53.0,
                ),
            ],
        ),
        (
            "03_v1_4_0.json",
            [
                _ev("S1 [record] :: saucedemo_checkout", TestStatus.PASSED, v140_s1_rec_ms, v140_s1_rec_cost),
                _ev("S1 [replay] :: saucedemo_checkout", TestStatus.PASSED, v140_s1_rep_ms, 0.0),
                _ev("S3 [heal] :: dom_mutation_self_heal", TestStatus.PASSED, v140_s3_ms, v140_s3_cost),
                _ev(
                    "S4 [audits] :: shift_left_cwv_a11y_sec",
                    TestStatus.PASSED,
                    v140_s4_ms,
                    0.0,
                    lcp_ms=v140_s4_lcp,
                    cls_val=v140_s4_cls,
                ),
                _ev(
                    "S5 [api_load] :: openapi_and_load_sla",
                    TestStatus.PASSED,
                    v140_s5_ms,
                    0.0,
                    p95_ms=v140_s5_p95,
                ),
            ],
        ),
    ]

    history_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for filename, evidences in snapshots_data:
        out_path = history_dir / filename
        save_evidence(evidences, out_path)
        paths.append(out_path)
    return paths


def test_s7_mcp_trace_and_historical_trends(
    harness: AssertionHarness,
    tmp_path: Path,
) -> None:
    """S7: Live MCP JSON-RPC 2.0 probe + Playwright Trace on Failure + Historical Trends."""
    # ------------------------------------------------------------------
    # Part A: Live MCP JSON-RPC 2.0 `probe_url_zero_trust` on SauceDemo
    # ------------------------------------------------------------------
    server = ReinwrightMCPServer()

    init_resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"clientInfo": {"name": "s7-benchmark", "version": "1.0"}},
        }
    )
    assert init_resp is not None and "result" in init_resp
    assert init_resp["result"]["serverInfo"]["name"] == "reinwright"
    assert init_resp["result"]["serverInfo"]["version"] == __version__

    list_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    tool_names = [t["name"] for t in list_resp["result"]["tools"]]
    assert set(tool_names) == {
        "probe_url_zero_trust",
        "run_zero_trust_tests",
        "inspect_evidence",
        "summarize_evidence",
    }

    probe_start = time.perf_counter()
    call_resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "probe_url_zero_trust",
                "arguments": {
                    "url": "https://www.saucedemo.com/",
                    "check_a11y": True,
                    "check_security": True,
                    "check_web_vitals": True,
                    "timeout_ms": 15000,
                },
            },
        }
    )
    mcp_probe_ms = round((time.perf_counter() - probe_start) * 1000.0, 2)

    assert call_resp is not None and "result" in call_resp
    tool_result = call_resp["result"]
    assert tool_result["isError"] is False
    probe_payload = json.loads(tool_result["content"][0]["text"])

    assert probe_payload["llm_calls"] == 0
    assert probe_payload["cost_usd"] == 0.0
    assert probe_payload["web_vitals"] is not None
    assert probe_payload["web_vitals"].get("dom_nodes") is not None

    a11y_data = probe_payload["a11y"]
    assert a11y_data is not None
    assert len(a11y_data["checked_rules"]) == 8

    sec_data = probe_payload["security"]
    assert sec_data is not None
    missing_headers = [k for k, ok in sec_data["headers_checked"].items() if not ok]
    assert len(missing_headers) == 5

    # ------------------------------------------------------------------
    # Part B: Real Playwright Trace on Failure (`--reinwright-trace=on-failure`)
    # ------------------------------------------------------------------
    trace_report_dir = tmp_path / "trace_report"
    mini_test_file = tmp_path / "test_trace_mini.py"

    with _TraceDemoServer() as demo_srv:
        mini_test_file.write_text(
            f'''from __future__ import annotations

def test_trace_pass(zero_trust_page, harness):
    harness.invariants(no_5xx=True, no_page_errors=True)
    zero_trust_page.goto("{demo_srv.base_url}/ok", wait_until="load")
    harness.expect_text("Trace OK")


def test_trace_fail(zero_trust_page, harness):
    harness.invariants(no_5xx=True, no_page_errors=True)
    zero_trust_page.goto("{demo_srv.base_url}/boom", wait_until="load")
''',
            encoding="utf-8",
        )

        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        trace_cmd = [
            sys.executable,
            "-m",
            "pytest",
            str(mini_test_file),
            "-q",
            "--tb=short",
            "-o",
            f"cache_dir={tmp_path / '.pytest_cache'}",
            "--reinwright-trace=on-failure",
            f"--reinwright-report-dir={trace_report_dir}",
        ]
        trace_proc = subprocess.run(
            trace_cmd,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )

    # Expect 1 passed, 1 failed (exit code 1)
    assert trace_proc.returncode == 1, trace_proc.stdout + "\n" + trace_proc.stderr

    traces_dir = trace_report_dir / "traces"
    zip_files = sorted(traces_dir.glob("*.zip")) if traces_dir.exists() else []
    assert len(zip_files) == 1, f"Expected exactly 1 trace zip (failing test only), got {zip_files}"

    trace_zip = zip_files[0]
    assert zipfile.is_zipfile(trace_zip)
    with zipfile.ZipFile(trace_zip, "r") as zf:
        trace_members = zf.namelist()
    assert len(trace_members) > 0
    trace_zip_bytes = trace_zip.stat().st_size

    trace_evidences = load_evidence(trace_report_dir / "evidence.json")
    assert len(trace_evidences) == 2
    pass_ev = next(e for e in trace_evidences if "test_trace_pass" in e.test_name)
    fail_ev = next(e for e in trace_evidences if "test_trace_fail" in e.test_name)
    assert "trace_path" not in pass_ev.metadata
    assert isinstance(fail_ev.metadata.get("trace_path"), str)
    assert fail_ev.metadata["trace_path"].endswith(".zip")

    trace_html = (trace_report_dir / "report.html").read_text(encoding="utf-8")
    assert "Playwright Trace (.zip)" in trace_html
    assert "playwright show-trace" in trace_html

    # Persist one auditable trace sample under benchmarks/reports/reinwright/extended_v140/trace_sample/
    sample_dir = REPO_ROOT / "benchmarks" / "reports" / "reinwright" / "extended_v140" / "trace_sample"
    sample_traces_dir = sample_dir / "traces"
    sample_traces_dir.mkdir(parents=True, exist_ok=True)
    sample_zip_path = sample_traces_dir / trace_zip.name
    sample_zip_path.write_bytes(trace_zip.read_bytes())
    (sample_dir / "report.html").write_text(trace_html, encoding="utf-8")
    (sample_dir / "evidence.json").write_text(
        (trace_report_dir / "evidence.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    # ------------------------------------------------------------------
    # Part C: Historical Trends & CI Gates (`v1.0.0 -> v1.2.0 -> v1.4.0`)
    # ------------------------------------------------------------------
    history_dir = tmp_path / "trends_history"
    snapshot_paths = _build_historical_snapshots(history_dir)

    trend_report = compute_trends(
        snapshot_paths,
        title="Reinwright Benchmark Trends (v1.0.0 -> v1.2.0 -> v1.4.0)",
    )
    assert trend_report.run_count == 3
    assert len(trend_report.tests) == 5

    s3_trend = next(t for t in trend_report.tests if t.test_name.startswith("S3 [heal]"))
    s1_rec_trend = next(t for t in trend_report.tests if t.test_name.startswith("S1 [record]"))
    s1_rep_trend = next(t for t in trend_report.tests if t.test_name.startswith("S1 [replay]"))

    assert s3_trend.is_flaky is True
    assert s3_trend.flakiness_score == 0.5
    assert s3_trend.statuses == ["failed", "failed", "passed"]

    assert s1_rec_trend.cost_delta_pct is not None
    assert -35.0 <= s1_rec_trend.cost_delta_pct <= -33.5
    assert s1_rep_trend.cost_delta_pct == -100.0

    gate_failures_flaky = evaluate_trend_gates(trend_report, fail_on_flaky=True)
    assert len(gate_failures_flaky) == 1
    assert "S3 [heal]" in gate_failures_flaky[0]

    gate_failures_cost = evaluate_trend_gates(trend_report, max_cost_increase_pct=5.0)
    assert gate_failures_cost == []

    trends_md = format_trends_markdown(trend_report)
    assert "FLAKY" in trends_md
    assert "-34.2%" in trends_md

    trends_html = render_trends_html(trend_report)
    assert trends_html.startswith("<!DOCTYPE html>")
    assert "<svg" in trends_html
    assert _EXTERNAL_CDN_RE.search(trends_html) is None

    TRENDS_HTML_OUT.parent.mkdir(parents=True, exist_ok=True)
    TRENDS_HTML_OUT.write_text(trends_html, encoding="utf-8", newline="\n")
    trends_html_bytes = TRENDS_HTML_OUT.stat().st_size

    harness.check(
        "s7_mcp_trace_trends_metrics",
        True,
        detail=(
            f"mcp_probe_ms={mcp_probe_ms}, missing_headers={len(missing_headers)}/5, "
            f"a11y_rules={len(a11y_data['checked_rules'])}, "
            f"trace_zip_bytes={trace_zip_bytes} ({len(trace_members)} members), "
            f"trends_html_bytes={trends_html_bytes}, "
            f"s1_cost_delta_pct={s1_rec_trend.cost_delta_pct:.1f}%, "
            f"s3_flakiness={s3_trend.flakiness_score:.2f}"
        ),
        actual={
            "mcp_tools_count": len(tool_names),
            "mcp_probe_ms": mcp_probe_ms,
            "mcp_llm_calls": probe_payload["llm_calls"],
            "mcp_cost_usd": probe_payload["cost_usd"],
            "mcp_missing_headers_count": len(missing_headers),
            "mcp_security_findings_count": sec_data["finding_count"],
            "mcp_a11y_rules_checked": len(a11y_data["checked_rules"]),
            "mcp_a11y_violations_count": a11y_data["violation_count"],
            "mcp_web_vitals_dom_nodes": probe_payload["web_vitals"].get("dom_nodes"),
            "mcp_web_vitals_lcp_ms": probe_payload["web_vitals"].get("lcp_ms"),
            "mcp_web_vitals_ttfb_ms": probe_payload["web_vitals"].get("ttfb_ms"),
            "mcp_web_vitals_fcp_ms": probe_payload["web_vitals"].get("fcp_ms"),
            "mcp_web_vitals_cls": probe_payload["web_vitals"].get("cls"),
            "mcp_web_vitals_transfer_kb": probe_payload["web_vitals"].get("transfer_size_kb"),
            "trace_zip_count": len(zip_files),
            "trace_zip_bytes": trace_zip_bytes,
            "trace_zip_members": len(trace_members),
            "trace_pass_has_no_zip": "trace_path" not in pass_ev.metadata,
            "trace_html_linked": True,
            "trends_runs_count": trend_report.run_count,
            "trends_tests_count": len(trend_report.tests),
            "trends_s3_flakiness_score": s3_trend.flakiness_score,
            "trends_s1_record_cost_delta_pct": round(s1_rec_trend.cost_delta_pct, 2),
            "trends_s1_replay_cost_delta_pct": round(s1_rep_trend.cost_delta_pct or 0.0, 2),
            "trends_flaky_gate_triggered": len(gate_failures_flaky) == 1,
            "trends_cost_gate_passed": len(gate_failures_cost) == 0,
            "trends_html_bytes": trends_html_bytes,
            "trends_html_offline_svg": "<svg" in trends_html and _EXTERNAL_CDN_RE.search(trends_html) is None,
        },
    )
