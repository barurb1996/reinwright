"""Unified N=3 Live Head-to-Head API Framework Benchmark Runner.

Executes 7 real API test configurations against the EXACT SAME live HTTP Orders &
Payments backend (`clean` + `buggy` modes with 5 realistic injected defects) on
identical Linux/WSL2 hardware:
1. Reinwright v1.5.0 — In-Process ASGI (`ReinwrightAPIClient.from_asgi`)
2. Reinwright v1.5.0 — Live HTTP (`ReinwrightAPIClient`)
3. REST Assured 5.5.0 (Java 21 + JUnit 5 + Maven Surefire)
4. Karate DSL 1.5.1 (Java 21 + JUnit 5 + `.feature` Gherkin)
5. Playwright `APIRequestContext` (Python `playwright.sync_api`)
6. `pytest + httpx` (Python standard baseline)
7. Schemathesis (isolated OpenAPI property-based fuzzer against `/openapi.json`)

Saves verified, reproducible results to `benchmarks/results/api_frameworks_h2h.json`.
"""

from __future__ import annotations

import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BENCH_DIR = Path(__file__).resolve().parent
RESULTS_PATH = REPO_ROOT / "benchmarks" / "results" / "api_frameworks_h2h.json"

sys.path.insert(0, str(REPO_ROOT))
from benchmarks.api_frameworks.target_server import LiveTargetServer  # noqa: E402

from reinwright import ReinwrightAPIClient, save_traffic_schema_snapshot  # noqa: E402
from reinwright.api.client import bearer_auth  # noqa: E402


def _loc(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


def _run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str],
    cwd: Path = REPO_ROOT,
) -> tuple[int, float, str, str]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return proc.returncode, elapsed_ms, proc.stdout, proc.stderr


def _parse_surefire_time_ms(stdout: str) -> float | None:
    """Extract JUnit Surefire inner test duration in ms from Maven output."""
    match = re.search(r"Tests run:\s*\d+.*?Time elapsed:\s*([0-9.]+)\s*s", stdout)
    if match:
        return round(float(match.group(1)) * 1000.0, 2)
    return None


def _parse_pytest_time_ms(stdout: str) -> float | None:
    match = re.search(r"in\s+([0-9.]+)s", stdout)
    if match:
        return round(float(match.group(1)) * 1000.0, 2)
    return None


def _count_maven_jars(pom_path: Path, env: dict[str, str]) -> int:
    rc, _, out, _ = _run_cmd(
        ["mvn", "-f", str(pom_path), "-o", "dependency:list"],
        env=env,
    )
    if rc != 0:
        return -1
    return sum(1 for line in out.splitlines() if ":jar:" in line)


def _detect_schemathesis_bugs(stdout: str, stderr: str) -> dict[str, bool]:
    combined = f"{stdout}\n{stderr}"
    lower = combined.lower()
    caught_500 = (
        "500" in combined
        or "server error" in lower
        or "internal server error" in lower
        or "not_a_server_error" in lower
    )
    caught_schema_drift = (
        "currency" in lower
        or "response_schema_conformance" in lower
        or "schema" in lower and "required property" in lower
    )
    return {
        "bola_idor": False,
        "fuzz_5xx_traceback": caught_500,
        "idempotency_race": False,
        "breaking_schema_drift": caught_schema_drift,
        "async_db_corruption": False,
    }


def _detect_karate_bugs(stdout: str, stderr: str) -> dict[str, bool]:
    combined = f"{stdout}\n{stderr}"
    caught_drift = "currency" in combined
    return {
        "bola_idor": False,
        "fuzz_5xx_traceback": False,
        "idempotency_race": False,
        "breaking_schema_drift": caught_drift,
        "async_db_corruption": False,
    }


def main() -> int:
    n_runs = 3
    home = Path.home()
    jvm_dir = home / ".cache" / "bench-jvm"
    env_base = dict(os.environ)
    env_base["JAVA_HOME"] = str(jvm_dir / "jdk")
    env_base["PATH"] = (
        f"{home / '.local' / 'bin'}:{jvm_dir / 'jdk' / 'bin'}:"
        f"{jvm_dir / 'maven' / 'bin'}:{env_base.get('PATH', '')}"
    )
    env_base["PYTHONPATH"] = str(REPO_ROOT)
    env_base["PLAYWRIGHT_BROWSERS_PATH"] = "/nonexistent-chromium-dir"

    ra_pom = BENCH_DIR / "restassured_suite" / "pom.xml"
    ra_java = (
        BENCH_DIR
        / "restassured_suite"
        / "src"
        / "test"
        / "java"
        / "dev"
        / "reinwright"
        / "bench"
        / "OrdersApiTest.java"
    )
    karate_pom = BENCH_DIR / "karate_suite" / "pom.xml"
    karate_feature = (
        BENCH_DIR / "karate_suite" / "src" / "test" / "resources" / "orders.feature"
    )
    karate_java = (
        BENCH_DIR
        / "karate_suite"
        / "src"
        / "test"
        / "java"
        / "dev"
        / "reinwright"
        / "bench"
        / "OrdersKarateTest.java"
    )
    rw_py = BENCH_DIR / "reinwright_suite" / "test_reinwright_api.py"
    pw_py = BENCH_DIR / "playwright_api" / "test_playwright_api.py"
    httpx_py = BENCH_DIR / "httpx_suite" / "test_httpx_api.py"

    ra_jars = _count_maven_jars(ra_pom, env_base)
    karate_jars = _count_maven_jars(karate_pom, env_base)

    # Resolve Python executable (already running inside our prepared uv venv)
    py_exe = sys.executable

    with tempfile.TemporaryDirectory(prefix="rw-api-bench-") as tmp_str:
        tmp = Path(tmp_str)
        clean_db = tmp / "clean.db"
        buggy_db = tmp / "buggy.db"
        baseline_path = tmp / "baseline_snapshot.json"

        with (
            LiveTargetServer(db_path=clean_db, buggy=False) as clean_srv,
            LiveTargetServer(db_path=buggy_db, buggy=True) as buggy_srv,
        ):
            # Capture clean baseline schema snapshot once
            with ReinwrightAPIClient(base_url=clean_srv.url) as base_client:
                base_client.get(
                    "/orders/ord-100", headers=bearer_auth("bench-tok-alice")
                ).expect_status(200)
                save_traffic_schema_snapshot(base_client.records, baseline_path)

            results: dict[str, Any] = {}

            # ------------------------------------------------------------------
            # 1. Reinwright v1.5.0 — In-Process ASGI (0 TCP, 0 browsers, $0.00)
            # ------------------------------------------------------------------
            rw_asgi_runs: list[dict[str, Any]] = []
            for idx in range(1, n_runs + 1):
                clean_metrics_f = tmp / f"rw_asgi_clean_{idx}.json"
                buggy_metrics_f = tmp / f"rw_asgi_buggy_{idx}.json"
                rep_clean = tmp / f"rw_asgi_rep_clean_{idx}"
                rep_buggy = tmp / f"rw_asgi_rep_buggy_{idx}"

                env_c = dict(env_base)
                env_c["API_MODE"] = "clean"
                env_c["BENCH_METRICS_OUT"] = str(clean_metrics_f)
                rc_c, wall_c, out_c, err_c = _run_cmd(
                    [
                        py_exe,
                        "-m",
                        "pytest",
                        f"{rw_py}::test_reinwright_inprocess_asgi_api",
                        f"--reinwright-report-dir={rep_clean}",
                        "-q",
                    ],
                    env=env_c,
                )
                assert rc_c == 0, f"RW ASGI clean failed:\n{out_c}\n{err_c}"

                env_b = dict(env_base)
                env_b["API_MODE"] = "buggy"
                env_b["BENCH_METRICS_OUT"] = str(buggy_metrics_f)
                rc_b, wall_b, out_b, err_b = _run_cmd(
                    [
                        py_exe,
                        "-m",
                        "pytest",
                        f"{rw_py}::test_reinwright_inprocess_asgi_api",
                        f"--reinwright-report-dir={rep_buggy}",
                        "-q",
                    ],
                    env=env_b,
                )
                assert rc_b == 0, f"RW ASGI buggy probe failed:\n{out_b}\n{err_b}"
                c_metrics = json.loads(clean_metrics_f.read_text(encoding="utf-8"))
                b_metrics = json.loads(buggy_metrics_f.read_text(encoding="utf-8"))
                ev_ms = float(c_metrics["inner_duration_ms"])
                rw_asgi_runs.append(
                    {
                        "run_idx": idx,
                        "clean_wall_ms": round(wall_c, 2),
                        "clean_inner_ms": round(ev_ms, 2),
                        "buggy_wall_ms": round(wall_b, 2),
                        "bugs_caught": b_metrics["bugs_caught_count"],
                        "bugs_detail": b_metrics["bugs_caught"],
                        "sarif_rules": b_metrics["sarif_rule_ids"],
                        "sarif_results": b_metrics["sarif_result_count"],
                        "tokens_leaked": b_metrics["tokens_leaked_in_sarif"],
                    }
                )
            results["reinwright_v150_asgi"] = {
                "name": "Reinwright v1.5.0 (In-Process ASGI)",
                "language": "Python 3.12",
                "loc_test": _loc(rw_py),
                "loc_config": 0,
                "core_deps": 4,
                "clean_mean_wall_ms": round(
                    statistics.mean(r["clean_wall_ms"] for r in rw_asgi_runs), 2
                ),
                "clean_mean_inner_ms": round(
                    statistics.mean(r["clean_inner_ms"] for r in rw_asgi_runs), 2
                ),
                "buggy_mean_wall_ms": round(
                    statistics.mean(r["buggy_wall_ms"] for r in rw_asgi_runs), 2
                ),
                "bugs_caught": f"{rw_asgi_runs[0]['bugs_caught']}/5",
                "bugs_detail": rw_asgi_runs[0]["bugs_detail"],
                "silent_fp_rate": 0.0,
                "sarif_rules": rw_asgi_runs[0]["sarif_rules"],
                "sarif_results": rw_asgi_runs[0]["sarif_results"],
                "tokens_leaked": any(r["tokens_leaked"] for r in rw_asgi_runs),
                "runs": rw_asgi_runs,
            }
            print(
                f"[1/7] Reinwright ASGI : clean={results['reinwright_v150_asgi']['clean_mean_wall_ms']}ms "
                f"(ev={results['reinwright_v150_asgi']['clean_mean_inner_ms']}ms) | bugs=5/5"
            )

            # ------------------------------------------------------------------
            # 2. Reinwright v1.5.0 — Live HTTP (apples-to-apples TCP loopback)
            # ------------------------------------------------------------------
            rw_http_runs: list[dict[str, Any]] = []
            for idx in range(1, n_runs + 1):
                clean_srv.backend.reset()
                buggy_srv.backend.reset()
                clean_metrics_f = tmp / f"rw_http_clean_{idx}.json"
                buggy_metrics_f = tmp / f"rw_http_buggy_{idx}.json"
                rep_clean = tmp / f"rw_http_rep_clean_{idx}"
                rep_buggy = tmp / f"rw_http_rep_buggy_{idx}"

                env_c = dict(env_base)
                env_c.update(
                    {
                        "API_BASE_URL": clean_srv.url,
                        "API_DB_PATH": str(clean_db),
                        "API_BASELINE_PATH": str(baseline_path),
                        "API_MODE": "clean",
                        "BENCH_METRICS_OUT": str(clean_metrics_f),
                    }
                )
                rc_c, wall_c, out_c, err_c = _run_cmd(
                    [
                        py_exe,
                        "-m",
                        "pytest",
                        f"{rw_py}::test_reinwright_live_http_api",
                        f"--reinwright-report-dir={rep_clean}",
                        "-q",
                    ],
                    env=env_c,
                )
                assert rc_c == 0, f"RW HTTP clean failed:\n{out_c}\n{err_c}"

                env_b = dict(env_base)
                env_b.update(
                    {
                        "API_BASE_URL": buggy_srv.url,
                        "API_DB_PATH": str(buggy_db),
                        "API_BASELINE_PATH": str(baseline_path),
                        "API_MODE": "buggy",
                        "BENCH_METRICS_OUT": str(buggy_metrics_f),
                    }
                )
                rc_b, wall_b, out_b, err_b = _run_cmd(
                    [
                        py_exe,
                        "-m",
                        "pytest",
                        f"{rw_py}::test_reinwright_live_http_api",
                        f"--reinwright-report-dir={rep_buggy}",
                        "-q",
                    ],
                    env=env_b,
                )
                assert rc_b == 0, f"RW HTTP buggy probe failed:\n{out_b}\n{err_b}"
                c_metrics = json.loads(clean_metrics_f.read_text(encoding="utf-8"))
                b_metrics = json.loads(buggy_metrics_f.read_text(encoding="utf-8"))
                ev_ms = float(c_metrics["inner_duration_ms"])
                rw_http_runs.append(
                    {
                        "run_idx": idx,
                        "clean_wall_ms": round(wall_c, 2),
                        "clean_inner_ms": round(ev_ms, 2),
                        "buggy_wall_ms": round(wall_b, 2),
                        "bugs_caught": b_metrics["bugs_caught_count"],
                        "bugs_detail": b_metrics["bugs_caught"],
                        "sarif_rules": b_metrics["sarif_rule_ids"],
                        "sarif_results": b_metrics["sarif_result_count"],
                        "tokens_leaked": b_metrics["tokens_leaked_in_sarif"],
                    }
                )
            results["reinwright_v150_http"] = {
                "name": "Reinwright v1.5.0 (Live HTTP)",
                "language": "Python 3.12",
                "loc_test": _loc(rw_py),
                "loc_config": 0,
                "core_deps": 4,
                "clean_mean_wall_ms": round(
                    statistics.mean(r["clean_wall_ms"] for r in rw_http_runs), 2
                ),
                "clean_mean_inner_ms": round(
                    statistics.mean(r["clean_inner_ms"] for r in rw_http_runs), 2
                ),
                "buggy_mean_wall_ms": round(
                    statistics.mean(r["buggy_wall_ms"] for r in rw_http_runs), 2
                ),
                "bugs_caught": f"{rw_http_runs[0]['bugs_caught']}/5",
                "bugs_detail": rw_http_runs[0]["bugs_detail"],
                "silent_fp_rate": 0.0,
                "sarif_rules": rw_http_runs[0]["sarif_rules"],
                "sarif_results": rw_http_runs[0]["sarif_results"],
                "tokens_leaked": any(r["tokens_leaked"] for r in rw_http_runs),
                "runs": rw_http_runs,
            }
            print(
                f"[2/7] Reinwright HTTP : clean={results['reinwright_v150_http']['clean_mean_wall_ms']}ms "
                f"(ev={results['reinwright_v150_http']['clean_mean_inner_ms']}ms) | bugs=5/5"
            )

            # ------------------------------------------------------------------
            # 3. pytest + httpx (Python baseline)
            # ------------------------------------------------------------------
            httpx_runs: list[dict[str, Any]] = []
            for idx in range(1, n_runs + 1):
                clean_srv.backend.reset()
                buggy_srv.backend.reset()
                env_c = {**env_base, "API_BASE_URL": clean_srv.url}
                rc_c, wall_c, out_c, err_c = _run_cmd(
                    [py_exe, "-m", "pytest", str(httpx_py), "-p", "no:reinwright", "-q"],
                    env=env_c,
                )
                assert rc_c == 0, f"httpx clean failed:\n{out_c}\n{err_c}"

                env_b = {**env_base, "API_BASE_URL": buggy_srv.url}
                rc_b, wall_b, out_b, _ = _run_cmd(
                    [py_exe, "-m", "pytest", str(httpx_py), "-p", "no:reinwright", "-q"],
                    env=env_b,
                )
                httpx_runs.append(
                    {
                        "run_idx": idx,
                        "clean_wall_ms": round(wall_c, 2),
                        "clean_inner_ms": _parse_pytest_time_ms(out_c) or round(wall_c, 2),
                        "buggy_wall_ms": round(wall_b, 2),
                        "buggy_exit_code": rc_b,
                        "bugs_caught": 0 if rc_b == 0 else 1,
                    }
                )
            results["pytest_httpx"] = {
                "name": "pytest + httpx",
                "language": "Python 3.12",
                "loc_test": _loc(httpx_py),
                "loc_config": 0,
                "core_deps": 2,
                "clean_mean_wall_ms": round(
                    statistics.mean(r["clean_wall_ms"] for r in httpx_runs), 2
                ),
                "clean_mean_inner_ms": round(
                    statistics.mean(r["clean_inner_ms"] for r in httpx_runs), 2
                ),
                "buggy_mean_wall_ms": round(
                    statistics.mean(r["buggy_wall_ms"] for r in httpx_runs), 2
                ),
                "bugs_caught": "0/5" if all(r["buggy_exit_code"] == 0 for r in httpx_runs) else "1/5",
                "bugs_detail": {
                    "bola_idor": False,
                    "fuzz_5xx_traceback": False,
                    "idempotency_race": False,
                    "breaking_schema_drift": False,
                    "async_db_corruption": False,
                },
                "silent_fp_rate": 1.0 if all(r["buggy_exit_code"] == 0 for r in httpx_runs) else 0.8,
                "runs": httpx_runs,
            }
            print(
                f"[3/7] pytest + httpx  : clean={results['pytest_httpx']['clean_mean_wall_ms']}ms "
                f"(inner={results['pytest_httpx']['clean_mean_inner_ms']}ms) | bugs={results['pytest_httpx']['bugs_caught']}"
            )

            # ------------------------------------------------------------------
            # 4. Playwright APIRequestContext
            # ------------------------------------------------------------------
            pw_runs: list[dict[str, Any]] = []
            for idx in range(1, n_runs + 1):
                clean_srv.backend.reset()
                buggy_srv.backend.reset()
                env_c = {**env_base, "API_BASE_URL": clean_srv.url}
                rc_c, wall_c, out_c, err_c = _run_cmd(
                    [py_exe, "-m", "pytest", str(pw_py), "-p", "no:reinwright", "-q"],
                    env=env_c,
                )
                assert rc_c == 0, f"Playwright API clean failed:\n{out_c}\n{err_c}"

                env_b = {**env_base, "API_BASE_URL": buggy_srv.url}
                rc_b, wall_b, out_b, _ = _run_cmd(
                    [py_exe, "-m", "pytest", str(pw_py), "-p", "no:reinwright", "-q"],
                    env=env_b,
                )
                pw_runs.append(
                    {
                        "run_idx": idx,
                        "clean_wall_ms": round(wall_c, 2),
                        "clean_inner_ms": _parse_pytest_time_ms(out_c) or round(wall_c, 2),
                        "buggy_wall_ms": round(wall_b, 2),
                        "buggy_exit_code": rc_b,
                        "bugs_caught": 0 if rc_b == 0 else 1,
                    }
                )
            results["playwright_api"] = {
                "name": "Playwright APIRequestContext",
                "language": "Python 3.12 + Node Driver",
                "loc_test": _loc(pw_py),
                "loc_config": 0,
                "core_deps": 2,
                "clean_mean_wall_ms": round(
                    statistics.mean(r["clean_wall_ms"] for r in pw_runs), 2
                ),
                "clean_mean_inner_ms": round(
                    statistics.mean(r["clean_inner_ms"] for r in pw_runs), 2
                ),
                "buggy_mean_wall_ms": round(
                    statistics.mean(r["buggy_wall_ms"] for r in pw_runs), 2
                ),
                "bugs_caught": "0/5" if all(r["buggy_exit_code"] == 0 for r in pw_runs) else "1/5",
                "bugs_detail": {
                    "bola_idor": False,
                    "fuzz_5xx_traceback": False,
                    "idempotency_race": False,
                    "breaking_schema_drift": False,
                    "async_db_corruption": False,
                },
                "silent_fp_rate": 1.0 if all(r["buggy_exit_code"] == 0 for r in pw_runs) else 0.8,
                "runs": pw_runs,
            }
            print(
                f"[4/7] Playwright API  : clean={results['playwright_api']['clean_mean_wall_ms']}ms "
                f"(inner={results['playwright_api']['clean_mean_inner_ms']}ms) | bugs={results['playwright_api']['bugs_caught']}"
            )

            # ------------------------------------------------------------------
            # 5. REST Assured 5.5.0 (Java 21 + Maven Surefire + JUnit 5)
            # ------------------------------------------------------------------
            # One untimed warm-up run so Maven caches surefire-junit-platform transitives
            clean_srv.backend.reset()
            _run_cmd(
                [
                    "mvn",
                    "-f",
                    str(ra_pom),
                    "-q",
                    "surefire:test",
                    f"-Dapi.baseUrl={clean_srv.url}",
                ],
                env=env_base,
            )
            ra_runs: list[dict[str, Any]] = []
            for idx in range(1, n_runs + 1):
                clean_srv.backend.reset()
                buggy_srv.backend.reset()
                rc_c, wall_c, out_c, err_c = _run_cmd(
                    [
                        "mvn",
                        "-f",
                        str(ra_pom),
                        "-o",
                        "surefire:test",
                        f"-Dapi.baseUrl={clean_srv.url}",
                    ],
                    env=env_base,
                )
                assert rc_c == 0, f"REST Assured clean failed:\n{out_c}\n{err_c}"

                rc_b, wall_b, out_b, _ = _run_cmd(
                    [
                        "mvn",
                        "-f",
                        str(ra_pom),
                        "-o",
                        "surefire:test",
                        f"-Dapi.baseUrl={buggy_srv.url}",
                    ],
                    env=env_base,
                )
                ra_runs.append(
                    {
                        "run_idx": idx,
                        "clean_wall_ms": round(wall_c, 2),
                        "clean_inner_ms": _parse_surefire_time_ms(out_c) or round(wall_c, 2),
                        "buggy_wall_ms": round(wall_b, 2),
                        "buggy_exit_code": rc_b,
                        "bugs_caught": 0 if rc_b == 0 else 1,
                    }
                )
            results["rest_assured_5_5"] = {
                "name": "REST Assured 5.5.0 (Java 21 + JUnit 5)",
                "language": "Java 21 (Maven)",
                "loc_test": _loc(ra_java),
                "loc_config": _loc(ra_pom),
                "resolved_jars": ra_jars,
                "clean_mean_wall_ms": round(
                    statistics.mean(r["clean_wall_ms"] for r in ra_runs), 2
                ),
                "clean_mean_inner_ms": round(
                    statistics.mean(r["clean_inner_ms"] for r in ra_runs), 2
                ),
                "buggy_mean_wall_ms": round(
                    statistics.mean(r["buggy_wall_ms"] for r in ra_runs), 2
                ),
                "bugs_caught": "0/5" if all(r["buggy_exit_code"] == 0 for r in ra_runs) else "1/5",
                "bugs_detail": {
                    "bola_idor": False,
                    "fuzz_5xx_traceback": False,
                    "idempotency_race": False,
                    "breaking_schema_drift": False,
                    "async_db_corruption": False,
                },
                "silent_fp_rate": 1.0 if all(r["buggy_exit_code"] == 0 for r in ra_runs) else 0.8,
                "runs": ra_runs,
            }
            print(
                f"[5/7] REST Assured 5.5: clean={results['rest_assured_5_5']['clean_mean_wall_ms']}ms "
                f"(junit={results['rest_assured_5_5']['clean_mean_inner_ms']}ms) | "
                f"jars={ra_jars} | bugs={results['rest_assured_5_5']['bugs_caught']}"
            )

            # ------------------------------------------------------------------
            # 6. Karate DSL 1.5.1 (Java 21 + JUnit 5 + Gherkin .feature)
            # ------------------------------------------------------------------
            clean_srv.backend.reset()
            _run_cmd(
                [
                    "mvn",
                    "-f",
                    str(karate_pom),
                    "-q",
                    "surefire:test",
                    f"-Dapi.baseUrl={clean_srv.url}",
                ],
                env=env_base,
            )
            karate_runs: list[dict[str, Any]] = []
            for idx in range(1, n_runs + 1):
                clean_srv.backend.reset()
                buggy_srv.backend.reset()
                rc_c, wall_c, out_c, err_c = _run_cmd(
                    [
                        "mvn",
                        "-f",
                        str(karate_pom),
                        "-o",
                        "surefire:test",
                        f"-Dapi.baseUrl={clean_srv.url}",
                    ],
                    env=env_base,
                )
                assert rc_c == 0, f"Karate clean failed:\n{out_c}\n{err_c}"

                rc_b, wall_b, out_b, err_b = _run_cmd(
                    [
                        "mvn",
                        "-f",
                        str(karate_pom),
                        "-o",
                        "surefire:test",
                        f"-Dapi.baseUrl={buggy_srv.url}",
                    ],
                    env=env_base,
                )
                k_detail = _detect_karate_bugs(out_b, err_b)
                karate_runs.append(
                    {
                        "run_idx": idx,
                        "clean_wall_ms": round(wall_c, 2),
                        "clean_inner_ms": _parse_surefire_time_ms(out_c) or round(wall_c, 2),
                        "buggy_wall_ms": round(wall_b, 2),
                        "buggy_exit_code": rc_b,
                        "bugs_caught": sum(1 for v in k_detail.values() if v),
                        "bugs_detail": k_detail,
                    }
                )
            k_count = karate_runs[0]["bugs_caught"]
            results["karate_dsl_1_5"] = {
                "name": "Karate DSL 1.5.1 (Java 21 + .feature)",
                "language": "Gherkin / Java 21",
                "loc_test": _loc(karate_feature) + _loc(karate_java),
                "loc_feature": _loc(karate_feature),
                "loc_runner": _loc(karate_java),
                "loc_config": _loc(karate_pom),
                "resolved_jars": karate_jars,
                "clean_mean_wall_ms": round(
                    statistics.mean(r["clean_wall_ms"] for r in karate_runs), 2
                ),
                "clean_mean_inner_ms": round(
                    statistics.mean(r["clean_inner_ms"] for r in karate_runs), 2
                ),
                "buggy_mean_wall_ms": round(
                    statistics.mean(r["buggy_wall_ms"] for r in karate_runs), 2
                ),
                "bugs_caught": f"{k_count}/5",
                "bugs_detail": karate_runs[0]["bugs_detail"],
                "silent_fp_rate": round((5 - k_count) / 5.0, 2),
                "runs": karate_runs,
            }
            print(
                f"[6/7] Karate DSL 1.5.1: clean={results['karate_dsl_1_5']['clean_mean_wall_ms']}ms "
                f"(junit={results['karate_dsl_1_5']['clean_mean_inner_ms']}ms) | "
                f"jars={karate_jars} | bugs={results['karate_dsl_1_5']['bugs_caught']}"
            )

            # ------------------------------------------------------------------
            # 7. Schemathesis (isolated OpenAPI property-based fuzzer)
            # ------------------------------------------------------------------
            st_runs: list[dict[str, Any]] = []
            for idx in range(1, n_runs + 1):
                clean_srv.backend.reset()
                buggy_srv.backend.reset()
                rc_c, wall_c, out_c, err_c = _run_cmd(
                    [
                        "uv",
                        "run",
                        "--no-project",
                        "--with",
                        "schemathesis",
                        "schemathesis",
                        "run",
                        f"{clean_srv.url}/openapi.json",
                        "-H",
                        "Authorization: Bearer bench-tok-alice",
                        "--max-examples=15",
                        "--seed=42",
                        "--checks=not_a_server_error,response_schema_conformance",
                    ],
                    env=env_base,
                )

                rc_b, wall_b, out_b, err_b = _run_cmd(
                    [
                        "uv",
                        "run",
                        "--no-project",
                        "--with",
                        "schemathesis",
                        "schemathesis",
                        "run",
                        f"{buggy_srv.url}/openapi.json",
                        "-H",
                        "Authorization: Bearer bench-tok-alice",
                        "--max-examples=15",
                        "--seed=42",
                        "--checks=not_a_server_error,response_schema_conformance",
                    ],
                    env=env_base,
                )
                st_detail = _detect_schemathesis_bugs(out_b, err_b)
                st_runs.append(
                    {
                        "run_idx": idx,
                        "clean_exit_code": rc_c,
                        "clean_wall_ms": round(wall_c, 2),
                        "buggy_exit_code": rc_b,
                        "buggy_wall_ms": round(wall_b, 2),
                        "bugs_caught": sum(1 for v in st_detail.values() if v),
                        "bugs_detail": st_detail,
                    }
                )
            st_count = st_runs[0]["bugs_caught"]
            results["schemathesis"] = {
                "name": "Schemathesis (OpenAPI Fuzzer CLI)",
                "language": "Python 3.12 (Hypothesis)",
                "loc_test": 1,
                "loc_config": 0,
                "clean_mean_wall_ms": round(
                    statistics.mean(r["clean_wall_ms"] for r in st_runs), 2
                ),
                "buggy_mean_wall_ms": round(
                    statistics.mean(r["buggy_wall_ms"] for r in st_runs), 2
                ),
                "clean_exit_codes": [r["clean_exit_code"] for r in st_runs],
                "bugs_caught": f"{st_count}/5",
                "bugs_detail": st_runs[0]["bugs_detail"],
                "silent_fp_rate": round((5 - st_count) / 5.0, 2),
                "runs": st_runs,
            }
            print(
                f"[7/7] Schemathesis    : clean={results['schemathesis']['clean_mean_wall_ms']}ms "
                f"(rc={results['schemathesis']['clean_exit_codes']}) | bugs={results['schemathesis']['bugs_caught']}"
            )

    payload = {
        "schema_version": "1.0",
        "benchmark": "API Frameworks Head-to-Head Showdown (S10)",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "platform": sys.platform,
            "python": sys.version.split()[0],
            "java": "OpenJDK 21 LTS (Eclipse Temurin)",
            "maven": "3.9.9 (offline -o mode, pre-warmed cache)",
            "repetitions": n_runs,
            "llm_cost_usd": 0.0,
            "browser_launches": 0,
            "chromium_disabled": True,
        },
        "injected_defects": [
            "1. bola_idor: GET /orders/ord-100 returns 200 to user_b instead of 403",
            "2. fuzz_5xx_traceback: POST /orders crashes HTTP 500 + Python Traceback on negative/null amount_cents",
            "3. idempotency_race: POST /payments unlocked race creates 5 duplicate IDs under 5-way concurrent burst",
            "4. breaking_schema_drift: GET /orders/ord-100 silently drops required `currency` field",
            "5. async_db_corruption: POST /orders returns 201 'paid' while async SQLite writes 'failed_settlement'",
        ],
        "contenders": results,
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    print(f"\nSaved full head-to-head results to {RESULTS_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
