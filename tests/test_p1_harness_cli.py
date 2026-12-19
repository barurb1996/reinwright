"""Offline deterministic tests for Reinwright v1.7.0 P1 Harness, Oracles, Plugin, xdist, MCP & CLI."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import io
import json
import socket
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from reinwright.api.client import ReinwrightAPIClient
from reinwright.harness import cli as cli_mod
from reinwright.harness import mcp_server, plugin
from reinwright.harness.assertions import AssertionHarness
from reinwright.harness.cli import main as cli_main
from reinwright.harness.dotenv import (
    auto_load_dotenv,
    is_dotenv_disabled,
    load_dotenv,
    parse_dotenv,
)
from reinwright.harness.evaluator import ZeroTrustEvaluator
from reinwright.harness.mcp_server import (
    JSONRPC_INVALID_REQUEST,
    ReinwrightMCPServer,
    run_stdio_server,
)
from reinwright.harness.oracles import SQLOracle, WebhookCall, WebhookCaptureServer
from reinwright.harness.xdist_merge import merge_worker_shards, save_worker_shard
from reinwright.reporter.summary import save_evidence
from reinwright.types import (
    A11yImpact,
    ActionOutcome,
    ActionType,
    AgentAction,
    AuthMatrixCase,
    InvariantConfig,
    InvariantViolation,
    LoadTestResult,
    MobileA11yReport,
    MobileA11yViolation,
    MobilePlatform,
    NetworkRecord,
    StepRecord,
    TestEvidence,
    TestStatus,
    VerificationReport,
)

# ---------------------------------------------------------------------------
# 1. Stdlib .env auto-loading (dotenv.py, plugin.py, cli.py)
# ---------------------------------------------------------------------------


class TestDotenvAutoLoading:
    def test_parse_dotenv_supports_quotes_export_comments_and_blanks(self) -> None:
        raw = """
        # Full-line comment
        PLAIN=hello
        SPACED = world   # inline comment
        URL=https://example.com/#anchor
        SINGLE='literal\\nvalue # not a comment' # trailing comment
        DOUBLE="line1\\nline2 \\"quoted\\" # inside" # trailing comment
        export EXPORTED_KEY=from_export
        123INVALID=ignored
        NO_EQUALS_LINE
        EMPTY=
        """
        parsed = parse_dotenv(raw)
        assert parsed == {
            "PLAIN": "hello",
            "SPACED": "world",
            "URL": "https://example.com/#anchor",
            "SINGLE": "literal\\nvalue # not a comment",
            "DOUBLE": 'line1\nline2 "quoted" # inside',
            "EXPORTED_KEY": "from_export",
            "EMPTY": "",
        }

    def test_load_dotenv_real_env_always_wins(self, tmp_path: Path) -> None:
        env_file = tmp_path / ".env"
        env_file.write_text("FOO=from_dotenv\nBAR=only_in_dotenv\n", encoding="utf-8")

        env: dict[str, str] = {"FOO": "from_real_env"}
        loaded = load_dotenv(env_file, environ=env)
        assert loaded == env_file.resolve()
        assert env["FOO"] == "from_real_env"
        assert env["BAR"] == "only_in_dotenv"

    def test_auto_load_dotenv_respects_disable_flag_and_env_var(self, tmp_path: Path) -> None:
        (tmp_path / ".env").write_text("RW_TEST_KEY=secret\n", encoding="utf-8")

        env_disabled_flag: dict[str, str] = {}
        assert auto_load_dotenv(search_dirs=[tmp_path], disabled=True, environ=env_disabled_flag) is None
        assert "RW_TEST_KEY" not in env_disabled_flag

        env_disabled_var: dict[str, str] = {"REINWRIGHT_NO_DOTENV": "1"}
        assert is_dotenv_disabled(env_disabled_var) is True
        assert auto_load_dotenv(search_dirs=[tmp_path], environ=env_disabled_var) is None
        assert "RW_TEST_KEY" not in env_disabled_var

        env_enabled: dict[str, str] = {}
        loaded = auto_load_dotenv(search_dirs=[tmp_path], environ=env_enabled)
        assert loaded == (tmp_path / ".env").resolve()
        assert env_enabled["RW_TEST_KEY"] == "secret"

    def test_plugin_pytest_configure_autoloads_and_honors_no_dotenv(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (tmp_path / ".env").write_text(
            "RW_PLUGIN_VAR=loaded_by_plugin\nRW_EXISTING_VAR=from_dotenv\n",
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("RW_PLUGIN_VAR", raising=False)
        monkeypatch.setenv("RW_EXISTING_VAR", "from_os")
        monkeypatch.delenv("REINWRIGHT_NO_DOTENV", raising=False)

        class _Cfg:
            def __init__(self, no_dotenv: bool = False) -> None:
                self._opts = {
                    "--reinwright-report-dir": str(tmp_path / "rep"),
                    "--reinwright-no-dotenv": no_dotenv,
                }
                self.rootpath = tmp_path

            def getoption(self, name: str) -> Any:
                return self._opts.get(name)

            def getini(self, name: str) -> str:
                return ""

            def addinivalue_line(self, name: str, line: str) -> None:
                return None

        # Disabled via --reinwright-no-dotenv
        plugin.pytest_configure(_Cfg(no_dotenv=True))  # type: ignore[arg-type]
        assert "RW_PLUGIN_VAR" not in cli_mod.os.environ

        # Enabled by default
        plugin.pytest_configure(_Cfg(no_dotenv=False))  # type: ignore[arg-type]
        assert cli_mod.os.environ.get("RW_PLUGIN_VAR") == "loaded_by_plugin"
        assert cli_mod.os.environ.get("RW_EXISTING_VAR") == "from_os"

    def test_cli_autoloads_dotenv_and_honors_no_dotenv_flag(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        (tmp_path / ".env").write_text("RW_CLI_SECRET_VAR=do_not_print_me\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("RW_CLI_SECRET_VAR", raising=False)
        monkeypatch.delenv("REINWRIGHT_NO_DOTENV", raising=False)
        monkeypatch.setattr(cli_mod, "_check_adb_status", lambda **kw: (False, "not installed"))
        monkeypatch.setattr(cli_mod, "_check_simctl_status", lambda **kw: (False, "N/A"))
        monkeypatch.setattr(cli_mod, "_check_appium_status", lambda *a, **kw: (False, "not reachable"))

        # --no-dotenv after subcommand prevents loading
        rc_disabled = cli_main(["doctor", "--no-dotenv"])
        assert rc_disabled == 0
        out_disabled = capsys.readouterr().out
        assert "RW_CLI_SECRET_VAR" not in cli_mod.os.environ
        assert "disabled" in out_disabled
        assert "do_not_print_me" not in out_disabled

        # --no-dotenv before subcommand also prevents loading
        rc_disabled_top = cli_main(["--no-dotenv", "doctor"])
        assert rc_disabled_top == 0
        capsys.readouterr()
        assert "RW_CLI_SECRET_VAR" not in cli_mod.os.environ

        # Default loads .env and never leaks secret values
        rc_loaded = cli_main(["doctor"])
        assert rc_loaded == 0
        out_loaded = capsys.readouterr().out
        assert cli_mod.os.environ.get("RW_CLI_SECRET_VAR") == "do_not_print_me"
        assert "loaded (" in out_loaded
        assert "do_not_print_me" not in out_loaded


# ---------------------------------------------------------------------------
# 2. Harness & Evaluator fixes (evaluator.py, assertions.py)
# ---------------------------------------------------------------------------


class TestHarnessAndEvaluatorHardening:
    def test_allowed_domains_checks_current_url_and_network_records(self) -> None:
        evaluator = ZeroTrustEvaluator()

        # Enforces on current_url with zero AI steps (e.g. zero_trust_page)
        rep_url = evaluator.evaluate(
            invariants=InvariantConfig(allowed_domains=["app.example.com"]),
            network_records=[],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            current_url="https://evil.attacker.example/phish",
        )
        assert rep_url.passed is False
        assert any(v.rule == "allowed_domains" for v in rep_url.invariant_violations)
        assert "evil.attacker.example" in rep_url.invariant_violations[0].message

        # Enforces on network_records with zero AI steps (e.g. browserless (api, harness))
        rep_net = evaluator.evaluate(
            invariants=InvariantConfig(allowed_domains=["api.example.com"]),
            network_records=[
                NetworkRecord(method="GET", url="https://api.example.com/v1/ok", status=200),
                NetworkRecord(method="POST", url="https://leak.other.io/exfil", status=200),
            ],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            current_url="",
        )
        assert rep_net.passed is False
        assert any(v.rule == "allowed_domains" for v in rep_net.invariant_violations)

        # Subdomains and ignored URLs pass cleanly
        rep_ok = evaluator.evaluate(
            invariants=InvariantConfig(
                allowed_domains=["example.com"],
                ignore_http_urls=["*analytics.thirdparty.io*"],
            ),
            network_records=[
                NetworkRecord(method="GET", url="https://sub.example.com/data", status=200),
                NetworkRecord(method="GET", url="https://analytics.thirdparty.io/p", status=200),
            ],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            current_url="https://app.example.com/home",
        )
        assert rep_ok.passed is True

    def test_negative_probes_and_expected_error_statuses_excluded_from_no_4xx_no_5xx(self) -> None:
        # 1. expect_auth_matrix & fuzz_openapi tag records with is_negative_probe=True
        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/orders/1":
                auth = request.headers.get("authorization", "")
                if not auth:
                    return httpx.Response(401, json={"error": "unauthorized"})
                if auth == "Bearer user-b":
                    return httpx.Response(403, json={"error": "forbidden"})
                return httpx.Response(200, json={"id": 1})
            if request.url.path == "/items":
                return httpx.Response(422, json={"error": "validation"})
            return httpx.Response(404, json={"error": "not found"})

        harness = AssertionHarness(test_name="neg_probes")
        harness.invariants(no_4xx=True, no_5xx=True)
        client = ReinwrightAPIClient(
            base_url="https://api.test",
            transport=httpx.MockTransport(_handler),
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
        try:
            harness.expect_auth_matrix(
                client,
                roles={
                    "anon": {},
                    "user_a": {"Authorization": "Bearer user-a"},
                    "user_b": {"Authorization": "Bearer user-b"},
                },
                cases=[
                    AuthMatrixCase(
                        method="GET",
                        path="/orders/1",
                        expected_statuses={"anon": {401}, "user_a": {200}, "user_b": {403}},
                    )
                ],
            )
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/items": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["name"],
                                            "properties": {"name": {"type": "string"}},
                                        }
                                    }
                                }
                            },
                            "responses": {"200": {"description": "ok"}},
                        }
                    }
                },
            }
            harness.fuzz_openapi(client, spec, max_cases_per_endpoint=3)

            assert harness.network_records
            assert all(r.is_negative_probe for r in harness.network_records)

            # Explicit expect_network(..., status=404) should also NOT trip no_4xx
            harness.expect_network("/missing", method="GET", status=404)
            client.get("/missing")

            report = harness.evaluate()
            assert report.passed is True
            assert report.invariant_violations == []

            # An unexpected 404 (not negative probe, not matched by expect_network) STILL trips no_4xx
            client.get("/unexpected-404")
            report_fail = harness.evaluate()
            assert report_fail.passed is False
            assert any(v.rule == "no_4xx" for v in report_fail.invariant_violations)
        finally:
            client.close()

    def test_simulate_network_tags_records_as_negative_probes(self) -> None:
        class _FakePage:
            def __init__(self) -> None:
                self.routes: list[Any] = []

            def route(self, pattern: Any, handler: Any) -> None:
                self.routes.append((pattern, handler))

            def unroute(self, pattern: Any, handler: Any = None) -> None:
                self.routes.clear()

        class _FakeDriver:
            def __init__(self) -> None:
                self.page = _FakePage()
                self._on_net: Any = None

            def attach_observer(self, *, on_network: Any, **kwargs: Any) -> None:
                self._on_net = on_network

            def current_url(self) -> str:
                return "https://app.test"

            def cookies(self) -> list[dict[str, Any]]:
                return []

            def local_storage(self) -> dict[str, str]:
                return {}

        driver = _FakeDriver()
        harness = AssertionHarness(driver, test_name="chaos_probe")  # type: ignore[arg-type]
        harness.invariants(no_5xx=True, max_failed_requests=0)

        with harness.simulate_network(profile="flaky_503", failure_rate=1.0):
            harness.record_network(
                NetworkRecord(method="GET", url="https://app.test/api/x", status=503)
            )
            harness.record_network(
                NetworkRecord(
                    method="GET",
                    url="https://app.test/api/y",
                    failed=True,
                    failure_text="net::ERR_INTERNET_DISCONNECTED",
                )
            )

        assert all(rec.is_negative_probe for rec in harness.network_records)
        assert harness.evaluate().passed is True

        # After exiting simulate_network, a real 500 still trips no_5xx
        harness.record_network(
            NetworkRecord(method="GET", url="https://app.test/api/real", status=500)
        )
        assert harness.network_records[-1].is_negative_probe is False
        rep = harness.evaluate()
        assert rep.passed is False
        assert any(v.rule == "no_5xx" for v in rep.invariant_violations)

    def test_ignore_patterns_sync_into_invariant_config_and_merge_behavior(self) -> None:
        harness = AssertionHarness(test_name="ignore_sync")
        harness.invariants(
            ignore_http_urls=["*analytics*"],
            ignore_console_patterns=["ResizeObserver*"],
        )
        harness.invariants(
            ignore_http_urls=["*favicon.ico", "*analytics*"],
            ignore_console_patterns=["ThirdPartyWidget"],
        )
        assert harness.invariant_config.ignore_http_urls == ["*analytics*", "*favicon.ico"]
        assert harness.invariant_config.ignore_console_patterns == [
            "ResizeObserver*",
            "ThirdPartyWidget",
        ]

        evidence = harness.build_evidence()
        assert evidence.invariants.ignore_http_urls == ["*analytics*", "*favicon.ico"]
        assert evidence.invariants.ignore_console_patterns == [
            "ResizeObserver*",
            "ThirdPartyWidget",
        ]

        # merge_ignores=False replaces instead of merging
        harness.invariants(
            ignore_http_urls=["*only-this*"],
            ignore_console_patterns=["OnlyThis"],
            merge_ignores=False,
        )
        assert harness.invariant_config.ignore_http_urls == ["*only-this*"]
        assert harness.invariant_config.ignore_console_patterns == ["OnlyThis"]

    def test_mobile_a11y_reports_wired_into_no_a11y_violations_invariant(self) -> None:
        evaluator = ZeroTrustEvaluator()
        mobile_rep = MobileA11yReport(
            platform=MobilePlatform.ANDROID,
            screen="HomeScreen",
            min_impact=A11yImpact.MODERATE,
            passed=False,
            violations=[
                MobileA11yViolation(
                    rule_id="mobile-a11y/missing-label",
                    impact=A11yImpact.SERIOUS,
                    element_id="btn_buy",
                    message="Interactive button lacks content-desc",
                )
            ],
        )

        # Serious violation trips no_a11y_violations when min_impact=SERIOUS
        report = evaluator.evaluate(
            invariants=InvariantConfig(
                no_a11y_violations=True,
                a11y_min_impact=A11yImpact.SERIOUS,
            ),
            network_records=[],
            network_rules=[],
            console_errors=[],
            page_errors=[],
            steps=[],
            assertions=[],
            mobile_a11y_reports=[mobile_rep],
        )
        assert report.passed is False
        a11y_invs = [v for v in report.invariant_violations if v.rule == "no_a11y_violations"]
        assert len(a11y_invs) == 1
        assert "mobile-a11y/missing-label" in a11y_invs[0].details["rules"]


# ---------------------------------------------------------------------------
# 3. Oracles fixes (oracles.py)
# ---------------------------------------------------------------------------


class TestOraclesHardening:
    def test_sql_oracle_url_quotes_special_chars_in_sqlite_path(self, tmp_path: Path) -> None:
        special_dir = tmp_path / "dir with space #1"
        special_dir.mkdir()
        db_path = special_dir / "orders?v=1%20#test.sqlite"
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
            conn.execute("INSERT INTO items (id, name) VALUES (1, '100% pure')")
            conn.commit()
        finally:
            conn.close()

        res = SQLOracle.expect_row(
            db_path,
            "SELECT id, name FROM items WHERE name LIKE '%100%'",
            expected={"id": 1, "name": "100% pure"},
        )
        assert res.passed is True

    def test_sql_oracle_omits_empty_params_and_rolls_back_dbapi_retries(self) -> None:
        class _DBAPICursor:
            def __init__(self, conn: Any) -> None:
                self._conn = conn
                self.description = [("status",)]

            def execute(self, query: str, *args: Any) -> None:
                self._conn.execute_arg_counts.append(len(args))
                if len(args) > 0 and "%" in query:
                    raise ValueError("DB-API failed on literal % when params tuple passed")
                if self._conn.in_failed_tx:
                    raise RuntimeError("InFailedSqlTransaction: current transaction is aborted")
                self._conn.attempts += 1
                if self._conn.attempts == 1:
                    self._conn.in_failed_tx = True
                    raise sqlite3.OperationalError("no such table: async_jobs")

            def fetchall(self) -> list[tuple[Any, ...]]:
                if self._conn.rollbacks >= 2:
                    return [("done",)]
                return [("pending",)]

            def close(self) -> None:
                return None

        class _DBAPIConnection:
            def __init__(self) -> None:
                self.attempts = 0
                self.rollbacks = 0
                self.in_failed_tx = False
                self.execute_arg_counts: list[int] = []

            def cursor(self) -> _DBAPICursor:
                return _DBAPICursor(self)

            def rollback(self) -> None:
                self.rollbacks += 1
                self.in_failed_tx = False

        fake_pg = _DBAPIConnection()
        res = SQLOracle.expect_row(
            fake_pg,
            "SELECT status FROM async_jobs WHERE tag LIKE '%urgent%'",
            expected={"status": "done"},
            timeout_s=1.0,
            poll_interval_ms=10,
            rollback_on_retry=True,
        )
        assert res.passed is True
        assert fake_pg.rollbacks >= 2
        assert all(arg_count == 0 for arg_count in fake_pg.execute_arg_counts)

    def test_sql_oracle_fails_fast_on_programming_and_syntax_errors(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            # Syntax OperationalError fails fast on attempt 1 (well under timeout_s=2.0)
            t0 = time.monotonic()
            syntax_res = SQLOracle.expect_row(
                conn,
                "SELEC * FORM broken_syntax",
                timeout_s=2.0,
                poll_interval_ms=50,
            )
            elapsed_syntax = time.monotonic() - t0
            assert syntax_res.passed is False
            assert syntax_res.actual["attempts"] == 1
            assert "failed fast" in syntax_res.message
            assert elapsed_syntax < 0.5

            # ProgrammingError (wrong bindings) fails fast on attempt 1
            conn.execute("CREATE TABLE t (id INTEGER)")
            t1 = time.monotonic()
            prog_res = SQLOracle.expect_row(
                conn,
                "SELECT * FROM t WHERE id = ? AND id = ?",
                (1,),
                timeout_s=2.0,
                poll_interval_ms=50,
            )
            elapsed_prog = time.monotonic() - t1
            assert prog_res.passed is False
            assert prog_res.actual["attempts"] == 1
            assert "failed fast" in prog_res.message
            assert elapsed_prog < 0.5
        finally:
            conn.close()

    def test_webhook_chunked_encoding_max_body_cap_and_raw_hmac(self) -> None:
        secret = "whsec_super_secret_key"
        payload_bytes = b'{"event":"invoice.paid","amount":4900}'
        sig_hex = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()

        with WebhookCaptureServer(max_body_bytes=128) as wh:
            # 1. Send raw HTTP/1.1 Transfer-Encoding: chunked request with HMAC signature
            chunk1 = payload_bytes[:15]
            chunk2 = payload_bytes[15:]
            raw_http = (
                f"POST /hooks/stripe HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{wh.port}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"Content-Type: application/json\r\n"
                f"X-Hub-Signature-256: sha256={sig_hex}\r\n"
                f"X-Custom-Signature: v1={sig_hex}\r\n"
                f"Connection: close\r\n"
                f"\r\n"
                f"{len(chunk1):x}\r\n"
            ).encode("ascii") + chunk1 + b"\r\n" + f"{len(chunk2):x}\r\n".encode("ascii") + chunk2 + b"\r\n0\r\n\r\n"

            with socket.create_connection(("127.0.0.1", wh.port), timeout=5.0) as sock:
                sock.sendall(raw_http)
                resp_raw = sock.recv(4096)
            assert b"200" in resp_raw.splitlines()[0]

            assert len(wh.calls) == 1
            call = wh.calls[0]
            assert call.body == {"event": "invoice.paid", "amount": 4900}
            # Persisted headers are strictly redacted
            assert call.headers["x-hub-signature-256"] == "[REDACTED]"
            assert call.headers["x-custom-signature"] == "[REDACTED]"
            assert sig_hex not in call.model_dump_json()
            assert secret not in call.model_dump_json()

            # verify_hmac succeeds with exact secret and fails with wrong secret
            assert call.verify_hmac(secret) is True
            assert call.verify_hmac(secret, header="x-custom-signature", prefix="v1=") is True
            assert call.verify_hmac("wrong-secret") is False
            assert call.verify_hmac(secret, header="x-missing") is False

            # 2. Oversized chunked payload rejected with 413
            big_chunk = b"a" * 200
            oversized_http = (
                f"POST /hooks/big HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{wh.port}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"Connection: close\r\n"
                f"\r\n"
                f"{len(big_chunk):x}\r\n"
            ).encode("ascii") + big_chunk + b"\r\n0\r\n\r\n"
            with socket.create_connection(("127.0.0.1", wh.port), timeout=5.0) as sock:
                sock.sendall(oversized_http)
                big_resp = sock.recv(4096)
            assert b"413" in big_resp.splitlines()[0]
            assert len(wh.calls) == 1

            # 3. Oversized Content-Length rejected with 413
            r_big = httpx.post(wh.url_for("/hooks/big-cl"), content=b"x" * 200, timeout=5.0)
            assert r_big.status_code == 413
            assert len(wh.calls) == 1

        # Verify WebhookCall constructed directly still enforces extra="forbid"
        direct = WebhookCall(method="POST", path="/p", raw_body="hi", headers={"x-sig": "abc"})
        assert direct.verify_hmac("k", header="x-sig") is False


# ---------------------------------------------------------------------------
# 4. Plugin, xdist & MCP framing fixes
# ---------------------------------------------------------------------------


class TestPluginXdistAndMCPHardening:
    def test_zero_trust_page_reuses_active_reinwright_driver_without_second_browser(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        sentinel_page = SimpleNamespace(url="https://app.test")

        class _FakeDriver:
            page = sentinel_page

            def attach_observer(self, **kwargs: Any) -> None:
                return None

        harness = AssertionHarness(_FakeDriver(), test_name="reuse_test")  # type: ignore[arg-type]

        class _FakeRequest:
            fixturenames = ("ai", "zero_trust_page", "harness")
            node = SimpleNamespace(nodeid="test_reuse")

            class _Cfg:
                def getoption(self, name: str) -> Any:
                    return None

                def getini(self, name: str) -> str:
                    return ""

            config = _Cfg()

        # Ensure sync_playwright is never called
        import playwright.sync_api as pw_sync

        def _fail_launch() -> Any:
            raise AssertionError("sync_playwright() must not be called when driver is active")

        monkeypatch.setattr(pw_sync, "sync_playwright", _fail_launch)

        gen = plugin.zero_trust_page.__wrapped__(_FakeRequest(), harness)  # type: ignore[attr-defined]
        yielded_page = next(gen)
        assert yielded_page is sentinel_page
        assert harness.playwright_bridge is None
        with pytest.raises(StopIteration):
            next(gen)

    def test_standalone_zero_trust_page_respects_device_option(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured_context_kwargs: dict[str, Any] = {}

        class _FakePage:
            def on(self, event: str, handler: Any) -> None:
                return None

            def remove_listener(self, event: str, handler: Any) -> None:
                return None

            def close(self) -> None:
                return None

        class _FakeContext:
            def new_page(self) -> _FakePage:
                return _FakePage()

            def close(self) -> None:
                return None

        class _FakeBrowser:
            def new_context(self, **kwargs: Any) -> _FakeContext:
                captured_context_kwargs.update(kwargs)
                return _FakeContext()

            def close(self) -> None:
                return None

        class _FakePW:
            class _Launcher:
                def launch(self, **kwargs: Any) -> _FakeBrowser:
                    return _FakeBrowser()

            chromium = _Launcher()

            def stop(self) -> None:
                return None

        class _FakePWManager:
            def start(self) -> _FakePW:
                return _FakePW()

        import playwright.sync_api as pw_sync

        monkeypatch.setattr(pw_sync, "sync_playwright", lambda: _FakePWManager())

        class _FakeConfig:
            def getoption(self, name: str) -> Any:
                if name == "--reinwright-device":
                    return "iPhone 15"
                if name == "--reinwright-browser":
                    return "chromium"
                return False if name == "--reinwright-headed" else None

            def getini(self, name: str) -> str:
                return ""

        node = SimpleNamespace(nodeid="test_device_ztp", _reinwright_post_evidence_cleanups=[])
        req = SimpleNamespace(fixturenames=("zero_trust_page", "harness"), node=node, config=_FakeConfig())
        harness = AssertionHarness(test_name="test_device_ztp")

        gen = plugin.zero_trust_page.__wrapped__(req, harness)  # type: ignore[attr-defined]
        _page = next(gen)
        assert captured_context_kwargs["viewport"] == {"width": 393, "height": 852}
        assert captured_context_kwargs["is_mobile"] is True
        assert captured_context_kwargs["has_touch"] is True
        with pytest.raises(StopIteration):
            next(gen)
        for fn in node._reinwright_post_evidence_cleanups:
            fn()

    def test_xdist_worker_passes_screenshot_mode_no_legacy_double_write_and_dedups_reruns(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        report_dir = tmp_path / "rep"
        t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
        step_with_shot = StepRecord(
            step_index=1,
            goal="click",
            url_before="https://app.test",
            url_after="https://app.test",
            action=AgentAction(action=ActionType.DONE, reason="done"),
            outcome=ActionOutcome(success=True, screenshot_b64="ZmFrZQ=="),
            screenshot_b64="ZmFrZQ==",
            annotated_screenshot_b64="ZmFrZQ==",
        )
        attempt1_fail = TestEvidence(
            test_name="tests/test_flaky.py::test_retry",
            status=TestStatus.FAILED,
            started_at=t0,
            finished_at=t0 + timedelta(seconds=2),
            steps=[step_with_shot],
            error_message="first attempt flaked",
        )
        attempt2_pass = TestEvidence(
            test_name="tests/test_flaky.py::test_retry",
            status=TestStatus.PASSED,
            started_at=t0 + timedelta(seconds=5),
            finished_at=t0 + timedelta(seconds=7),
            steps=[step_with_shot],
        )

        # Worker saves shard with screenshot_mode="none" and without legacy workers/gw0.json
        class _WorkerCfg:
            def getoption(self, name: str) -> Any:
                return {
                    "--reinwright-report-dir": str(report_dir),
                    "--reinwright-screenshots": "none",
                }.get(name)

            def getini(self, name: str) -> str:
                return ""

        monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw0")
        wcfg = _WorkerCfg()
        setattr(wcfg, plugin._EVIDENCES_KEY, [attempt1_fail])
        plugin.pytest_sessionfinish(SimpleNamespace(config=wcfg), 0)  # type: ignore[arg-type]

        shard0 = report_dir / "evidence.gw0.json"
        assert shard0.exists()
        assert not (report_dir / "workers" / "gw0.json").exists()
        raw_shard = json.loads(shard0.read_text(encoding="utf-8"))
        assert raw_shard[0]["steps"][0]["screenshot_b64"] is None

        # Second shard contains rerun attempt2_pass; merge keeps final attempt only
        save_worker_shard([attempt2_pass], report_dir, "gw1", screenshot_mode="none")
        merged = merge_worker_shards(report_dir)
        assert len(merged) == 1
        assert merged[0].test_name == "tests/test_flaky.py::test_retry"
        assert merged[0].status == TestStatus.PASSED

    def test_mcp_binary_content_length_utf8_crlf_mirroring_and_jsonrpc_enforcement(self) -> None:
        # 1. Binary stream with multi-byte UTF-8, Windows \r\n, and Content-Type before Content-Length
        msg1 = json.dumps({"jsonrpc": "2.0", "id": "żółć-✅-日本語", "method": "ping"}, ensure_ascii=False)
        msg1_bytes = msg1.encode("utf-8")
        frame1 = (
            b"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n"
            + f"Content-Length: {len(msg1_bytes)}\r\n\r\n".encode("ascii")
            + msg1_bytes
        )
        msg2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8")
        frame2 = f"Content-Length: {len(msg2)}\r\n\r\n".encode("ascii") + msg2

        bin_in = io.BytesIO(frame1 + frame2)
        bin_out = io.BytesIO()
        run_stdio_server(stdin=bin_in, stdout=bin_out)

        # Response mirrors Content-Length with exact UTF-8 byte lengths
        out_bytes = bin_out.getvalue()
        assert out_bytes.startswith(b"Content-Length:")
        reader = io.BytesIO(out_bytes)
        decoded: list[dict[str, Any]] = []
        while True:
            payload = mcp_server._read_next_message(reader)
            if payload is None:
                break
            decoded.append(json.loads(payload))
        assert decoded == [
            {"jsonrpc": "2.0", "id": "żółć-✅-日本語", "result": {}},
            {"jsonrpc": "2.0", "id": 2, "result": {}},
        ]

        # 2. NDJSON input mirrors NDJSON output on binary streams
        ndjson_in = io.BytesIO(b'{"jsonrpc":"2.0","id":7,"method":"ping"}\n')
        ndjson_out = io.BytesIO()
        run_stdio_server(stdin=ndjson_in, stdout=ndjson_out)
        assert not ndjson_out.getvalue().startswith(b"Content-Length:")
        assert json.loads(ndjson_out.getvalue().decode("utf-8")) == {
            "jsonrpc": "2.0",
            "id": 7,
            "result": {},
        }

        # 3. Missing "jsonrpc" or wrong version is strictly rejected with -32600
        srv = ReinwrightMCPServer()
        missing_ver = srv.handle_message({"id": 1, "method": "ping"})
        assert missing_ver is not None
        assert missing_ver["error"]["code"] == JSONRPC_INVALID_REQUEST
        wrong_ver = srv.handle_message({"jsonrpc": "1.0", "id": 2, "method": "ping"})
        assert wrong_ver is not None
        assert wrong_ver["error"]["code"] == JSONRPC_INVALID_REQUEST


# ---------------------------------------------------------------------------
# 5. CLI fixes (report, perf-compare, doctor, --version)
# ---------------------------------------------------------------------------


class TestCLIHardening:
    def test_report_dir_uses_discover_worker_shards_and_fails_on_zero_trust(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        report_dir = tmp_path / "rep"
        ev_zt_fail = TestEvidence(
            test_name="tests/test_zt.py::test_silent_500",
            status=TestStatus.PASSED,
            verification=VerificationReport(
                passed=False,
                invariant_violations=[InvariantViolation(rule="no_5xx", message="HTTP 500")],
            ),
        )
        # Write both a worker shard AND unified evidence.json -> must NOT duplicate 2x
        save_worker_shard([ev_zt_fail], report_dir, "gw0")
        save_evidence([ev_zt_fail], report_dir / "evidence.json")

        rc = cli_main(["report", str(report_dir), "--no-open"])
        assert rc == 1
        out = capsys.readouterr().out
        assert "1 total" in out or "Tests recorded: 1" in out or "1 failed" in out
        assert "2 total" not in out

    def test_perf_compare_scans_all_test_evidence_entries_for_load_results(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        ev_ui_no_load = TestEvidence(test_name="test_ui_only", status=TestStatus.PASSED)
        base_load = LoadTestResult(
            name="api_load",
            total_requests=100,
            success_count=100,
            rps=100.0,
            p95_ms=50.0,
            error_rate=0.0,
        )
        curr_load = LoadTestResult(
            name="api_load",
            total_requests=100,
            success_count=100,
            rps=98.0,
            p95_ms=52.0,
            error_rate=0.0,
        )
        ev_base = TestEvidence(
            test_name="test_load",
            status=TestStatus.PASSED,
            load_results=[base_load],
        )
        ev_curr = TestEvidence(
            test_name="test_load",
            status=TestStatus.PASSED,
            load_results=[curr_load],
        )

        base_file = tmp_path / "baseline_evidence.json"
        curr_file = tmp_path / "current_evidence.json"
        save_evidence([ev_ui_no_load, ev_base], base_file)
        save_evidence([ev_ui_no_load, ev_curr], curr_file)

        rc = cli_main(["perf-compare", str(base_file), str(curr_file)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "Verdict    : OK" in out

    def test_doctor_exits_nonzero_on_missing_core_dep_and_reports_chromium(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(cli_mod, "_check_adb_status", lambda **kw: (False, "not installed"))
        monkeypatch.setattr(cli_mod, "_check_simctl_status", lambda **kw: (False, "N/A"))
        monkeypatch.setattr(cli_mod, "_check_appium_status", lambda *a, **kw: (False, "not reachable"))

        # Check Chromium detection helper against a fake browsers dir
        fake_browsers = tmp_path / "ms-playwright"
        chrome_bin = fake_browsers / "chromium-1259" / "chrome-linux64" / "chrome"
        chrome_bin.parent.mkdir(parents=True)
        chrome_bin.write_bytes(b"")
        ok_chr, msg_chr = cli_mod._check_chromium_status(
            browsers_dir=fake_browsers,
            playwright_installed=True,
        )
        assert ok_chr is True
        assert "installed" in msg_chr

        empty_browsers = tmp_path / "empty-browsers"
        empty_browsers.mkdir()
        miss_chr, msg_miss = cli_mod._check_chromium_status(
            browsers_dir=empty_browsers,
            playwright_installed=True,
        )
        assert miss_chr is False
        assert "playwright install chromium" in msg_miss

        # Simulate missing required dependency (`httpx`) -> doctor MUST exit 1
        real_find_spec = importlib.util.find_spec

        def _fake_find_spec(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "httpx":
                return None
            return real_find_spec(name, *args, **kwargs)

        monkeypatch.setattr(importlib.util, "find_spec", _fake_find_spec)
        rc_missing = cli_main(["doctor", "--no-dotenv"])
        assert rc_missing == 1
        out_missing = capsys.readouterr().out
        assert "MISSING (required)" in out_missing
        assert "Chromium" in out_missing
        assert ".env" in out_missing

    def test_cli_version_is_1_8_1(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc_info:
            cli_main(["--version"])
        assert exc_info.value.code == 0
        assert "1.8.1" in capsys.readouterr().out
