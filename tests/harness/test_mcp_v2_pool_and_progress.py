"""Tests for Reinwright MCP v2.3.0: 4 core tools + --legacy-tools, MCPBrowserPool, and verify_flow progress."""

from __future__ import annotations

import asyncio
import atexit
import http.server
import io
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from reinwright.harness import mcp_server
from reinwright.harness.mcp.browser_pool import MCPBrowserPool
from reinwright.harness.mcp.framing import (
    ALL_TOOL_DEFINITIONS,
    CORE_TOOL_DEFINITIONS,
    JSONRPC_INVALID_PARAMS,
    LEGACY_TOOL_DEFINITIONS,
    TOOL_DEFINITIONS,
)
from reinwright.harness.mcp.server import (
    ReinwrightMCPServer,
    build_mcp_parser,
    build_mcp_sdk_server,
    run_mcp_sdk_stdio,
    run_stdio_server,
    serve_stdio,
)
from reinwright.harness.mcp.tools_verify import _run_pytest_subprocess, verify_flow

_SECRET_TOKEN = "sk-proj-FAKE_TEST_SECRET_9876543210abcdef"


# ---------------------------------------------------------------------------
# Fake Playwright objects for offline MCPBrowserPool tests
# ---------------------------------------------------------------------------


class _FakePage:
    def __init__(self, context: _FakeContext, *, thread_log: list[int]) -> None:
        self.context = context
        self._thread_log = thread_log
        self.closed = False
        self.close_count = 0
        self.default_timeout_ms: int | None = None
        self.url = "https://app.example.com/"

    def set_default_timeout(self, ms: int) -> None:
        self._thread_log.append(threading.get_ident())
        self.default_timeout_ms = ms

    def goto(self, url: str, **_kwargs: Any) -> None:
        self._thread_log.append(threading.get_ident())
        self.url = url

    def title(self) -> str:
        return "Pool Test Page"

    def evaluate(self, _script: str, *_args: Any) -> Any:
        return {}

    def on(self, _event: str, _handler: Any) -> None:
        pass

    def close(self) -> None:
        self._thread_log.append(threading.get_ident())
        self.close_count += 1
        self.closed = True


class _FakeContext:
    def __init__(self, *, thread_log: list[int]) -> None:
        self._thread_log = thread_log
        self.closed = False
        self.close_count = 0
        self.pages: list[_FakePage] = []
        self.routes: list[tuple[Any, Any]] = []

    def new_page(self) -> _FakePage:
        self._thread_log.append(threading.get_ident())
        page = _FakePage(self, thread_log=self._thread_log)
        self.pages.append(page)
        return page

    def route(self, pattern: Any, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def close(self) -> None:
        self._thread_log.append(threading.get_ident())
        self.close_count += 1
        self.closed = True


class _FakeBrowser:
    def __init__(
        self,
        *,
        thread_log: list[int],
        fail_new_context_once: Exception | None = None,
    ) -> None:
        self._thread_log = thread_log
        self._connected = True
        self.closed = False
        self.close_count = 0
        self.contexts: list[_FakeContext] = []
        self._fail_new_context_once = fail_new_context_once

    def is_connected(self) -> bool:
        self._thread_log.append(threading.get_ident())
        return self._connected and not self.closed

    def new_context(self, **_kwargs: Any) -> _FakeContext:
        self._thread_log.append(threading.get_ident())
        if self._fail_new_context_once is not None:
            exc = self._fail_new_context_once
            self._fail_new_context_once = None
            raise exc
        if not self._connected or self.closed:
            raise RuntimeError("Target page, context or browser has been closed")
        ctx = _FakeContext(thread_log=self._thread_log)
        self.contexts.append(ctx)
        return ctx

    def close(self) -> None:
        self._thread_log.append(threading.get_ident())
        self.close_count += 1
        self._connected = False
        self.closed = True


class _FakePlaywrightManager:
    def __init__(
        self,
        *,
        thread_log: list[int],
        browsers_created: list[_FakeBrowser],
        fail_first_context_with: Exception | None = None,
    ) -> None:
        self._thread_log = thread_log
        self._browsers_created = browsers_created
        self._fail_first_context_with = fail_first_context_with
        self.started = False
        self.stopped = False
        self.stop_count = 0
        self.chromium = self

    def start(self) -> _FakePlaywrightManager:
        self._thread_log.append(threading.get_ident())
        self.started = True
        return self

    def launch(self, *, headless: bool = True, **_kwargs: Any) -> _FakeBrowser:
        assert headless is True
        self._thread_log.append(threading.get_ident())
        fail_exc = self._fail_first_context_with
        self._fail_first_context_with = None
        browser = _FakeBrowser(thread_log=self._thread_log, fail_new_context_once=fail_exc)
        self._browsers_created.append(browser)
        return browser

    def stop(self) -> None:
        self._thread_log.append(threading.get_ident())
        self.stop_count += 1
        self.stopped = True


# ---------------------------------------------------------------------------
# 1. Core 4 Tools + --legacy-tools Consolidation
# ---------------------------------------------------------------------------


class TestMCPv2ToolConsolidation:
    def test_tool_definition_tuples_and_deprecation_prefixes(self) -> None:
        core_names = [t["name"] for t in CORE_TOOL_DEFINITIONS]
        legacy_names = [t["name"] for t in LEGACY_TOOL_DEFINITIONS]

        assert core_names == [
            "verify_url",
            "verify_flow",
            "diff_api_contract",
            "inspect_failure",
        ]
        assert legacy_names == [
            "probe_url_zero_trust",
            "run_zero_trust_tests",
            "inspect_evidence",
            "summarize_evidence",
        ]
        assert TOOL_DEFINITIONS == CORE_TOOL_DEFINITIONS
        assert (*CORE_TOOL_DEFINITIONS, *LEGACY_TOOL_DEFINITIONS) == ALL_TOOL_DEFINITIONS

        expected_replacements = {
            "probe_url_zero_trust": "verify_url",
            "run_zero_trust_tests": "verify_flow",
            "inspect_evidence": "inspect_failure",
            "summarize_evidence": "inspect_failure",
        }
        for tool in LEGACY_TOOL_DEFINITIONS:
            repl = expected_replacements[tool["name"]]
            assert tool["description"].startswith(f"[DEPRECATED: use {repl} instead] ")

    def test_default_server_exposes_only_4_core_tools_and_blocks_legacy_calls(self) -> None:
        server = ReinwrightMCPServer()
        try:
            server.handle_message({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
            names = [t["name"] for t in server.list_tools()]
            assert names == ["verify_url", "verify_flow", "diff_api_contract", "inspect_failure"]

            for legacy_name in (
                "probe_url_zero_trust",
                "run_zero_trust_tests",
                "inspect_evidence",
                "summarize_evidence",
            ):
                resp = server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": legacy_name, "arguments": {}},
                    }
                )
                assert resp is not None
                assert resp["error"]["code"] == JSONRPC_INVALID_PARAMS
                assert "--legacy-tools" in resp["error"]["message"]
        finally:
            server.close()

    def test_include_legacy_tools_exposes_all_8_tools_across_parser_and_transports(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        parser = build_mcp_parser()
        assert parser.parse_args([]).legacy_tools is False
        assert parser.parse_args(["--legacy-tools"]).legacy_tools is True

        server = ReinwrightMCPServer(include_legacy_tools=True)
        try:
            names = [t["name"] for t in server.list_tools()]
            assert len(names) == 8
            assert "probe_url_zero_trust" in names
            assert "verify_url" in names
        finally:
            server.close()

        sdk_server = build_mcp_sdk_server(include_legacy_tools=True)
        try:
            assert len(sdk_server._reinwright_server.list_tools()) == 8
        finally:
            sdk_server._reinwright_server.close()

        # Verify main() forwards --legacy-tools to run_stdio_server
        captured: dict[str, Any] = {}

        def _fake_run_stdio(**kwargs: Any) -> None:
            captured.update(kwargs)

        monkeypatch.setattr(mcp_server, "run_stdio_server", _fake_run_stdio)
        assert mcp_server.main(["--legacy-tools", "--transport", "stdlib"]) == 0
        assert captured["include_legacy_tools"] is True
        assert captured["transport"] == "stdlib"

        # Verify serve_stdio forwards include_legacy_tools
        captured.clear()
        stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
        )
        stdout = io.StringIO()
        serve_stdio(stdin=stdin, stdout=stdout, include_legacy_tools=True, transport="stdlib")
        listed = json.loads(stdout.getvalue().strip())["result"]["tools"]
        assert len(listed) == 8

        # Verify run_mcp_sdk_stdio forwards include_legacy_tools
        import mcp.server.stdio as sdk_stdio_mod

        seen_sdk: dict[str, Any] = {}

        class _FakeStdioCtx:
            async def __aenter__(self) -> tuple[Any, Any]:
                return (object(), object())

            async def __aexit__(self, *_args: Any) -> None:
                pass

        orig_build = mcp_server.build_mcp_sdk_server

        def _spy_build(srv: Any = None, **kw: Any) -> Any:
            seen_sdk.update(kw)
            built = orig_build(srv, **kw)

            async def _noop_run(*_a: Any, **_k: Any) -> None:
                return None

            built.run = _noop_run
            return built

        monkeypatch.setattr(sdk_stdio_mod, "stdio_server", lambda: _FakeStdioCtx())
        monkeypatch.setattr("reinwright.harness.mcp.server.build_mcp_sdk_server", _spy_build)
        assert run_mcp_sdk_stdio(include_legacy_tools=True) == 0
        assert seen_sdk["include_legacy_tools"] is True


# ---------------------------------------------------------------------------
# 2. MCPBrowserPool Offline Unit Tests
# ---------------------------------------------------------------------------


class TestMCPBrowserPoolUnit:
    def test_lazy_start_reuses_single_browser_and_isolates_contexts_on_one_thread(self) -> None:
        thread_log: list[int] = []
        browsers: list[_FakeBrowser] = []
        managers: list[_FakePlaywrightManager] = []

        def _factory() -> _FakePlaywrightManager:
            mgr = _FakePlaywrightManager(thread_log=thread_log, browsers_created=browsers)
            managers.append(mgr)
            return mgr

        pool = MCPBrowserPool(playwright_factory=_factory)
        server = ReinwrightMCPServer(browser_pool=pool)

        # Constructing server and listing tools MUST NOT launch Chromium or start executor thread
        server.list_tools()
        assert pool.launch_count == 0
        assert pool.context_count == 0
        assert pool.is_running is False
        assert pool._executor is None

        seen_driver_contexts: list[int] = []
        main_thread_id = threading.get_ident()

        for _ in range(5):
            def _fn(driver: Any) -> str:
                seen_driver_contexts.append(id(driver._owned_context))
                assert threading.get_ident() != main_thread_id
                assert threading.current_thread().name.startswith("reinwright-mcp-browser")
                # Closing the driver inside the callback MUST NOT close the shared browser!
                driver.close()
                return "ok"

            assert pool.run_with_driver(timeout_ms=5000, fn=_fn) == "ok"

        assert pool.launch_count == 1
        assert pool.context_count == 5
        assert len(set(seen_driver_contexts)) == 5
        assert len(browsers) == 1
        assert browsers[0].closed is False
        assert browsers[0].close_count == 0
        assert len(browsers[0].contexts) == 5
        assert all(ctx.close_count == 1 for ctx in browsers[0].contexts)
        assert all(ctx.pages[0].close_count == 1 for ctx in browsers[0].contexts)
        # All Playwright ops executed on ONE dedicated OS thread
        assert len(set(thread_log)) == 1
        assert pool.thread_id == thread_log[0]

        # Clean shutdown closes browser and playwright on the pool thread and is idempotent
        server.close()
        server.close()
        assert browsers[0].close_count == 1
        assert managers[0].stop_count == 1
        assert pool.is_running is False
        assert len(set(thread_log)) == 1

    def test_crash_recovery_on_disconnected_browser_and_new_context_error(self) -> None:
        thread_log: list[int] = []
        browsers: list[_FakeBrowser] = []
        managers: list[_FakePlaywrightManager] = []
        first_call = True

        def _factory() -> _FakePlaywrightManager:
            nonlocal first_call
            fail_exc = RuntimeError("Target page, context or browser has been closed") if first_call else None
            first_call = False
            mgr = _FakePlaywrightManager(
                thread_log=thread_log,
                browsers_created=browsers,
                fail_first_context_with=fail_exc,
            )
            managers.append(mgr)
            return mgr

        pool = MCPBrowserPool(playwright_factory=_factory)
        try:
            # Scenario A: new_context() raises TargetClosed -> tears down, relaunches, retries once
            assert pool.run_with_driver(timeout_ms=3000, fn=lambda _d: "recovered-a") == "recovered-a"
            assert pool.launch_count == 2
            assert browsers[0].closed is True
            assert managers[0].stop_count == 1
            assert browsers[1].closed is False

            # Scenario B: browser.is_connected() turns False -> relaunches cleanly before new_context
            browsers[1]._connected = False
            assert pool.run_with_driver(timeout_ms=3000, fn=lambda _d: "recovered-b") == "recovered-b"
            assert pool.launch_count == 3
            assert browsers[1].closed is True
            assert managers[1].stop_count == 1
            assert browsers[2].closed is False
            assert len(set(thread_log)) == 1
        finally:
            pool.close()

        assert browsers[2].closed is True
        assert managers[2].stop_count == 1

    def test_run_stdio_server_closes_pool_and_unregisters_atexit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        closed_flags: list[bool] = []
        unregistered: list[Any] = []
        orig_unregister = atexit.unregister

        def _spy_unregister(fn: Any) -> Any:
            unregistered.append(fn)
            return orig_unregister(fn)

        monkeypatch.setattr(atexit, "unregister", _spy_unregister)

        class _SpyPool(MCPBrowserPool):
            def close(self) -> None:
                closed_flags.append(True)
                super().close()

        pool = _SpyPool()
        srv = ReinwrightMCPServer(browser_pool=pool)
        run_stdio_server(
            stdin=io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"),
            stdout=io.StringIO(),
            server=srv,
            transport="stdlib",
        )
        assert closed_flags == [True]
        assert srv.close in unregistered


# ---------------------------------------------------------------------------
# 3. verify_flow Progress Notifications (Popen + Stdlib + Official SDK)
# ---------------------------------------------------------------------------


class TestVerifyFlowProgressNotifications:
    def test_run_pytest_subprocess_streams_progress_redacts_secrets_and_emits_heartbeats(
        self, tmp_path: Path
    ) -> None:
        script = (
            "import sys, time\n"
            "print('collecting ... collected 2 items', flush=True)\n"
            "time.sleep(0.35)\n"
            f"print('tests/test_a.py::test_one PASSED token={_SECRET_TOKEN}', flush=True)\n"
            "print('tests/test_a.py::test_two PASSED', flush=True)\n"
        )
        events: list[tuple[int, int | None, str]] = []
        proc = _run_pytest_subprocess(
            [sys.executable, "-c", script],
            cwd=tmp_path,
            timeout_s=10.0,
            label="progress test",
            target="tests/test_a.py",
            progress_callback=lambda p, t, m: events.append((p, t, m)),
            heartbeat_interval_s=0.1,
        )
        assert proc.returncode == 0
        assert events, "Expected streamed progress events"
        joined = "\n".join(m for _, _, m in events)
        assert "collected 2 items" in joined
        assert "test_one PASSED" in joined
        assert "elapsed" in joined  # heartbeat emitted during sleep
        assert _SECRET_TOKEN not in joined
        assert "Finished tests/test_a.py (exit_code=0)" in events[-1][2]
        assert events[-1][0] == events[-1][1]

    def test_run_pytest_subprocess_kills_process_group_on_timeout(self, tmp_path: Path) -> None:
        events: list[tuple[int, int | None, str]] = []
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match="timed out"):
            _run_pytest_subprocess(
                [sys.executable, "-c", "import time; print('collecting ...', flush=True); time.sleep(30)"],
                cwd=tmp_path,
                timeout_s=0.4,
                label="timeout test",
                target="tests/test_slow.py",
                progress_callback=lambda p, t, m: events.append((p, t, m)),
                heartbeat_interval_s=0.1,
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 5.0
        assert any("timed out" in m for _, _, m in events)

    @pytest.mark.parametrize("framing", ["ndjson", "content-length"])
    def test_stdlib_transport_emits_progress_notifications_matching_framing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, framing: str
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        cache_dir = tmp_path / ".reinwright-cache"
        cache_dir.mkdir()
        (cache_dir / "flow.json").write_text(
            json.dumps({"entries": {"k1": {"action": "click", "mark_id": 1, "reason": "ok"}}}),
            encoding="utf-8",
        )

        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "verify_flow",
                    "arguments": {"target": ".reinwright-cache/flow.json"},
                    "_meta": {"progressToken": "tok-abc-123"},
                },
            },
        ]

        if framing == "ndjson":
            raw_in = "\n".join(json.dumps(m) for m in msgs) + "\n"
            stdin: Any = io.StringIO(raw_in)
            stdout: Any = io.StringIO()
        else:
            chunks = []
            for m in msgs:
                body = json.dumps(m, separators=(",", ":")).encode("utf-8")
                chunks.append(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
            stdin = io.BytesIO(b"".join(chunks))
            stdout = io.BytesIO()

        run_stdio_server(stdin=stdin, stdout=stdout, transport="stdlib")

        # Parse all outgoing JSON-RPC messages matching the framing style
        parsed: list[dict[str, Any]] = []
        if framing == "ndjson":
            for line in stdout.getvalue().splitlines():
                if line.strip():
                    parsed.append(json.loads(line))
        else:
            buf = stdout.getvalue()
            while buf:
                hdr, rest = buf.split(b"\r\n\r\n", 1)
                length = int(hdr.decode("ascii").split(":", 1)[1].strip())
                parsed.append(json.loads(rest[:length].decode("utf-8")))
                buf = rest[length:]

        progress_notes = [m for m in parsed if m.get("method") == "notifications/progress"]
        assert len(progress_notes) >= 2
        assert all(n["params"]["progressToken"] == "tok-abc-123" for n in progress_notes)
        # Progress notifications arrive strictly before the id=2 tool result
        final_idx = next(i for i, m in enumerate(parsed) if m.get("id") == 2)
        note_indices = [i for i, m in enumerate(parsed) if m.get("method") == "notifications/progress"]
        assert all(idx < final_idx for idx in note_indices)

    def test_official_mcp_sdk_forwards_progress_notifications(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        cache_dir = tmp_path / ".reinwright-cache"
        cache_dir.mkdir()
        (cache_dir / "flow.json").write_text(
            json.dumps({"entries": {"k1": {"action": "click", "mark_id": 1, "reason": "ok"}}}),
            encoding="utf-8",
        )

        import anyio
        from mcp import ClientSession
        from mcp.shared.memory import create_client_server_memory_streams

        sdk_server = build_mcp_sdk_server()
        received: list[tuple[float, float | None, str | None]] = []

        async def _progress_cb(progress: float, total: float | None, message: str | None) -> None:
            received.append((progress, total, message))

        async def _run() -> Any:
            async with (
                create_client_server_memory_streams() as (client_streams, server_streams),
                anyio.create_task_group() as tg,
            ):
                tg.start_soon(
                    sdk_server.run,
                    server_streams[0],
                    server_streams[1],
                    sdk_server.create_initialization_options(),
                )
                async with ClientSession(client_streams[0], client_streams[1]) as session:
                    await session.initialize()
                    res = await session.call_tool(
                        "verify_flow",
                        {"target": ".reinwright-cache/flow.json"},
                        progress_callback=_progress_cb,
                    )
                tg.cancel_scope.cancel()
                return res

        try:
            res = asyncio.run(_run())
        finally:
            sdk_server._reinwright_server.close()

        assert res.is_error is False
        assert len(received) >= 2
        assert any("Starting verification" in (m or "") for _, _, m in received)
        assert any("Finished" in (m or "") for _, _, m in received)

    def test_verify_flow_direct_progress_callback_pytest_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        test_file = tmp_path / "test_mini.py"
        test_file.write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")

        events: list[tuple[int, int | None, str]] = []
        res = verify_flow(
            target="test_mini.py::test_ok",
            evidence_dir=".rw-ev",
            progress_callback=lambda p, t, m: events.append((p, t, m)),
        )
        assert res["gate_status"] == "PASS"
        assert len(events) >= 2
        assert "Starting verification" in events[0][2]
        assert "Finished" in events[-1][2]


# ---------------------------------------------------------------------------
# 4. Real Chromium Warm Pool Latency Test
# ---------------------------------------------------------------------------


@pytest.mark.browser
class TestMCPBrowserPoolRealChromium:
    def test_warm_pool_reuses_browser_and_is_faster(self) -> None:
        html_body = (
            b"<!doctype html><html lang='en'><head><title>Warm Pool Test</title></head>"
            b"<body><main><h1>Hello Warm Chromium</h1></main></body></html>"
        )

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                self.wfile.write(html_body)

            def log_message(self, _fmt: str, *_args: Any) -> None:
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{port}/"

        pool = MCPBrowserPool()
        server = ReinwrightMCPServer(allow_private_network=True, browser_pool=pool)
        try:
            # Cold start (launches Chromium + creates context #1)
            t0 = time.perf_counter()
            r1 = server.call_tool(
                "verify_url",
                {
                    "url": url,
                    "check_a11y": False,
                    "check_security": False,
                    "check_vitals": True,
                },
            )
            cold_s = time.perf_counter() - t0
            assert r1["isError"] is False
            assert pool.launch_count == 1
            assert pool.context_count == 1

            # Warm calls (reuse same Chromium process, fresh contexts #2 & #3)
            warm_times: list[float] = []
            for _ in range(2):
                tw = time.perf_counter()
                rw = server.call_tool(
                    "verify_url",
                    {
                        "url": url,
                        "check_a11y": False,
                        "check_security": False,
                        "check_vitals": True,
                    },
                )
                warm_times.append(time.perf_counter() - tw)
                assert rw["isError"] is False

            assert pool.launch_count == 1
            assert pool.context_count == 3
            assert min(warm_times) < cold_s
            print(
                f"\n[MCPBrowserPool latency] cold={cold_s * 1000:.1f}ms "
                f"warm_1={warm_times[0] * 1000:.1f}ms warm_2={warm_times[1] * 1000:.1f}ms "
                f"speedup={cold_s / (sum(warm_times) / len(warm_times)):.2f}x"
            )
        finally:
            server.close()
            httpd.shutdown()
            httpd.server_close()
