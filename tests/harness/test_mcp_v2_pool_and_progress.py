"""Tests for Reinwright MCP v3.0.0: 4 core tools, MCPBrowserPool, and verify_flow progress."""

from __future__ import annotations

import asyncio
import atexit
import http.server
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from reinwright.harness import mcp
from reinwright.harness.mcp import server as mcp_server_mod
from reinwright.harness.mcp.browser_pool import MCPBrowserPool
from reinwright.harness.mcp.framing import (
    CORE_TOOL_DEFINITIONS,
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
# 1. Core 4 Tools Only (v3.0.0 Legacy Tool Removal)
# ---------------------------------------------------------------------------


class TestMCPv3ToolPruning:
    def test_only_3_core_tools_remain_and_legacy_exports_removed(self) -> None:
        core_names = [t["name"] for t in CORE_TOOL_DEFINITIONS]
        assert core_names == [
            "verify_url",
            "verify_flow",
            "inspect_failure",
        ]
        assert TOOL_DEFINITIONS == CORE_TOOL_DEFINITIONS

        for removed in (
            "LEGACY_TOOL_DEFINITIONS",
            "ALL_TOOL_DEFINITIONS",
            "probe_url_zero_trust",
            "run_zero_trust_tests",
            "inspect_evidence",
            "summarize_evidence",
            "negotiate_protocol_version",
            "MCP_PROTOCOL_VERSION",
            "SUPPORTED_MCP_PROTOCOL_VERSIONS",
            "JSONRPC_INVALID_PARAMS",
        ):
            assert not hasattr(mcp, removed), f"{removed} should be removed from harness.mcp"

    def test_removed_legacy_tools_return_migration_error_in_process_and_via_sdk(self) -> None:
        pytest.importorskip("mcp", reason="optional mcp extra not installed")
        expected_replacements = {
            "probe_url_zero_trust": "verify_url",
            "run_zero_trust_tests": "verify_flow",
            "inspect_evidence": "inspect_failure",
            "summarize_evidence": "inspect_failure",
        }
        server = ReinwrightMCPServer()
        try:
            names = [t["name"] for t in server.list_tools()]
            assert names == ["verify_url", "verify_flow", "inspect_failure"]

            for legacy_name, replacement in expected_replacements.items():
                resp = server.call_tool(legacy_name, {})
                assert resp["isError"] is True
                err_msg = json.loads(resp["content"][0]["text"])["error"]
                assert "removed in v3.0.0" in err_msg
                assert replacement in err_msg
        finally:
            server.close()

        # Also verify official MCP SDK surfaces the same clean migration error
        import anyio
        from mcp import ClientSession
        from mcp.shared.memory import create_client_server_memory_streams

        sdk_server = build_mcp_sdk_server()

        async def _call_legacy_via_sdk() -> dict[str, Any]:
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
                results: dict[str, Any] = {}
                async with ClientSession(client_streams[0], client_streams[1]) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    results["tool_names"] = [t.name for t in listed.tools]
                    for legacy_name in expected_replacements:
                        results[legacy_name] = await session.call_tool(legacy_name, {})
                tg.cancel_scope.cancel()
                return results

        try:
            sdk_out = asyncio.run(_call_legacy_via_sdk())
        finally:
            sdk_server._reinwright_server.close()

        assert sdk_out["tool_names"] == [
            "verify_url",
            "verify_flow",
            "inspect_failure",
        ]
        for legacy_name, replacement in expected_replacements.items():
            res = sdk_out[legacy_name]
            assert res.is_error is True
            assert "removed in v3.0.0" in res.content[0].text
            assert replacement in res.content[0].text

    def test_parser_and_stdio_runners_use_sdk_only_without_legacy_flags(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("mcp", reason="optional mcp extra not installed")
        parser = build_mcp_parser()
        assert parser.parse_args([]).transport == "sdk"
        assert parser.parse_args(["--transport", "sdk"]).transport == "sdk"
        with pytest.raises(SystemExit):
            parser.parse_args(["--legacy-tools"])
        with pytest.raises(SystemExit):
            parser.parse_args(["--transport", "stdlib"])

        # Verify main() forwards clean args to run_stdio_server
        captured: dict[str, Any] = {}

        def _fake_run_stdio(**kwargs: Any) -> None:
            captured.update(kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(mcp_server_mod, "run_stdio_server", _fake_run_stdio)
            assert mcp_server_mod.main(["--allow-private-network", "--transport", "sdk"]) == 0
        assert captured == {"allow_private_network": True, "transport": "sdk"}

        # Verify run_mcp_sdk_stdio & serve_stdio dispatch cleanly via SDK
        import mcp.server.stdio as sdk_stdio_mod

        seen_sdk: list[bool] = []

        class _FakeStdioCtx:
            async def __aenter__(self) -> tuple[Any, Any]:
                return (object(), object())

            async def __aexit__(self, *_args: Any) -> None:
                pass

        orig_build = mcp_server_mod.build_mcp_sdk_server

        def _spy_build(srv: Any = None, **kw: Any) -> Any:
            seen_sdk.append(bool(srv.allow_private_network if srv is not None else kw.get("allow_private_network", False)))
            built = orig_build(srv, **kw)

            async def _noop_run(*_a: Any, **_k: Any) -> None:
                return None

            built.run = _noop_run
            return built

        monkeypatch.setattr(sdk_stdio_mod, "stdio_server", lambda: _FakeStdioCtx())
        monkeypatch.setattr("reinwright.harness.mcp.server.build_mcp_sdk_server", _spy_build)
        assert run_mcp_sdk_stdio(allow_private_network=True) == 0
        serve_stdio(allow_private_network=False)
        assert seen_sdk == [True, False]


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
            server=srv,
            _sdk_runner=lambda _s: 0,
        )
        assert closed_flags == [True]
        assert srv._atexit_close in unregistered

    def test_run_with_driver_enforces_timeout_tears_down_hung_browser_and_recovers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Note: off-thread close()/stop() in _reset_hung_executor is best-effort cleanup.

        Playwright's sync API is thread-affine, so a genuinely deadlocked Chromium process may
        linger until process exit while the pool detaches a fresh worker thread and refuses
        to block subsequent MCP calls.
        """
        import concurrent.futures

        import reinwright.harness.mcp.browser_pool as pool_mod

        seen_timeouts: list[float | None] = []
        orig_result = concurrent.futures.Future.result

        def _spy_result(self_fut: Any, timeout: float | None = None) -> Any:
            seen_timeouts.append(timeout)
            return orig_result(self_fut, timeout=timeout)

        monkeypatch.setattr(concurrent.futures.Future, "result", _spy_result)

        thread_log: list[int] = []
        browsers: list[_FakeBrowser] = []
        managers: list[_FakePlaywrightManager] = []

        def _factory() -> _FakePlaywrightManager:
            mgr = _FakePlaywrightManager(thread_log=thread_log, browsers_created=browsers)
            managers.append(mgr)
            return mgr

        pool = MCPBrowserPool(playwright_factory=_factory)
        try:
            # 1. Verify default bounded timeout formula: max(10.0, timeout_ms / 1000.0 + 15.0)
            assert pool.run_with_driver(timeout_ms=5000, fn=lambda _d: "ok") == "ok"
            assert seen_timeouts[-1] == 20.0

            # 2. Verify hung fn raises TimeoutError, tears down hung browser, and resets executor
            release = threading.Event()
            monkeypatch.setattr(pool_mod, "_MIN_CALL_TIMEOUT_S", 0.05)
            monkeypatch.setattr(pool_mod, "_CALL_TIMEOUT_BUFFER_S", 0.0)

            def _hang(_driver: Any) -> str:
                release.wait(timeout=5.0)
                return "late"

            with pytest.raises(TimeoutError):
                pool.run_with_driver(timeout_ms=50, fn=_hang)

            assert browsers[0].closed is True
            assert managers[0].stop_count == 1
            assert pool.is_running is False
            release.set()

            # Subsequent call succeeds on a fresh executor/browser
            monkeypatch.setattr(pool_mod, "_MIN_CALL_TIMEOUT_S", 10.0)
            assert pool.run_with_driver(timeout_ms=1000, fn=lambda _d: "recovered") == "recovered"
            assert len(browsers) == 2
            assert browsers[1].closed is False
        finally:
            pool.close()

    def test_run_with_driver_redirects_worker_stdout_to_stderr(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        thread_log: list[int] = []
        browsers: list[_FakeBrowser] = []

        pool = MCPBrowserPool(
            playwright_factory=lambda: _FakePlaywrightManager(
                thread_log=thread_log, browsers_created=browsers
            )
        )
        try:
            print("caller-stdout")
            pool.run_with_driver(timeout_ms=5000, fn=lambda _d: print("leak"))
            print("caller-after")
        finally:
            pool.close()

        captured = capsys.readouterr()
        assert "leak" not in captured.out
        assert "leak" in captured.err
        assert "caller-stdout" in captured.out
        assert "caller-after" in captured.out

    def test_stale_generation_does_not_clobber_browser_or_execute_fn_after_reset(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import reinwright.harness.mcp.browser_pool as pool_mod

        thread_log: list[int] = []
        browsers: list[_FakeBrowser] = []
        entered_new_ctx = threading.Event()
        release_new_ctx = threading.Event()
        stale_fn_called = threading.Event()

        class _BlockingFirstBrowser(_FakeBrowser):
            def __init__(self, *, block_once: bool, **kwargs: Any) -> None:
                super().__init__(**kwargs)
                self._block_once = block_once

            def new_context(self, **kwargs: Any) -> _FakeContext:
                if self._block_once:
                    self._block_once = False
                    entered_new_ctx.set()
                    release_new_ctx.wait(timeout=5.0)
                return super().new_context(**kwargs)

        created_count = 0

        class _Mgr(_FakePlaywrightManager):
            def launch(self, *, headless: bool = True, **_kwargs: Any) -> _FakeBrowser:
                nonlocal created_count
                assert headless is True
                self._thread_log.append(threading.get_ident())
                created_count += 1
                browser = _BlockingFirstBrowser(
                    block_once=(created_count == 1),
                    thread_log=self._thread_log,
                )
                self._browsers_created.append(browser)
                return browser

        pool = MCPBrowserPool(
            playwright_factory=lambda: _Mgr(thread_log=thread_log, browsers_created=browsers)
        )
        try:
            monkeypatch.setattr(pool_mod, "_MIN_CALL_TIMEOUT_S", 0.05)
            monkeypatch.setattr(pool_mod, "_CALL_TIMEOUT_BUFFER_S", 0.0)

            with pytest.raises(TimeoutError):
                pool.run_with_driver(
                    timeout_ms=50,
                    fn=lambda _d: stale_fn_called.set(),
                )
            assert entered_new_ctx.is_set()

            # Fresh generation launches browser #2
            monkeypatch.setattr(pool_mod, "_MIN_CALL_TIMEOUT_S", 10.0)
            assert pool.run_with_driver(timeout_ms=1000, fn=lambda _d: "fresh") == "fresh"
            assert len(browsers) == 2
            assert browsers[1].closed is False

            # Stale generation teardown MUST NOT clobber generation 1's live browser
            pool._teardown_browser_on_thread(generation=0)
            assert pool._browser is browsers[1]
            assert browsers[1].closed is False

            # Releasing stale context creation must NOT increment context_count or invoke fn
            ctx_before = pool.context_count
            release_new_ctx.set()
            assert not stale_fn_called.wait(timeout=0.15)
            assert pool.context_count == ctx_before
            assert pool._browser is browsers[1]
            assert browsers[1].closed is False
        finally:
            pool.close()

        # pool.close() (generation=None with _closed=True) still tears down live browser #2
        assert browsers[1].closed is True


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

    def test_run_pytest_subprocess_kills_process_group_on_timeout_without_callback(
        self, tmp_path: Path
    ) -> None:
        import os

        if os.name == "nt":
            pytest.skip("POSIX process group kill test")
        pid_file = tmp_path / "child.pid"
        script = (
            "import pathlib, subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(child.pid))\n"
            "time.sleep(30)\n"
        )
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match="timed out"):
            _run_pytest_subprocess(
                [sys.executable, "-c", script],
                cwd=tmp_path,
                timeout_s=0.6,
                label="timeout group test",
                target="tests/test_slow_child.py",
                progress_callback=None,
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 5.0
        assert pid_file.is_file()
        child_pid = int(pid_file.read_text().strip())
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        if alive:
            os.kill(child_pid, 9)
        assert not alive, f"Orphaned child process {child_pid} survived timeout!"

    def test_in_process_server_call_tool_forwards_progress_callback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REINWRIGHT_MCP_ROOT", str(tmp_path))
        cache_dir = tmp_path / ".reinwright-cache"
        cache_dir.mkdir()
        (cache_dir / "flow.json").write_text(
            json.dumps({"entries": {"k1": {"action": "click", "mark_id": 1, "reason": "ok"}}}),
            encoding="utf-8",
        )

        events: list[tuple[int, int | None, str]] = []
        server = ReinwrightMCPServer()
        try:
            res = server.call_tool(
                "verify_flow",
                {"target": ".reinwright-cache/flow.json"},
                progress_callback=lambda p, t, m: events.append((p, t, m)),
            )
        finally:
            server.close()

        assert res["isError"] is False
        assert len(events) >= 2
        assert "Starting verification" in events[0][2]
        assert "Finished" in events[-1][2]

    def test_official_mcp_sdk_forwards_progress_notifications(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("mcp", reason="optional mcp extra not installed")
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


def test_browser_pool_terminates_transport_proc_when_off_thread_close_raises_greenlet() -> None:
    terminated: list[str] = []

    def _make_proc(label: str) -> Any:
        return type("_Proc", (), {"terminate": lambda _self: terminated.append(label)})()

    class _GreenletError(Exception):
        pass

    stale_browser = type(
        "_Browser",
        (),
        {
            "close": lambda _self: (_ for _ in ()).throw(
                _GreenletError("Cannot switch to a different thread")
            ),
            "_impl_obj": type(
                "_Impl",
                (),
                {
                    "_connection": type(
                        "_Conn",
                        (),
                        {"_transport": type("_Tr", (), {"_proc": _make_proc("browser")})()},
                    )()
                },
            )(),
        },
    )()
    stale_pw = type(
        "_PW",
        (),
        {
            "stop": lambda _self: (_ for _ in ()).throw(
                _GreenletError("Cannot switch to a different thread")
            ),
            "_impl_obj": type(
                "_Impl",
                (),
                {
                    "_connection": type(
                        "_Conn",
                        (),
                        {"_transport": type("_Tr", (), {"_proc": _make_proc("pw")})()},
                    )()
                },
            )(),
        },
    )()

    from concurrent.futures import ThreadPoolExecutor

    pool = MCPBrowserPool()
    fake_exec = ThreadPoolExecutor(max_workers=1)
    pool._executor = fake_exec
    pool._browser = stale_browser
    pool._playwright = stale_pw
    pool._reset_hung_executor(fake_exec)
    assert "browser" in terminated
    assert "pw" in terminated


def test_browser_pool_close_timeout_terminates_transport_proc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from reinwright.harness.mcp import browser_pool as bp_mod

    monkeypatch.setattr(bp_mod, "_SHUTDOWN_TIMEOUT_S", 0.05)
    release = threading.Event()
    terminated: list[str] = []

    def _make_proc(label: str) -> Any:
        return type("_Proc", (), {"terminate": lambda _self: terminated.append(label)})()

    def _hang_close(_self: Any) -> None:
        release.wait(timeout=2.0)

    stale_browser = type(
        "_Browser",
        (),
        {
            "close": _hang_close,
            "_impl_obj": type(
                "_Impl",
                (),
                {
                    "_connection": type(
                        "_Conn",
                        (),
                        {"_transport": type("_Tr", (), {"_proc": _make_proc("browser")})()},
                    )()
                },
            )(),
        },
    )()
    stale_pw = type(
        "_PW",
        (),
        {
            "stop": lambda _self: None,
            "_impl_obj": type(
                "_Impl",
                (),
                {
                    "_connection": type(
                        "_Conn",
                        (),
                        {"_transport": type("_Tr", (), {"_proc": _make_proc("pw")})()},
                    )()
                },
            )(),
        },
    )()

    pool = MCPBrowserPool()
    fake_exec = ThreadPoolExecutor(max_workers=1)
    pool._executor = fake_exec
    pool._browser = stale_browser
    pool._playwright = stale_pw
    try:
        pool.close()
        assert "browser" in terminated
        assert "pw" in terminated
    finally:
        release.set()


def test_run_pytest_subprocess_terminates_group_on_base_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reinwright.harness.mcp import tools_verify

    killed: list[int] = []
    orig_kill = tools_verify._terminate_process_group

    def _spy_kill(proc: Any) -> None:
        killed.append(proc.pid)
        orig_kill(proc)

    monkeypatch.setattr(tools_verify, "_terminate_process_group", _spy_kill)

    def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise KeyboardInterrupt("aborted")

    with pytest.raises(KeyboardInterrupt, match="aborted"):
        _run_pytest_subprocess(
            [sys.executable, "-c", "import time; print('hello', flush=True); time.sleep(10)"],
            cwd=tmp_path,
            timeout_s=10.0,
            label="pytest",
            target="test_interrupt.py",
            progress_callback=_boom,
            heartbeat_interval_s=0.05,
        )
    assert len(killed) == 1


def test_browser_pool_terminates_playwright_166_client_transport_proc() -> None:
    terminated: list[str] = []

    class _FakeProc:
        def terminate(self) -> None:
            terminated.append("pw166")

    class _FakeCtxManager:
        def __init__(self) -> None:
            self._client = type(
                "_Client", (), {"_transport": type("_Tr", (), {"_proc": _FakeProc()})()}
            )()

        def __exit__(self, *_args: Any) -> None:
            raise RuntimeError("stop failed")

    mgr = _FakeCtxManager()
    pw = type("_PW166", (), {"stop": mgr.__exit__, "_impl_obj": object()})()

    MCPBrowserPool._close_resources(None, pw)
    assert terminated == ["pw166"]
