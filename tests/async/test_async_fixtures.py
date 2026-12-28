"""Offline tests for the `async_driver` and `async_ai` pytest fixtures & `_ReplayOnlyProvider`."""

from __future__ import annotations

import asyncio

import pytest

from reinwright.exceptions import ReplayCacheError
from reinwright.harness.plugin.fixtures import _ReplayOnlyProvider
from reinwright.protocols import AsyncLLMProvider, LLMProvider

pytest_plugins = ["pytester"]


class TestReplayOnlyProviderAsync:
    def test_replay_only_provider_implements_async_protocol_and_raises(self) -> None:
        provider = _ReplayOnlyProvider()
        assert isinstance(provider, LLMProvider)
        assert isinstance(provider, AsyncLLMProvider)

        with pytest.raises(ReplayCacheError):
            asyncio.run(provider.adecide_action(goal="Test", snapshot=None, history=[]))

        with pytest.raises(ReplayCacheError):
            asyncio.run(provider.aextract(prompt="Test", json_schema={}, snapshot=None))

        asyncio.run(provider.aclose())


class TestAsyncPytestFixtures:
    def test_async_driver_and_async_ai_fixtures_work_without_pytest_asyncio(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makepyfile(
            test_lazy_async_driver="""
            import pytest
            from reinwright.core.async_driver import AsyncPlaywrightDriver
            from reinwright.core.async_agent import AsyncAIDriver

            @pytest.mark.asyncio
            async def test_async_driver_is_lazy_and_configured_from_cli(async_driver):
                assert isinstance(async_driver, AsyncPlaywrightDriver)
                assert async_driver.started is False
                assert async_driver.page is None
                assert async_driver.device_profile is not None
                assert async_driver.device_profile.name == "iPhone 15"
                assert async_driver._launch_config["browser_type"] == "firefox"
                assert async_driver._include_screenshots is False

            @pytest.mark.asyncio
            async def test_async_ai_wires_driver_provider_and_harness(async_ai, async_driver, async_harness):
                assert isinstance(async_ai, AsyncAIDriver)
                assert async_ai.driver is async_driver
                assert async_driver._listeners_requested is True
                assert async_driver.started is False
            """
        )

        result = pytester.runpytest(
            "-o",
            "asyncio_default_fixture_loop_scope=function",
            "--reinwright-provider=mock",
            "--reinwright-browser=firefox",
            "--reinwright-device=iPhone 15",
            "--reinwright-no-screenshots",
            f"--reinwright-report-dir={pytester.path / 'report-out'}",
        )
        result.assert_outcomes(passed=2)

    def test_async_ai_end_to_end_with_fake_async_driver_and_auto_verify(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import pytest
            from reinwright.core.providers import MockProvider
            from reinwright.types import ActionOutcome, ActionType, AgentAction, BoundingBox, ElementMark, PageSnapshot

            class InlineFakeAsyncDriver:
                def __init__(self):
                    self._url = "https://app.example.test/"
                    self._console_cbs = []
                    self._page_error_cbs = []
                    self._network_cbs = []
                    self._ws_cbs = []
                    self.closed = False

                async def goto(self, url):
                    self._url = url

                async def snapshot(self):
                    return PageSnapshot(
                        url=self._url,
                        title="Async Demo",
                        text_excerpt="Order Total: $55.00",
                        marks=[
                            ElementMark(
                                mark_id=1,
                                tag="button",
                                text="Pay",
                                bbox=BoundingBox(x=10, y=10, width=80, height=30),
                            )
                        ],
                    )

                async def execute_action(self, action, marks):
                    return ActionOutcome(success=True, url_after=self._url, duration_ms=4.0)

                async def current_url(self):
                    return self._url

                async def title(self):
                    return "Async Demo"

                async def page_text(self):
                    return "Order Total: $55.00"

                async def cookies(self):
                    return []

                async def local_storage(self):
                    return {}

                def attach_observer(
                    self,
                    *,
                    on_network=None,
                    on_console_error=None,
                    on_page_error=None,
                    on_ws_message=None,
                ):
                    if on_network:
                        self._network_cbs.append(on_network)
                    if on_console_error:
                        self._console_cbs.append(on_console_error)
                    if on_page_error:
                        self._page_error_cbs.append(on_page_error)
                    if on_ws_message:
                        self._ws_cbs.append(on_ws_message)

                def emit_console_error(self, msg):
                    for cb in self._console_cbs:
                        cb(msg)

                async def aclose(self):
                    self.closed = True

            @pytest.fixture
            def async_driver():
                return InlineFakeAsyncDriver()

            @pytest.fixture
            def reinwright_provider():
                return MockProvider(
                    actions=[AgentAction(action=ActionType.DONE, reason="Done")],
                    extractions=[{"value": 55.0}],
                )
            """
        )

        pytester.makepyfile(
            test_async_flow="""
            import pytest

            @pytest.mark.asyncio
            async def test_async_ai_clean_flow_passes(async_ai, async_harness):
                res = await async_ai.achieve("Complete payment")
                assert res.completed is True
                total = await async_ai.read("Read order total", float)
                assert total == 55.0
                assert len(async_harness.sync_harness._steps) == 1
                assert len(async_harness.sync_harness._extractions) == 1

            @pytest.mark.asyncio
            async def test_async_ai_silent_console_error_fails_zero_trust(async_ai, async_driver):
                res = await async_ai.achieve("Trigger silent error")
                assert res.completed is True
                async_driver.emit_console_error("Uncaught async TypeError")
            """
        )

        report_dir = pytester.path / "async-report"
        result = pytester.runpytest(
            "-o",
            "asyncio_default_fixture_loop_scope=function",
            "--reinwright-provider=mock",
            f"--reinwright-report-dir={report_dir}",
        )
        result.assert_outcomes(passed=1, failed=1)
        result.stdout.fnmatch_lines(["*no_console_errors*"])
        assert (report_dir / "evidence.json").exists()
        assert (report_dir / "report.html").exists()

    def test_async_ai_uses_attach_async_driver_and_async_harness_hooks_when_present(
        self, pytester: pytest.Pytester
    ) -> None:
        pytester.makeconftest(
            """
            import pytest

            class FutureAsyncHarness:
                def __init__(self):
                    self.attached_drivers = []
                    self.goals = []

                def attach_async_driver(self, driver):
                    self.attached_drivers.append(driver)

                def on_goal_start(self, goal):
                    self.goals.append(goal)

                def on_step_complete(self, step):
                    pass

                def on_goal_end(self, result):
                    pass

                def on_extraction(self, record):
                    pass

                def record_network(self, r): pass
                def record_console_error(self, e): pass
                def record_page_error(self, e): pass
                def record_ws_message(self, m): pass

            @pytest.fixture
            def async_harness():
                return FutureAsyncHarness()
            """
        )
        pytester.makepyfile(
            test_contract="""
            import pytest

            @pytest.mark.asyncio
            async def test_cross_worker_contract(async_ai, async_driver, async_harness):
                assert async_harness.attached_drivers == [async_driver]
                assert async_harness in async_ai._hooks
            """
        )
        result = pytester.runpytest(
            "-o",
            "asyncio_default_fixture_loop_scope=function",
            "--reinwright-provider=mock",
            "--reinwright-no-auto-verify",
            f"--reinwright-report-dir={pytester.path / 'contract-report'}",
        )
        result.assert_outcomes(passed=1)
