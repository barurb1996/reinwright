"""Pytest fixtures for Reinwright ("AI Drives & Probes, Human Judges")."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
from collections.abc import AsyncGenerator, Callable, Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

try:
    import pytest_asyncio
except ImportError:  # pragma: no cover - exercised in core-only CI
    pytest_asyncio = None  # type: ignore[assignment]

from reinwright.harness.plugin import options as _o
from reinwright.harness.plugin.dropin import (
    _finalize_trace_recording,
    _save_or_discard_async_trace,
    _start_page_tracing,
)
from reinwright.harness.plugin.lifecycle import (
    _ensure_reinwright_session_initialized,
    _finalize_item_evidence,
    _item_phase_flags,
)
from reinwright.types import AgentConfig, CacheMode, ProviderConfig

if TYPE_CHECKING:
    import httpx

    from reinwright.api.async_client import AsyncReinwrightAPIClient
    from reinwright.api.client import ReinwrightAPIClient
    from reinwright.api.explorer import AIAPIExplorer
    from reinwright.core.agent import AIDriver
    from reinwright.core.async_agent import AsyncAIDriver
    from reinwright.core.async_driver import AsyncPlaywrightDriver
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.async_harness import AsyncAssertionHarness
    from reinwright.protocols import (
        AsyncBrowserDriver,
        AsyncLLMProvider,
        BrowserDriver,
        LLMProvider,
    )

_PENDING_ASYNC_CLOSE_TASKS: set[asyncio.Task[Any]] = set()


def _schedule_async_close(resource: Any, *, owner_loop_attr: str = "_loop") -> None:
    """Safely close an async resource from a sync pytest fixture finalizer."""
    aclose_fn = getattr(resource, "aclose", None)
    if not callable(aclose_fn):
        return
    owner_loop = getattr(resource, owner_loop_attr, None)
    running_loop: asyncio.AbstractEventLoop | None = None
    with contextlib.suppress(RuntimeError):
        running_loop = asyncio.get_running_loop()

    if running_loop is not None and (owner_loop is None or owner_loop is running_loop):
        with contextlib.suppress(Exception):
            task = running_loop.create_task(aclose_fn())
            _PENDING_ASYNC_CLOSE_TASKS.add(task)
            task.add_done_callback(_PENDING_ASYNC_CLOSE_TASKS.discard)
    elif (
        running_loop is None
        and owner_loop is not None
        and not owner_loop.is_closed()
        and not owner_loop.is_running()
    ):
        with contextlib.suppress(Exception):
            owner_loop.run_until_complete(aclose_fn())
    else:
        fallback = getattr(resource, "_close_sync_fallback", None)
        if callable(fallback):
            with contextlib.suppress(Exception):
                fallback()


class _ReplayOnlyProvider:
    """Zero-secret fallback provider used in `--reinwright-cache=replay` when no LLM API key is set."""

    name = "replay-only"
    provider_name = "replay-only"
    model = "replay-cache"

    def decide_action(self, **kwargs: Any) -> Any:
        from reinwright.exceptions import ReplayCacheError

        raise ReplayCacheError(
            "No LLM API key configured in `--reinwright-cache=replay` mode; "
            "all actions must be served from the replay cache."
        )

    def extract(self, **kwargs: Any) -> Any:
        from reinwright.exceptions import ReplayCacheError

        raise ReplayCacheError(
            "No LLM API key configured in `--reinwright-cache=replay` mode; "
            "all extractions must be served from the replay cache."
        )

    async def adecide_action(self, **kwargs: Any) -> Any:
        return self.decide_action(**kwargs)

    async def aextract(self, **kwargs: Any) -> Any:
        return self.extract(**kwargs)

    async def aclose(self) -> None:
        return None


def _has_fixture(request: pytest.FixtureRequest, name: str) -> bool:
    """Return True if a pytest fixture named *name* is defined for this test node."""
    if name in request.fixturenames:
        return True
    getfixturedefs = getattr(getattr(request, "_fixturemanager", None), "getfixturedefs", None)
    if not callable(getfixturedefs):
        return False
    for target in (request.node, request.node.nodeid):
        try:
            return bool(getfixturedefs(name, target))
        except TypeError:
            continue
        except Exception:
            return False
    return False


@pytest.fixture
def reinwright_provider_config(request: pytest.FixtureRequest) -> ProviderConfig:
    """Resolve :class:`ProviderConfig` from CLI flags, env vars, and pytest ini."""
    cfg = request.config
    _ensure_reinwright_session_initialized(cfg)
    return ProviderConfig(
        provider=_o._resolve_provider_name(cfg),
        model=_o._resolve_model(cfg),
        api_key=cfg.getoption("--reinwright-api-key"),
        base_url=cfg.getoption("--reinwright-base-url"),
    )


@pytest.fixture
def reinwright_agent_config(request: pytest.FixtureRequest) -> AgentConfig:
    """Resolve :class:`AgentConfig` guardrails from CLI flags and pytest ini."""
    cfg = request.config
    _ensure_reinwright_session_initialized(cfg)
    screenshot_mode, screenshot_explicit = _o._resolve_screenshot_setting(cfg)
    include_screenshots = screenshot_mode not in ("none", "off") and not bool(
        cfg.getoption("--reinwright-no-screenshots")
    )
    turbo_replay = not (screenshot_explicit and screenshot_mode == "all")
    return AgentConfig(
        max_steps=_o._resolve_max_steps(cfg),
        timeout_s=_o._resolve_timeout(cfg),
        cache_mode=_o._resolve_cache_mode(cfg),
        cache_dir=_o._resolve_cache_dir(cfg),
        include_screenshots=include_screenshots,
        screenshot_mode=screenshot_mode,
        turbo_replay=turbo_replay,
        oracle_guard_mode=_o._resolve_oracle_guard_mode(cfg),
    )


@pytest.fixture
def reinwright_provider(
    reinwright_provider_config: ProviderConfig,
    reinwright_agent_config: AgentConfig,
) -> Generator[LLMProvider, None, None]:
    """Instantiate the configured :class:`LLMProvider` (overrideable in offline tests)."""
    from reinwright.core.providers import create_provider
    from reinwright.exceptions import ProviderError

    try:
        provider: LLMProvider = create_provider(reinwright_provider_config)
    except ProviderError:
        if reinwright_agent_config.cache_mode == CacheMode.REPLAY:
            provider = _ReplayOnlyProvider()
        else:
            raise
    try:
        yield provider
    finally:
        async_client = getattr(provider, "_async_client", None)
        if async_client is not None and not getattr(async_client, "is_closed", True):
            _schedule_async_close(provider, owner_loop_attr="_async_loop")
        close_fn = getattr(provider, "close", None)
        if callable(close_fn):
            with contextlib.suppress(Exception):
                close_fn()


@pytest.fixture
def reinwright_api_transport() -> httpx.BaseTransport | None:
    """Optional `httpx.BaseTransport` override for offline `api` / `ai_api` tests."""
    return None


@pytest.fixture
def reinwright_async_api_transport() -> httpx.AsyncBaseTransport | None:
    """Optional `httpx.AsyncBaseTransport` override for offline `async_api_client` tests."""
    return None


@pytest.fixture
def reinwright_asgi_app() -> Any:
    """Optional ASGI 3.0 callable override for in-process `api` tests (FastAPI/Starlette/ASGI)."""
    return None


@pytest.fixture
def reinwright_wsgi_app() -> Any:
    """Optional WSGI callable override for in-process `api` tests (Flask/Django/WSGI)."""
    return None


def _driver_launch_kwargs(request: pytest.FixtureRequest, cfg: AgentConfig) -> dict[str, Any]:
    return {
        "browser_type": _o._resolve_browser(request.config),
        "headless": not bool(request.config.getoption("--reinwright-headed")),
        "device": _o._resolve_device(request.config),
        "annotate_som": cfg.annotate_som,
        "max_elements": cfg.max_dom_elements,
        "include_screenshots": cfg.include_screenshots,
        "pierce_shadow_dom": cfg.pierce_shadow_dom,
        "pierce_iframes": cfg.pierce_iframes,
        "allowed_navigate_origins": cfg.allowed_navigate_origins,
        "allowed_navigate_domains": cfg.allowed_navigate_domains,
    }


def _missing_pytest_asyncio_error(fixture_name: str) -> RuntimeError:
    return RuntimeError(
        f"Fixture {fixture_name!r} requires pytest-asyncio and an async test function "
        "(`@pytest.mark.asyncio async def test_...`). "
        "Install it with `pip install pytest-asyncio` (or `reinwright[dev]`), "
        "or use the synchronous Reinwright fixture instead."
    )


def _require_async_pytest_test(request: pytest.FixtureRequest, fixture_name: str) -> None:
    obj = getattr(request.node, "obj", None)
    target = inspect.unwrap(obj) if obj is not None else None
    has_plugin = bool(request.config.pluginmanager.hasplugin("asyncio"))
    if not has_plugin or target is None or not inspect.iscoroutinefunction(target):
        raise _missing_pytest_asyncio_error(fixture_name)


@pytest.fixture
def reinwright_driver(
    request: pytest.FixtureRequest,
    reinwright_agent_config: AgentConfig,
) -> Generator[BrowserDriver, None, None]:
    """Lazily launch a Playwright browser driver."""
    from reinwright.core.driver import PlaywrightDriver

    driver: PlaywrightDriver | None = None
    try:
        driver = PlaywrightDriver.launch(**_driver_launch_kwargs(request, reinwright_agent_config))
        if reinwright_agent_config.allowed_upload_dirs is not None:
            driver._allowed_upload_dirs = tuple(
                Path(d) for d in reinwright_agent_config.allowed_upload_dirs
            )
        yield driver
    finally:
        if driver is not None:
            with contextlib.suppress(Exception):
                driver.close()


@pytest.fixture
def harness(request: pytest.FixtureRequest) -> Generator[AssertionHarness, None, None]:
    """Deterministic Human Assertion Harness, decoupled from Playwright launch."""
    _ensure_reinwright_session_initialized(request.config)
    from reinwright.harness.assertions import AssertionHarness

    update_baselines = bool(request.config.getoption("--reinwright-update-baselines"))
    trace_mode = _o._resolve_trace_mode(request.config)
    active_harness = AssertionHarness(
        driver=None,
        test_name=request.node.nodeid,
        update_visual_baselines=update_baselines,
    )
    node = request.node
    init_stash: tuple[tuple[Any, Any], ...] = (
        (_o._STASH_TRACE_STOPPER, None),
        (_o._STASH_TRACE_REL_PATH, None),
        (_o._STASH_TEARDOWN_REPORT, None),
        (_o._STASH_PAGE_VIEWPORT, None),
        (_o._STASH_HARNESS, active_harness),
        (_o._STASH_VERIFIED_IN_CALL, False),
        (_o._STASH_CALL_ERROR, None),
    )
    for key, val in init_stash:
        _o._stash_set(node, key, val)
    post_cleanups: list[Callable[[], None]] = []
    _o._stash_set(node, _o._STASH_POST_EVIDENCE_CLEANUPS, post_cleanups)
    if "reinwright_driver" in request.fixturenames or "ai" in request.fixturenames:
        driver: BrowserDriver = request.getfixturevalue("reinwright_driver")
        active_harness.attach_driver(driver)
        if trace_mode in ("on-failure", "all"):
            start_fn, stop_fn = (
                getattr(driver, "start_tracing", None),
                getattr(driver, "stop_tracing", None),
            )
            if callable(start_fn) and callable(stop_fn):
                with contextlib.suppress(Exception):
                    if start_fn():
                        _o._stash_set(node, _o._STASH_TRACE_STOPPER, stop_fn)
    yield active_harness
    try:
        teardown_error = _finalize_item_evidence(
            node,
            active_harness,
            fixturenames=request.fixturenames,
            trace_mode=trace_mode,
            request=request,
        )
        if teardown_error is not None:
            raise teardown_error
    finally:
        _finalize_trace_recording(
            node=node, config=request.config, trace_mode="off", test_failed=False
        )
        for cleanup in reversed(post_cleanups):
            with contextlib.suppress(Exception):
                cleanup()


@pytest.fixture
def zero_trust_page(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
) -> Generator[Any, None, None]:
    """Drop-in Zero-Trust Playwright `Page` fixture with 0 LLM calls (`$0.00`)."""
    pw: Any = None
    browser: Any = None
    context: Any = None
    owned_page: Any = None
    bridge: Any = None
    yielded = False
    trace_mode = _o._resolve_trace_mode(request.config)
    page_trace_stopper: Callable[[Path | None], Path | None] | None = None

    def _close_standalone() -> None:
        nonlocal owned_page, context, browser, pw
        for resource in (owned_page, context, browser):
            if resource is not None:
                with contextlib.suppress(Exception):
                    resource.close()
        owned_page = context = browser = None
        if pw is not None:
            with contextlib.suppress(Exception):
                pw.stop()
            pw = None

    try:
        reused_driver_page: Any = None
        if harness._driver is not None:
            reused_driver_page = getattr(harness._driver, "page", None) or getattr(
                harness._driver, "_page", None
            )

        if reused_driver_page is not None:
            page = reused_driver_page
            yielded = True
            yield page
            return

        explicit_browser_cfg = bool(
            _o._resolve_str_opt(request.config, "browser")
            or _o._resolve_device(request.config)
            or _o._get_bool_opt(request.config, "--reinwright-headed")
        )
        if _has_fixture(request, "page") and not explicit_browser_cfg:
            page = request.getfixturevalue("page")
        else:
            try:
                from playwright.sync_api import sync_playwright
            except ImportError as exc:
                raise ImportError(
                    "Playwright is required for the managed browser pytest fixture. "
                    'Install it with: pip install "reinwright[web]"'
                ) from exc

            browser_name = _o._resolve_browser(request.config)
            headed = bool(request.config.getoption("--reinwright-headed"))
            device = _o._resolve_device(request.config)
            from reinwright.core.driver import build_device_context_options

            context_kwargs = build_device_context_options(device) if device else {}
            pw = sync_playwright().start()
            launcher = getattr(pw, browser_name)
            browser = launcher.launch(headless=not headed)
            context = browser.new_context(**context_kwargs)
            owned_page = context.new_page()
            page = owned_page

        _o._stash_set(request.node, _o._STASH_DROPIN_MODE, True)
        harness.attach(page)
        bridge = harness.playwright_bridge
        if trace_mode in ("on-failure", "all"):
            page_trace_stopper = _start_page_tracing(page)
            if page_trace_stopper is not None:
                _o._stash_set(request.node, _o._STASH_TRACE_STOPPER, page_trace_stopper)
        yielded = True
        yield page
    finally:
        if bridge is not None:
            with contextlib.suppress(Exception):
                bridge.detach()
        if owned_page is None and page_trace_stopper is not None:
            setup_failed, setup_skipped, call_failed, call_skipped, _, _, _, _ = _item_phase_flags(
                request.node
            )
            skipped = setup_skipped or call_skipped
            zt_failed = harness._last_report is not None and not harness._last_report.passed
            if (
                trace_mode == "on-failure"
                and not zt_failed
                and not setup_failed
                and not call_failed
                and not skipped
                and harness._last_report is None
            ):
                with contextlib.suppress(Exception):
                    evaluated = harness.evaluate()
                    _o._stash_set(request.node, _o._STASH_TEARDOWN_REPORT, evaluated)
                    zt_failed = not evaluated.passed
            rel_trace = _finalize_trace_recording(
                request,
                trace_mode=trace_mode,
                test_failed=setup_failed or call_failed or zt_failed,
            )
            if rel_trace:
                _o._stash_set(request.node, _o._STASH_TRACE_REL_PATH, rel_trace)
        if owned_page is not None or context is not None or browser is not None or pw is not None:
            deferred = False
            if yielded:
                post_cleanups = _o._stash_get(request.node, _o._STASH_POST_EVIDENCE_CLEANUPS, None)
                if isinstance(post_cleanups, list):
                    post_cleanups.append(_close_standalone)
                    deferred = True
            if not deferred:
                if page_trace_stopper is not None:
                    _o._stash_set(request.node, _o._STASH_TRACE_STOPPER, None)
                    with contextlib.suppress(Exception):
                        page_trace_stopper(None)
                _close_standalone()


@pytest.fixture
def ai(
    request: pytest.FixtureRequest,
    reinwright_driver: BrowserDriver,
    reinwright_provider: LLMProvider,
    reinwright_agent_config: AgentConfig,
    harness: AssertionHarness,
) -> AIDriver:
    """Bounded AI actuator & typed sensor wired to the active driver and harness."""
    from reinwright.core.agent import AIDriver

    harness.attach_driver(reinwright_driver)
    return AIDriver(
        reinwright_driver,
        reinwright_provider,
        config=reinwright_agent_config,
        hooks=[harness],
        test_name=request.node.nodeid,
    )


def _build_api_client(
    client_cls: Any,
    *,
    base_url: str,
    transport: Any,
    asgi_app: Any,
    wsgi_app: Any,
    harness: AssertionHarness,
) -> Any:
    hooks = {"on_record": harness.record_network, "on_assertion": harness.record_assertion_result}
    if transport is not None:
        return client_cls(base_url=base_url, transport=transport, **hooks)
    if asgi_app is not None:
        return client_cls.from_asgi(asgi_app, base_url=base_url or "http://testserver", **hooks)
    if wsgi_app is not None:
        return client_cls.from_wsgi(wsgi_app, base_url=base_url or "http://testserver", **hooks)
    return client_cls(base_url=base_url, **hooks)


@pytest.fixture
def api(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
    reinwright_api_transport: httpx.BaseTransport | None,
    reinwright_asgi_app: Any,
    reinwright_wsgi_app: Any,
) -> Generator[ReinwrightAPIClient, None, None]:
    """Deterministic HTTP/GraphQL API client wired to `harness` network & assertion trails."""
    from reinwright.api.client import ReinwrightAPIClient

    client: ReinwrightAPIClient = _build_api_client(
        ReinwrightAPIClient,
        base_url=_o._resolve_api_base_url(request.config),
        transport=reinwright_api_transport,
        asgi_app=reinwright_asgi_app,
        wsgi_app=reinwright_wsgi_app,
        harness=harness,
    )
    try:
        yield client
    finally:
        with contextlib.suppress(Exception):
            client.close()


if pytest_asyncio is not None:

    @pytest_asyncio.fixture
    async def async_harness(
        request: pytest.FixtureRequest,
        harness: AssertionHarness,
    ) -> AsyncGenerator[AsyncAssertionHarness, None]:
        """Native pytest-asyncio Zero-Trust assertion harness composing ``harness``."""
        _require_async_pytest_test(request, "async_harness")
        from reinwright.harness.async_harness import AsyncAssertionHarness

        wrapped = AsyncAssertionHarness(test_name=request.node.nodeid, sync_harness=harness)
        if "async_driver" in request.fixturenames:
            wrapped.attach_async_driver(request.getfixturevalue("async_driver"))
        try:
            yield wrapped
        finally:
            await wrapped._aclose_observers()

    @pytest_asyncio.fixture
    async def async_api_client(
        request: pytest.FixtureRequest,
        harness: AssertionHarness,
        reinwright_async_api_transport: httpx.AsyncBaseTransport | None,
        reinwright_asgi_app: Any,
    ) -> AsyncGenerator[AsyncReinwrightAPIClient, None]:
        """Native pytest-asyncio HTTP/GraphQL/SSE API client wired to ``harness``."""
        _require_async_pytest_test(request, "async_api_client")
        from reinwright.api.async_client import AsyncReinwrightAPIClient

        client: AsyncReinwrightAPIClient = _build_api_client(
            AsyncReinwrightAPIClient,
            base_url=_o._resolve_api_base_url(request.config),
            transport=reinwright_async_api_transport,
            asgi_app=reinwright_asgi_app,
            wsgi_app=None,
            harness=harness,
        )
        try:
            yield client
        finally:
            if not client.closed:
                await client.aclose()

    @pytest_asyncio.fixture
    async def async_driver(
        request: pytest.FixtureRequest,
        reinwright_agent_config: AgentConfig,
    ) -> AsyncGenerator[AsyncPlaywrightDriver, None]:
        """Native pytest-asyncio lazy Playwright driver closed inside the active event loop."""
        _require_async_pytest_test(request, "async_driver")
        from reinwright.core.async_driver import AsyncPlaywrightDriver

        driver = AsyncPlaywrightDriver.lazy(
            **_driver_launch_kwargs(request, reinwright_agent_config)
        )
        if reinwright_agent_config.allowed_upload_dirs is not None:
            driver._allowed_upload_dirs = tuple(
                Path(d) for d in reinwright_agent_config.allowed_upload_dirs
            )
        trace_mode = _o._resolve_trace_mode(request.config)
        trace_stopped = False
        starting = False

        async def _stop_driver_trace(*, failed: bool = False) -> str | None:
            nonlocal trace_stopped
            if trace_stopped or not driver._tracing_active:
                return _o._stash_get(request.node, _o._STASH_TRACE_REL_PATH, None)
            trace_stopped = True
            return await _save_or_discard_async_trace(
                request.node, request.config, driver.stop_tracing, trace_mode, failed=failed
            )

        if trace_mode in ("on-failure", "all"):
            driver._rw_trace_stopper = _stop_driver_trace  # type: ignore[attr-defined]

            async def _traced_start(*args: Any, **kwargs: Any) -> Any:
                nonlocal starting
                res = await type(driver).start(driver, *args, **kwargs)
                if not starting and not driver._tracing_active:
                    starting = True
                    try:
                        with contextlib.suppress(Exception):
                            await driver.start_tracing()
                    finally:
                        starting = False
                return res

            driver.start = _traced_start  # type: ignore[method-assign]
        try:
            yield driver
        finally:
            if trace_mode in ("on-failure", "all") and not trace_stopped:
                s_fail, _, c_fail, _, _, _, _, _ = _item_phase_flags(request.node)
                active_h = _o._stash_get(request.node, _o._STASH_HARNESS, None)
                last_rep = _o._stash_get(request.node, _o._STASH_TEARDOWN_REPORT, None) or (
                    active_h._last_report if active_h is not None else None
                )
                zt_fail = _o._stash_get(request.node, _o._STASH_CALL_ERROR, None) is not None or (
                    last_rep is not None and not last_rep.passed
                )
                await _stop_driver_trace(failed=s_fail or c_fail or zt_fail)
            if not driver.closed:
                await driver.aclose()

    @pytest_asyncio.fixture
    async def async_ai(
        request: pytest.FixtureRequest,
        async_driver: AsyncBrowserDriver,
        reinwright_provider: LLMProvider | AsyncLLMProvider,
        reinwright_agent_config: AgentConfig,
        async_harness: AsyncAssertionHarness,
        harness: AssertionHarness,
    ) -> AsyncAIDriver:
        """Native pytest-asyncio bounded AI actuator wired to ``async_driver`` and ``async_harness``."""
        _require_async_pytest_test(request, "async_ai")
        from reinwright.core.async_agent import AsyncAIDriver

        if callable(attach_driver_fn := getattr(async_harness, "attach_async_driver", None)):
            attach_driver_fn(async_driver)
        elif callable(attach_obs_fn := getattr(async_driver, "attach_observer", None)):
            attach_obs_fn(
                on_network=async_harness.record_network,
                on_console_error=async_harness.record_console_error,
                on_page_error=async_harness.record_page_error,
            )
        hooks: list[Any] = [async_harness] if hasattr(async_harness, "on_goal_start") else [harness]
        return AsyncAIDriver(
            async_driver,
            reinwright_provider,
            config=reinwright_agent_config,
            hooks=hooks,
            test_name=request.node.nodeid,
        )

else:

    def _make_missing_async_fixture(name: str) -> Any:
        @pytest.fixture(name=name)
        def _missing() -> Any:
            raise _missing_pytest_asyncio_error(name)

        return _missing

    async_harness = _make_missing_async_fixture("async_harness")
    async_api_client = _make_missing_async_fixture("async_api_client")
    async_driver = _make_missing_async_fixture("async_driver")
    async_ai = _make_missing_async_fixture("async_ai")


@pytest.fixture
def ai_api(
    request: pytest.FixtureRequest,
    api: ReinwrightAPIClient,
    reinwright_provider: LLMProvider,
    harness: AssertionHarness,
) -> AIAPIExplorer:
    """Bounded AI API probe explorer wired to the active `api` client and LLM provider."""
    from reinwright.api.explorer import AIAPIExplorer

    return AIAPIExplorer(
        api,
        reinwright_provider,
        oracle_guard_mode=_o._resolve_oracle_guard_mode(request.config),
        on_oracle_event=harness.record_oracle_violation,
    )
