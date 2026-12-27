"""Pytest fixtures for Reinwright ("AI Drives & Probes, Human Judges")."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable, Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from reinwright.harness.plugin.dropin import _finalize_trace_recording, _start_page_tracing
from reinwright.harness.plugin.lifecycle import (
    _ensure_reinwright_session_initialized,
    _finalize_item_evidence,
)
from reinwright.harness.plugin.options import (
    _STASH_CALL_ERROR,
    _STASH_DROPIN_MODE,
    _STASH_HARNESS,
    _STASH_PAGE_VIEWPORT,
    _STASH_POST_EVIDENCE_CLEANUPS,
    _STASH_REP_CALL,
    _STASH_REP_SETUP,
    _STASH_TEARDOWN_REPORT,
    _STASH_TRACE_REL_PATH,
    _STASH_TRACE_STOPPER,
    _STASH_VERIFIED_IN_CALL,
    _resolve_api_base_url,
    _resolve_browser,
    _resolve_cache_dir,
    _resolve_cache_mode,
    _resolve_device,
    _resolve_max_steps,
    _resolve_model,
    _resolve_oracle_guard_mode,
    _resolve_platform,
    _resolve_provider_name,
    _resolve_screenshot_setting,
    _resolve_timeout,
    _resolve_trace_mode,
    _stash_get,
    _stash_set,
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
    fm = getattr(request, "_fixturemanager", None)
    getfixturedefs = getattr(fm, "getfixturedefs", None)
    if callable(getfixturedefs):
        try:
            defs = getfixturedefs(name, request.node)
            if defs:
                return True
        except TypeError:
            with contextlib.suppress(Exception):
                defs = getfixturedefs(name, request.node.nodeid)
                if defs:
                    return True
        except Exception:
            return False
    return False


@pytest.fixture
def reinwright_provider_config(request: pytest.FixtureRequest) -> ProviderConfig:
    """Resolve :class:`ProviderConfig` from CLI flags, env vars, and pytest ini."""
    cfg = request.config
    _ensure_reinwright_session_initialized(cfg)
    return ProviderConfig(
        provider=_resolve_provider_name(cfg),
        model=_resolve_model(cfg),
        api_key=cfg.getoption("--reinwright-api-key"),
        base_url=cfg.getoption("--reinwright-base-url"),
    )


@pytest.fixture
def reinwright_agent_config(request: pytest.FixtureRequest) -> AgentConfig:
    """Resolve :class:`AgentConfig` guardrails from CLI flags and pytest ini."""
    cfg = request.config
    _ensure_reinwright_session_initialized(cfg)
    screenshot_mode, screenshot_explicit = _resolve_screenshot_setting(cfg)
    include_screenshots = screenshot_mode not in ("none", "off") and not bool(
        cfg.getoption("--reinwright-no-screenshots")
    )
    turbo_replay = not (screenshot_explicit and screenshot_mode == "all")
    return AgentConfig(
        max_steps=_resolve_max_steps(cfg),
        timeout_s=_resolve_timeout(cfg),
        cache_mode=_resolve_cache_mode(cfg),
        cache_dir=_resolve_cache_dir(cfg),
        include_screenshots=include_screenshots,
        screenshot_mode=screenshot_mode,
        turbo_replay=turbo_replay,
        oracle_guard_mode=_resolve_oracle_guard_mode(cfg),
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


@pytest.fixture
def reinwright_driver(
    request: pytest.FixtureRequest,
    reinwright_agent_config: AgentConfig,
) -> Generator[BrowserDriver, None, None]:
    """Lazily launch a Playwright browser or delegate non-web platforms to registered plugins."""
    platform = _resolve_platform(request.config)
    if platform != "web":
        from reinwright.plugins import get_platform_driver_factory

        factory = get_platform_driver_factory(platform)
        if factory is None:
            raise ValueError(
                f"No Reinwright plugin registered for platform {platform!r}. "
                "Install a matching plugin package (e.g. reinwright-mobile)."
            )
        plugin_driver = factory(request=request, config=request.config)
        owns_driver = bool(getattr(plugin_driver, "_reinwright_plugin_owned", False))
        try:
            yield plugin_driver
        finally:
            if owns_driver:
                close_fn = getattr(plugin_driver, "close", None)
                if callable(close_fn):
                    with contextlib.suppress(Exception):
                        close_fn()
        return

    from reinwright.core.driver import PlaywrightDriver

    browser_name = _resolve_browser(request.config)
    headed = bool(request.config.getoption("--reinwright-headed"))
    device = _resolve_device(request.config)

    driver: PlaywrightDriver | None = None
    try:
        driver = PlaywrightDriver.launch(
            browser_type=browser_name,
            headless=not headed,
            device=device,
            annotate_som=reinwright_agent_config.annotate_som,
            max_elements=reinwright_agent_config.max_dom_elements,
            include_screenshots=reinwright_agent_config.include_screenshots,
        )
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
    update_contracts = bool(request.config.getoption("--reinwright-update-contracts"))
    trace_mode = _resolve_trace_mode(request.config)
    active_harness = AssertionHarness(
        driver=None,
        test_name=request.node.nodeid,
        update_visual_baselines=update_baselines,
        update_contract_baselines=update_contracts,
    )
    _stash_set(request.node, _STASH_TRACE_STOPPER, None, legacy_attr="_reinwright_trace_stopper")
    _stash_set(request.node, _STASH_TRACE_REL_PATH, None, legacy_attr="_reinwright_trace_rel_path")
    _stash_set(request.node, _STASH_TEARDOWN_REPORT, None)
    _stash_set(request.node, _STASH_PAGE_VIEWPORT, None)

    if "reinwright_driver" in request.fixturenames or "ai" in request.fixturenames:
        driver: BrowserDriver = request.getfixturevalue("reinwright_driver")
        active_harness.attach_driver(driver)
        if trace_mode in ("on-failure", "all"):
            start_tracing_fn = getattr(driver, "start_tracing", None)
            stop_tracing_fn = getattr(driver, "stop_tracing", None)
            if callable(start_tracing_fn) and callable(stop_tracing_fn):
                started = False
                with contextlib.suppress(Exception):
                    started = bool(start_tracing_fn())
                if started:
                    _stash_set(
                        request.node,
                        _STASH_TRACE_STOPPER,
                        stop_tracing_fn,
                        legacy_attr="_reinwright_trace_stopper",
                    )

    _stash_set(request.node, _STASH_HARNESS, active_harness, legacy_attr="_reinwright_harness")
    _stash_set(
        request.node,
        _STASH_VERIFIED_IN_CALL,
        False,
        legacy_attr="_reinwright_verified_in_call",
    )
    _stash_set(request.node, _STASH_CALL_ERROR, None, legacy_attr="_reinwright_call_error")
    post_cleanups: list[Callable[[], None]] = []
    _stash_set(
        request.node,
        _STASH_POST_EVIDENCE_CLEANUPS,
        post_cleanups,
        legacy_attr="_reinwright_post_evidence_cleanups",
    )

    yield active_harness

    try:
        teardown_error = _finalize_item_evidence(
            request.node,
            active_harness,
            fixturenames=request.fixturenames,
            trace_mode=trace_mode,
            request=request,
        )
        if teardown_error is not None:
            raise teardown_error
    finally:
        leftover_stopper = _stash_get(
            request.node,
            _STASH_TRACE_STOPPER,
            None,
            legacy_attr="_reinwright_trace_stopper",
        )
        if callable(leftover_stopper):
            _stash_set(
                request.node,
                _STASH_TRACE_STOPPER,
                None,
                legacy_attr="_reinwright_trace_stopper",
            )
            with contextlib.suppress(Exception):
                leftover_stopper(None)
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
    trace_mode = _resolve_trace_mode(request.config)
    page_trace_stopper: Callable[[Path | None], Path | None] | None = None

    def _close_standalone() -> None:
        nonlocal owned_page, context, browser, pw
        for resource in (owned_page, context, browser):
            if resource is not None:
                with contextlib.suppress(Exception):
                    resource.close()
        owned_page = None
        context = None
        browser = None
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

        if _has_fixture(request, "page"):
            page = request.getfixturevalue("page")
        else:
            try:
                from playwright.sync_api import sync_playwright
            except ImportError as exc:
                raise ImportError(
                    "Playwright is required for the managed browser pytest fixture. "
                    'Install it with: pip install "reinwright[web]"'
                ) from exc

            browser_name = _resolve_browser(request.config)
            headed = bool(request.config.getoption("--reinwright-headed"))
            device = _resolve_device(request.config)
            context_kwargs: dict[str, Any] = {}
            if device:
                from reinwright.core.driver import build_device_context_options

                context_kwargs = build_device_context_options(device)
            pw = sync_playwright().start()
            launcher = getattr(pw, browser_name)
            browser = launcher.launch(headless=not headed)
            context = browser.new_context(**context_kwargs)
            owned_page = context.new_page()
            page = owned_page

        _stash_set(request.node, _STASH_DROPIN_MODE, True, legacy_attr="_reinwright_dropin_mode")
        harness.attach(page)
        bridge = harness.playwright_bridge
        if trace_mode in ("on-failure", "all"):
            page_trace_stopper = _start_page_tracing(page)
            if page_trace_stopper is not None:
                _stash_set(
                    request.node,
                    _STASH_TRACE_STOPPER,
                    page_trace_stopper,
                    legacy_attr="_reinwright_trace_stopper",
                )
        yielded = True
        yield page
    finally:
        if bridge is not None:
            with contextlib.suppress(Exception):
                bridge.detach()
        if owned_page is None and page_trace_stopper is not None:
            rep_setup = _stash_get(
                request.node,
                _STASH_REP_SETUP,
                None,
                legacy_attr="_reinwright_rep_setup",
            )
            rep_call = _stash_get(
                request.node,
                _STASH_REP_CALL,
                None,
                legacy_attr="_reinwright_rep_call",
            )
            setup_failed = rep_setup is not None and rep_setup.failed
            call_failed = rep_call is not None and rep_call.failed
            skipped = (rep_setup is not None and rep_setup.skipped) or (
                rep_call is not None and rep_call.skipped
            )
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
                    _stash_set(request.node, _STASH_TEARDOWN_REPORT, evaluated)
                    zt_failed = not evaluated.passed
            rel_trace = _finalize_trace_recording(
                request,
                trace_mode=trace_mode,
                test_failed=setup_failed or call_failed or zt_failed,
            )
            if rel_trace:
                _stash_set(
                    request.node,
                    _STASH_TRACE_REL_PATH,
                    rel_trace,
                    legacy_attr="_reinwright_trace_rel_path",
                )
        if owned_page is not None or context is not None or browser is not None or pw is not None:
            deferred = False
            if yielded:
                post_cleanups = _stash_get(
                    request.node,
                    _STASH_POST_EVIDENCE_CLEANUPS,
                    None,
                    legacy_attr="_reinwright_post_evidence_cleanups",
                )
                if isinstance(post_cleanups, list):
                    post_cleanups.append(_close_standalone)
                    deferred = True
            if not deferred:
                if page_trace_stopper is not None:
                    _stash_set(
                        request.node,
                        _STASH_TRACE_STOPPER,
                        None,
                        legacy_attr="_reinwright_trace_stopper",
                    )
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

    base_url = _resolve_api_base_url(request.config)
    if reinwright_api_transport is not None:
        client = ReinwrightAPIClient(
            base_url=base_url,
            transport=reinwright_api_transport,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    elif reinwright_asgi_app is not None:
        client = ReinwrightAPIClient.from_asgi(
            reinwright_asgi_app,
            base_url=base_url or "http://testserver",
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    elif reinwright_wsgi_app is not None:
        client = ReinwrightAPIClient.from_wsgi(
            reinwright_wsgi_app,
            base_url=base_url or "http://testserver",
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    else:
        client = ReinwrightAPIClient(
            base_url=base_url,
            transport=None,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    try:
        yield client
    finally:
        with contextlib.suppress(Exception):
            client.close()


@pytest.fixture
def async_harness(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
) -> Generator[AsyncAssertionHarness, None, None]:
    """Async Zero-Trust assertion harness composing the per-test ``harness``."""
    from reinwright.harness.async_harness import AsyncAssertionHarness

    wrapped = AsyncAssertionHarness(test_name=request.node.nodeid, sync_harness=harness)
    if "async_driver" in request.fixturenames:
        wrapped.attach_async_driver(request.getfixturevalue("async_driver"))
    try:
        yield wrapped
    finally:
        wrapped._detach_sync()


@pytest.fixture
def async_api_client(
    request: pytest.FixtureRequest,
    harness: AssertionHarness,
    reinwright_async_api_transport: httpx.AsyncBaseTransport | None,
    reinwright_asgi_app: Any,
) -> Generator[AsyncReinwrightAPIClient, None, None]:
    """Native async HTTP/GraphQL/SSE API client wired to ``harness`` telemetry."""
    from reinwright.api.async_client import AsyncReinwrightAPIClient

    base_url = _resolve_api_base_url(request.config)
    if reinwright_async_api_transport is not None:
        client = AsyncReinwrightAPIClient(
            base_url=base_url,
            transport=reinwright_async_api_transport,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    elif reinwright_asgi_app is not None:
        client = AsyncReinwrightAPIClient.from_asgi(
            reinwright_asgi_app,
            base_url=base_url or "http://testserver",
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    else:
        client = AsyncReinwrightAPIClient(
            base_url=base_url,
            on_record=harness.record_network,
            on_assertion=harness.record_assertion_result,
        )
    try:
        yield client
    finally:
        if not client.closed:
            _schedule_async_close(client, owner_loop_attr="_loop")


@pytest.fixture
def async_driver(
    request: pytest.FixtureRequest,
    reinwright_agent_config: AgentConfig,
) -> Generator[AsyncPlaywrightDriver, None, None]:
    """Lazily configured native async Playwright driver (works with or without pytest-asyncio)."""
    from reinwright.core.async_driver import AsyncPlaywrightDriver

    browser_name = _resolve_browser(request.config)
    headed = bool(request.config.getoption("--reinwright-headed"))
    device = _resolve_device(request.config)

    driver = AsyncPlaywrightDriver.lazy(
        browser_type=browser_name,
        headless=not headed,
        device=device,
        annotate_som=reinwright_agent_config.annotate_som,
        max_elements=reinwright_agent_config.max_dom_elements,
        include_screenshots=reinwright_agent_config.include_screenshots,
        pierce_shadow_dom=reinwright_agent_config.pierce_shadow_dom,
        pierce_iframes=reinwright_agent_config.pierce_iframes,
        allowed_navigate_origins=reinwright_agent_config.allowed_navigate_origins,
        allowed_navigate_domains=reinwright_agent_config.allowed_navigate_domains,
    )
    if reinwright_agent_config.allowed_upload_dirs is not None:
        driver._allowed_upload_dirs = tuple(
            Path(d) for d in reinwright_agent_config.allowed_upload_dirs
        )
    try:
        yield driver
    finally:
        if not driver.closed:
            if driver.started:
                _schedule_async_close(driver, owner_loop_attr="_loop")
            else:
                driver._close_sync_fallback()


@pytest.fixture
def async_ai(
    request: pytest.FixtureRequest,
    async_driver: AsyncBrowserDriver,
    reinwright_provider: LLMProvider | AsyncLLMProvider,
    reinwright_agent_config: AgentConfig,
    async_harness: AsyncAssertionHarness,
    harness: AssertionHarness,
) -> AsyncAIDriver:
    """Native async bounded AI actuator & typed sensor wired to `async_driver` and `async_harness`."""
    from reinwright.core.async_agent import AsyncAIDriver

    attach_driver_fn = getattr(async_harness, "attach_async_driver", None)
    if callable(attach_driver_fn):
        attach_driver_fn(async_driver)
    else:
        attach_obs_fn = getattr(async_driver, "attach_observer", None)
        if callable(attach_obs_fn):
            try:
                attach_obs_fn(
                    on_network=async_harness.record_network,
                    on_console_error=async_harness.record_console_error,
                    on_page_error=async_harness.record_page_error,
                    on_ws_message=async_harness.record_ws_message,
                )
            except TypeError:
                attach_obs_fn(
                    on_network=async_harness.record_network,
                    on_console_error=async_harness.record_console_error,
                    on_page_error=async_harness.record_page_error,
                )

    hooks: list[Any] = (
        [async_harness] if hasattr(async_harness, "on_goal_start") else [harness]
    )
    return AsyncAIDriver(
        async_driver,
        reinwright_provider,
        config=reinwright_agent_config,
        hooks=hooks,
        test_name=request.node.nodeid,
    )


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
        oracle_guard_mode=_resolve_oracle_guard_mode(request.config),
        on_oracle_event=harness.record_oracle_violation,
    )
