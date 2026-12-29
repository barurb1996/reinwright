"""Reusable offline Playwright test doubles for the Reinwright test suite.

Centralizes canonical fake implementations of Playwright's ``Page``, ``Context``,
``Route``, ``Request``, ``Response``, ``Tracing``, ``CDPSession``, ``Frame``,
``Locator``, ``Mouse``, ``Keyboard``, ``Touchscreen``, ``Dialog``, and
``WebSocket`` objects so test modules never duplicate boilerplate fakes.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tests.conftest import make_png_bytes

_UNSET: Any = object()


class FakeRequest:
    """In-memory Playwright ``Request`` test double."""

    def __init__(
        self,
        url: str = "https://app.example.test/api/items",
        method: str = "GET",
        *,
        resource_type: str = "fetch",
        headers: dict[str, str] | None = None,
        post_data: str | None = None,
        failure: str | None = None,
    ) -> None:
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.headers: dict[str, str] = dict(headers) if headers is not None else {}
        self.post_data = post_data
        self.failure = failure


class FakeResponse:
    """In-memory Playwright ``Response`` test double."""

    def __init__(
        self,
        request: Any = None,
        *,
        url: str | None = None,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: str = '{"ok": true}',
        body_text: str | None = None,
        raise_on_text: Exception | None = None,
    ) -> None:
        if request is None:
            resolved_url = url or "https://app.example.test/api/items"
            request = FakeRequest(resolved_url)
        self.request = request
        self.url = (
            url
            if url is not None
            else getattr(request, "url", "https://app.example.test/api/items")
        )
        self.status = status
        self.headers: dict[str, str] = (
            dict(headers) if headers is not None else {"content-type": "application/json"}
        )
        self._body = body_text if body_text is not None else body
        self._raise_on_text = raise_on_text

    def text(self) -> str:
        if self._raise_on_text is not None:
            raise self._raise_on_text
        return self._body


class FakeRoute:
    """In-memory Playwright ``Route`` test double supporting fulfill/abort/continue/fallback."""

    def __init__(
        self,
        request_or_url: Any = "https://app.example.test/api/items",
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        resource_type: str = "fetch",
        post_data: str | None = None,
    ) -> None:
        if isinstance(request_or_url, str):
            self.request: Any = FakeRequest(
                url=request_or_url,
                method=method,
                headers=headers,
                resource_type=resource_type,
                post_data=post_data,
            )
        else:
            self.request = request_or_url
        self.aborted: bool = False
        self.abort_reason: str | None = None
        self.continued: bool = False
        self.fell_back: bool = False
        self.fulfilled: dict[str, Any] | None = None
        self.fulfilled_calls: list[dict[str, Any]] = []

    def abort(self, error_code: str = "failed") -> None:
        self.aborted = True
        self.abort_reason = error_code

    def continue_(self) -> None:
        self.continued = True

    def fallback(self) -> None:
        self.fell_back = True

    def fulfill(self, **kwargs: Any) -> None:
        payload = dict(kwargs)
        self.fulfilled = payload
        self.fulfilled_calls.append(payload)


class ZeroArgAbortRoute(FakeRoute):
    """Route test double whose ``abort()`` accepts no arguments."""

    def abort(self) -> None:  # type: ignore[override]
        self.aborted = True
        self.abort_reason = None


class FakeTracing:
    """In-memory Playwright ``Tracing`` test double writing minimal valid trace zips."""

    def __init__(self, *, fail_start: bool = False, fail_stop: bool = False) -> None:
        self.fail_start = fail_start
        self.fail_stop = fail_stop
        self.start_calls: list[dict[str, Any]] = []
        self.stop_calls: list[dict[str, Any]] = []

    def start(
        self,
        *,
        screenshots: bool = True,
        snapshots: bool = True,
        sources: bool = False,
    ) -> None:
        if self.fail_start:
            raise RuntimeError("tracing start boom")
        self.start_calls.append(
            {"screenshots": screenshots, "snapshots": snapshots, "sources": sources}
        )

    def stop(self, *, path: str | None = None) -> None:
        if self.fail_stop:
            raise RuntimeError("tracing stop boom")
        self.stop_calls.append({"path": path})
        if path is not None:
            out = Path(path)
            with zipfile.ZipFile(out, "w") as zf:
                zf.writestr("trace.trace", '{"type":"context-options"}\n')


class FakeCDPSession:
    """In-memory Playwright ``CDPSession`` test double."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, dict[str, Any]]] = []
        self.detached: bool = False

    def send(self, method: str, params: dict[str, Any] | None = None) -> None:
        self.commands.append((method, dict(params or {})))

    def detach(self) -> None:
        self.detached = True


class FakeContext:
    """In-memory Playwright ``BrowserContext`` test double."""

    def __init__(
        self,
        cookies: list[dict[str, Any]] | None = None,
        *,
        tracing: Any = None,
        cdp_session: FakeCDPSession | None = None,
        fail_cdp: bool = False,
        pages: list[Any] | None = None,
    ) -> None:
        self._cookies: list[dict[str, Any]] = list(cookies or [])
        self.tracing: Any = tracing
        self._cdp_session = cdp_session
        self._fail_cdp = fail_cdp
        self.cdp_requests: list[Any] = []
        self.pages: list[Any] = list(pages or [])
        self.routes: list[tuple[Any, Any]] = []
        self.unrouted: list[tuple[Any, Any]] = []
        self.closed: bool = False

    def cookies(self) -> list[dict[str, Any]]:
        return list(self._cookies)

    def new_cdp_session(self, page: Any) -> FakeCDPSession:
        self.cdp_requests.append(page)
        if self._fail_cdp or self._cdp_session is None:
            raise RuntimeError("CDP unavailable")
        return self._cdp_session

    def new_page(self) -> FakePage:
        page = FakePage(context=self)
        self.pages.append(page)
        return page

    def route(self, pattern: Any, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def unroute(self, pattern: Any, handler: Any = None) -> None:
        self.unrouted.append((pattern, handler))
        self.routes = [
            (p, h)
            for (p, h) in self.routes
            if not (p == pattern and (handler is None or h is handler))
        ]

    def close(self) -> None:
        self.closed = True


class FakeMouse:
    """In-memory Playwright ``Mouse`` test double."""

    def __init__(self, *, fail_click: bool = False) -> None:
        self.fail_click = fail_click
        self.events: list[tuple[Any, ...]] = []

    def move(self, x: float, y: float, **kwargs: Any) -> None:
        if kwargs:
            self.events.append(("move", x, y, kwargs))
        else:
            self.events.append(("move", x, y))

    def click(self, x: float, y: float, *, button: str = "left", **kwargs: Any) -> None:
        if self.fail_click:
            raise TimeoutError("click timed out")
        if kwargs:
            self.events.append(("click", x, y, button, kwargs))
        else:
            self.events.append(("click", x, y, button))

    def dblclick(self, x: float, y: float) -> None:
        self.events.append(("dblclick", x, y))

    def down(self) -> None:
        self.events.append(("down",))

    def up(self) -> None:
        self.events.append(("up",))

    def wheel(self, dx: float, dy: float) -> None:
        self.events.append(("wheel", dx, dy))


class FakeKeyboard:
    """In-memory Playwright ``Keyboard`` test double."""

    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []

    def press(self, key: str) -> None:
        self.events.append(("press", key))

    def type(self, text: str, *, delay: int = 0) -> None:
        self.events.append(("type", text, delay))


class FakeTouchscreen:
    """In-memory Playwright ``Touchscreen`` test double."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.taps: list[tuple[float, float]] = []

    def tap(self, x: float, y: float) -> None:
        if self.fail:
            raise RuntimeError("touch not enabled")
        self.taps.append((x, y))


class FakeLocator:
    """In-memory Playwright ``Locator`` test double."""

    def __init__(self, selector: str, owner: Any) -> None:
        self.selector = selector
        self.owner = owner

    @property
    def first(self) -> FakeLocator:
        return self

    def set_input_files(self, files: list[str]) -> None:
        self.owner.uploaded_files.append((self.selector, list(files)))

    def select_option(
        self,
        *,
        label: str | None = None,
        value: str | None = None,
        timeout: int | None = None,
    ) -> None:
        entry = (self.selector, {"label": label, "value": value, "timeout": timeout})
        self.owner.select_calls.append(entry)
        if label is not None and label in self.owner.fail_select_labels:
            raise TimeoutError(f"No option with label {label!r}")
        self.owner.selected_options.append(entry)


class FakeFrameElement:
    """In-memory Playwright ``ElementHandle`` for an ``<iframe>``."""

    def __init__(
        self, x: float, y: float, width: float = 400.0, height: float = 300.0
    ) -> None:
        self._box = {"x": x, "y": y, "width": width, "height": height}

    def bounding_box(self) -> dict[str, float]:
        return dict(self._box)


class FakeFrame:
    """In-memory Playwright ``Frame`` test double."""

    def __init__(
        self,
        *,
        name: str = "",
        url: str = "https://app.example.test/frame",
        elements: list[dict[str, Any]] | None = None,
        text_excerpt: str | None = None,
        offset: tuple[float, float] = (0.0, 0.0),
        parent_frame: Any = None,
        fail_evaluate: bool = False,
        eval_result: Any = _UNSET,
    ) -> None:
        self.name = name
        self.url = url
        self._elements = list(elements or [])
        self._text_excerpt = text_excerpt if text_excerpt is not None else f"frame:{name}"
        self._offset = offset
        self.parent_frame = parent_frame
        self._fail_evaluate = fail_evaluate
        self._eval_result = eval_result
        self.uploaded_files: list[tuple[str, list[str]]] = []
        self.select_calls: list[tuple[str, dict[str, Any]]] = []
        self.selected_options: list[tuple[str, dict[str, Any]]] = []
        self.fail_select_labels: set[str] = set()
        self.evaluate_calls: list[Any] = []
        self.evaluated_scripts: list[str] = []

    def frame_element(self) -> FakeFrameElement:
        return FakeFrameElement(self._offset[0], self._offset[1])

    def evaluate(self, script: str, arg: Any = None) -> Any:
        self.evaluated_scripts.append(script)
        self.evaluate_calls.append(arg)
        if self._fail_evaluate:
            raise RuntimeError("Cross-origin frame access denied")
        if self._eval_result is not _UNSET:
            return dict(self._eval_result) if isinstance(self._eval_result, dict) else self._eval_result
        return {
            "viewportWidth": 1280,
            "viewportHeight": 720,
            "textExcerpt": self._text_excerpt,
            "elements": list(self._elements),
        }

    def locator(self, selector: str) -> FakeLocator:
        return FakeLocator(selector, self)


class FakeWebSocket:
    """In-memory Playwright ``WebSocket`` test double."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._handlers: dict[str, list[Callable[[Any], None]]] = {}

    def on(self, event: str, handler: Callable[[Any], None]) -> None:
        self._handlers.setdefault(event, []).append(handler)

    def emit(self, event: str, payload: Any) -> None:
        for handler in self._handlers.get(event, []):
            handler(payload)


class FakeDialog:
    """In-memory Playwright ``Dialog`` test double."""

    def __init__(self, message: str = "Are you sure?") -> None:
        self.message = message
        self.accepted: int = 0
        self.dismissed: int = 0
        self.prompt_text: str | None = None
        self.accepted_with: tuple[bool, str | None] | None = None

    def accept(self, prompt_text: str | None = None) -> None:
        self.accepted += 1
        self.prompt_text = prompt_text
        self.accepted_with = (True, prompt_text)

    def dismiss(self) -> None:
        self.dismissed += 1


class FakePage:
    """Composable in-memory Playwright ``Page`` test double.

    Covers events, routing, frames, locators, mouse/keyboard/touchscreen,
    evaluate dispatch, screenshots, cookies/context, and lifecycle hooks.
    """

    def __init__(
        self,
        *,
        url: str = "https://app.example.test/",
        title: str = "App",
        body_text: str = "Main page body",
        html: str = "<html lang='en'><body><h1>Main page body</h1></body></html>",
        context: Any = None,
        cookies: list[dict[str, Any]] | None = None,
        tracing: Any = None,
        local_storage: dict[str, str] | None = None,
        viewport_size: dict[str, int] | None = None,
        elements: list[dict[str, Any]] | None = None,
        offscreen_summary: list[str] | None = None,
        frames: list[Any] | None = None,
        eval_result: Any = _UNSET,
        eval_handler: Callable[[str, Any], Any] | None = None,
        fail_click: bool = False,
        fail_touch: bool = False,
        has_unroute: bool = True,
    ) -> None:
        self.url = url
        self._title = title
        self._body_text = body_text
        self._html = html
        if context is not None:
            self.context: Any = context
        elif cookies is not None or tracing is not None:
            self.context = FakeContext(cookies=cookies, tracing=tracing, pages=[self])
        else:
            self.context = None
        self._local_storage: dict[str, str] = dict(local_storage or {})
        self.viewport_size: dict[str, int] = (
            dict(viewport_size) if viewport_size is not None else {"width": 1280, "height": 720}
        )
        self._elements: list[dict[str, Any]] = list(elements or [])
        self._offscreen_summary = list(offscreen_summary) if offscreen_summary is not None else None
        self.main_frame: Any = self
        self.frames: list[Any] = list(frames) if frames is not None else [self]
        self._eval_result = eval_result
        self._eval_handler = eval_handler

        self.mouse = FakeMouse(fail_click=fail_click)
        self.keyboard = FakeKeyboard()
        self.touchscreen = FakeTouchscreen(fail=fail_touch)

        self.listeners: dict[str, list[Callable[..., Any]]] = {}
        self.once_listeners: dict[str, list[Callable[..., Any]]] = {}
        self.removed_listeners: list[tuple[str, Callable[..., Any]]] = []
        self.routes: list[tuple[Any, Any]] = []
        self.unrouted: list[tuple[Any, Any]] = []
        self.unroute_all_calls: int = 0
        self.evaluated_scripts: list[str] = []
        self.evaluate_calls: list[Any] = []
        self.uploaded_files: list[tuple[str, list[str]]] = []
        self.select_calls: list[tuple[str, dict[str, Any]]] = []
        self.selected_options: list[tuple[str, dict[str, Any]]] = []
        self.fail_select_labels: set[str] = set()
        self.screenshot_calls: int = 0
        self.brought_to_front: int = 0
        self.waits: list[int] = []
        self.went_back: int = 0
        self.navigated_urls: list[str] = []
        self._default_timeout: int = 10_000
        self.closed: bool = False
        self._disable_unroute: bool = not has_unroute

    def __getattribute__(self, name: str) -> Any:
        if name == "unroute" and object.__getattribute__(self, "_disable_unroute"):
            raise AttributeError("unroute not supported on this fake page")
        return object.__getattribute__(self, name)

    def title(self) -> str:
        return self._title

    def content(self) -> str:
        return self._html

    def is_closed(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def goto(self, url: str, **_kwargs: Any) -> None:
        self.url = url
        self.navigated_urls.append(url)

    def go_back(self, **_kwargs: Any) -> None:
        self.went_back += 1

    def bring_to_front(self) -> None:
        self.brought_to_front += 1

    def set_default_timeout(self, ms: int) -> None:
        self._default_timeout = ms

    def wait_for_load_state(self, state: str = "load", *, timeout: int = 2000) -> None:
        return None

    def wait_for_timeout(self, ms: int) -> None:
        self.waits.append(ms)

    def screenshot(self, *, type: str = "png") -> bytes:
        self.screenshot_calls += 1
        return make_png_bytes(
            width=self.viewport_size.get("width", 1280),
            height=self.viewport_size.get("height", 720),
        )

    def locator(self, selector: str) -> FakeLocator:
        return FakeLocator(selector, self)

    def on(self, event: str, handler: Callable[..., Any]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def once(self, event: str, handler: Callable[..., Any]) -> None:
        self.once_listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[..., Any]) -> None:
        self.removed_listeners.append((event, handler))
        if event in self.listeners:
            self.listeners[event] = [h for h in self.listeners[event] if h != handler]
        if event in self.once_listeners:
            self.once_listeners[event] = [h for h in self.once_listeners[event] if h != handler]

    def emit(self, event: str, *args: Any) -> None:
        for handler in list(self.listeners.get(event, [])):
            handler(*args)
        once_list = self.once_listeners.pop(event, [])
        for handler in once_list:
            handler(*args)

    def route(self, pattern: Any, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def unroute(self, pattern: Any, handler: Any = None) -> None:
        self.unrouted.append((pattern, handler))
        self.routes = [
            (p, h)
            for (p, h) in self.routes
            if not (p == pattern and (handler is None or h is handler))
        ]

    def unroute_all(self, *, behavior: str = "ignoreErrors") -> None:
        self.unroute_all_calls += 1
        self.routes.clear()

    def dispatch(self, route: FakeRoute) -> None:
        """Invoke the most recently registered route handler (LIFO like Playwright)."""
        if not self.routes:
            return
        _pattern, handler = self.routes[-1]
        handler(route)

    def evaluate(self, script: str, arg: Any = None) -> Any:
        self.evaluated_scripts.append(script)
        self.evaluate_calls.append(arg)
        if self._eval_handler is not None:
            return self._eval_handler(script, arg)
        if self._eval_result is not _UNSET:
            return (
                dict(self._eval_result)
                if isinstance(self._eval_result, dict)
                else self._eval_result
            )
        payload: dict[str, Any] = {
            "viewportWidth": self.viewport_size.get("width", 1280),
            "viewportHeight": self.viewport_size.get("height", 720),
            "textExcerpt": self._body_text,
            "elements": list(self._elements),
        }
        if self._offscreen_summary is not None:
            payload["offscreenSummary"] = list(self._offscreen_summary)
        return payload


class FakeDriverWrapper:
    """Minimal BrowserDriver-like wrapper exposing ``.page``."""

    def __init__(self, page: Any | None = None, *, url: str | None = None) -> None:
        self.page: Any = page if page is not None else FakePage()
        self._url = url
        self._on_network: Any = None

    def attach_observer(self, *, on_network: Any = None, **_kwargs: Any) -> None:
        self._on_network = on_network

    def current_url(self) -> str:
        if self._url is not None:
            return self._url
        return str(getattr(self.page, "url", "https://app.example.test/"))

    def cookies(self) -> list[dict[str, Any]]:
        ctx = getattr(self.page, "context", None)
        if ctx is not None and hasattr(ctx, "cookies"):
            return list(ctx.cookies())
        return []

    def local_storage(self) -> dict[str, str]:
        return dict(getattr(self.page, "_local_storage", {}))


class PrivatePageDriverWrapper:
    """Minimal driver wrapper exposing only ``._page`` (no public ``.page``)."""

    def __init__(self, page: Any) -> None:
        self._page = page


class FakePopen:
    """In-memory ``subprocess.Popen`` test double for offline ``verify_flow`` tests."""

    def __init__(
        self,
        cmd: list[str],
        *,
        returncode: int = 0,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        self.args = cmd
        self.pid = 424242
        self.returncode = returncode
        self.stdout = io.StringIO(stdout)
        self.stderr = io.StringIO(stderr)

    def poll(self) -> int:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        return self.returncode

    def kill(self) -> None:
        pass
