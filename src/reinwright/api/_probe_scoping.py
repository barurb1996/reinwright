"""Client header/auth/cookie scoping and sync-predicate validation for API security probes."""

from __future__ import annotations

import asyncio
import copy
import weakref
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager, nullcontext
from typing import Any

import httpx

from reinwright._sans_io import assert_sync_callable
from reinwright.redaction import is_sensitive_header_name

_NO_AUTH: Any = object()
_ASYNC_CLIENT_LOCKS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, weakref.WeakKeyDictionary[Any, asyncio.Lock]
] = weakref.WeakKeyDictionary()


def _get_async_client_lock(client: Any) -> asyncio.Lock:
    per_loop = _ASYNC_CLIENT_LOCKS.setdefault(
        asyncio.get_running_loop(), weakref.WeakKeyDictionary()
    )
    try:
        return per_loop.setdefault(client, asyncio.Lock())
    except TypeError:
        return asyncio.Lock()


@contextmanager
def scoped_client_headers(
    client: Any,
    *,
    strip_default_auth: bool,
    extra_secret_names: frozenset[str],
    isolate_cookies: bool = True,
    acquire_lock: bool = True,
) -> Iterator[None]:
    """Temporarily scope client auth headers, auth object, cookies, redaction keys, and probe flag."""
    lock = getattr(client, "_lock", None) if acquire_lock else None
    with lock if lock is not None else nullcontext():
        has_secrets = hasattr(client, "_secret_header_names")
        orig_secrets: frozenset[str] = (
            getattr(client, "_secret_header_names", frozenset()) if has_secrets else frozenset()
        )
        combined = orig_secrets | extra_secret_names
        if has_secrets:
            client._secret_header_names = combined
        has_depth = hasattr(client, "_negative_probe_depth")
        if has_depth:
            client._negative_probe_depth += 1
        inner = getattr(client, "_client", None)
        orig_headers: httpx.Headers | None = None
        orig_auth: Any = _NO_AUTH
        if strip_default_auth and inner is not None:
            if hasattr(inner, "headers"):
                raw = inner.headers
                drop = [
                    k
                    for k in list(raw.keys())
                    if is_sensitive_header_name(k, extra_secret_names=combined)
                ]
                if drop:
                    orig_headers = raw.copy()
                    for k in drop:
                        del raw[k]
            if hasattr(inner, "auth") and inner.auth is not None:
                orig_auth, inner.auth = inner.auth, None
        orig_cookies: list[Any] | None = None
        if (
            isolate_cookies
            and inner is not None
            and (cookies := getattr(inner, "cookies", None)) is not None
            and hasattr(cookies, "jar")
        ):
            orig_cookies = [copy.deepcopy(c) for c in cookies.jar]
            cookies.clear()
        try:
            yield
        finally:
            if has_depth:
                client._negative_probe_depth = max(0, client._negative_probe_depth - 1)
            if has_secrets:
                client._secret_header_names = orig_secrets
            if orig_headers is not None and inner is not None:
                inner.headers = orig_headers
            if orig_auth is not _NO_AUTH and inner is not None:
                inner.auth = orig_auth
            if orig_cookies is not None and inner is not None:
                inner.cookies.clear()
                for c in orig_cookies:
                    inner.cookies.jar.set_cookie(c)


@asynccontextmanager
async def scoped_async_client_headers(
    client: Any,
    *,
    strip_default_auth: bool,
    extra_secret_names: frozenset[str],
    isolate_cookies: bool = True,
) -> AsyncIterator[None]:
    """Serialize concurrent async probes on *client* with a per-event-loop ``asyncio.Lock``."""
    async with _get_async_client_lock(client):
        with scoped_client_headers(
            client,
            strip_default_auth=strip_default_auth,
            extra_secret_names=extra_secret_names,
            isolate_cookies=isolate_cookies,
            acquire_lock=False,
        ):
            yield


def validate_sync_predicates(source: Any, *, name: str) -> None:
    """Recursively reject async coroutine callables inside sync probe predicate arguments."""
    if callable(source):
        assert_sync_callable(source, name=name, hint="Use arun_auth_matrix() instead.")
    elif isinstance(source, Mapping):
        for val in source.values():
            validate_sync_predicates(val, name=name)


def _merge_headers(
    base: Mapping[str, str] | None, override: Mapping[str, str] | None
) -> dict[str, str]:
    merged: dict[str, str] = {}
    lower_to_key: dict[str, str] = {}
    for mapping in (base or {}, override or {}):
        for key, value in mapping.items():
            lower = key.lower()
            if lower in lower_to_key:
                del merged[lower_to_key[lower]]
            merged[key], lower_to_key[lower] = value, lower
    return merged


def _count_positional_params(fn: Any) -> tuple[int, bool] | None:
    import inspect

    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return None
    positional_count = 0
    has_var_positional = False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_POSITIONAL:
            has_var_positional = True
        elif param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional_count += 1
    return positional_count, has_var_positional


__all__ = [
    "_count_positional_params",
    "_merge_headers",
    "scoped_async_client_headers",
    "scoped_client_headers",
    "validate_sync_predicates",
]
