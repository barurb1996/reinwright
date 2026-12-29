"""Zero-dependency Sans-I/O generator runners (`run_sync`, `run_async`, `maybe_await`)."""

from __future__ import annotations

import contextlib
import inspect
from collections.abc import Awaitable, Callable, Generator
from typing import Any, TypeVar

T = TypeVar("T")


def _close_if_coroutine(value: Any) -> None:
    if inspect.iscoroutine(value):
        with contextlib.suppress(Exception):
            value.close()
    elif callable(close_fn := getattr(value, "close", None)) and not inspect.iscoroutinefunction(
        close_fn
    ):
        with contextlib.suppress(Exception):
            close_fn()


def assert_sync_callable(fn: Any, *, name: str, hint: str = "") -> None:
    """Reject coroutine functions (including callable async objects) in sync entrypoints."""
    is_async = inspect.iscoroutinefunction(fn) or (
        not inspect.isclass(fn) and callable(fn) and inspect.iscoroutinefunction(fn.__call__)
    )
    if is_async:
        suffix = f" {hint}" if hint else ""
        raise TypeError(
            f"{name} cannot be an async coroutine function in a synchronous API.{suffix}"
        )


def reject_awaitable(value: Any, *, name: str, hint: str = "") -> Any:
    """Close any unawaited coroutine returned on a sync path and raise ``TypeError``."""
    if inspect.isawaitable(value):
        _close_if_coroutine(value)
        suffix = f" {hint}" if hint else ""
        raise TypeError(
            f"{name} returned an awaitable ({type(value).__name__}) in a synchronous API.{suffix}"
        )
    return value


async def maybe_await(value: Any) -> Any:
    """Await ``value`` if awaitable, otherwise return it directly."""
    return (await value) if inspect.isawaitable(value) else value


def run_sync(gen: Generator[Any, Any, T], dispatch: Callable[[Any], Any]) -> T:
    """Drive a Sans-I/O generator synchronously using ``dispatch``."""
    try:
        effect = next(gen)
    except StopIteration as stop:
        return stop.value
    while True:
        try:
            result = dispatch(effect)
        except BaseException as exc:
            try:
                effect = gen.throw(exc)
            except StopIteration as stop:
                return stop.value
        else:
            try:
                effect = gen.send(result)
            except StopIteration as stop:
                return stop.value


async def run_async(gen: Generator[Any, Any, T], adispatch: Callable[[Any], Awaitable[Any]]) -> T:
    """Drive a Sans-I/O generator asynchronously using ``adispatch``."""
    try:
        effect = next(gen)
    except StopIteration as stop:
        return stop.value
    while True:
        try:
            result = await adispatch(effect)
        except BaseException as exc:
            try:
                effect = gen.throw(exc)
            except StopIteration as stop:
                return stop.value
        else:
            try:
                effect = gen.send(result)
            except StopIteration as stop:
                return stop.value


__all__ = [
    "assert_sync_callable",
    "maybe_await",
    "reject_awaitable",
    "run_async",
    "run_sync",
]
