"""Zero-dependency Sans-I/O generator runners (`run_sync`, `run_async`, `maybe_await`)."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Generator
from typing import Any, TypeVar

T = TypeVar("T")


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


__all__ = ["maybe_await", "run_async", "run_sync"]
