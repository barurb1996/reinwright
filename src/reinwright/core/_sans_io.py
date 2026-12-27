"""Zero-dependency Sans-I/O generator runners (`_run_sync`, `_run_async`, `_maybe_await`)."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Generator
from typing import Any, TypeVar

R = TypeVar("R")


async def _maybe_await(value: Any) -> Any:
    return (await value) if inspect.isawaitable(value) else value


def _run_sync(gen: Generator[Any, Any, R], dispatch: Callable[[Any], Any]) -> R:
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


async def _run_async(gen: Generator[Any, Any, R], adispatch: Callable[[Any], Awaitable[Any]]) -> R:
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
