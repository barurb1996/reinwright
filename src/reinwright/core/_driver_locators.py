"""Shared Sans-I/O generator flows for Playwright iframe resolution, bbox disambiguation, and SPA settle."""

from __future__ import annotations

import contextlib
import json
import logging
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from typing import Any

from reinwright._sans_io import maybe_await
from reinwright.core._driver_common import _mark_observed_obj
from reinwright.core._driver_security import (
    _FRAME_INDEX_RE,
    _IFRAME_ATTR_RE,
    _IFRAME_ID_RE,
    _IFRAME_NTH_OF_TYPE_RE,
    _IFRAME_NTH_RE,
    _SPA_ACTIVITY_TRACKER_JS,
    _SPA_SETTLE_JS,
    _SPA_SETTLE_MAX_WAIT_MS,
    _SPA_SETTLE_QUIET_MS,
)
from reinwright.types import ElementMark

_LOGGER = logging.getLogger("reinwright.core.driver")


def _call_locator_with_timeout(
    fn: Callable[..., Any], *args: Any, timeout_ms: int, **kwargs: Any
) -> Any:
    try:
        return fn(*args, timeout=timeout_ms, **kwargs)
    except TypeError as exc:
        if "timeout" in str(exc):
            return fn(*args, **kwargs)
        raise


async def _acall_locator_with_timeout(
    fn: Callable[..., Any], *args: Any, timeout_ms: int, **kwargs: Any
) -> Any:
    try:
        return await maybe_await(fn(*args, timeout=timeout_ms, **kwargs))
    except TypeError as exc:
        if "timeout" in str(exc):
            return await maybe_await(fn(*args, **kwargs))
        raise


def _is_raw_frame_selector(segment: str) -> bool:
    low = segment.lower()
    if ">>" in segment:
        return True
    if low == "iframe" or low.startswith(("iframe[", "iframe#", "iframe.", "iframe:", "iframe ")):
        return True
    if low.startswith(("frame[", "frame#", "frame.", "frame:", "frame ")):
        return True
    return segment.startswith(("#", "[", "."))


def _segment_to_frame_locator_selector(segment: str) -> str:
    if idx_match := _FRAME_INDEX_RE.match(segment):
        idx = int(idx_match.group(1))
        if idx < 1:
            raise ValueError(f"Invalid 1-based frame index segment: {segment!r}")
        return f"iframe >> nth={idx - 1}"
    if _is_raw_frame_selector(segment):
        return segment
    low = segment.lower()
    if low == "about:srcdoc":
        return "iframe[srcdoc]"
    if low == "about:blank":
        return 'iframe[src="about:blank"], iframe:not([src])'
    if "://" in segment or segment.startswith("/"):
        return f"iframe[src={json.dumps(segment)}]"
    escaped = json.dumps(segment)
    return f"iframe[name={escaped}], frame[name={escaped}]"


def _is_single_match_bbox_divergent(box: Mapping[str, Any], mark: ElementMark) -> bool:
    bw, bh = float(box.get("width", 0.0)), float(box.get("height", 0.0))
    if bw <= 0.0 or bh <= 0.0:
        return False
    dx = abs((float(box.get("x", 0.0)) + bw / 2.0) - mark.bbox.center_x)
    dy = abs((float(box.get("y", 0.0)) + bh / 2.0) - mark.bbox.center_y)
    return dx > max(150.0, mark.bbox.width * 2.0) or dy > max(150.0, mark.bbox.height * 2.0)


def _select_closest_bbox_index(
    indexed_boxes: Sequence[tuple[int, Mapping[str, Any]]], mark: ElementMark
) -> int | None:
    target_cx, target_cy = mark.bbox.center_x, mark.bbox.center_y
    max_dist = max(24.0, max(mark.bbox.width, mark.bbox.height))
    candidates: list[tuple[float, int]] = []
    for idx, box in indexed_boxes:
        bw, bh = float(box.get("width", 0.0)), float(box.get("height", 0.0))
        if bw <= 0.0 or bh <= 0.0:
            continue
        cx, cy = float(box.get("x", 0.0)) + bw / 2.0, float(box.get("y", 0.0)) + bh / 2.0
        dist = ((cx - target_cx) ** 2 + (cy - target_cy) ** 2) ** 0.5
        if dist <= max_dist:
            candidates.append((dist, idx))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    if len(candidates) > 1 and (candidates[1][0] - candidates[0][0]) < 2.0:
        return None
    return candidates[0][1]


def _direct_child_frames_of(page: Any, parent_frame: Any) -> list[Any]:
    direct = getattr(parent_frame, "child_frames", None)
    if isinstance(direct, Sequence) and not isinstance(direct, (str, bytes)):
        return [f for f in direct if f is not parent_frame]
    return [
        f
        for f in (getattr(page, "frames", None) or [])
        if f is not parent_frame and getattr(f, "parent_frame", None) is parent_frame
    ]


def _gen_match_child_frame_in_tree(
    driver: Any, parent_frame: Any, segment: str
) -> Generator[Any, Any, Any | None]:
    """Resolve a single `frame_path` segment among `parent_frame`'s direct children."""
    children = _direct_child_frames_of(driver._page, parent_frame)
    if not children:
        return None

    if idx_match := _FRAME_INDEX_RE.match(segment):
        idx = int(idx_match.group(1)) - 1
        return children[idx] if 0 <= idx < len(children) else None

    if nth_match := _IFRAME_NTH_RE.match(segment):
        idx = int(nth_match.group(1))
        return children[idx] if 0 <= idx < len(children) else None

    if nth_type_match := _IFRAME_NTH_OF_TYPE_RE.match(segment):
        idx = int(nth_type_match.group(1)) - 1
        return children[idx] if 0 <= idx < len(children) else None

    if id_match := _IFRAME_ID_RE.match(segment):
        target_id = id_match.group(1).strip()
        for child in children:
            if (
                str(getattr(child, "id", "") or getattr(child, "frame_id", "") or "").strip()
                == target_id
            ):
                return child
            frame_el_fn = getattr(child, "frame_element", None)
            if callable(frame_el_fn):
                try:
                    el = yield ("call", frame_el_fn, (), {})
                    get_attr = getattr(el, "get_attribute", None)
                    if callable(get_attr):
                        attr_val = yield ("call", get_attr, ("id",), {})
                        if str(attr_val or "").strip() == target_id:
                            return child
                except Exception:
                    continue
        return None

    if attr_match := _IFRAME_ATTR_RE.match(segment):
        attr_name, attr_val = attr_match.group(1), attr_match.group(2)
        for child in children:
            if attr_name == "name" and str(getattr(child, "name", "") or "").strip() == attr_val:
                return child
            if attr_name == "src" and str(getattr(child, "url", "") or "").strip() == attr_val:
                return child
            if str(getattr(child, attr_name.replace("-", "_"), "") or "").strip() == attr_val:
                return child
            frame_el_fn = getattr(child, "frame_element", None)
            if callable(frame_el_fn):
                try:
                    el = yield ("call", frame_el_fn, (), {})
                    get_attr = getattr(el, "get_attribute", None)
                    if callable(get_attr):
                        actual = yield ("call", get_attr, (attr_name,), {})
                        if str(actual or "").strip() == attr_val:
                            return child
                except Exception:
                    continue
        return None

    name_matches = [c for c in children if str(getattr(c, "name", "") or "").strip() == segment]
    if len(name_matches) == 1:
        return name_matches[0]
    if len(name_matches) > 1:
        raise ValueError(
            f"Ambiguous frame_path segment {segment!r}: matched {len(name_matches)} "
            "sibling frames with the same name"
        )

    url_matches = [c for c in children if str(getattr(c, "url", "") or "").strip() == segment]
    if len(url_matches) == 1:
        return url_matches[0]
    if len(url_matches) > 1:
        raise ValueError(
            f"Ambiguous frame_path segment {segment!r}: matched {len(url_matches)} "
            "sibling frames with the same URL"
        )
    return None


def _gen_resolve_frame_scope(
    driver: Any, frame_path: Sequence[str] | None
) -> Generator[Any, Any, Any]:
    """Walk `frame_path` segment-by-segment from `driver._page` to a `Frame` or `FrameLocator`."""
    if not frame_path:
        return driver._page

    segments = [str(seg or "").strip() for seg in frame_path]
    if any(not seg for seg in segments):
        raise ValueError(f"Invalid empty segment in frame_path={list(frame_path)!r}")

    current: Any = driver._page
    current_frame: Any | None = getattr(driver._page, "main_frame", None) or driver._page

    for seg in segments:
        if current_frame is not None:
            if _is_raw_frame_selector(seg) or _FRAME_INDEX_RE.match(seg):
                fl_fn = getattr(current, "frame_locator", None)
                if callable(fl_fn):
                    current = fl_fn(_segment_to_frame_locator_selector(seg))
                    current_frame = None
                    continue
                matched = yield from _gen_match_child_frame_in_tree(driver, current_frame, seg)
                if matched is None:
                    raise ValueError(
                        f"Could not resolve iframe segment {seg!r} in frame_path={list(frame_path)!r}"
                    )
                current = matched
                current_frame = matched
                continue

            matched = yield from _gen_match_child_frame_in_tree(driver, current_frame, seg)
            if matched is not None:
                current = matched
                current_frame = matched
                continue

            fl_fn = getattr(current, "frame_locator", None)
            if callable(fl_fn):
                current = fl_fn(_segment_to_frame_locator_selector(seg))
                current_frame = None
                continue

            raise ValueError(
                f"Could not resolve iframe segment {seg!r} in frame_path={list(frame_path)!r}"
            )

        fl_fn = getattr(current, "frame_locator", None)
        if not callable(fl_fn):
            raise ValueError(
                f"Cannot chain nested iframe segment {seg!r} on {type(current).__name__} "
                f"for frame_path={list(frame_path)!r}"
            )
        current = fl_fn(_segment_to_frame_locator_selector(seg))

    return current


def _gen_resolve_raw_locator(
    driver: Any, selector: str, frame_path: Sequence[str] | None = None
) -> Generator[Any, Any, Any]:
    scope = yield from _gen_resolve_frame_scope(driver, frame_path)
    locator_fn = getattr(scope, "locator", None)
    if not callable(locator_fn):
        raise ValueError(f"Resolved scope {type(scope).__name__} does not expose .locator()")
    pw_selector = selector.replace(" >>> ", " >> ") if " >>> " in selector else selector
    return locator_fn(pw_selector)


def _gen_resolve_locator(
    driver: Any, selector: str, frame_path: Sequence[str] | None = None
) -> Generator[Any, Any, Any]:
    raw_loc = yield from _gen_resolve_raw_locator(driver, selector, frame_path)
    return raw_loc.first


def _gen_disambiguate_locator_by_bbox(
    raw_locator: Any, mark: ElementMark
) -> Generator[Any, Any, Any | None]:
    count_fn = getattr(raw_locator, "count", None)
    if not callable(count_fn):
        return raw_locator.first
    try:
        total = yield ("call", count_fn, (), {})
    except Exception as exc:
        _LOGGER.debug("Locator count() failed for %r: %s", mark.selector, exc)
        return raw_locator.first
    if type(total) is not int or total == 0:
        return raw_locator.first

    if total == 1:
        cand = raw_locator.first
        if (
            mark.bbox.width > 0.0
            and mark.bbox.height > 0.0
            and not (mark.bbox.x == 0.0 and mark.bbox.y == 0.0)
        ):
            bbox_fn = getattr(cand, "bounding_box", None)
            if callable(bbox_fn):
                box: Any = None
                try:
                    box = yield ("call", bbox_fn, (), {})
                except Exception:
                    box = None
                if isinstance(box, dict) and _is_single_match_bbox_divergent(box, mark):
                    _LOGGER.debug(
                        "Single-match locator %r bbox diverged in 2D from mark_id=%d; rejecting match",
                        mark.selector,
                        mark.mark_id,
                    )
                    return None
        return cand

    nth_fn = getattr(raw_locator, "nth", None)
    if not callable(nth_fn):
        return None

    indexed_boxes: list[tuple[int, Mapping[str, Any]]] = []
    for idx in range(min(total, 25)):
        cand = nth_fn(idx)
        bbox_fn = getattr(cand, "bounding_box", None)
        if not callable(bbox_fn):
            continue
        try:
            box = yield ("call", bbox_fn, (), {})
        except Exception:
            continue
        if isinstance(box, dict):
            indexed_boxes.append((idx, box))

    chosen_idx = _select_closest_bbox_index(indexed_boxes, mark)
    return None if chosen_idx is None else nth_fn(chosen_idx)


def _gen_resolve_mark_locator(
    driver: Any, mark: ElementMark | None, *, required_methods: tuple[str, ...]
) -> Generator[Any, Any, Any | None]:
    if mark is None or not (mark.selector or "").strip():
        return None
    if not callable(getattr(driver._page, "locator", None)):
        return None

    raw_locator = yield from _gen_resolve_raw_locator(driver, mark.selector, mark.frame_path)
    if not any(callable(getattr(raw_locator, m, None)) for m in required_methods):
        _LOGGER.debug(
            "Locator for %r does not expose %s; allowing controlled coordinate fallback",
            mark.selector,
            "/".join(required_methods),
        )
        return None

    resolved = yield from _gen_disambiguate_locator_by_bbox(raw_locator, mark)
    if resolved is None:
        _LOGGER.debug(
            "Ambiguous locator %r could not be uniquely matched to mark_id=%d bbox; "
            "allowing controlled coordinate fallback",
            mark.selector,
            mark.mark_id,
        )
        return None
    return resolved


def _gen_resolve_upload_locator(driver: Any, mark: ElementMark | None) -> Generator[Any, Any, Any]:
    if mark is not None and mark.selector:
        return (yield from _gen_resolve_locator(driver, mark.selector, mark.frame_path))
    return driver._page.locator('input[type="file"]').first


def _gen_select_option_on_locator(driver: Any, loc: Any, option: str) -> Generator[Any, Any, None]:
    label_timeout_ms = min(driver._action_timeout_ms, 2_000)
    try:
        yield ("call", loc.select_option, (), {"label": option, "timeout": label_timeout_ms})
    except Exception:
        yield (
            "call",
            loc.select_option,
            (),
            {"value": option, "timeout": driver._action_timeout_ms},
        )


def _gen_arm_spa_activity_tracker(driver: Any) -> Generator[Any, Any, None]:
    if driver._pending_dialog_listener is not None or driver._page is None:
        return
    add_init = getattr(driver._page, "add_init_script", None)
    if callable(add_init) and _mark_observed_obj(
        driver._page, driver._spa_init_script_pages, driver._spa_init_script_pages_fallback
    ):
        with contextlib.suppress(Exception):
            yield ("call", add_init, (_SPA_ACTIVITY_TRACKER_JS,), {})

    tracker_timeout_ms = max(50, min(250, int(driver._action_timeout_ms)))
    wait_fn = getattr(driver._page, "wait_for_function", None)
    if callable(wait_fn):
        try:
            yield ("call", wait_fn, (_SPA_ACTIVITY_TRACKER_JS,), {"timeout": tracker_timeout_ms})
            return
        except Exception as exc:
            _LOGGER.debug("Ignoring bounded SPA tracker install error: %s", exc)
            return

    eval_fn = getattr(driver._page, "evaluate", None)
    if callable(eval_fn):
        with contextlib.suppress(Exception):
            yield ("call", eval_fn, (_SPA_ACTIVITY_TRACKER_JS,), {})


def _gen_settle_after_navigation(driver: Any) -> Generator[Any, Any, None]:
    if driver._pending_dialog_listener is not None or driver._page is None:
        _LOGGER.debug("Skipping SPA settle JS evaluation while a dialog listener is pending")
        return

    budget_ms = max(50, min(_SPA_SETTLE_MAX_WAIT_MS, int(driver._action_timeout_ms)))
    deadline = time.perf_counter() + (budget_ms / 1000.0)

    wait_load = getattr(driver._page, "wait_for_load_state", None)
    if callable(wait_load):
        with contextlib.suppress(Exception):
            yield ("call", wait_load, ("domcontentloaded",), {"timeout": min(budget_ms, 1_000)})

    wait_fn = getattr(driver._page, "wait_for_function", None)
    eval_fn = getattr(driver._page, "evaluate", None)
    if not callable(wait_fn) and not callable(eval_fn):
        return

    for attempt in range(2):
        remaining_ms = int((deadline - time.perf_counter()) * 1000.0)
        if remaining_ms < 20:
            return
        settle_opts = {
            "quietMs": min(_SPA_SETTLE_QUIET_MS, remaining_ms),
            "maxWaitMs": remaining_ms,
        }
        try:
            if callable(wait_fn):
                yield (
                    "call",
                    wait_fn,
                    (_SPA_SETTLE_JS,),
                    {"arg": settle_opts, "timeout": max(50, remaining_ms + 150)},
                )
            elif callable(eval_fn):
                yield ("call", eval_fn, (_SPA_SETTLE_JS, settle_opts), {})
            return
        except Exception as exc:
            msg = str(exc).lower()
            if attempt == 0 and ("execution context" in msg or "navigat" in msg):
                if callable(wait_load):
                    with contextlib.suppress(Exception):
                        yield (
                            "call",
                            wait_load,
                            ("domcontentloaded",),
                            {"timeout": max(50, min(remaining_ms, 500))},
                        )
                continue
            _LOGGER.debug("Ignoring SPA settle evaluation error: %s", exc)
            return
