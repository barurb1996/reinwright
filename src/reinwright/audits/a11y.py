"""Deterministic WCAG 2.0/2.1/2.2 accessibility audits powered by axe-core."""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from reinwright._sans_io import maybe_await
from reinwright.exceptions import ReinwrightError
from reinwright.types import A11yImpact, A11yReport, A11yViolation

A11yEngine = Literal["axe"]

_IMPACT_ORDER: dict[A11yImpact, int] = {
    A11yImpact.MINOR: 0,
    A11yImpact.MODERATE: 1,
    A11yImpact.SERIOUS: 2,
    A11yImpact.CRITICAL: 3,
}

_AXE_TAG_TO_WCAG: tuple[tuple[str, str], ...] = (
    ("wcag22aaa", "2.2-AAA"),
    ("wcag22aa", "2.2-AA"),
    ("wcag22a", "2.2-A"),
    ("wcag21aaa", "2.1-AAA"),
    ("wcag21aa", "2.1-AA"),
    ("wcag21a", "2.1-A"),
    ("wcag2aaa", "2.0-AAA"),
    ("wcag2aa", "2.0-AA"),
    ("wcag2a", "2.0-A"),
    ("wcag2a-obsolete", "2.0-A"),
    ("best-practice", "best-practice"),
    ("experimental", "experimental"),
)

_AXE_INSTALL_HINT = (
    "axe-core accessibility audits require the optional 'axe-playwright-python' package. "
    'Install it with: pip install "reinwright[a11y]" (or pip install "reinwright[web]").'
)

_LOGGER = logging.getLogger(__name__)


def _load_axe_class(*, async_mode: bool = False) -> type[Any]:
    """Lazily import ``Axe`` from ``axe_playwright_python.{sync,async}_playwright``."""
    try:
        if async_mode:
            from axe_playwright_python.async_playwright import Axe
        else:
            from axe_playwright_python.sync_playwright import Axe
    except ImportError as exc:
        raise ImportError(_AXE_INSTALL_HINT) from exc
    return Axe


def _normalize_impact(value: Any) -> A11yImpact:
    if isinstance(value, A11yImpact):
        return value
    raw = str(value or A11yImpact.SERIOUS).strip().lower()
    try:
        return A11yImpact(raw)
    except ValueError:
        return A11yImpact.SERIOUS


def _map_axe_tags_to_wcag(tags: Any) -> str:
    """Map axe-core rule ``tags`` (e.g. ``wcag21aa``, ``wcag22aa``) to a WCAG label."""
    if isinstance(tags, Sequence) and not isinstance(tags, (str, bytes, bytearray)):
        normalized = {str(tag).strip().lower() for tag in tags if str(tag).strip()}
        for axe_tag, wcag_label in _AXE_TAG_TO_WCAG:
            if axe_tag in normalized:
                return wcag_label
    return "best-practice"


def _flatten_axe_target(target: Any) -> str:
    """Flatten an axe-core node ``target`` selector (including Shadow DOM & iframe lists)."""
    if target is None:
        return ""
    if isinstance(target, str):
        return target.strip()

    parts: list[str] = []

    def _walk(item: Any) -> None:
        if isinstance(item, str):
            cleaned = item.strip()
            if cleaned:
                parts.append(cleaned)
        elif isinstance(item, Sequence) and not isinstance(item, (bytes, bytearray)):
            for child in item:
                _walk(child)

    _walk(target)
    return " >>> ".join(parts)


def _format_axe_node_message(violation: Mapping[str, Any], node: Mapping[str, Any] | None) -> str:
    help_text = str(violation.get("help") or "").strip()
    desc = str(violation.get("description") or "").strip()
    header = (
        f"{help_text}: {desc}"
        if help_text and desc and desc != help_text and help_text not in desc
        else (help_text or desc)
    )
    detail = ""
    if node is not None:
        if fs := str(node.get("failureSummary") or "").strip():
            detail = " ".join(line.strip() for line in fs.splitlines() if line.strip())
        else:
            msgs: list[str] = []
            for bucket in ("all", "any", "none"):
                checks = node.get(bucket)
                if isinstance(checks, Sequence) and not isinstance(checks, (str, bytes, bytearray)):
                    for chk in checks:
                        if (
                            isinstance(chk, Mapping)
                            and (m := str(chk.get("message") or "").strip())
                            and m not in msgs
                        ):
                            msgs.append(m)
            detail = "; ".join(msgs)
    if header and detail:
        return f"{header} — {detail}"
    return detail or header or f"Accessibility rule {violation.get('id') or 'unknown'!r} violated."


def _build_axe_options(
    *,
    tags: Sequence[str] | None = None,
    rules: Sequence[str] | Mapping[str, Any] | None = None,
    options: Mapping[str, Any] | None = None,
    include_frames: bool = True,
) -> dict[str, Any]:
    """Build axe-core ``options`` dict ensuring ``violations`` and ``passes`` are collected."""
    resolved: dict[str, Any] = dict(options) if options is not None else {}
    raw_rt = resolved.get("resultTypes")
    result_types = (
        [str(rt) for rt in raw_rt if str(rt).strip()]
        if isinstance(raw_rt, Sequence) and not isinstance(raw_rt, (str, bytes, bytearray))
        else []
    )
    for req in ("violations", "passes"):
        if req not in result_types:
            result_types.append(req)
    resolved["resultTypes"] = result_types
    cleaned_tags = [str(t).strip() for t in tags if str(t).strip()] if tags is not None else []
    cleaned_rules: list[str] = []
    if isinstance(rules, Mapping):
        existing_rules = resolved.get("rules")
        if existing_rules is not None and not isinstance(existing_rules, Mapping):
            raise ValueError("options['rules'] must be a mapping when merging with 'rules'.")
        resolved["rules"] = {**(existing_rules or {}), **rules}
    elif isinstance(rules, Sequence) and not isinstance(rules, (str, bytes, bytearray)):
        cleaned_rules = [str(r).strip() for r in rules if str(r).strip()]
    if cleaned_tags and cleaned_rules:
        raise ValueError(
            "Pass either 'tags' or sequence 'rules', not both; axe-core runOnly accepts one type."
        )
    if cleaned_tags and "runOnly" not in resolved:
        resolved["runOnly"] = {"type": "tag", "values": cleaned_tags}
    elif cleaned_rules and "runOnly" not in resolved:
        resolved["runOnly"] = {"type": "rule", "values": cleaned_rules}
    if not include_frames:
        resolved.setdefault("iframes", False)
    return resolved


def evaluate_axe_results(
    axe_results: Any,
    *,
    url: str = "",
    min_impact: A11yImpact = A11yImpact.SERIOUS,
) -> A11yReport:
    """Map raw ``axe-core`` output (or ``AxeResults``) 1:1 onto :class:`A11yReport`.

    Severity order: ``minor < moderate < serious < critical``.
    ``checked_rules`` contains the deduplicated, sorted union of violated and
    passed rule IDs reported by ``axe-core``.
    """
    payload = getattr(axe_results, "response", axe_results)
    if not isinstance(payload, Mapping):
        raise ReinwrightError(
            f"axe-core returned an unexpected result type: {type(payload).__name__!r}."
        )
    raw_violations = payload.get("violations")
    if not isinstance(raw_violations, Sequence) or isinstance(
        raw_violations, (str, bytes, bytearray)
    ):
        raise ReinwrightError(
            "axe-core returned an invalid payload missing a 'violations' list. "
            "Refusing to return a silent false-pass accessibility report."
        )

    resolved_min = _normalize_impact(min_impact)
    threshold_rank = _IMPACT_ORDER[resolved_min]
    resolved_url = url or str(payload.get("url") or "")

    checked_rule_ids: set[str] = set()
    raw_passes = payload.get("passes")
    if isinstance(raw_passes, Sequence) and not isinstance(raw_passes, (str, bytes, bytearray)):
        for passed_rule in raw_passes:
            if isinstance(passed_rule, Mapping):
                rid = str(passed_rule.get("id") or "").strip()
                if rid:
                    checked_rule_ids.add(rid)

    violations: list[A11yViolation] = []
    for raw_violation in raw_violations:
        if not isinstance(raw_violation, Mapping):
            continue
        rule_id = str(raw_violation.get("id") or "unknown").strip() or "unknown"
        checked_rule_ids.add(rule_id)
        wcag = _map_axe_tags_to_wcag(raw_violation.get("tags"))
        help_url = str(raw_violation.get("helpUrl") or raw_violation.get("help_url") or "")

        raw_nodes = raw_violation.get("nodes")
        node_entries: list[Mapping[str, Any] | None] = []
        if isinstance(raw_nodes, Sequence) and not isinstance(raw_nodes, (str, bytes, bytearray)):
            node_entries = [n for n in raw_nodes if isinstance(n, Mapping)]
        if not node_entries:
            node_entries = [None]

        for node in node_entries:
            node_impact = node.get("impact") if node is not None else None
            impact = _normalize_impact(node_impact or raw_violation.get("impact"))
            if _IMPACT_ORDER[impact] < threshold_rank:
                continue
            selector = _flatten_axe_target(node.get("target")) if node is not None else ""
            html_snippet = str((node.get("html") if node is not None else "") or "")[:250]
            message = _format_axe_node_message(raw_violation, node)
            violations.append(
                A11yViolation(
                    rule_id=rule_id,
                    wcag=wcag,
                    impact=impact,
                    selector=selector,
                    html_snippet=html_snippet,
                    message=message,
                    help_url=help_url,
                )
            )

    return A11yReport(
        url=resolved_url,
        violations=violations,
        min_impact=resolved_min,
        passed=len(violations) == 0,
        checked_rules=sorted(checked_rule_ids),
    )


def _url_candidates(page_or_driver: Any, target: Any) -> list[tuple[str, Any]]:
    cands: list[tuple[str, Any]] = []
    if callable(cur := getattr(page_or_driver, "current_url", None)):
        cands.append(("call", cur))
    for obj in (target, page_or_driver):
        u = getattr(obj, "url", None)
        if callable(u):
            cands.append(("call", u))
        elif isinstance(u, str):
            cands.append(("str", u))
    return cands


def _extract_url(page_or_driver: Any, target: Any) -> str:
    for kind, val in _url_candidates(page_or_driver, target):
        if kind == "str":
            return str(val)
        with contextlib.suppress(Exception):
            if isinstance(out := val(), str):
                return out
    return ""


async def _aextract_url(page_or_driver: Any, target: Any) -> str:
    for kind, val in _url_candidates(page_or_driver, target):
        if kind == "str":
            return str(val)
        with contextlib.suppress(Exception):
            if isinstance(out := await maybe_await(val()), str):
                return out
    return ""


def _resolve_eval_target(page_or_driver: Any) -> Any:
    if page_or_driver is None:
        raise ReinwrightError(
            "run_a11y_audit requires a Playwright Page or a BrowserDriver exposing .page with .evaluate(); got None."
        )
    inner = getattr(page_or_driver, "page", None)
    if inner is not None and callable(getattr(inner, "evaluate", None)):
        return inner
    if callable(getattr(page_or_driver, "evaluate", None)):
        return page_or_driver
    raise ReinwrightError(
        f"run_a11y_audit requires a Playwright Page or a BrowserDriver exposing .page with .evaluate() "
        f"(got {type(page_or_driver).__name__!r}). Refusing to return a silent false-pass accessibility report."
    )


def _iter_child_frames(target: Any) -> list[tuple[int, Any]]:
    frames_attr = getattr(target, "frames", None)
    if not isinstance(frames_attr, Sequence) or isinstance(frames_attr, (str, bytes, bytearray)):
        return []
    main = getattr(target, "main_frame", None)
    return [
        (i, f)
        for i, f in enumerate(frames_attr)
        if f is not None
        and f is not target
        and f is not main
        and callable(getattr(f, "evaluate", None))
    ]


def _inject_axe_into_child_frames(target: Any, axe_script: str) -> None:
    for idx, frame in _iter_child_frames(target):
        try:
            frame.evaluate(axe_script)
        except Exception as exc:
            _LOGGER.debug("Skipping child frame #%d during axe-core injection: %s", idx, exc)


async def _ainject_axe_into_child_frames(target: Any, axe_script: str) -> None:
    for idx, frame in _iter_child_frames(target):
        try:
            await maybe_await(frame.evaluate(axe_script))
        except Exception as exc:
            _LOGGER.debug("Skipping child frame #%d during async axe-core injection: %s", idx, exc)


def _prepare_axe(
    page_or_driver: Any,
    *,
    engine: A11yEngine,
    async_mode: bool,
    tags: Sequence[str] | None,
    rules: Sequence[str] | Mapping[str, Any] | None,
    options: Mapping[str, Any] | None,
    include_frames: bool,
) -> tuple[Any, Any, str | None, dict[str, Any]]:
    if engine != "axe":
        raise ValueError(f"Unsupported a11y engine {engine!r}; only 'axe' is supported.")
    axe = _load_axe_class(async_mode=async_mode)()
    target = _resolve_eval_target(page_or_driver)
    raw_script = getattr(axe, "axe_script", None) if include_frames else None
    script = raw_script if isinstance(raw_script, str) and raw_script else None
    return (
        axe,
        target,
        script,
        _build_axe_options(tags=tags, rules=rules, options=options, include_frames=include_frames),
    )


def _finalize_axe_report(
    axe_results: Any, *, min_impact: A11yImpact, fallback_url: str
) -> A11yReport:
    report = evaluate_axe_results(axe_results, min_impact=min_impact)
    return (
        report.model_copy(update={"url": fallback_url})
        if not report.url and fallback_url
        else report
    )


def run_a11y_audit(
    page_or_driver: Any = None,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    engine: A11yEngine = "axe",
    tags: Sequence[str] | None = None,
    rules: Sequence[str] | Mapping[str, Any] | None = None,
    context: str | list[Any] | dict[str, Any] | None = None,
    options: Mapping[str, Any] | None = None,
    include_frames: bool = True,
) -> A11yReport:
    """Run a deterministic ``axe-core`` accessibility audit on a Playwright Page or BrowserDriver."""
    axe, target, script, axe_options = _prepare_axe(
        page_or_driver,
        engine=engine,
        async_mode=False,
        tags=tags,
        rules=rules,
        options=options,
        include_frames=include_frames,
    )
    if script is not None:
        _inject_axe_into_child_frames(target, script)
    return _finalize_axe_report(
        axe.run(target, context=context, options=axe_options),
        min_impact=min_impact,
        fallback_url=_extract_url(page_or_driver, target),
    )


async def arun_a11y_audit(
    page_or_driver: Any = None,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    engine: A11yEngine = "axe",
    tags: Sequence[str] | None = None,
    rules: Sequence[str] | Mapping[str, Any] | None = None,
    context: str | list[Any] | dict[str, Any] | None = None,
    options: Mapping[str, Any] | None = None,
    include_frames: bool = True,
) -> A11yReport:
    """Run a deterministic async ``axe-core`` accessibility audit on a Page or AsyncBrowserDriver."""
    axe, target, script, axe_options = _prepare_axe(
        page_or_driver,
        engine=engine,
        async_mode=True,
        tags=tags,
        rules=rules,
        options=options,
        include_frames=include_frames,
    )
    if script is not None:
        await _ainject_axe_into_child_frames(target, script)
    axe_results = await axe.run(target, context=context, options=axe_options)
    return _finalize_axe_report(
        axe_results, min_impact=min_impact, fallback_url=await _aextract_url(page_or_driver, target)
    )


def audit_accessibility(
    page_or_driver: Any = None,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    engine: A11yEngine = "axe",
    tags: Sequence[str] | None = None,
    rules: Sequence[str] | Mapping[str, Any] | None = None,
    context: str | list[Any] | dict[str, Any] | None = None,
    options: Mapping[str, Any] | None = None,
    include_frames: bool = True,
) -> A11yReport:
    """Alias for :func:`run_a11y_audit`."""
    return run_a11y_audit(
        page_or_driver,
        min_impact=min_impact,
        engine=engine,
        tags=tags,
        rules=rules,
        context=context,
        options=options,
        include_frames=include_frames,
    )


__all__ = [
    "A11yEngine",
    "arun_a11y_audit",
    "audit_accessibility",
    "evaluate_axe_results",
    "run_a11y_audit",
]
