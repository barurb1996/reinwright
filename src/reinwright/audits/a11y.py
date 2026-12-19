"""Deterministic WCAG 2.0/2.1/2.2 accessibility audits powered by axe-core.

By default, :func:`run_a11y_audit` executes the real ``axe-core`` engine via
``axe-playwright-python`` (lazily imported from the optional ``reinwright[a11y]``
extra), providing 90+ deterministic WCAG 2.0/2.1/2.2 & best-practice rules,
modern CSS color space support (``oklch()``, ``lab()``, ``color()``), proper
``:disabled`` exclusion, open Shadow DOM traversal, and same-origin ``<iframe>``
evaluation.

An explicit opt-in ``engine="minimal"`` mode is also available to execute the
bundled lightweight JavaScript subset (:data:`A11Y_AUDIT_JS`) without installing
``axe-playwright-python``. Neither engine ever returns a silent false-pass when
live DOM evaluation (``page.evaluate``) is unavailable.
"""

from __future__ import annotations

import contextlib
import functools
import importlib.resources
import logging
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from reinwright.exceptions import ReinwrightError
from reinwright.types import A11yImpact, A11yReport, A11yViolation

if TYPE_CHECKING:
    A11Y_AUDIT_JS: str

A11yEngine = Literal["axe", "minimal"]

CHECKED_A11Y_RULES: tuple[str, ...] = (
    "img-alt",
    "form-label",
    "button-name",
    "link-name",
    "html-has-lang",
    "duplicate-id",
    "heading-order",
    "color-contrast",
    "document-title",
    "frame-title",
    "meta-viewport",
    "aria-hidden-focus",
    "aria-valid-attr-value",
)

_IMPACT_ORDER: dict[A11yImpact, int] = {
    A11yImpact.MINOR: 0,
    A11yImpact.MODERATE: 1,
    A11yImpact.SERIOUS: 2,
    A11yImpact.CRITICAL: 3,
}

_RULE_WCAG: dict[str, str] = {
    "img-alt": "2.1-A",
    "form-label": "2.1-A",
    "button-name": "2.1-A",
    "link-name": "2.1-A",
    "html-has-lang": "2.1-A",
    "duplicate-id": "2.1-A",
    "heading-order": "2.1-AA",
    "color-contrast": "2.1-AA",
    "document-title": "2.1-A",
    "frame-title": "2.1-A",
    "meta-viewport": "2.1-AA",
    "aria-hidden-focus": "2.1-A",
    "aria-valid-attr-value": "2.1-A",
}

_RULE_HELP_URLS: dict[str, str] = {
    "img-alt": "https://dequeuniversity.com/rules/axe/4.9/image-alt",
    "form-label": "https://dequeuniversity.com/rules/axe/4.9/label",
    "button-name": "https://dequeuniversity.com/rules/axe/4.9/button-name",
    "link-name": "https://dequeuniversity.com/rules/axe/4.9/link-name",
    "html-has-lang": "https://dequeuniversity.com/rules/axe/4.9/html-has-lang",
    "duplicate-id": "https://dequeuniversity.com/rules/axe/4.9/duplicate-id",
    "heading-order": "https://dequeuniversity.com/rules/axe/4.9/heading-order",
    "color-contrast": "https://dequeuniversity.com/rules/axe/4.9/color-contrast",
    "document-title": "https://dequeuniversity.com/rules/axe/4.9/document-title",
    "frame-title": "https://dequeuniversity.com/rules/axe/4.9/frame-title",
    "meta-viewport": "https://dequeuniversity.com/rules/axe/4.9/meta-viewport",
    "aria-hidden-focus": "https://dequeuniversity.com/rules/axe/4.9/aria-hidden-focus",
    "aria-valid-attr-value": "https://dequeuniversity.com/rules/axe/4.9/aria-valid-attr-value",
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
    'Install it with: pip install "reinwright[a11y]" '
    '(or pass engine="minimal" to run the built-in lightweight JS subset).'
)

_LOGGER = logging.getLogger(__name__)


@functools.lru_cache(maxsize=1)
def _load_a11y_audit_js() -> str:
    """Load the minimal WCAG 2.1 accessibility audit script from package assets."""
    return (
        importlib.resources.files("reinwright.audits")
        .joinpath("assets/a11y_audit.js")
        .read_text(encoding="utf-8")
        .strip()
    )


def __getattr__(name: str) -> Any:
    if name == "A11Y_AUDIT_JS":
        return _load_a11y_audit_js()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _load_axe_class() -> type[Any]:
    """Lazily import ``Axe`` from ``axe_playwright_python.sync_playwright``."""
    try:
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


def _map_axe_tags_to_wcag(tags: Any, rule_id: str = "") -> str:
    """Map axe-core rule ``tags`` (e.g. ``wcag21aa``, ``wcag22aa``) to a WCAG label."""
    if isinstance(tags, Sequence) and not isinstance(tags, (str, bytes, bytearray)):
        normalized = {str(tag).strip().lower() for tag in tags if str(tag).strip()}
        for axe_tag, wcag_label in _AXE_TAG_TO_WCAG:
            if axe_tag in normalized:
                return wcag_label
    return _RULE_WCAG.get(rule_id, "best-practice")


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


def _format_axe_node_message(
    violation: Mapping[str, Any],
    node: Mapping[str, Any] | None,
) -> str:
    """Combine axe-core violation help/description with node-level failure diagnostics."""
    help_text = str(violation.get("help") or "").strip()
    description = str(violation.get("description") or "").strip()
    header = help_text or description
    if help_text and description and description != help_text and help_text not in description:
        header = f"{help_text}: {description}"

    detail = ""
    if node is not None:
        failure_summary = str(node.get("failureSummary") or "").strip()
        if failure_summary:
            lines = [line.strip() for line in failure_summary.splitlines() if line.strip()]
            detail = " ".join(lines)
        else:
            check_msgs: list[str] = []
            for bucket in ("all", "any", "none"):
                checks = node.get(bucket)
                if isinstance(checks, Sequence) and not isinstance(checks, (str, bytes, bytearray)):
                    for chk in checks:
                        if isinstance(chk, Mapping):
                            msg = str(chk.get("message") or "").strip()
                            if msg and msg not in check_msgs:
                                check_msgs.append(msg)
            if check_msgs:
                detail = "; ".join(check_msgs)

    if header and detail:
        return f"{header} — {detail}"
    if detail:
        return detail
    if header:
        return header
    rule_id = str(violation.get("id") or "unknown")
    return f"Accessibility rule {rule_id!r} violated."


def _build_axe_options(
    *,
    tags: Sequence[str] | None = None,
    options: Mapping[str, Any] | None = None,
    include_frames: bool = True,
) -> dict[str, Any]:
    """Build axe-core ``options`` dict ensuring ``violations`` and ``passes`` are collected."""
    resolved: dict[str, Any] = dict(options) if options is not None else {}

    raw_result_types = resolved.get("resultTypes")
    if isinstance(raw_result_types, Sequence) and not isinstance(
        raw_result_types, (str, bytes, bytearray)
    ):
        result_types = [str(rt) for rt in raw_result_types if str(rt).strip()]
    else:
        result_types = []
    for required_type in ("violations", "passes"):
        if required_type not in result_types:
            result_types.append(required_type)
    resolved["resultTypes"] = result_types

    if tags is not None:
        cleaned_tags = [str(tag).strip() for tag in tags if str(tag).strip()]
        if cleaned_tags and "runOnly" not in resolved:
            resolved["runOnly"] = {"type": "tag", "values": cleaned_tags}

    if not include_frames and "iframes" not in resolved:
        resolved["iframes"] = False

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
        wcag = _map_axe_tags_to_wcag(raw_violation.get("tags"), rule_id)
        help_url = str(
            raw_violation.get("helpUrl")
            or raw_violation.get("help_url")
            or _RULE_HELP_URLS.get(rule_id, "")
        )

        raw_nodes = raw_violation.get("nodes")
        node_entries: list[Mapping[str, Any] | None] = []
        if isinstance(raw_nodes, Sequence) and not isinstance(
            raw_nodes, (str, bytes, bytearray)
        ):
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


def _prefix_selector(prefix: str, selector: str) -> str:
    if not prefix:
        return selector
    if not selector:
        return prefix
    if selector.startswith(prefix):
        return selector
    sep = " " if prefix.endswith(">>>") else " > "
    return f"{prefix}{sep}{selector}"


def _dedupe_raw_findings(raw_findings: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, Mapping):
            continue
        key = (
            str(item.get("rule_id") or item.get("id") or "unknown"),
            str(item.get("selector") or ""),
            str(item.get("message") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(dict(item))
    return deduped


def evaluate_a11y_findings(
    raw_findings: Sequence[Mapping[str, Any]],
    *,
    url: str = "",
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    checked_rules: Sequence[str] | None = None,
) -> A11yReport:
    """Filter raw accessibility findings deterministically by ``min_impact`` severity.

    Severity order: ``minor < moderate < serious < critical``.
    ``passed`` is ``True`` only when zero violations meet or exceed ``min_impact``.
    """
    resolved_min = _normalize_impact(min_impact)
    threshold_rank = _IMPACT_ORDER[resolved_min]

    violations: list[A11yViolation] = []
    for item in raw_findings:
        if not isinstance(item, Mapping):
            continue
        rule_id = str(item.get("rule_id") or item.get("id") or "unknown")
        impact = _normalize_impact(item.get("impact"))
        if _IMPACT_ORDER[impact] < threshold_rank:
            continue
        wcag = str(item.get("wcag") or _RULE_WCAG.get(rule_id, "2.1-A"))
        selector = str(item.get("selector") or "")
        html_snippet = str(item.get("html_snippet") or item.get("html") or "")[:250]
        message = str(item.get("message") or f"Accessibility rule {rule_id!r} violated.")
        help_url = str(item.get("help_url") or _RULE_HELP_URLS.get(rule_id, ""))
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
        url=url,
        violations=violations,
        min_impact=resolved_min,
        passed=len(violations) == 0,
        checked_rules=(
            list(checked_rules) if checked_rules is not None else list(CHECKED_A11Y_RULES)
        ),
    )


def _extract_findings_from_payload(
    raw_result: Any,
    *,
    frame_prefix: str = "",
) -> tuple[str, list[dict[str, Any]]]:
    url = ""
    extracted: list[dict[str, Any]] = []

    if isinstance(raw_result, Mapping):
        url = str(raw_result.get("url") or "")
        candidate = raw_result.get("findings")
        if candidate is None:
            candidate = raw_result.get("violations", [])
        if isinstance(candidate, Sequence) and not isinstance(candidate, (str, bytes, bytearray)):
            for item in candidate:
                if isinstance(item, Mapping):
                    copied = dict(item)
                    if frame_prefix:
                        copied["selector"] = _prefix_selector(
                            frame_prefix, str(copied.get("selector") or "")
                        )
                    extracted.append(copied)
    elif isinstance(raw_result, Sequence) and not isinstance(raw_result, (str, bytes, bytearray)):
        for item in raw_result:
            if isinstance(item, Mapping):
                copied = dict(item)
                if frame_prefix:
                    copied["selector"] = _prefix_selector(
                        frame_prefix, str(copied.get("selector") or "")
                    )
                extracted.append(copied)

    return url, extracted


def merge_frame_a11y_results(
    frame_results: Sequence[Mapping[str, Any] | Sequence[dict[str, Any]]],
    *,
    url: str = "",
    min_impact: A11yImpact = A11yImpact.SERIOUS,
) -> A11yReport:
    """Merge multi-frame raw accessibility finding payloads into a single report."""
    resolved_url = url
    combined: list[dict[str, Any]] = []

    for idx, frame_payload in enumerate(frame_results):
        frame_prefix = ""
        if isinstance(frame_payload, Mapping):
            explicit_prefix = str(frame_payload.get("frame_prefix") or "").strip()
            frame_name = str(frame_payload.get("frame_name") or "").strip()
            if explicit_prefix:
                frame_prefix = explicit_prefix
            elif idx > 0 and frame_name:
                frame_prefix = f"iframe[{frame_name}] >>>"
        payload_url, items = _extract_findings_from_payload(
            frame_payload,
            frame_prefix=frame_prefix,
        )
        if not resolved_url and idx == 0 and payload_url:
            resolved_url = payload_url
        combined.extend(items)

    return evaluate_a11y_findings(
        _dedupe_raw_findings(combined),
        url=resolved_url,
        min_impact=min_impact,
    )


def _extract_url(page_or_driver: Any, target: Any) -> str:
    current_url = getattr(page_or_driver, "current_url", None)
    if callable(current_url):
        with contextlib.suppress(Exception):
            val = current_url()
            if isinstance(val, str):
                return val
    for obj in (target, page_or_driver):
        url_attr = getattr(obj, "url", None)
        if callable(url_attr):
            with contextlib.suppress(Exception):
                val = url_attr()
                if isinstance(val, str):
                    return val
        elif isinstance(url_attr, str):
            return url_attr
    return ""


def _resolve_eval_target(page_or_driver: Any) -> Any:
    """Resolve a Playwright-compatible page exposing ``.evaluate()`` or raise ``ReinwrightError``."""
    if page_or_driver is None:
        raise ReinwrightError(
            "run_a11y_audit requires a Playwright Page or a BrowserDriver exposing "
            ".page with .evaluate(); got None."
        )
    inner_page = getattr(page_or_driver, "page", None)
    if inner_page is not None and callable(getattr(inner_page, "evaluate", None)):
        return inner_page
    if callable(getattr(page_or_driver, "evaluate", None)):
        return page_or_driver
    raise ReinwrightError(
        f"run_a11y_audit requires a Playwright Page or a BrowserDriver exposing .page "
        f"with .evaluate() (got {type(page_or_driver).__name__!r}). Refusing to return "
        "a silent false-pass accessibility report without live DOM evaluation."
    )


def _inject_axe_into_child_frames(target: Any, axe_script: str) -> None:
    """Inject axe-core into accessible child frames so ``axe.run()`` audits same-origin iframes."""
    frames_attr = getattr(target, "frames", None)
    if not isinstance(frames_attr, Sequence) or isinstance(frames_attr, (str, bytes, bytearray)):
        return

    main_frame = getattr(target, "main_frame", None)
    for idx, frame in enumerate(frames_attr):
        if frame is None or frame is target or frame is main_frame:
            continue
        evaluate_fn = getattr(frame, "evaluate", None)
        if not callable(evaluate_fn):
            continue
        try:
            evaluate_fn(axe_script)
        except Exception as exc:
            _LOGGER.debug("Skipping child frame #%d during axe-core injection: %s", idx, exc)


def _extract_origin(url: str) -> tuple[str, str, int] | None:
    """Return normalized ``(scheme, host, port)`` for HTTP(S) URLs, or ``None``."""
    raw = (url or "").strip()
    if not raw:
        return None
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, parsed.hostname.lower(), port)


def _is_same_origin_child_frame(frame: Any, main_url: str) -> bool:
    """Return True if *frame* is same-origin with its parent and thus already traversed in JS."""
    frame_url = _extract_url(frame, frame).strip()
    if frame_url.lower() in ("about:blank", "about:srcdoc"):
        return True
    parent_frame = getattr(frame, "parent_frame", None)
    parent_url = _extract_url(parent_frame, parent_frame) if parent_frame is not None else main_url
    frame_origin = _extract_origin(frame_url)
    parent_origin = _extract_origin(parent_url)
    return frame_origin is not None and parent_origin is not None and frame_origin == parent_origin


def _collect_playwright_child_frames(
    target: Any,
    *,
    main_url: str = "",
) -> list[dict[str, Any]]:
    """Safely evaluate the minimal a11y script on cross-origin Playwright child frames.

    Same-origin child frames (including ``about:blank`` and ``about:srcdoc``) are
    already traversed by ``a11y_audit.js`` via ``iframe.contentDocument`` and are
    skipped here to avoid duplicate findings under differing selector prefixes.
    """
    frames_attr = getattr(target, "frames", None)
    if not isinstance(frames_attr, Sequence) or isinstance(frames_attr, (str, bytes, bytearray)):
        return []

    main_frame = getattr(target, "main_frame", None)
    audit_js = _load_a11y_audit_js()
    child_findings: list[dict[str, Any]] = []

    for idx, frame in enumerate(frames_attr):
        if frame is None or frame is target or frame is main_frame:
            continue
        if not callable(getattr(frame, "evaluate", None)):
            continue
        if _is_same_origin_child_frame(frame, main_url):
            continue
        try:
            raw_frame_result = frame.evaluate(audit_js)
        except Exception as exc:
            _LOGGER.debug("Skipping child frame #%d during minimal a11y audit: %s", idx, exc)
            continue

        frame_name = ""
        name_attr = getattr(frame, "name", None)
        if callable(name_attr):
            try:
                frame_name = str(name_attr() or "").strip()
            except Exception:
                frame_name = ""
        elif isinstance(name_attr, str):
            frame_name = name_attr.strip()

        frame_url = _extract_url(frame, frame)
        label = frame_name or frame_url or f"frame-{idx}"
        prefix = f"iframe[{label}] >>>"
        _, items = _extract_findings_from_payload(
            raw_frame_result,
            frame_prefix=prefix,
        )
        child_findings.extend(items)

    return child_findings


def _run_axe_audit(
    page_or_driver: Any,
    *,
    min_impact: A11yImpact,
    tags: Sequence[str] | None,
    context: str | list[Any] | dict[str, Any] | None,
    options: Mapping[str, Any] | None,
    include_frames: bool,
) -> A11yReport:
    axe_cls = _load_axe_class()
    target = _resolve_eval_target(page_or_driver)

    axe = axe_cls()
    if include_frames:
        axe_script = getattr(axe, "axe_script", None)
        if isinstance(axe_script, str) and axe_script:
            _inject_axe_into_child_frames(target, axe_script)

    axe_options = _build_axe_options(
        tags=tags,
        options=options,
        include_frames=include_frames,
    )
    axe_results = axe.run(target, context=context, options=axe_options)
    fallback_url = _extract_url(page_or_driver, target)
    report = evaluate_axe_results(axe_results, min_impact=min_impact)
    if not report.url and fallback_url:
        report = report.model_copy(update={"url": fallback_url})
    return report


def _run_minimal_audit(
    page_or_driver: Any,
    *,
    min_impact: A11yImpact,
    frame_results: Sequence[Mapping[str, Any] | Sequence[dict[str, Any]]] | None,
    include_frames: bool,
) -> A11yReport:
    target = _resolve_eval_target(page_or_driver)
    raw_result = target.evaluate(_load_a11y_audit_js())
    url, combined_findings = _extract_findings_from_payload(raw_result)
    effective_url = url or _extract_url(page_or_driver, target)

    if include_frames:
        combined_findings.extend(
            _collect_playwright_child_frames(target, main_url=effective_url)
        )

    if frame_results is not None:
        for extra_payload in frame_results:
            extra_prefix = ""
            if isinstance(extra_payload, Mapping):
                extra_prefix = str(extra_payload.get("frame_prefix") or "").strip()
                if not extra_prefix and extra_payload.get("frame_name"):
                    extra_prefix = f"iframe[{extra_payload['frame_name']}] >>>"
            _, extra_items = _extract_findings_from_payload(
                extra_payload,
                frame_prefix=extra_prefix,
            )
            combined_findings.extend(extra_items)

    if not url:
        url = _extract_url(page_or_driver, target)

    return evaluate_a11y_findings(
        _dedupe_raw_findings(combined_findings),
        url=url,
        min_impact=min_impact,
    )


def run_a11y_audit(
    page_or_driver: Any = None,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    engine: A11yEngine = "axe",
    tags: Sequence[str] | None = None,
    context: str | list[Any] | dict[str, Any] | None = None,
    options: Mapping[str, Any] | None = None,
    frame_results: Sequence[Mapping[str, Any] | Sequence[dict[str, Any]]] | None = None,
    include_frames: bool = True,
) -> A11yReport:
    """Run a deterministic accessibility audit on a Playwright Page or BrowserDriver.

    Args:
        page_or_driver: A Playwright ``Page`` (exposing ``.evaluate``) or a
            Reinwright ``BrowserDriver`` exposing ``.page``.
        min_impact: Minimum violation impact severity required to fail the audit.
        engine: ``"axe"`` (default) executes real ``axe-core`` via
            ``axe-playwright-python``; ``"minimal"`` executes the bundled
            13-rule JS subset (:data:`A11Y_AUDIT_JS`) without external extras.
        tags: Optional axe-core standard tags (e.g. ``["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]``)
            forwarded to ``axe.run`` via ``options["runOnly"]``.
        context: Optional axe-core context selector/object (include/exclude).
        options: Optional raw axe-core ``options`` mapping.
        frame_results: Optional pre-collected raw finding payloads (used when
            ``page_or_driver is None`` or merged under ``engine="minimal"``).
        include_frames: When ``True`` (default), injects/evaluates accessible
            child frames as well.

    Raises:
        ImportError: When ``engine="axe"`` and ``axe-playwright-python`` is not installed.
        ReinwrightError: When ``page_or_driver`` does not expose a live Playwright
            page with ``.evaluate()``.
        ValueError: When ``engine`` is not ``"axe"`` or ``"minimal"``.
    """
    if engine not in ("axe", "minimal"):
        raise ValueError(f"Unsupported a11y engine {engine!r}; expected 'axe' or 'minimal'.")

    if page_or_driver is None and frame_results is not None:
        return merge_frame_a11y_results(frame_results, min_impact=min_impact)

    if engine == "axe":
        return _run_axe_audit(
            page_or_driver,
            min_impact=min_impact,
            tags=tags,
            context=context,
            options=options,
            include_frames=include_frames,
        )

    return _run_minimal_audit(
        page_or_driver,
        min_impact=min_impact,
        frame_results=frame_results,
        include_frames=include_frames,
    )


def audit_accessibility(
    page_or_driver: Any = None,
    *,
    min_impact: A11yImpact = A11yImpact.SERIOUS,
    engine: A11yEngine = "axe",
    tags: Sequence[str] | None = None,
    context: str | list[Any] | dict[str, Any] | None = None,
    options: Mapping[str, Any] | None = None,
    frame_results: Sequence[Mapping[str, Any] | Sequence[dict[str, Any]]] | None = None,
    include_frames: bool = True,
) -> A11yReport:
    """Alias for :func:`run_a11y_audit`."""
    return run_a11y_audit(
        page_or_driver,
        min_impact=min_impact,
        engine=engine,
        tags=tags,
        context=context,
        options=options,
        frame_results=frame_results,
        include_frames=include_frames,
    )


__all__ = [
    "A11Y_AUDIT_JS",
    "CHECKED_A11Y_RULES",
    "A11yEngine",
    "audit_accessibility",
    "evaluate_a11y_findings",
    "evaluate_axe_results",
    "merge_frame_a11y_results",
    "run_a11y_audit",
]
