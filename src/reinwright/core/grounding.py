"""Set-of-Mark (SoM) DOM grounding and Pillow screenshot annotation utilities.

All visual overlays are drawn onto copies of captured PNG screenshots using Pillow
so the live page DOM is never mutated and click targets remain unobstructed.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import importlib.resources
import inspect
import io
import logging
import re
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from PIL import ImageFont

from reinwright.types import BoundingBox, ElementMark, PageSnapshot


def _require_pillow() -> tuple[Any, Any, Any]:
    """Lazily import Pillow modules or raise an actionable `ImportError`."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError as exc:
        raise ImportError(
            "Pillow is required for screenshot Set-of-Mark annotation and compression. "
            'Install it with: pip install "reinwright[web]"'
        ) from exc
    return Image, ImageDraw, ImageFont

_SOM_PALETTE: tuple[tuple[int, int, int], ...] = (
    (220, 38, 38),  # red
    (37, 99, 235),  # blue
    (22, 163, 74),  # green
    (217, 119, 6),  # amber
    (147, 51, 234),  # purple
    (8, 145, 178),  # cyan
    (219, 39, 119),  # pink
)

@functools.lru_cache(maxsize=1)
def _load_dom_helpers_js() -> str:
    """Load shared DOM CSS-escaping and selector helpers from package assets."""
    return (
        importlib.resources.files("reinwright.core")
        .joinpath("assets/dom_helpers.js")
        .read_text(encoding="utf-8")
        .strip()
    )


@functools.lru_cache(maxsize=1)
def _load_dom_extract_js() -> str:
    """Load and compose the SoM DOM extraction script from package assets."""
    template = (
        importlib.resources.files("reinwright.core")
        .joinpath("assets/grounding.js")
        .read_text(encoding="utf-8")
    )
    return template.replace("/* __DOM_HELPERS__ */", _load_dom_helpers_js()).strip()


_DOM_EXTRACT_JS: str = _load_dom_extract_js()


def _load_font(size: int = 12) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    """Return a clean default Pillow font without relying on OS-specific paths."""
    _, _, ImageFont = _require_pillow()
    try:
        return ImageFont.load_default(size=size)
    except TypeError:  # pragma: no cover - Pillow < 10.1 fallback
        return ImageFont.load_default()


def _scale_factors(
    image_size: tuple[int, int],
    viewport_width: int | None,
    viewport_height: int | None,
) -> tuple[float, float]:
    """Compute (sx, sy) scaling factors from viewport coordinates to screenshot pixels."""
    img_w, img_h = image_size
    sx = (img_w / viewport_width) if viewport_width and viewport_width > 0 else 1.0
    sy = (img_h / viewport_height) if viewport_height and viewport_height > 0 else 1.0
    return sx, sy


def _encode_pil_image(
    img: Any,
    *,
    fmt: str = "png",
    quality: int = 72,
    max_width: int | None = None,
    max_height: int | None = None,
    optimize_png: bool = False,
) -> bytes:
    """Resize (optionally) and encode an already-open PIL Image in a single pass."""
    normalized_fmt = fmt.strip().lower()
    if normalized_fmt == "jpg":
        normalized_fmt = "jpeg"

    pil_image, _, _ = _require_pillow()
    working: Any = img
    scale = 1.0
    if max_width is not None and max_width > 0 and working.width > max_width:
        scale = min(scale, max_width / float(working.width))
    if max_height is not None and max_height > 0 and working.height > max_height:
        scale = min(scale, max_height / float(working.height))
    if scale < 1.0:
        new_width = max(1, int(round(working.width * scale)))
        new_height = max(1, int(round(working.height * scale)))
        working = working.resize((new_width, new_height), pil_image.Resampling.LANCZOS)

    out = io.BytesIO()
    if normalized_fmt == "jpeg":
        if working.mode in ("RGBA", "LA", "P"):
            rgba = working.convert("RGBA")
            bg = pil_image.new("RGB", rgba.size, (255, 255, 255))
            bg.paste(rgba, mask=rgba.split()[3])
            rgb = bg
        elif working.mode != "RGB":
            rgb = working.convert("RGB")
        else:
            rgb = working
        rgb.save(out, format="JPEG", quality=quality, optimize=True)
    elif normalized_fmt == "webp":
        working.save(out, format="WEBP", quality=quality)
    elif normalized_fmt == "png":
        if optimize_png:
            working.save(out, format="PNG", optimize=True)
        else:
            working.save(out, format="PNG")
    else:
        raise ValueError(f"Unsupported screenshot format: {fmt!r}")
    return out.getvalue()


def _compose_som_overlay_pil(
    base_rgba: Any,
    marks: Sequence[ElementMark],
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> Any:
    """Draw numbered Set-of-Mark boxes onto an RGBA PIL Image and return the composited image."""
    Image, ImageDraw, _ = _require_pillow()
    overlay = Image.new("RGBA", base_rgba.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    font = _load_font(12)
    img_w, img_h = base_rgba.size
    sx, sy = _scale_factors(base_rgba.size, viewport_width, viewport_height)

    for idx, mark in enumerate(marks):
        color = _SOM_PALETTE[idx % len(_SOM_PALETTE)]
        x1 = max(0, min(img_w - 1, int(round(mark.bbox.x * sx))))
        y1 = max(0, min(img_h - 1, int(round(mark.bbox.y * sy))))
        x2 = max(x1 + 1, min(img_w - 1, int(round((mark.bbox.x + mark.bbox.width) * sx))))
        y2 = max(y1 + 1, min(img_h - 1, int(round((mark.bbox.y + mark.bbox.height) * sy))))

        # Subtle highlight fill and crisp border around the interactive element.
        draw.rectangle(
            [x1, y1, x2, y2],
            fill=(*color, 26),
            outline=(*color, 225),
            width=2,
        )

        # Numeric badge placed at top-left corner, clamped inside image bounds.
        tag_text = str(mark.mark_id)
        text_box = draw.textbbox((0, 0), tag_text, font=font)
        text_w = text_box[2] - text_box[0]
        text_h = text_box[3] - text_box[1]
        pad_x = 4
        pad_y = 2
        badge_w = text_w + pad_x * 2
        badge_h = text_h + pad_y * 2

        bx1 = max(0, min(img_w - badge_w, x1))
        by1 = max(0, y1 - badge_h) if y1 >= badge_h else min(img_h - badge_h, y1)
        bx2 = bx1 + badge_w
        by2 = by1 + badge_h

        draw.rectangle([bx1, by1, bx2, by2], fill=(*color, 240))
        draw.text(
            (bx1 + pad_x, by1 + pad_y - text_box[1]), tag_text, fill=(255, 255, 255, 255), font=font
        )

    return Image.alpha_composite(base_rgba, overlay)


def draw_som_overlay(
    screenshot_png: bytes,
    marks: Sequence[ElementMark],
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    output_format: str = "png",
    quality: int = 72,
    max_width: int | None = None,
    max_height: int | None = None,
) -> bytes:
    """Draw numbered Set-of-Mark bounding boxes and badges onto a screenshot copy in a single pass."""
    Image, _, _ = _require_pillow()
    with Image.open(io.BytesIO(screenshot_png)) as source:
        base = source.convert("RGBA")

    composited = _compose_som_overlay_pil(
        base,
        marks,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
    )
    return _encode_pil_image(
        composited,
        fmt=output_format,
        quality=quality,
        max_width=max_width,
        max_height=max_height,
    )


def draw_action_marker(
    screenshot_png: bytes,
    x: float,
    y: float,
    label: str = "",
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
    output_format: str = "png",
    quality: int = 72,
    max_width: int | None = None,
    max_height: int | None = None,
) -> bytes:
    """Draw a high-visibility concentric target marker and optional pill label at `(x, y)`."""
    Image, ImageDraw, _ = _require_pillow()
    with Image.open(io.BytesIO(screenshot_png)) as source:
        base = source.convert("RGBA")

    overlay = Image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    img_w, img_h = base.size
    sx, sy = _scale_factors(base.size, viewport_width, viewport_height)

    px = max(0, min(img_w - 1, int(round(x * sx))))
    py = max(0, min(img_h - 1, int(round(y * sy))))

    # Translucent outer halo, vivid crimson target ring, white contrast ring, center dot.
    outer_r = 22
    mid_r = 14
    inner_r = 6
    draw.ellipse(
        [px - outer_r, py - outer_r, px + outer_r, py + outer_r],
        fill=(239, 68, 68, 55),
        outline=(220, 38, 38, 220),
        width=2,
    )
    draw.ellipse(
        [px - mid_r, py - mid_r, px + mid_r, py + mid_r],
        outline=(255, 255, 255, 245),
        width=3,
    )
    draw.ellipse(
        [px - inner_r, py - inner_r, px + inner_r, py + inner_r],
        fill=(220, 38, 38, 255),
        outline=(255, 255, 255, 255),
        width=1,
    )

    if label:
        font = _load_font(12)
        text_box = draw.textbbox((0, 0), label, font=font)
        text_w = text_box[2] - text_box[0]
        text_h = text_box[3] - text_box[1]
        pad_x = 6
        pad_y = 3
        pill_w = text_w + pad_x * 2
        pill_h = text_h + pad_y * 2

        lx = float(px + outer_r + 6)
        if lx + pill_w > img_w:
            lx = max(0.0, px - outer_r - 6 - pill_w)
        ly = max(0, min(img_h - pill_h, py - pill_h // 2))

        draw.rounded_rectangle(
            [lx, ly, lx + pill_w, ly + pill_h],
            radius=4,
            fill=(15, 23, 42, 230),
            outline=(239, 68, 68, 245),
            width=1,
        )
        draw.text(
            (lx + pad_x, ly + pad_y - text_box[1]),
            label,
            fill=(255, 255, 255, 255),
            font=font,
        )

    composited = Image.alpha_composite(base, overlay)
    return _encode_pil_image(
        composited,
        fmt=output_format,
        quality=quality,
        max_width=max_width,
        max_height=max_height,
    )


def encode_compressed_screenshot(
    raw_png: bytes,
    *,
    fmt: str = "jpeg",
    quality: int = 72,
    max_width: int | None = 960,
    max_height: int | None = None,
) -> str:
    """Resize (optionally) and compress raw screenshot bytes to a base64 ASCII string."""
    pil_image, _, _ = _require_pillow()
    with pil_image.open(io.BytesIO(raw_png)) as img:
        encoded = _encode_pil_image(
            img,
            fmt=fmt,
            quality=quality,
            max_width=max_width,
            max_height=max_height,
            optimize_png=True,
        )
    return base64.b64encode(encoded).decode("ascii")


def compress_vision_screenshot_b64(
    b64_data: str | None,
    *,
    max_width: int = 960,
    max_height: int | None = None,
    quality: int = 75,
    min_bytes: int | None = None,
) -> str | None:
    """Decode a base64 screenshot and re-encode it as a compact JPEG for vision LLM payloads.

    Caps both width (`max_width`) and height (`max_height`, defaulting to `max_width`)
    so tall portrait mobile screenshots (e.g. `1080x2400`) are bounded on their longest
    edge (`432x960`) instead of ballooning vision token counts and latency.

    When `min_bytes` is set, images smaller than `min_bytes` bytes whose dimensions are
    already within `max_width` x `max_height` are returned untouched.
    Falls back gracefully to the original `b64_data` if Pillow is unavailable or
    decoding/compression fails (for example on synthetic dummy strings in tests).
    """
    if not b64_data:
        return b64_data
    effective_max_height = max_width if max_height is None else max_height
    eff_max_h_opt = effective_max_height if effective_max_height > 0 else None
    try:
        raw_bytes = base64.b64decode(b64_data)
        if min_bytes is not None and len(raw_bytes) < min_bytes:
            Image, _, _ = _require_pillow()
            with Image.open(io.BytesIO(raw_bytes)) as img:
                within_w = img.width <= max_width
                within_h = eff_max_h_opt is None or img.height <= eff_max_h_opt
                if within_w and within_h:
                    return b64_data
                encoded = _encode_pil_image(
                    img,
                    fmt="jpeg",
                    quality=quality,
                    max_width=max_width,
                    max_height=eff_max_h_opt,
                )
            return base64.b64encode(encoded).decode("ascii")
        return encode_compressed_screenshot(
            raw_bytes,
            fmt="jpeg",
            quality=quality,
            max_width=max_width,
            max_height=eff_max_h_opt,
        )
    except Exception:
        return b64_data


_SELECTOR_HTML_NAME_RE = re.compile(r"""\[name=(?:"([^"]+)"|'([^']+)')\]""")


def format_marks_for_prompt(marks: Sequence[ElementMark]) -> str:
    """Format grounded `ElementMark` objects into a compact prompt table for LLMs."""
    if not marks:
        return "(no interactive elements detected)"

    lines: list[str] = []
    for mark in marks:
        parts: list[str] = [f"[{mark.mark_id}] <{mark.tag}>"]
        if mark.tag == "a" and mark.href:
            parts.append("[LINK]")
        elif mark.tag == "button" or (
            mark.tag == "input" and mark.input_type.lower() in ("submit", "button")
        ):
            parts.append("[CTA]")
        if (
            mark.role
            and mark.role != mark.tag
            and not (mark.tag == "a" and mark.href and mark.role == "button")
        ):
            parts.append(f"role={mark.role}")
        if mark.input_type:
            parts.append(f"type={mark.input_type}")
        label = mark.name or mark.text
        if label:
            parts.append(f'label="{label}"')
        elif mark.selector:
            name_match = _SELECTOR_HTML_NAME_RE.search(mark.selector)
            if name_match:
                raw_html_name = (name_match.group(1) or name_match.group(2) or "").strip()
                if raw_html_name:
                    parts.append(f'name="{raw_html_name}"')
        if mark.context and mark.context.lower() not in label.lower():
            parts.append(f'(in: "{mark.context}")')
        if mark.placeholder and mark.placeholder != label:
            parts.append(f'placeholder="{mark.placeholder}"')
        if mark.value:
            parts.append(f'value="{mark.value}"')
        if mark.options:
            opt_items: list[str] = []
            for opt in mark.options[:50]:
                opt_text = str(opt.get("text") or "").strip()
                opt_val = str(opt.get("value") or "").strip()
                is_sel = bool(opt.get("selected"))
                if opt_text and opt_val and opt_val != opt_text:
                    disp = f'"{opt_text}" (value="{opt_val}")'
                else:
                    disp = f'"{opt_text or opt_val}"'
                if is_sel:
                    disp += " (selected)"
                opt_items.append(disp)
            parts.append(f"options=[{', '.join(opt_items)}]")
        if mark.href:
            parts.append(f'href="{mark.href[:80]}"')
        if mark.disabled:
            parts.append("DISABLED")
        if mark.in_shadow_dom:
            parts.append("shadow")
        if mark.frame_path:
            parts.append(f"frame={'/'.join(mark.frame_path)}")
        parts.append(f"@({mark.bbox.center_x:.0f},{mark.bbox.center_y:.0f})")
        lines.append(" ".join(parts))
    return "\n".join(lines)


def _normalize_mark_options(raw_options: Any) -> list[dict[str, str | bool]]:
    """Sanitize raw JS `<select>` option entries into `ElementMark.options` dicts."""
    if not isinstance(raw_options, Sequence) or isinstance(raw_options, (str, bytes)):
        return []
    out: list[dict[str, str | bool]] = []
    for opt in raw_options[:50]:
        if not isinstance(opt, dict):
            continue
        out.append(
            {
                "value": str(opt.get("value") or ""),
                "text": str(opt.get("text") or ""),
                "selected": bool(opt.get("selected", False)),
            }
        )
    return out


def _append_dom_elements(
    marks: list[ElementMark],
    elements_raw: Sequence[dict[str, Any]],
    *,
    max_elements: int,
    offset_x: float = 0.0,
    offset_y: float = 0.0,
    frame_path: Sequence[str] = (),
) -> None:
    """Convert raw JS element dicts into sequentially numbered `ElementMark` objects."""
    path_list = list(frame_path)
    for item in elements_raw:
        if len(marks) >= max_elements:
            break
        if not isinstance(item, dict):
            continue
        bbox_raw = item.get("bbox") or {}
        try:
            bbox = BoundingBox(
                x=float(bbox_raw.get("x", 0.0)) + offset_x,
                y=float(bbox_raw.get("y", 0.0)) + offset_y,
                width=float(bbox_raw.get("width", 0.0)),
                height=float(bbox_raw.get("height", 0.0)),
            )
            marks.append(
                ElementMark(
                    mark_id=len(marks) + 1,
                    tag=str(item.get("tag") or "div"),
                    role=str(item.get("role") or ""),
                    name=str(item.get("name") or ""),
                    text=str(item.get("text") or ""),
                    placeholder=str(item.get("placeholder") or ""),
                    aria_label=str(item.get("aria_label") or ""),
                    input_type=str(item.get("input_type") or ""),
                    href=str(item.get("href") or ""),
                    value=str(item.get("value") or ""),
                    selector=str(item.get("selector") or ""),
                    bbox=bbox,
                    disabled=bool(item.get("disabled", False)),
                    visible=bool(item.get("visible", True)),
                    frame_path=path_list,
                    in_shadow_dom=bool(item.get("in_shadow_dom", False)),
                    options=_normalize_mark_options(item.get("options")),
                    context=str(item.get("context") or "")[:80],
                )
            )
        except Exception as exc:
            logging.getLogger(__name__).debug("Skipping malformed DOM element mark: %s", exc)
            continue


_EPHEMERAL_ID_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^:r[0-9a-zA-Z_-]+:"),
    re.compile(r"^mui-\d+", re.IGNORECASE),
    re.compile(r"^radix-", re.IGNORECASE),
    re.compile(
        r"(?:^|[-_])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:$|[-_])",
        re.IGNORECASE,
    ),
)
_SIMPLE_CSS_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_DOM_IFRAME_INDEX_JS = (
    "(el) => {"
    " const found = [];"
    " const walk = (root) => {"
    "  if (!root || typeof root.querySelectorAll !== 'function') return;"
    "  for (const node of root.querySelectorAll('iframe')) found.push(node);"
    "  for (const node of root.querySelectorAll('*')) {"
    "   if (node.shadowRoot) walk(node.shadowRoot);"
    "  }"
    " };"
    " walk(document);"
    " return found.indexOf(el);"
    "}"
)


def _is_ephemeral_dom_id(el_id: str) -> bool:
    """Return True if *el_id* looks like a framework-generated ephemeral ID."""
    trimmed = el_id.strip()
    if not trimmed:
        return True
    return any(pat.search(trimmed) for pat in _EPHEMERAL_ID_PATTERNS)


def _escape_css_attr_value(val: str) -> str:
    """Escape backslashes and double quotes for CSS attribute selector literals."""
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _get_sibling_frames(
    parent: Any,
    main_frame: Any,
    all_frames: Sequence[Any] | None,
) -> list[Any]:
    """Return direct child frames of *parent* in order when available."""
    if parent is not None:
        child_frames = getattr(parent, "child_frames", None)
        if isinstance(child_frames, Sequence) and not isinstance(child_frames, (str, bytes)):
            return list(child_frames)
    if all_frames is not None:
        return [
            f
            for f in all_frames
            if f is not main_frame and getattr(f, "parent_frame", None) is parent
        ]
    return []


def _frame_segment_selector(
    cur: Any,
    parent: Any,
    main_frame: Any,
    fallback_idx: int,
    all_frames: Sequence[Any] | None,
) -> str:
    """Compute a single stable frame_path segment for *cur* within *parent*."""
    siblings = _get_sibling_frames(parent, main_frame, all_frames)

    # 1. Unique non-empty frame.name among direct siblings (highest priority, backwards-compatible).
    try:
        name = str(getattr(cur, "name", "") or "").strip()
    except Exception:
        name = ""
    if name:
        if not siblings:
            return name
        same_name_count = 0
        for sib in siblings:
            sib_name = ""
            with contextlib.suppress(Exception):
                sib_name = str(getattr(sib, "name", "") or "").strip()
            if sib_name == name:
                same_name_count += 1
        if same_name_count <= 1:
            return name

    # 2. Stable data-testid / data-test-id / data-test / id on frame_element().
    frame_el: Any = None
    frame_el_fn = getattr(cur, "frame_element", None)
    if callable(frame_el_fn):
        with contextlib.suppress(Exception):
            frame_el = frame_el_fn()

    if frame_el is not None:
        get_attr = getattr(frame_el, "get_attribute", None)
        if callable(get_attr):
            for attr in ("data-testid", "data-test-id", "data-test"):
                attr_val = ""
                with contextlib.suppress(Exception):
                    attr_val = str(get_attr(attr) or "").strip()
                if attr_val:
                    return f'iframe[{attr}="{_escape_css_attr_value(attr_val)}"]'
            el_id = ""
            with contextlib.suppress(Exception):
                el_id = str(get_attr("id") or "").strip()
            if el_id and not _is_ephemeral_dom_id(el_id):
                if _SIMPLE_CSS_IDENT_RE.fullmatch(el_id):
                    return f"iframe#{el_id}"
                return f'iframe[id="{_escape_css_attr_value(el_id)}"]'

    # 3. Unique non-about: URL among direct siblings.
    try:
        url = str(getattr(cur, "url", "") or "").strip()
    except Exception:
        url = ""
    if url and not url.lower().startswith("about:"):
        if not siblings:
            return url
        same_url_count = 0
        for sib in siblings:
            sib_url = ""
            with contextlib.suppress(Exception):
                sib_url = str(getattr(sib, "url", "") or "").strip()
            if sib_url == url:
                same_url_count += 1
        if same_url_count <= 1:
            return url

    # 4. Per-parent 0-based sibling index (`iframe >> nth=<k>`), preferring live DOM order.
    if parent is not None and frame_el is not None:
        parent_eval = getattr(parent, "evaluate", None)
        if callable(parent_eval):
            with contextlib.suppress(Exception):
                dom_idx = parent_eval(_DOM_IFRAME_INDEX_JS, frame_el)
                if isinstance(dom_idx, int) and not isinstance(dom_idx, bool) and dom_idx >= 0:
                    return f"iframe >> nth={dom_idx}"

    for sib_idx, sib in enumerate(siblings):
        if sib is cur:
            return f"iframe >> nth={sib_idx}"

    return f"iframe >> nth={max(0, fallback_idx - 1)}"


def _compute_frame_path(
    frame: Any,
    main_frame: Any,
    fallback_idx: int = 0,
    *,
    all_frames: Sequence[Any] | None = None,
) -> list[str]:
    """Build an ordered frame path from root down to `frame`."""
    segments: list[str] = []
    cur = frame
    guard = 0
    while cur is not None and cur is not main_frame and guard < 16:
        try:
            parent = getattr(cur, "parent_frame", None)
        except Exception:
            parent = None
        segments.append(
            _frame_segment_selector(cur, parent, main_frame, fallback_idx, all_frames)
        )
        cur = parent
        guard += 1
    segments.reverse()
    return segments


def _normalize_dedupe_text(text: str) -> str:
    """Normalize whitespace for iframe text deduplication checks."""
    return " ".join(text.split())


async def _maybe_await(value: Any) -> Any:
    """Await *value* if it is awaitable, otherwise return it directly."""
    if inspect.isawaitable(value):
        return await value
    return value


def _collect_child_frames(
    page: Any,
    *,
    pierce_iframes: bool,
) -> tuple[Any, Any, list[tuple[int, Any]]]:
    """Return `(frames, main_frame, child_frames)` for *page*."""
    frames = getattr(page, "frames", None) if pierce_iframes else None
    main_frame = getattr(page, "main_frame", None) if pierce_iframes else None
    child_frames: list[tuple[int, Any]] = []
    if pierce_iframes and isinstance(frames, Sequence):
        for idx, frame in enumerate(frames):
            if frame is main_frame:
                continue
            if main_frame is None and getattr(frame, "parent_frame", None) is None:
                continue
            child_frames.append((idx, frame))
    return frames, main_frame, child_frames


def _build_dom_eval_arg(
    *,
    max_elements: int,
    pierce_shadow_dom: bool,
    container_hints: Sequence[str] | None,
    has_child_frames: bool,
) -> tuple[dict[str, Any], list[str]]:
    """Build the JS evaluation argument dict and normalized container hints."""
    normalized_hints = (
        [hint.strip() for hint in container_hints if isinstance(hint, str) and hint.strip()]
        if container_hints is not None
        else []
    )
    eval_arg: dict[str, Any] = {
        "maxElements": max_elements,
        "pierceShadowDom": pierce_shadow_dom,
    }
    if normalized_hints:
        eval_arg["containerHints"] = normalized_hints
    if has_child_frames:
        # Playwright frame traversal below collects & labels every child frame directly;
        # suppress same-origin iframe text scraping in grounding.js to prevent duplication.
        eval_arg["includeIframeText"] = False
    return eval_arg, normalized_hints


def _extract_dom_metadata(
    dom_data: dict[str, Any],
    *,
    max_elements: int,
) -> tuple[int, int, str, list[str], list[ElementMark]]:
    """Extract viewport dims, text excerpt, offscreen summary, and top-level marks."""
    viewport_width = int(dom_data.get("viewportWidth") or 1280)
    viewport_height = int(dom_data.get("viewportHeight") or 720)
    text_excerpt = str(dom_data.get("textExcerpt") or "")
    raw_offscreen = dom_data.get("offscreenSummary") or []
    offscreen_summary: list[str] = (
        [str(item) for item in raw_offscreen if isinstance(item, str) and item.strip()]
        if isinstance(raw_offscreen, Sequence) and not isinstance(raw_offscreen, (str, bytes))
        else []
    )
    marks: list[ElementMark] = []
    _append_dom_elements(
        marks,
        dom_data.get("elements") or [],
        max_elements=max_elements,
    )
    return viewport_width, viewport_height, text_excerpt, offscreen_summary, marks


def _append_iframe_text_if_new(
    iframe_text_sections: list[str],
    frame_dom: dict[str, Any],
    frame_path: Sequence[str],
    *,
    norm_main_text: str,
    seen_iframe_norm_texts: set[str],
) -> None:
    """Append deduplicated iframe text section to *iframe_text_sections*."""
    frame_text = str(frame_dom.get("textExcerpt") or "").strip()
    norm_frame_text = _normalize_dedupe_text(frame_text)
    if (
        frame_text
        and norm_frame_text
        and norm_frame_text not in norm_main_text
        and norm_frame_text not in seen_iframe_norm_texts
    ):
        seen_iframe_norm_texts.add(norm_frame_text)
        frame_label = "/".join(frame_path)
        section = f"[iframe: {frame_label}]\n{frame_text}" if frame_label else frame_text
        iframe_text_sections.append(section)


def _merge_iframe_text_sections(text_excerpt: str, iframe_text_sections: Sequence[str]) -> str:
    """Merge deduplicated iframe text sections into the main page text excerpt."""
    if not iframe_text_sections:
        return text_excerpt
    iframe_block = "\n\n".join(iframe_text_sections)[:4000]
    return f"{text_excerpt}\n\n{iframe_block}" if text_excerpt else iframe_block


def _encode_snapshot_screenshots(
    raw_png: bytes | None,
    marks: Sequence[ElementMark],
    *,
    viewport_width: int,
    viewport_height: int,
    annotate_som: bool,
    screenshot_format: str,
    screenshot_quality: int,
    screenshot_max_width: int | None,
) -> tuple[str | None, str | None]:
    """Encode raw screenshot bytes and optional Set-of-Mark annotated overlay."""
    if raw_png is None:
        return None, None

    screenshot_b64: str | None = None
    annotated_b64: str | None = None
    norm_fmt = screenshot_format.strip().lower()
    if norm_fmt == "jpg":
        norm_fmt = "jpeg"
    needs_reencode = norm_fmt != "png" or screenshot_max_width is not None

    if not needs_reencode:
        screenshot_b64 = PageSnapshot.encode_png(raw_png)
        if annotate_som:
            try:
                annotated_png = draw_som_overlay(
                    raw_png,
                    marks,
                    viewport_width=viewport_width,
                    viewport_height=viewport_height,
                )
                annotated_b64 = PageSnapshot.encode_png(annotated_png)
            except Exception:
                annotated_b64 = screenshot_b64
        return screenshot_b64, annotated_b64

    # Single PIL decode for both raw compressed and SoM-annotated outputs.
    try:
        Image, _, _ = _require_pillow()
        with Image.open(io.BytesIO(raw_png)) as source:
            raw_encoded = _encode_pil_image(
                source,
                fmt=norm_fmt,
                quality=screenshot_quality,
                max_width=screenshot_max_width,
                optimize_png=True,
            )
            screenshot_b64 = base64.b64encode(raw_encoded).decode("ascii")
            if annotate_som:
                composited = _compose_som_overlay_pil(
                    source.convert("RGBA"),
                    marks,
                    viewport_width=viewport_width,
                    viewport_height=viewport_height,
                )
                ann_encoded = _encode_pil_image(
                    composited,
                    fmt=norm_fmt,
                    quality=screenshot_quality,
                    max_width=screenshot_max_width,
                    optimize_png=True,
                )
                annotated_b64 = base64.b64encode(ann_encoded).decode("ascii")
    except Exception:
        screenshot_b64 = PageSnapshot.encode_png(raw_png)
        if annotate_som:
            annotated_b64 = screenshot_b64
    return screenshot_b64, annotated_b64


async def _frame_segment_selector_async(
    cur: Any,
    parent: Any,
    main_frame: Any,
    fallback_idx: int,
    all_frames: Sequence[Any] | None,
) -> str:
    """Async counterpart to `_frame_segment_selector` for `playwright.async_api` frames."""
    siblings = _get_sibling_frames(parent, main_frame, all_frames)

    # 1. Unique non-empty frame.name among direct siblings.
    try:
        name = str(getattr(cur, "name", "") or "").strip()
    except Exception:
        name = ""
    if name:
        if not siblings:
            return name
        same_name_count = 0
        for sib in siblings:
            sib_name = ""
            with contextlib.suppress(Exception):
                sib_name = str(getattr(sib, "name", "") or "").strip()
            if sib_name == name:
                same_name_count += 1
        if same_name_count <= 1:
            return name

    # 2. Stable data-testid / data-test-id / data-test / id on await frame_element().
    frame_el: Any = None
    frame_el_fn = getattr(cur, "frame_element", None)
    if callable(frame_el_fn):
        with contextlib.suppress(Exception):
            frame_el = await _maybe_await(frame_el_fn())

    if frame_el is not None:
        get_attr = getattr(frame_el, "get_attribute", None)
        if callable(get_attr):
            for attr in ("data-testid", "data-test-id", "data-test"):
                attr_val = ""
                with contextlib.suppress(Exception):
                    attr_val = str((await _maybe_await(get_attr(attr))) or "").strip()
                if attr_val:
                    return f'iframe[{attr}="{_escape_css_attr_value(attr_val)}"]'
            el_id = ""
            with contextlib.suppress(Exception):
                el_id = str((await _maybe_await(get_attr("id"))) or "").strip()
            if el_id and not _is_ephemeral_dom_id(el_id):
                if _SIMPLE_CSS_IDENT_RE.fullmatch(el_id):
                    return f"iframe#{el_id}"
                return f'iframe[id="{_escape_css_attr_value(el_id)}"]'

    # 3. Unique non-about: URL among direct siblings.
    try:
        url = str(getattr(cur, "url", "") or "").strip()
    except Exception:
        url = ""
    if url and not url.lower().startswith("about:"):
        if not siblings:
            return url
        same_url_count = 0
        for sib in siblings:
            sib_url = ""
            with contextlib.suppress(Exception):
                sib_url = str(getattr(sib, "url", "") or "").strip()
            if sib_url == url:
                same_url_count += 1
        if same_url_count <= 1:
            return url

    # 4. Per-parent 0-based sibling index (`iframe >> nth=<k>`), preferring live DOM order.
    if parent is not None and frame_el is not None:
        parent_eval = getattr(parent, "evaluate", None)
        if callable(parent_eval):
            with contextlib.suppress(Exception):
                dom_idx = await _maybe_await(parent_eval(_DOM_IFRAME_INDEX_JS, frame_el))
                if isinstance(dom_idx, int) and not isinstance(dom_idx, bool) and dom_idx >= 0:
                    return f"iframe >> nth={dom_idx}"

    for sib_idx, sib in enumerate(siblings):
        if sib is cur:
            return f"iframe >> nth={sib_idx}"

    return f"iframe >> nth={max(0, fallback_idx - 1)}"


async def _compute_frame_path_async(
    frame: Any,
    main_frame: Any,
    fallback_idx: int = 0,
    *,
    all_frames: Sequence[Any] | None = None,
) -> list[str]:
    """Async counterpart to `_compute_frame_path` for `playwright.async_api` frames."""
    segments: list[str] = []
    cur = frame
    guard = 0
    while cur is not None and cur is not main_frame and guard < 16:
        try:
            parent = getattr(cur, "parent_frame", None)
        except Exception:
            parent = None
        segments.append(
            await _frame_segment_selector_async(cur, parent, main_frame, fallback_idx, all_frames)
        )
        cur = parent
        guard += 1
    segments.reverse()
    return segments


def extract_page_snapshot(
    page: Any,
    *,
    annotate_som: bool = True,
    max_elements: int = 120,
    include_screenshot: bool = True,
    pierce_shadow_dom: bool = True,
    pierce_iframes: bool = True,
    container_hints: Sequence[str] | None = None,
    screenshot_format: str = "png",
    screenshot_quality: int = 72,
    screenshot_max_width: int | None = None,
) -> PageSnapshot:
    """Extract interactive DOM/ARIA elements, visible text, and optional SoM screenshots."""
    raw_url = ""
    try:
        raw_url = str(page.url or "")
    except Exception:
        raw_url = ""

    raw_title = ""
    try:
        raw_title = str(page.title() or "")
    except Exception:
        raw_title = ""

    frames, main_frame, child_frames = _collect_child_frames(
        page, pierce_iframes=pierce_iframes
    )
    eval_arg, normalized_hints = _build_dom_eval_arg(
        max_elements=max_elements,
        pierce_shadow_dom=pierce_shadow_dom,
        container_hints=container_hints,
        has_child_frames=bool(child_frames),
    )

    dom_data: dict[str, Any] = {}
    try:
        evaluated = page.evaluate(_DOM_EXTRACT_JS, eval_arg)
        if isinstance(evaluated, dict):
            dom_data = evaluated
    except Exception:
        dom_data = {}

    viewport_width, viewport_height, text_excerpt, offscreen_summary, marks = _extract_dom_metadata(
        dom_data, max_elements=max_elements
    )

    iframe_text_sections: list[str] = []
    norm_main_text = _normalize_dedupe_text(text_excerpt)
    seen_iframe_norm_texts: set[str] = set()
    if child_frames:
        for idx, frame in child_frames:
            remaining_marks = max(0, max_elements - len(marks))
            offset_x = 0.0
            offset_y = 0.0
            if remaining_marks > 0:
                with contextlib.suppress(Exception):
                    frame_el = frame.frame_element()
                    if frame_el is not None:
                        fbox = frame_el.bounding_box()
                        if isinstance(fbox, dict):
                            offset_x = float(fbox.get("x", 0.0) or 0.0)
                            offset_y = float(fbox.get("y", 0.0) or 0.0)

            frame_eval_arg: dict[str, Any] = {
                "maxElements": remaining_marks,
                "pierceShadowDom": pierce_shadow_dom,
                "includeIframeText": False,
            }
            if normalized_hints:
                frame_eval_arg["containerHints"] = normalized_hints
            frame_dom: dict[str, Any] = {}
            try:
                frame_res = frame.evaluate(_DOM_EXTRACT_JS, frame_eval_arg)
                if isinstance(frame_res, dict):
                    frame_dom = frame_res
            except Exception as exc:
                logging.getLogger(__name__).debug(
                    "Skipping inaccessible child frame #%d during grounding: %s", idx, exc
                )
                continue

            frame_path = _compute_frame_path(frame, main_frame, idx, all_frames=frames)
            if remaining_marks > 0:
                _append_dom_elements(
                    marks,
                    frame_dom.get("elements") or [],
                    max_elements=max_elements,
                    offset_x=offset_x,
                    offset_y=offset_y,
                    frame_path=frame_path,
                )

            _append_iframe_text_if_new(
                iframe_text_sections,
                frame_dom,
                frame_path,
                norm_main_text=norm_main_text,
                seen_iframe_norm_texts=seen_iframe_norm_texts,
            )

    text_excerpt = _merge_iframe_text_sections(text_excerpt, iframe_text_sections)

    raw_png: bytes | None = None
    if include_screenshot:
        try:
            captured = page.screenshot(type="png")
            if isinstance(captured, (bytes, bytearray)):
                raw_png = bytes(captured)
        except Exception:
            raw_png = None

    screenshot_b64, annotated_b64 = _encode_snapshot_screenshots(
        raw_png,
        marks,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
        annotate_som=annotate_som,
        screenshot_format=screenshot_format,
        screenshot_quality=screenshot_quality,
        screenshot_max_width=screenshot_max_width,
    )

    # Refresh URL/title after DOM evaluation & screenshot so an in-flight navigation
    # (e.g. slow HTTP 302 form submit redirect) never produces a torn snapshot with
    # post-navigation DOM marks paired with a stale pre-navigation URL.
    try:
        latest_url = str(page.url or "")
        if latest_url:
            raw_url = latest_url
    except Exception:
        pass
    try:
        latest_title = str(page.title() or "")
        if latest_title:
            raw_title = latest_title
    except Exception:
        pass

    return PageSnapshot(
        url=raw_url,
        title=raw_title,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
        marks=marks,
        offscreen_summary=offscreen_summary,
        text_excerpt=text_excerpt,
        screenshot_b64=screenshot_b64,
        annotated_screenshot_b64=annotated_b64,
    )


async def extract_page_snapshot_async(
    page: Any,
    *,
    annotate_som: bool = True,
    max_elements: int = 120,
    include_screenshot: bool = True,
    pierce_shadow_dom: bool = True,
    pierce_iframes: bool = True,
    container_hints: Sequence[str] | None = None,
    screenshot_format: str = "png",
    screenshot_quality: int = 72,
    screenshot_max_width: int | None = None,
) -> PageSnapshot:
    """Async counterpart to `extract_page_snapshot` sharing all JS scripts and SoM logic."""
    raw_url = ""
    try:
        raw_url = str(page.url or "")
    except Exception:
        raw_url = ""

    raw_title = ""
    try:
        title_fn = getattr(page, "title", None)
        if callable(title_fn):
            raw_title = str((await _maybe_await(title_fn())) or "")
    except Exception:
        raw_title = ""

    frames, main_frame, child_frames = _collect_child_frames(
        page, pierce_iframes=pierce_iframes
    )
    eval_arg, normalized_hints = _build_dom_eval_arg(
        max_elements=max_elements,
        pierce_shadow_dom=pierce_shadow_dom,
        container_hints=container_hints,
        has_child_frames=bool(child_frames),
    )

    dom_data: dict[str, Any] = {}
    try:
        evaluated = await _maybe_await(page.evaluate(_DOM_EXTRACT_JS, eval_arg))
        if isinstance(evaluated, dict):
            dom_data = evaluated
    except Exception:
        dom_data = {}

    viewport_width, viewport_height, text_excerpt, offscreen_summary, marks = _extract_dom_metadata(
        dom_data, max_elements=max_elements
    )

    iframe_text_sections: list[str] = []
    norm_main_text = _normalize_dedupe_text(text_excerpt)
    seen_iframe_norm_texts: set[str] = set()
    if child_frames:
        for idx, frame in child_frames:
            remaining_marks = max(0, max_elements - len(marks))
            offset_x = 0.0
            offset_y = 0.0
            if remaining_marks > 0:
                with contextlib.suppress(Exception):
                    frame_el = await _maybe_await(frame.frame_element())
                    if frame_el is not None:
                        fbox = await _maybe_await(frame_el.bounding_box())
                        if isinstance(fbox, dict):
                            offset_x = float(fbox.get("x", 0.0) or 0.0)
                            offset_y = float(fbox.get("y", 0.0) or 0.0)

            frame_eval_arg: dict[str, Any] = {
                "maxElements": remaining_marks,
                "pierceShadowDom": pierce_shadow_dom,
                "includeIframeText": False,
            }
            if normalized_hints:
                frame_eval_arg["containerHints"] = normalized_hints
            frame_dom: dict[str, Any] = {}
            try:
                frame_res = await _maybe_await(frame.evaluate(_DOM_EXTRACT_JS, frame_eval_arg))
                if isinstance(frame_res, dict):
                    frame_dom = frame_res
            except Exception as exc:
                logging.getLogger(__name__).debug(
                    "Skipping inaccessible child frame #%d during async grounding: %s", idx, exc
                )
                continue

            frame_path = await _compute_frame_path_async(
                frame, main_frame, idx, all_frames=frames
            )
            if remaining_marks > 0:
                _append_dom_elements(
                    marks,
                    frame_dom.get("elements") or [],
                    max_elements=max_elements,
                    offset_x=offset_x,
                    offset_y=offset_y,
                    frame_path=frame_path,
                )

            _append_iframe_text_if_new(
                iframe_text_sections,
                frame_dom,
                frame_path,
                norm_main_text=norm_main_text,
                seen_iframe_norm_texts=seen_iframe_norm_texts,
            )

    text_excerpt = _merge_iframe_text_sections(text_excerpt, iframe_text_sections)

    raw_png: bytes | None = None
    if include_screenshot:
        try:
            captured = await _maybe_await(page.screenshot(type="png"))
            if isinstance(captured, (bytes, bytearray)):
                raw_png = bytes(captured)
        except Exception:
            raw_png = None

    screenshot_b64, annotated_b64 = _encode_snapshot_screenshots(
        raw_png,
        marks,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
        annotate_som=annotate_som,
        screenshot_format=screenshot_format,
        screenshot_quality=screenshot_quality,
        screenshot_max_width=screenshot_max_width,
    )

    try:
        latest_url = str(page.url or "")
        if latest_url:
            raw_url = latest_url
    except Exception:
        pass
    try:
        title_fn = getattr(page, "title", None)
        if callable(title_fn):
            latest_title = str((await _maybe_await(title_fn())) or "")
            if latest_title:
                raw_title = latest_title
    except Exception:
        pass

    return PageSnapshot(
        url=raw_url,
        title=raw_title,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
        marks=marks,
        offscreen_summary=offscreen_summary,
        text_excerpt=text_excerpt,
        screenshot_b64=screenshot_b64,
        annotated_screenshot_b64=annotated_b64,
    )
