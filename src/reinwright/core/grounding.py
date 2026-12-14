"""Set-of-Mark (SoM) DOM grounding and Pillow screenshot annotation utilities.

All visual overlays are drawn onto copies of captured PNG screenshots using Pillow
so the live page DOM is never mutated and click targets remain unobstructed.
"""

from __future__ import annotations

import io
from collections.abc import Sequence
from typing import Any

from PIL import Image, ImageDraw, ImageFont

from reinwright.types import BoundingBox, ElementMark, PageSnapshot

_SOM_PALETTE: tuple[tuple[int, int, int], ...] = (
    (220, 38, 38),   # red
    (37, 99, 235),   # blue
    (22, 163, 74),   # green
    (217, 119, 6),   # amber
    (147, 51, 234),  # purple
    (8, 145, 178),   # cyan
    (219, 39, 119),  # pink
)

_DOM_EXTRACT_JS = """(maxElements) => {
  const INTERACTIVE_SELECTOR = [
    'a[href]',
    'button',
    'input:not([type="hidden"])',
    'textarea',
    'select',
    '[role="button"]',
    '[role="link"]',
    '[role="checkbox"]',
    '[role="radio"]',
    '[role="tab"]',
    '[role="menuitem"]',
    '[role="switch"]',
    '[role="combobox"]',
    '[role="textbox"]',
    '[role="option"]',
    '[onclick]',
    '[contenteditable="true"]',
    'summary'
  ].join(', ');

  const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
  const vh = window.innerHeight || document.documentElement.clientHeight || 720;

  const escapeCss = (val) => {
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
      return CSS.escape(val);
    }
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
  };

  const buildSelector = (el) => {
    if (el.id) {
      const sel = '#' + escapeCss(el.id);
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
    const testId = el.getAttribute('data-testid') || el.getAttribute('data-test');
    if (testId) {
      const attr = el.hasAttribute('data-testid') ? 'data-testid' : 'data-test';
      const sel = `[${attr}="${escapeCss(testId)}"]`;
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
    const nameAttr = el.getAttribute('name');
    if (nameAttr) {
      const sel = `${el.tagName.toLowerCase()}[name="${escapeCss(nameAttr)}"]`;
      try {
        if (document.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 5) {
      const tag = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift('#' + escapeCss(cur.id));
        break;
      }
      let idx = 1;
      let sib = cur.previousElementSibling;
      while (sib) {
        if (sib.tagName === cur.tagName) idx += 1;
        sib = sib.previousElementSibling;
      }
      parts.unshift(`${tag}:nth-of-type(${idx})`);
      cur = cur.parentElement;
      depth += 1;
    }
    return parts.join(' > ');
  };

  const getLabelText = (el) => {
    if (el.id) {
      try {
        const lbl = document.querySelector(`label[for="${escapeCss(el.id)}"]`);
        if (lbl && lbl.innerText) return lbl.innerText.trim();
      } catch (e) {}
    }
    const parentLabel = el.closest('label');
    if (parentLabel && parentLabel.innerText) {
      return parentLabel.innerText.trim();
    }
    return '';
  };

  const seen = new Set();
  const candidates = document.querySelectorAll(INTERACTIVE_SELECTOR);
  const elements = [];

  for (const el of candidates) {
    if (elements.length >= maxElements) break;
    if (seen.has(el)) continue;
    seen.add(el);

    const style = window.getComputedStyle(el);
    if (
      !style ||
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      parseFloat(style.opacity || '1') === 0 ||
      style.pointerEvents === 'none'
    ) {
      continue;
    }

    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) continue;
    if (rect.bottom <= 0 || rect.right <= 0 || rect.top >= vh || rect.left >= vw) {
      continue;
    }

    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role') || '';
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    const placeholder = (el.getAttribute('placeholder') || '').trim();
    const inputType = tag === 'input' || tag === 'button' ? (el.getAttribute('type') || el.type || '') : '';
    const href = tag === 'a' ? (el.getAttribute('href') || '') : '';
    const rawText = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
    const labelText = getLabelText(el).replace(/\\s+/g, ' ').trim().slice(0, 120);
    const titleAttr = (el.getAttribute('title') || '').trim();
    const altAttr = (el.getAttribute('alt') || '').trim();
    const nameAttr = (el.getAttribute('name') || '').trim();

    let value = '';
    if (tag === 'input' || tag === 'textarea') {
      value = inputType.toLowerCase() === 'password' ? '' : String(el.value || '').slice(0, 120);
    } else if (tag === 'select') {
      const selected = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      value = selected ? String(selected.text || selected.value || '').slice(0, 120) : '';
    }

    const accessibleName = (
      ariaLabel ||
      labelText ||
      rawText ||
      placeholder ||
      titleAttr ||
      altAttr ||
      nameAttr
    ).slice(0, 120);

    const disabled = Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true');

    elements.push({
      tag,
      role,
      name: accessibleName,
      text: rawText,
      placeholder,
      aria_label: ariaLabel,
      input_type: inputType,
      href,
      value,
      selector: buildSelector(el),
      bbox: {
        x: Math.max(0, rect.left),
        y: Math.max(0, rect.top),
        width: rect.width,
        height: rect.height,
      },
      disabled,
      visible: true,
    });
  }

  const bodyText = document.body && document.body.innerText
    ? document.body.innerText.replace(/\\n{3,}/g, '\\n\\n').trim().slice(0, 4000)
    : '';

  return {
    viewportWidth: vw,
    viewportHeight: vh,
    textExcerpt: bodyText,
    elements,
  };
}"""


def _load_font(size: int = 12) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    """Return a clean default Pillow font without relying on OS-specific paths."""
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


def draw_som_overlay(
    screenshot_png: bytes,
    marks: Sequence[ElementMark],
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> bytes:
    """Draw numbered Set-of-Mark bounding boxes and badges onto a PNG screenshot copy."""
    with Image.open(io.BytesIO(screenshot_png)) as source:
        base = source.convert("RGBA")

    overlay = Image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    font = _load_font(12)
    img_w, img_h = base.size
    sx, sy = _scale_factors(base.size, viewport_width, viewport_height)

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
        draw.text((bx1 + pad_x, by1 + pad_y - text_box[1]), tag_text, fill=(255, 255, 255, 255), font=font)

    composited = Image.alpha_composite(base, overlay)
    out = io.BytesIO()
    composited.save(out, format="PNG")
    return out.getvalue()


def draw_action_marker(
    screenshot_png: bytes,
    x: float,
    y: float,
    label: str = "",
    *,
    viewport_width: int | None = None,
    viewport_height: int | None = None,
) -> bytes:
    """Draw a high-visibility concentric target marker and optional pill label at `(x, y)`."""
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

        lx = px + outer_r + 6
        if lx + pill_w > img_w:
            lx = max(0, px - outer_r - 6 - pill_w)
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
    out = io.BytesIO()
    composited.save(out, format="PNG")
    return out.getvalue()


def format_marks_for_prompt(marks: Sequence[ElementMark]) -> str:
    """Format grounded `ElementMark` objects into a compact prompt table for LLMs."""
    if not marks:
        return "(no interactive elements detected)"

    lines: list[str] = []
    for mark in marks:
        parts: list[str] = [f"[{mark.mark_id}] <{mark.tag}>"]
        if mark.role and mark.role != mark.tag:
            parts.append(f"role={mark.role}")
        if mark.input_type:
            parts.append(f"type={mark.input_type}")
        label = mark.name or mark.text
        if label:
            parts.append(f'label="{label}"')
        if mark.placeholder and mark.placeholder != label:
            parts.append(f'placeholder="{mark.placeholder}"')
        if mark.value:
            parts.append(f'value="{mark.value}"')
        if mark.href:
            parts.append(f'href="{mark.href[:80]}"')
        if mark.disabled:
            parts.append("DISABLED")
        parts.append(f"@({mark.bbox.center_x:.0f},{mark.bbox.center_y:.0f})")
        lines.append(" ".join(parts))
    return "\n".join(lines)


def extract_page_snapshot(
    page: Any,
    *,
    annotate_som: bool = True,
    max_elements: int = 120,
    include_screenshot: bool = True,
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

    dom_data: dict[str, Any] = {}
    try:
        evaluated = page.evaluate(_DOM_EXTRACT_JS, max_elements)
        if isinstance(evaluated, dict):
            dom_data = evaluated
    except Exception:
        dom_data = {}

    viewport_width = int(dom_data.get("viewportWidth") or 1280)
    viewport_height = int(dom_data.get("viewportHeight") or 720)
    text_excerpt = str(dom_data.get("textExcerpt") or "")

    marks: list[ElementMark] = []
    for idx, item in enumerate(dom_data.get("elements") or [], start=1):
        bbox_raw = item.get("bbox") or {}
        try:
            bbox = BoundingBox(
                x=float(bbox_raw.get("x", 0.0)),
                y=float(bbox_raw.get("y", 0.0)),
                width=float(bbox_raw.get("width", 0.0)),
                height=float(bbox_raw.get("height", 0.0)),
            )
            marks.append(
                ElementMark(
                    mark_id=idx,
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
                )
            )
        except Exception:
            continue

    screenshot_b64: str | None = None
    annotated_b64: str | None = None

    if include_screenshot:
        raw_png: bytes | None = None
        try:
            captured = page.screenshot(type="png")
            if isinstance(captured, (bytes, bytearray)):
                raw_png = bytes(captured)
        except Exception:
            raw_png = None

        if raw_png is not None:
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

    return PageSnapshot(
        url=raw_url,
        title=raw_title,
        viewport_width=viewport_width,
        viewport_height=viewport_height,
        marks=marks,
        text_excerpt=text_excerpt,
        screenshot_b64=screenshot_b64,
        annotated_screenshot_b64=annotated_b64,
    )
