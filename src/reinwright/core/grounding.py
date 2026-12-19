"""Set-of-Mark (SoM) DOM grounding and Pillow screenshot annotation utilities.

All visual overlays are drawn onto copies of captured PNG screenshots using Pillow
so the live page DOM is never mutated and click targets remain unobstructed.
"""

from __future__ import annotations

import base64
import contextlib
import io
import logging
from collections.abc import Sequence
from typing import Any

from PIL import Image, ImageDraw, ImageFont

from reinwright.types import BoundingBox, ElementMark, PageSnapshot

_SOM_PALETTE: tuple[tuple[int, int, int], ...] = (
    (220, 38, 38),  # red
    (37, 99, 235),  # blue
    (22, 163, 74),  # green
    (217, 119, 6),  # amber
    (147, 51, 234),  # purple
    (8, 145, 178),  # cyan
    (219, 39, 119),  # pink
)

_DOM_EXTRACT_JS = """(arg) => {
  const maxElements = typeof arg === 'number'
    ? Math.max(0, arg)
    : ((arg && typeof arg === 'object' && 'maxElements' in arg && arg.maxElements !== null && arg.maxElements !== undefined)
      ? Math.max(0, Number(arg.maxElements))
      : 120);
  const pierceShadowDom = (arg && typeof arg === 'object' && 'pierceShadowDom' in arg)
    ? Boolean(arg.pierceShadowDom)
    : true;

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

  const queryRoot = (el) => {
    const root = el.getRootNode ? el.getRootNode() : document;
    return (root && typeof root.querySelectorAll === 'function') ? root : document;
  };

  const buildSelector = (el) => {
    const rootNode = queryRoot(el);
    if (el.id) {
      const sel = '#' + escapeCss(el.id);
      try {
        if (rootNode.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
    const testId = el.getAttribute('data-testid') || el.getAttribute('data-test');
    if (testId) {
      const attr = el.hasAttribute('data-testid') ? 'data-testid' : 'data-test';
      const sel = `[${attr}="${escapeCss(testId)}"]`;
      try {
        if (rootNode.querySelectorAll(sel).length === 1) return sel;
      } catch (e) {}
    }
    const nameAttr = el.getAttribute('name');
    if (nameAttr) {
      const sel = `${el.tagName.toLowerCase()}[name="${escapeCss(nameAttr)}"]`;
      try {
        if (rootNode.querySelectorAll(sel).length === 1) return sel;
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
    const rootNode = queryRoot(el);
    if (el.id) {
      try {
        const lbl = (rootNode.querySelector && rootNode.querySelector(`label[for="${escapeCss(el.id)}"]`))
          || document.querySelector(`label[for="${escapeCss(el.id)}"]`);
        if (lbl && lbl.innerText) return lbl.innerText.trim();
      } catch (e) {}
    }
    const parentLabel = el.closest('label');
    if (parentLabel && parentLabel.innerText) {
      return parentLabel.innerText.trim();
    }
    return '';
  };

  const getContainerContext = (el, ownText) => {
    const ownNorm = (ownText || '').replace(/\\s+/g, ' ').trim();
    const titleSelectors = [
      'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
      '[class*="title"]', '[class*="name"]', '[class*="heading"]',
      '[data-testid*="title"]', '[data-testid*="name"]',
      '[data-test*="name"]', '[data-ui-v2*="name"]'
    ].join(', ');
    const priceSelectors = [
      '[class*="price"]',
      '[data-testid*="price"]',
      '[data-test*="price"]',
      '[data-ui-v2*="price"]'
    ].join(', ');

    const extractPrice = (container) => {
      const candidates = container.querySelectorAll(priceSelectors);
      let best = '';
      for (const priceEl of candidates) {
        if (!priceEl || priceEl === el || el.contains(priceEl)) continue;
        // Skip wrapper bars (e.g. .pricebar) that enclose interactive CTAs/links.
        if (priceEl.querySelector('button, a, input, select')) continue;
        const priceText = (priceEl.innerText || priceEl.textContent || '').replace(/\\s+/g, ' ').trim();
        if (priceText && priceText.length <= 24 && priceText !== ownNorm) {
          if (!best || priceText.length < best.length) {
            best = priceText;
          }
        }
      }
      return best;
    };

    const formatWithPrice = (titleText, container) => {
      const priceText = extractPrice(container);
      if (priceText && !titleText.includes(priceText)) {
        return `${titleText} - ${priceText}`.slice(0, 80);
      }
      return titleText.slice(0, 80);
    };

    let cur = el.parentElement;
    let depth = 0;
    while (cur && cur !== document.body && cur !== document.documentElement && depth < 8) {
      const ctag = cur.tagName.toLowerCase();
      const role = (cur.getAttribute('role') || '').toLowerCase();
      const cls = typeof cur.className === 'string' ? cur.className.toLowerCase() : '';
      const dt = (
        cur.getAttribute('data-testid') ||
        cur.getAttribute('data-test') ||
        cur.getAttribute('data-ui-v2') ||
        ''
      ).toLowerCase();
      const isListWrapper = (
        (/(?:^|[-_\\s])(lists?|grids?|catalog|items|cards|products|rows|tiles)$/.test(cls) &&
          !/(?:^|[-_\\s])(card|item|row|product|tile|entry)(?:$|[-_\\s])/.test(cls)) ||
        (/(?:^|[-_\\s])(lists?|grids?|catalog|items|cards|products|rows|tiles)$/.test(dt) &&
          !/(?:^|[-_\\s])(card|item|row|product|tile|entry)(?:$|[-_\\s])/.test(dt))
      );
      const isContainer = !isListWrapper && (
        ctag === 'article' ||
        ctag === 'li' ||
        ctag === 'tr' ||
        role === 'listitem' ||
        role === 'row' ||
        role === 'article' ||
        /card|item|row|product|tile|entry|merch|sku|offer/.test(cls) ||
        /card|item|row|product|tile|entry|merch|sku|offer/.test(dt)
      );
      if (isContainer) {
        const titleEl = cur.querySelector(titleSelectors);
        if (titleEl && titleEl !== el && !el.contains(titleEl)) {
          const ctx = (titleEl.innerText || titleEl.textContent || '').replace(/\\s+/g, ' ').trim();
          if (ctx && ctx !== ownNorm) {
            return formatWithPrice(ctx, cur);
          }
        }
        const fallbackEl = cur.querySelector('a[href], strong, b, td:first-child, th');
        if (fallbackEl && fallbackEl !== el && !el.contains(fallbackEl)) {
          const ctx = (fallbackEl.innerText || fallbackEl.textContent || '').replace(/\\s+/g, ' ').trim();
          if (ctx && ctx !== ownNorm) {
            return formatWithPrice(ctx, cur);
          }
        }
        const imgEl = cur.querySelector('img[alt]');
        if (imgEl && imgEl !== el && !el.contains(imgEl)) {
          const altCtx = (imgEl.getAttribute('alt') || '').replace(/\\s+/g, ' ').trim();
          if (altCtx && altCtx !== ownNorm) {
            return formatWithPrice(altCtx, cur);
          }
        }
      }
      cur = cur.parentElement;
      depth += 1;
    }
    return '';
  };

  const seen = new Set();
  const candidates = [];
  const collectFromRoot = (root, inShadow) => {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    for (const el of root.querySelectorAll(INTERACTIVE_SELECTOR)) {
      if (!seen.has(el)) {
        seen.add(el);
        candidates.push({ el, inShadow });
      }
    }
    if (pierceShadowDom) {
      for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot) {
          collectFromRoot(node.shadowRoot, true);
        }
      }
    }
  };
  collectFromRoot(document, false);

  const elements = [];
  const offscreenItems = [];
  const MAX_OFFSCREEN_SCAN = 250;

  for (const entry of candidates) {
    const needVisible = elements.length < maxElements;
    const needOffscreen = offscreenItems.length < MAX_OFFSCREEN_SCAN;
    if (!needVisible && !needOffscreen) break;
    const el = entry.el;
    const inShadow = entry.inShadow;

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

    const isBelow = rect.top >= vh;
    const isAbove = rect.bottom <= 0;
    const isHorizInView = rect.right > 0 && rect.left < vw;

    if (isBelow || isAbove) {
      if (isHorizInView && needOffscreen) {
        const disabled = Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true');
        if (!disabled) {
          const tag = el.tagName.toLowerCase();
          const role = (el.getAttribute('role') || '').toLowerCase();
          const inputType = (tag === 'input' || tag === 'button')
            ? (el.getAttribute('type') || el.type || '').toLowerCase()
            : '';
          const isCtaButton = (
            tag === 'button' ||
            (tag === 'input' && (inputType === 'submit' || inputType === 'button')) ||
            role === 'button'
          );
          const isSelect = tag === 'select';
          const isLink = (tag === 'a' && Boolean(el.getAttribute('href'))) || role === 'link';

          if (isCtaButton || isSelect || isLink) {
            const ariaLabel = (el.getAttribute('aria-label') || '').trim();
            const rawText = tag === 'select'
              ? ''
              : (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
            const labelText = getLabelText(el).replace(/\\s+/g, ' ').trim().slice(0, 120);
            const placeholder = (el.getAttribute('placeholder') || '').trim();
            const titleAttr = (el.getAttribute('title') || '').trim();
            const altAttr = (el.getAttribute('alt') || '').trim();
            const nameAttr = (el.getAttribute('name') || '').trim();
            let inputVal = '';
            if (tag === 'input' && (inputType === 'submit' || inputType === 'button')) {
              inputVal = String(el.value || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
            }
            let selectVal = '';
            if (tag === 'select') {
              const selOpt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
              selectVal = selOpt
                ? String(selOpt.text || selOpt.value || '').replace(/\\s+/g, ' ').trim().slice(0, 120)
                : '';
            }
            const label = (
              ariaLabel ||
              labelText ||
              rawText ||
              inputVal ||
              placeholder ||
              titleAttr ||
              altAttr ||
              nameAttr ||
              selectVal
            ).slice(0, 80);

            if (label) {
              const ctx = getContainerContext(el, rawText || label);
              offscreenItems.push({
                direction: isBelow ? 'BELOW VIEWPORT' : 'ABOVE VIEWPORT',
                tag,
                badge: isCtaButton ? '[CTA]' : (isLink ? '[LINK]' : ''),
                label,
                context: ctx,
                priority: isCtaButton ? 0 : (isSelect ? 1 : 2),
                distance: isBelow ? (rect.top - vh) : (0 - rect.bottom),
                order: offscreenItems.length,
              });
            }
          }
        }
      }
      continue;
    }

    if (!isHorizInView || !needVisible) {
      continue;
    }
    const visLeft = Math.max(0, rect.left);
    const visTop = Math.max(0, rect.top);
    const visRight = Math.min(vw, rect.right);
    const visBottom = Math.min(vh, rect.bottom);
    const visW = visRight - visLeft;
    const visH = visBottom - visTop;
    if (visW < 2 || visH < 2) continue;

    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role') || '';
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    const placeholder = (el.getAttribute('placeholder') || '').trim();
    const inputType = tag === 'input' || tag === 'button' ? (el.getAttribute('type') || el.type || '') : '';
    const href = tag === 'a' ? (el.getAttribute('href') || '') : '';
    const rawText = tag === 'select'
      ? ''
      : (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
    const labelText = getLabelText(el).replace(/\\s+/g, ' ').trim().slice(0, 120);
    const titleAttr = (el.getAttribute('title') || '').trim();
    const altAttr = (el.getAttribute('alt') || '').trim();
    const nameAttr = (el.getAttribute('name') || '').trim();

    let value = '';
    let options = [];
    if (tag === 'input' || tag === 'textarea') {
      value = inputType.toLowerCase() === 'password' ? '' : String(el.value || '').slice(0, 120);
    } else if (tag === 'select') {
      const selected = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      value = selected ? String(selected.text || selected.value || '').slice(0, 120) : '';
      if (el.options) {
        const optLimit = Math.min(el.options.length, 50);
        for (let oi = 0; oi < optLimit; oi += 1) {
          const opt = el.options[oi];
          options.push({
            value: String(opt.value || '').slice(0, 120),
            text: String(opt.text || '').replace(/\\s+/g, ' ').trim().slice(0, 120),
            selected: Boolean(opt.selected),
          });
        }
      }
    }

    const accessibleName = (
      ariaLabel ||
      labelText ||
      rawText ||
      placeholder ||
      titleAttr ||
      altAttr ||
      nameAttr ||
      (tag === 'select' ? value : '')
    ).slice(0, 120);

    const disabled = Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true');
    const context = getContainerContext(el, rawText || accessibleName);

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
      options,
      context,
      selector: buildSelector(el),
      bbox: {
        x: visLeft,
        y: visTop,
        width: visW,
        height: visH,
      },
      disabled,
      visible: true,
      in_shadow_dom: inShadow,
    });
  }

  const offscreenGroups = new Map();
  for (const item of offscreenItems) {
    const key = `${item.direction}\\u0000${item.tag}\\u0000${item.label}`;
    let group = offscreenGroups.get(key);
    if (!group) {
      group = {
        direction: item.direction,
        tag: item.tag,
        badge: item.badge,
        label: item.label,
        priority: item.priority,
        minDistance: item.distance,
        firstOrder: item.order,
        count: 0,
        contexts: [],
      };
      offscreenGroups.set(key, group);
    }
    group.count += 1;
    if (item.priority < group.priority) {
      group.priority = item.priority;
      group.badge = item.badge;
    }
    if (item.distance < group.minDistance) {
      group.minDistance = item.distance;
    }
    if (
      item.context &&
      !item.label.toLowerCase().includes(item.context.toLowerCase()) &&
      group.contexts.length < 3 &&
      !group.contexts.includes(item.context)
    ) {
      group.contexts.push(item.context);
    }
  }

  const sortedOffscreen = Array.from(offscreenGroups.values()).sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    if (a.minDistance !== b.minDistance) return a.minDistance - b.minDistance;
    return a.firstOrder - b.firstOrder;
  });

  const offscreenSummary = sortedOffscreen.slice(0, 6).map((g) => {
    const tagPart = g.badge ? `<${g.tag}> ${g.badge}` : `<${g.tag}>`;
    let line = `OFF-SCREEN ${g.direction}: ${tagPart} "${g.label}"`;
    const ctxList = g.contexts.map((c) => `"${c}"`).join(', ');
    if (g.count > 1) {
      line += ctxList ? ` (x${g.count}; in: ${ctxList})` : ` (x${g.count})`;
    } else if (ctxList) {
      line += ` (in: ${ctxList})`;
    }
    return line;
  });

  const bodyTextParts = [];
  const mainBodyText = document.body && document.body.innerText
    ? document.body.innerText.replace(/\\n{3,}/g, '\\n\\n').trim().slice(0, 4000)
    : '';
  if (mainBodyText) {
    bodyTextParts.push(mainBodyText);
  }
  try {
    const iframes = document.querySelectorAll('iframe');
    let iframeChars = 0;
    for (const iframe of iframes) {
      if (iframeChars >= 2000) break;
      try {
        const doc = iframe.contentDocument;
        if (!doc || !doc.body || !doc.body.innerText) continue;
        const ft = doc.body.innerText.replace(/\\n{3,}/g, '\\n\\n').trim();
        if (!ft) continue;
        if (mainBodyText && mainBodyText.includes(ft)) continue;
        const remaining = 2000 - iframeChars;
        const clipped = ft.slice(0, remaining);
        bodyTextParts.push(clipped);
        iframeChars += clipped.length;
      } catch (e) {}
    }
  } catch (e) {}
  const bodyText = bodyTextParts.join('\\n\\n').slice(0, 6000);

  return {
    viewportWidth: vw,
    viewportHeight: vh,
    textExcerpt: bodyText,
    elements,
    offscreenSummary,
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
        draw.text(
            (bx1 + pad_x, by1 + pad_y - text_box[1]), tag_text, fill=(255, 255, 255, 255), font=font
        )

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
    out = io.BytesIO()
    composited.save(out, format="PNG")
    return out.getvalue()


def encode_compressed_screenshot(
    raw_png: bytes,
    *,
    fmt: str = "jpeg",
    quality: int = 72,
    max_width: int | None = 960,
    max_height: int | None = None,
) -> str:
    """Resize (optionally) and compress raw screenshot bytes to a base64 ASCII string."""
    normalized_fmt = fmt.strip().lower()
    if normalized_fmt == "jpg":
        normalized_fmt = "jpeg"

    with Image.open(io.BytesIO(raw_png)) as img:
        working: Image.Image = img
        scale = 1.0
        if max_width is not None and max_width > 0 and working.width > max_width:
            scale = min(scale, max_width / float(working.width))
        if max_height is not None and max_height > 0 and working.height > max_height:
            scale = min(scale, max_height / float(working.height))
        if scale < 1.0:
            new_width = max(1, int(round(working.width * scale)))
            new_height = max(1, int(round(working.height * scale)))
            working = working.resize((new_width, new_height), Image.Resampling.LANCZOS)

        out = io.BytesIO()
        if normalized_fmt == "jpeg":
            if working.mode in ("RGBA", "LA", "P"):
                rgba = working.convert("RGBA")
                bg = Image.new("RGB", rgba.size, (255, 255, 255))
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
            working.save(out, format="PNG", optimize=True)
        else:
            raise ValueError(f"Unsupported screenshot format: {fmt!r}")
    return base64.b64encode(out.getvalue()).decode("ascii")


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
    try:
        raw_bytes = base64.b64decode(b64_data)
        if min_bytes is not None and len(raw_bytes) < min_bytes:
            with Image.open(io.BytesIO(raw_bytes)) as img:
                within_w = img.width <= max_width
                within_h = effective_max_height <= 0 or img.height <= effective_max_height
                if within_w and within_h:
                    return b64_data
        return encode_compressed_screenshot(
            raw_bytes,
            fmt="jpeg",
            quality=quality,
            max_width=max_width,
            max_height=effective_max_height if effective_max_height > 0 else None,
        )
    except Exception:
        return b64_data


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


def _compute_frame_path(frame: Any, main_frame: Any, fallback_idx: int) -> list[str]:
    """Build an ordered frame path from root down to `frame`."""
    segments: list[str] = []
    cur = frame
    guard = 0
    while cur is not None and cur is not main_frame and guard < 16:
        name = ""
        try:
            name = str(getattr(cur, "name", "") or "").strip()
        except Exception:
            name = ""
        if not name:
            try:
                name = str(getattr(cur, "url", "") or "").strip()
            except Exception:
                name = ""
        segments.append(name or f"frame_{fallback_idx}")
        try:
            cur = getattr(cur, "parent_frame", None)
        except Exception:
            break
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

    eval_arg = {
        "maxElements": max_elements,
        "pierceShadowDom": pierce_shadow_dom,
    }
    dom_data: dict[str, Any] = {}
    try:
        evaluated = page.evaluate(_DOM_EXTRACT_JS, eval_arg)
        if isinstance(evaluated, dict):
            dom_data = evaluated
    except Exception:
        dom_data = {}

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

    iframe_text_sections: list[str] = []
    if pierce_iframes:
        frames = getattr(page, "frames", None)
        main_frame = getattr(page, "main_frame", None)
        if isinstance(frames, Sequence):
            for idx, frame in enumerate(frames):
                if frame is main_frame:
                    continue
                if main_frame is None and getattr(frame, "parent_frame", None) is None:
                    continue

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

                frame_eval_arg = {
                    "maxElements": remaining_marks,
                    "pierceShadowDom": pierce_shadow_dom,
                }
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

                frame_path = _compute_frame_path(frame, main_frame, idx)
                if remaining_marks > 0:
                    _append_dom_elements(
                        marks,
                        frame_dom.get("elements") or [],
                        max_elements=max_elements,
                        offset_x=offset_x,
                        offset_y=offset_y,
                        frame_path=frame_path,
                    )

                frame_text = str(frame_dom.get("textExcerpt") or "").strip()
                if frame_text and frame_text not in text_excerpt:
                    frame_label = "/".join(frame_path)
                    section = (
                        f"[iframe: {frame_label}]\n{frame_text}" if frame_label else frame_text
                    )
                    if section not in iframe_text_sections:
                        iframe_text_sections.append(section)

    if iframe_text_sections:
        iframe_block = "\n\n".join(iframe_text_sections)[:4000]
        text_excerpt = f"{text_excerpt}\n\n{iframe_block}" if text_excerpt else iframe_block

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
