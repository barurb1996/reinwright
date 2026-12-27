"""Zero-bloat synchronous Appium 2 W3C WebDriver protocol client & offline `FakeMobileDriver`.

Speaks the standard W3C WebDriver + Appium 2 (`mobile:*`) HTTP protocol directly over
`httpx.Client` with zero third-party Appium or Selenium SDK dependencies, and satisfies
the `reinwright_mobile.protocols.MobileDriver` (and core `BrowserDriver`) protocols.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import logging
import re
import time
import warnings
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar

import httpx

from reinwright.redaction import redact_inline_secrets, redact_url
from reinwright.types import (
    ActionOutcome,
    ActionType,
    AgentAction,
    BoundingBox,
    ElementMark,
    NetworkRecord,
    PageSnapshot,
)
from reinwright_mobile.fakes import (
    FakeMobileDriver,
    _resolve_target_mark,
    _validate_deep_link_url,
    default_mobile_marks,
)
from reinwright_mobile.gestures import (
    W3C_KEY_CODES,
    build_backspace_actions,
    build_long_press_actions,
    build_pinch_actions,
    build_send_keys_actions,
    build_swipe_actions,
    build_tap_actions,
)
from reinwright_mobile.grounding import (
    MobileGrounding,
    _infer_viewport_from_xml,
    annotate_mobile_screenshot,
    draw_mobile_action_marker,
    extract_page_text_from_xml,
    extract_webview_bounds_from_xml,
)
from reinwright_mobile.reporter import _classify_mobile_log
from reinwright_mobile.types import (
    AppLogRecord,
    MobileDeviceConfig,
    MobilePlatform,
)
from reinwright_mobile.xml_safe import safe_parse_xml

_W3C_ELEMENT_KEY = "element-6066-11e4-a52e-4f735466cecf"

_RETRYABLE_TRANSPORT_ERRORS = (
    httpx.ConnectError,
    httpx.ReadTimeout,
    httpx.RemoteProtocolError,
)
_RETRYABLE_HTTP_STATUSES: frozenset[int] = frozenset({502, 503, 504})

_WEBVIEW_DOM_EXTRACT_JS = r"""(arg) => {
  const maxElements = (arg && typeof arg === 'object' && typeof arg.maxElements === 'number')
    ? Math.max(0, arg.maxElements)
    : 120;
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

  const vw = window.innerWidth || (document.documentElement && document.documentElement.clientWidth) || 390;
  const vh = window.innerHeight || (document.documentElement && document.documentElement.clientHeight) || 844;

  const escapeCss = (val) => {
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
      return CSS.escape(val);
    }
    return String(val).replace(/([^a-zA-Z0-9_-])/g, '\\$1');
  };

  const queryRoot = (el) => {
    const root = el && el.getRootNode ? el.getRootNode() : document;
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
    for (const attr of ['data-testid', 'data-test-id', 'data-test']) {
      const v = el.getAttribute(attr);
      if (v) {
        const sel = `[${attr}="${escapeCss(v)}"]`;
        try {
          if (rootNode.querySelectorAll(sel).length === 1) return sel;
        } catch (e) {}
      }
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
    while (cur && cur.nodeType === 1 && cur !== document.body && depth < 5) {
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
    const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
    if (labelledBy) {
      const texts = [];
      for (const refId of labelledBy.split(/\s+/)) {
        if (!refId) continue;
        try {
          const refEl = (rootNode.querySelector && rootNode.querySelector('#' + escapeCss(refId)))
            || document.getElementById(refId);
          if (refEl) {
            const t = (refEl.innerText || refEl.textContent || '').replace(/\s+/g, ' ').trim();
            if (t) texts.push(t);
          }
        } catch (e) {}
      }
      if (texts.length > 0) return texts.join(' ');
    }
    if (el.id) {
      try {
        const lbl = (rootNode.querySelector && rootNode.querySelector(`label[for="${escapeCss(el.id)}"]`))
          || document.querySelector(`label[for="${escapeCss(el.id)}"]`);
        if (lbl && lbl.innerText) return lbl.innerText.trim();
      } catch (e) {}
    }
    const parentLabel = typeof el.closest === 'function' ? el.closest('label') : null;
    if (parentLabel && parentLabel.innerText) return parentLabel.innerText.trim();
    return '';
  };

  const seen = new Set();
  const candidates = [];
  const walk = (root, inShadow) => {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    for (const el of root.querySelectorAll(INTERACTIVE_SELECTOR)) {
      if (!seen.has(el)) {
        seen.add(el);
        candidates.push({ el, inShadow });
      }
    }
    if (pierceShadowDom) {
      for (const node of root.querySelectorAll('*')) {
        if (node.shadowRoot) walk(node.shadowRoot, true);
      }
    }
  };
  walk(document, false);

  const elements = [];
  const offscreenSummary = [];
  for (const entry of candidates) {
    if (elements.length >= maxElements && offscreenSummary.length >= 6) break;
    const el = entry.el;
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

    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role') || '';
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    const placeholder = (el.getAttribute('placeholder') || '').trim();
    const inputType = (tag === 'input' || tag === 'button')
      ? (el.getAttribute('type') || el.type || '')
      : '';
    const href = tag === 'a' ? (el.getAttribute('href') || '') : '';
    const rawText = tag === 'select'
      ? ''
      : (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 120);
    const labelText = getLabelText(el).replace(/\s+/g, ' ').trim().slice(0, 120);
    const titleAttr = (el.getAttribute('title') || '').trim();
    const altAttr = (el.getAttribute('alt') || '').trim();
    const name = (ariaLabel || labelText || rawText || titleAttr || altAttr).slice(0, 120);
    const disabled = Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true');

    const isBelow = rect.top >= vh;
    const isAbove = rect.bottom <= 0;
    const isHorizInView = rect.right > 0 && rect.left < vw;
    if (isBelow || isAbove) {
      if (isHorizInView && !disabled && offscreenSummary.length < 6 && name) {
        const dir = isBelow ? 'BELOW VIEWPORT' : 'ABOVE VIEWPORT';
        offscreenSummary.push(`OFF-SCREEN ${dir}: <${tag}> "${name.slice(0, 80)}"`);
      }
      continue;
    }
    if (!isHorizInView || elements.length >= maxElements) continue;

    let value = '';
    const options = [];
    if (tag === 'input' || tag === 'textarea') {
      value = inputType.toLowerCase() === 'password' ? '' : String(el.value || '').slice(0, 120);
    } else if (tag === 'select') {
      const sel = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      value = sel ? String(sel.text || sel.value || '').slice(0, 120) : '';
      if (el.options) {
        const lim = Math.min(el.options.length, 50);
        for (let i = 0; i < lim; i += 1) {
          const opt = el.options[i];
          options.push({
            value: String(opt.value || '').slice(0, 120),
            text: String(opt.text || '').replace(/\s+/g, ' ').trim().slice(0, 120),
            selected: Boolean(opt.selected),
          });
        }
      }
    }

    const visLeft = Math.max(0, rect.left);
    const visTop = Math.max(0, rect.top);
    const visRight = Math.min(vw, rect.right);
    const visBottom = Math.min(vh, rect.bottom);
    if (visRight - visLeft < 2 || visBottom - visTop < 2) continue;

    elements.push({
      tag,
      role,
      name,
      text: rawText,
      placeholder,
      aria_label: ariaLabel,
      input_type: inputType,
      href,
      value,
      options,
      selector: buildSelector(el),
      bbox: {
        x: visLeft,
        y: visTop,
        width: visRight - visLeft,
        height: visBottom - visTop,
      },
      disabled,
      visible: true,
      in_shadow_dom: entry.inShadow,
    });
  }

  const textExcerpt = document.body && document.body.innerText
    ? document.body.innerText.replace(/\n{3,}/g, '\n\n').trim().slice(0, 4000)
    : '';

  return {
    viewportWidth: vw,
    viewportHeight: vh,
    url: (typeof window !== 'undefined' && window.location) ? String(window.location.href || '') : '',
    title: String(document.title || ''),
    textExcerpt,
    elements,
    offscreenSummary,
  };
}"""

_WEBVIEW_DOM_EXTRACT_SCRIPT = f"return ({_WEBVIEW_DOM_EXTRACT_JS})(arguments[0]);"
_WEBVIEW_PAGE_TEXT_SCRIPT = (
    "return (document.body && document.body.innerText) ? document.body.innerText : '';"
)
_WEBVIEW_LOCAL_STORAGE_SCRIPT = (
    "const out = {};"
    "try {"
    "  for (let i = 0; i < window.localStorage.length; i++) {"
    "    const key = window.localStorage.key(i);"
    "    if (key !== null) out[key] = String(window.localStorage.getItem(key) ?? '');"
    "  }"
    "} catch (e) {}"
    "return out;"
)

_validate_mobile_deep_link_url = _validate_deep_link_url

_LOGCAT_LINE_RE = re.compile(
    r"^(?:(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\d+\s+\d+\s+)?([VDIWEFA])[/\s]+([^:(]+?)(?:\(\s*\d+\))?:\s*(.*)$"
)
_LOGCAT_LEVEL_MAP: dict[str, str] = {
    "V": "VERBOSE",
    "D": "DEBUG",
    "I": "INFO",
    "W": "WARN",
    "E": "ERROR",
    "F": "FATAL",
    "A": "FATAL",
}
_IOS_SYSLOG_LINE_RE = re.compile(
    r"^(?:([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{4}|Z)?)\s+)?"
    r"(?:\S+\s+)?([A-Za-z0-9_.-]+)(?:\([^)]*\))?\[\d+(?::\d+)?\](?:\s*<([A-Za-z]+)>)?:\s*(.*)$"
)
_IOS_SYSLOG_LEVEL_MAP: dict[str, str] = {
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "DEFAULT": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "CRIT": "FATAL",
    "CRITICAL": "FATAL",
    "FAULT": "FATAL",
    "ALERT": "FATAL",
    "EMERG": "FATAL",
    "EMERGENCY": "FATAL",
}

_SLUG_RE = re.compile(r"[^a-z0-9]+")

_DEFAULT_FALLBACK_BACKSPACES = 16


@dataclass(frozen=True)
class _MobileActionContext:
    """Resolved execution context passed to `AppiumW3CDriver` action dispatch handlers."""

    sid: str
    viewport_width: int
    viewport_height: int
    action: AgentAction
    marks: Sequence[ElementMark]
    mark: ElementMark | None
    target_x: float | None
    target_y: float | None
    target_desc: str


def _normalize_webview_options(raw_options: Any) -> list[dict[str, str | bool]]:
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


def _append_webview_dom_elements(
    marks: list[ElementMark],
    elements_raw: Sequence[Any],
    *,
    max_elements: int,
) -> None:
    """Convert raw WebView JS element dicts into sequentially numbered `ElementMark` objects."""
    for item in elements_raw:
        if len(marks) >= max_elements:
            break
        if not isinstance(item, dict):
            continue
        bbox_raw = item.get("bbox") or {}
        if not isinstance(bbox_raw, dict):
            continue
        try:
            bbox = BoundingBox(
                x=float(bbox_raw.get("x", 0.0)),
                y=float(bbox_raw.get("y", 0.0)),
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
                    in_shadow_dom=bool(item.get("in_shadow_dom", False)),
                    options=_normalize_webview_options(item.get("options")),
                    context=str(item.get("context") or "")[:80],
                )
            )
        except Exception as exc:
            logging.getLogger(__name__).debug("Skipping malformed WebView element mark: %s", exc)
            continue


def _parse_log_entry(raw: Any, platform: MobilePlatform) -> AppLogRecord:
    """Convert a raw Appium 2 `mobile: getLogs` or broadcast log entry into an `AppLogRecord`."""
    if isinstance(raw, AppLogRecord):
        return raw
    if isinstance(raw, dict):
        ts_val = raw.get("timestamp", "")
        timestamp = str(ts_val) if ts_val is not None else ""
        level = str(raw.get("level") or "INFO").upper()
        tag = str(raw.get("tag") or "")
        message = str(raw.get("message") or "")
        if not tag and message:
            if platform == MobilePlatform.ANDROID:
                m = _LOGCAT_LINE_RE.match(message.strip())
                if m:
                    if not timestamp and m.group(1):
                        timestamp = m.group(1).strip()
                    level = _LOGCAT_LEVEL_MAP.get(m.group(2), level)
                    tag = m.group(3).strip()
                    message = m.group(4).strip()
            elif platform == MobilePlatform.IOS:
                m = _IOS_SYSLOG_LINE_RE.match(message.strip())
                if m:
                    if not timestamp and m.group(1):
                        timestamp = m.group(1).strip()
                    tag = m.group(2).strip()
                    if m.group(3):
                        level = _IOS_SYSLOG_LEVEL_MAP.get(m.group(3).upper(), level)
                    message = m.group(4).strip()
        return AppLogRecord(
            timestamp=timestamp,
            level=level,
            tag=tag,
            message=message,
            platform=platform,
        )
    text = str(raw).strip()
    if platform == MobilePlatform.ANDROID:
        m = _LOGCAT_LINE_RE.match(text)
        if m:
            return AppLogRecord(
                timestamp=(m.group(1) or "").strip(),
                level=_LOGCAT_LEVEL_MAP.get(m.group(2), "INFO"),
                tag=m.group(3).strip(),
                message=m.group(4).strip(),
                platform=platform,
            )
    elif platform == MobilePlatform.IOS:
        m = _IOS_SYSLOG_LINE_RE.match(text)
        if m:
            raw_lvl = (m.group(3) or "INFO").upper()
            return AppLogRecord(
                timestamp=(m.group(1) or "").strip(),
                level=_IOS_SYSLOG_LEVEL_MAP.get(raw_lvl, raw_lvl),
                tag=m.group(2).strip(),
                message=m.group(4).strip(),
                platform=platform,
            )
    return AppLogRecord(
        timestamp="",
        level="INFO",
        tag="",
        message=text,
        platform=platform,
    )


def _slugify_screen_name(raw: str) -> str:
    """Turn a screen/navigation title into a compact URL-safe slug."""
    cleaned = _SLUG_RE.sub("-", raw.strip().lower()).strip("-")
    return cleaned[:32] if cleaned else "screen"


def _compute_ios_screen_suffix(xml_source: str) -> str:
    """Compute a deterministic `<view_slug>-<hash8>` screen suffix from iOS XCUITest XML."""
    stripped = xml_source.strip()
    if not stripped:
        return ""
    try:
        root = safe_parse_xml(stripped)
    except Exception:
        digest = hashlib.sha256(stripped.encode("utf-8")).hexdigest()[:8]
        return f"screen-{digest}"

    nav_title = ""
    fallback_title = ""
    signature_parts: list[str] = []

    for elem in root.iter():
        attrs = elem.attrib
        elem_type = (attrs.get("type") or elem.tag or "").strip()
        if elem_type in ("XCUIElementTypeKeyboard", "XCUIElementTypeStatusBar"):
            continue
        visible_raw = attrs.get("visible")
        if visible_raw is not None and visible_raw.strip().lower() in ("false", "0", "no"):
            continue
        name = (attrs.get("name") or "").strip()
        label = (attrs.get("label") or "").strip()

        if elem_type == "XCUIElementTypeNavigationBar" and not nav_title:
            nav_title = label or name
            if not nav_title:
                for child in elem:
                    c_attrs = child.attrib
                    c_title = (c_attrs.get("label") or c_attrs.get("name") or "").strip()
                    if c_title:
                        nav_title = c_title
                        break
        elif (
            elem_type == "XCUIElementTypeStaticText"
            and not fallback_title
            and (label or name)
        ):
            candidate = label or name
            if len(candidate) <= 64:
                fallback_title = candidate

        if elem_type not in ("AppiumAUT", "XCUIElementTypeApplication", "XCUIElementTypeWindow"):
            signature_parts.append(f"{elem_type}|{name}|{label}")

    fingerprint = "\n".join(signature_parts) if signature_parts else stripped
    digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:8]
    slug = _slugify_screen_name(nav_title or fallback_title or "screen")
    return f"{slug}-{digest}"


def _parse_display_size(raw: Any) -> tuple[int, int] | None:
    """Parse Appium `deviceScreenSize` / `realDisplaySize` (`'1080x2400'` or `{'width', 'height'}`)."""
    if isinstance(raw, str) and "x" in raw.lower():
        parts = raw.lower().split("x", 1)
        with contextlib.suppress(ValueError):
            sw, sh = int(parts[0].strip()), int(parts[1].strip())
            if sw > 0 and sh > 0:
                return (sw, sh)
    elif isinstance(raw, dict):
        w_val = raw.get("width")
        h_val = raw.get("height")
        if (
            isinstance(w_val, (int, float))
            and not isinstance(w_val, bool)
            and isinstance(h_val, (int, float))
            and not isinstance(h_val, bool)
        ):
            sw, sh = int(round(w_val)), int(round(h_val))
            if sw > 0 and sh > 0:
                return (sw, sh)
    return None


class AppiumW3CDriver:
    """Zero-bloat synchronous Appium 2 W3C WebDriver client implementing `MobileDriver`."""

    def __init__(
        self,
        config: MobileDeviceConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 60.0,
        auto_start: bool = True,
        annotate_som: bool = True,
        include_screenshots: bool = True,
        capture_action_screenshots: bool = False,
        max_elements: int = 120,
        max_retries: int = 2,
        retry_backoff_s: float = 0.05,
        focus_timeout_s: float = 0.5,
        focus_poll_interval_s: float = 0.05,
        max_log_buffer: int = 2000,
    ) -> None:
        self._config = config
        self._client = httpx.Client(
            base_url=config.appium_url.rstrip("/"),
            transport=transport,
            timeout=timeout,
        )
        self._annotate_som = annotate_som
        self._include_screenshots = include_screenshots
        self._capture_action_screenshots = capture_action_screenshots
        self._grounding = MobileGrounding(platform=config.platform, max_elements=max_elements)
        self._max_retries = max(0, int(max_retries))
        self._retry_backoff_s = max(0.0, float(retry_backoff_s))
        self._focus_timeout_s = max(0.0, float(focus_timeout_s))
        self._focus_poll_interval_s = max(0.0, float(focus_poll_interval_s))
        self._max_log_buffer = max(1, int(max_log_buffer))

        self._session_id: str | None = None
        self._closed = False
        self._current_context = "NATIVE_APP"
        self._resolved_app_package: str | None = config.app_package
        self._resolved_app_activity: str | None = config.app_activity
        self._resolved_bundle_id: str | None = config.bundle_id
        self._display_density: float | None = None
        self._display_density_probed: bool = False
        self._pixel_ratio: float | None = None
        self._device_screen_size: tuple[int, int] | None = None
        self._last_url = self._default_app_url()
        self._last_source = ""
        self._last_native_source = ""
        self._last_native_viewport: tuple[int, int] | None = None
        self._webview_overlay_rect: tuple[float, float, float | None, float | None] | None = None
        self._last_viewport: tuple[int, int] = (
            (390, 844) if config.platform == MobilePlatform.IOS else (1080, 1920)
        )

        self._network_callbacks: list[Callable[[NetworkRecord], None]] = []
        self._console_callbacks: list[Callable[[str], None]] = []
        self._page_error_callbacks: list[Callable[[str], None]] = []
        self._log_buffer: deque[AppLogRecord] = deque(maxlen=self._max_log_buffer)
        self._incident_log_buffer: deque[AppLogRecord] = deque(maxlen=200)
        self._seen_log_counts: dict[tuple[str, str, str, str], int] = {}
        self._logs_broadcasting = False

        if auto_start:
            self.start_session()

    def _default_app_url(self) -> str:
        if self._config.platform == MobilePlatform.IOS:
            app_ref = self._resolved_bundle_id or self._config.bundle_id or self._config.device_name or "app"
            return f"ios://{app_ref}"
        pkg = self._resolved_app_package or self._config.app_package or self._config.device_name or "app"
        act_raw = self._resolved_app_activity or self._config.app_activity
        act = f"/{act_raw.lstrip('/')}" if act_raw else ""
        return f"android://{pkg}{act}"

    @property
    def viewport_size(self) -> dict[str, int]:
        """Logical viewport dimensions `{"width": w, "height": h}` matching Playwright's shape."""
        return {"width": int(self._last_viewport[0]), "height": int(self._last_viewport[1])}

    @property
    def display_density(self) -> float | None:
        """Display density multiplier (`px / density = dp`), probed once on Android via `mobile: deviceInfo`."""
        if self._display_density_probed:
            return self._display_density
        self._display_density_probed = True
        if self._config.platform != MobilePlatform.ANDROID or self._session_id is None:
            return None
        with contextlib.suppress(Exception):
            info = self._request_json(
                "POST",
                f"/session/{self._session_id}/execute/sync",
                json_body={"script": "mobile: deviceInfo", "args": []},
            )
            if isinstance(info, dict):
                val = info.get("displayDensity")
                if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
                    raw_dpi = float(val)
                    # Android reports DPI (e.g. 420 -> 2.625x); treat values <= 10 as already a density factor.
                    self._display_density = raw_dpi / 160.0 if raw_dpi > 10.0 else raw_dpi
                if self._device_screen_size is None:
                    parsed_size = _parse_display_size(info.get("realDisplaySize"))
                    if parsed_size is not None:
                        self._device_screen_size = parsed_size
                        self._last_viewport = parsed_size
        return self._display_density

    @property
    def platform(self) -> MobilePlatform:
        """Target mobile platform (`ANDROID`, `IOS`, or `WEB`)."""
        return self._config.platform

    @property
    def config(self) -> MobileDeviceConfig:
        """Configuration used to initialize this Appium session."""
        return self._config

    @property
    def session_id(self) -> str | None:
        """Active W3C Appium session identifier, or `None` if not started/closed."""
        return self._session_id

    @property
    def current_context(self) -> str:
        """Currently active Appium context name (e.g. `NATIVE_APP` or `WEBVIEW_*`)."""
        return self._current_context

    def _build_capabilities(self) -> dict[str, Any]:
        platform_name = "iOS" if self._config.platform == MobilePlatform.IOS else "Android"
        automation = self._config.automation_name or (
            "XCUITest" if self._config.platform == MobilePlatform.IOS else "UiAutomator2"
        )
        always_match: dict[str, Any] = {
            "platformName": platform_name,
            "appium:automationName": automation,
            "appium:noReset": self._config.no_reset,
            "appium:orientation": self._config.orientation,
        }
        if self._config.device_name:
            always_match["appium:deviceName"] = self._config.device_name
        if self._config.udid:
            always_match["appium:udid"] = self._config.udid
        if self._config.app_path:
            always_match["appium:app"] = self._config.app_path
        if self._config.app_package:
            always_match["appium:appPackage"] = self._config.app_package
        if self._config.app_activity:
            always_match["appium:appActivity"] = self._config.app_activity
        if self._config.bundle_id:
            always_match["appium:bundleId"] = self._config.bundle_id
        if self._config.capabilities_extra:
            always_match.update(self._config.capabilities_extra)
        return {"capabilities": {"alwaysMatch": always_match}}

    @staticmethod
    def _extract_w3c_error(resp: httpx.Response) -> tuple[str, str]:
        """Extract `(error_code, message)` from a W3C WebDriver JSON error response."""
        with contextlib.suppress(Exception):
            body = resp.json()
            val = body.get("value") if isinstance(body, dict) else None
            if isinstance(val, dict):
                err = str(val.get("error") or "").strip()
                msg = str(val.get("message") or "").strip()
                return err, msg
        return "", ""

    @classmethod
    def _is_stale_element_error(cls, exc: httpx.HTTPStatusError) -> bool:
        """Return True when an HTTP error represents W3C `stale element reference`."""
        err, msg = cls._extract_w3c_error(exc.response)
        combined = f"{err} {msg} {exc}".lower()
        return err.lower() == "stale element reference" or "stale element" in combined

    @classmethod
    def _is_unsupported_command_error(cls, exc: httpx.HTTPStatusError) -> bool:
        """Return True only when an Appium `mobile:*` command is genuinely unsupported."""
        if cls._is_stale_element_error(exc):
            return False
        err, msg = cls._extract_w3c_error(exc.response)
        err_low = err.lower()
        msg_low = msg.lower()
        # Never treat live session, missing element, or invalid state failures as unsupported.
        if err_low in (
            "invalid session id",
            "no such element",
            "stale element reference",
            "invalid element state",
            "session not created",
            "timeout",
            "script timeout",
        ):
            return False
        if exc.response.status_code in (405, 501):
            return True
        if exc.response.status_code == 404:
            if not err_low and not msg_low:
                return True
            if err_low in ("unknown command", "unknown method", "unsupported operation", "unsupported"):
                return True
            return any(
                token in f"{err_low} {msg_low}"
                for token in (
                    "unknown command",
                    "unknown method",
                    "not implemented",
                    "unsupported",
                    "unrecognized",
                )
            )
        return err_low in (
            "unknown command",
            "unknown method",
            "unsupported operation",
            "unsupported",
        ) or any(
            token in f"{err_low} {msg_low}"
            for token in (
                "unknown command",
                "unknown method",
                "not implemented",
                "unsupported",
            )
        )

    @classmethod
    def _is_keyboard_not_present_error(cls, exc: httpx.HTTPStatusError) -> bool:
        """Return True when `mobile: hideKeyboard` failed only because no keyboard is shown."""
        err, msg = cls._extract_w3c_error(exc.response)
        combined = f"{err} {msg} {exc}".lower()
        if "keyboard" not in combined:
            return False
        return any(
            phrase in combined
            for phrase in (
                "not present",
                "not shown",
                "not visible",
                "not open",
                "not displayed",
                "no keyboard",
                "already hidden",
                "cannot be hidden",
                "cannot hide",
                "unable to hide",
            )
        )

    @classmethod
    def _raise_for_w3c_status(cls, resp: httpx.Response) -> None:
        if resp.is_success:
            return
        detail = ""
        err, msg = cls._extract_w3c_error(resp)
        safe_err = redact_inline_secrets(err) if err else ""
        safe_msg = redact_inline_secrets(msg) if msg else ""
        if safe_err and safe_msg:
            detail = f" [W3C {safe_err}: {safe_msg}]"
        elif safe_msg or safe_err:
            detail = f" [W3C {safe_msg or safe_err}]"
        safe_url = redact_url(str(resp.request.url))
        raise httpx.HTTPStatusError(
            f"Appium HTTP {resp.status_code} for {resp.request.method} {safe_url}{detail}",
            request=resp.request,
            response=resp,
        )

    def _send_with_retry(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Send an HTTP request with bounded exponential backoff on transient transport/5xx errors."""
        attempts = self._max_retries + 1
        last_resp: httpx.Response | None = None
        for attempt in range(attempts):
            try:
                resp = self._client.request(method, path, json=json_body)
            except _RETRYABLE_TRANSPORT_ERRORS:
                if attempt + 1 >= attempts:
                    raise
                if self._retry_backoff_s > 0.0:
                    time.sleep(self._retry_backoff_s * (2**attempt))
                continue

            last_resp = resp
            if resp.status_code in _RETRYABLE_HTTP_STATUSES and attempt + 1 < attempts:
                if self._retry_backoff_s > 0.0:
                    time.sleep(self._retry_backoff_s * (2**attempt))
                continue
            return resp
        if last_resp is None:  # pragma: no cover - loop always returns or raises
            raise RuntimeError(f"Appium request {method} {path} produced no response")
        return last_resp

    def start_session(self) -> str:
        """Create a new W3C Appium session via `POST /session` and return its session ID."""
        if self._session_id is not None:
            return self._session_id
        payload = self._build_capabilities()
        resp = self._send_with_retry("POST", "/session", json_body=payload)
        self._raise_for_w3c_status(resp)
        body = resp.json()
        value = body.get("value") if isinstance(body, dict) else None
        sid = (
            (value.get("sessionId") if isinstance(value, dict) else None)
            or (body.get("sessionId") if isinstance(body, dict) else None)
        )
        if not sid or not isinstance(sid, str):
            safe_body = redact_inline_secrets(repr(body))
            raise RuntimeError(f"Appium POST /session response missing sessionId: {safe_body}")
        self._session_id = sid
        self._closed = False
        caps = value.get("capabilities") if isinstance(value, dict) else None
        if isinstance(caps, dict):
            cap_pkg = caps.get("appPackage") or caps.get("appium:appPackage")
            cap_act = caps.get("appActivity") or caps.get("appium:appActivity")
            cap_bundle = caps.get("bundleId") or caps.get("appium:bundleId")
            if not self._resolved_app_package and isinstance(cap_pkg, str) and cap_pkg.strip():
                self._resolved_app_package = cap_pkg.strip()
            if not self._resolved_app_activity and isinstance(cap_act, str) and cap_act.strip():
                self._resolved_app_activity = cap_act.strip()
            if not self._resolved_bundle_id and isinstance(cap_bundle, str) and cap_bundle.strip():
                self._resolved_bundle_id = cap_bundle.strip()
            cap_pixel_ratio = caps.get("pixelRatio")
            if (
                isinstance(cap_pixel_ratio, (int, float))
                and not isinstance(cap_pixel_ratio, bool)
                and cap_pixel_ratio > 0
            ):
                self._pixel_ratio = float(cap_pixel_ratio)
            cap_density = caps.get("pixelRatio") or caps.get("deviceDensity")
            if (
                isinstance(cap_density, (int, float))
                and not isinstance(cap_density, bool)
                and cap_density > 0
            ):
                self._display_density = (
                    float(cap_density) / 160.0 if float(cap_density) > 10.0 else float(cap_density)
                )
                self._display_density_probed = True
            parsed_screen = _parse_display_size(caps.get("deviceScreenSize"))
            if parsed_screen is not None:
                self._device_screen_size = parsed_screen
                self._last_viewport = parsed_screen
            self._last_url = self._default_app_url()
        return sid

    def _ensure_session(self) -> str:
        if self._closed:
            raise RuntimeError("AppiumW3CDriver session has already been closed")
        if self._session_id is None:
            return self.start_session()
        return self._session_id

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        resp = self._send_with_retry(method, path, json_body=json_body)
        self._raise_for_w3c_status(resp)
        if not resp.content:
            return None
        try:
            body = resp.json()
        except ValueError:
            return None
        if isinstance(body, dict) and "value" in body:
            return body["value"]
        return body

    # -- BrowserDriver / MobileDriver core methods ---------------------------

    def page_source(self) -> str:
        """Fetch raw XML view hierarchy (or WebView HTML) via `GET /session/{id}/source`."""
        sid = self._ensure_session()
        value = self._request_json("GET", f"/session/{sid}/source")
        source = str(value or "")
        self._last_source = source
        if not self._current_context.upper().startswith("WEBVIEW"):
            self._last_native_source = source
        return source

    def _capture_raw_screenshot(self) -> bytes | None:
        sid = self._ensure_session()
        value = self._request_json("GET", f"/session/{sid}/screenshot")
        if not value or not isinstance(value, str):
            return None
        return base64.b64decode(value)

    def _refresh_current_context(self) -> str:
        """Query W3C `GET /session/{id}/context` when supported, keeping tracked state as fallback."""
        if self._session_id is not None:
            with contextlib.suppress(Exception):
                resp = self._client.get(f"/session/{self._session_id}/context")
                if resp.status_code == 200 and resp.content:
                    body = resp.json()
                    val = body.get("value") if isinstance(body, dict) else body
                    if isinstance(val, str) and val.strip():
                        self._current_context = val.strip()
        return self._current_context

    def _is_webview_context(self, *, refresh: bool = False) -> bool:
        """Return True when the active Appium context is a `WEBVIEW_*` context."""
        ctx = self._refresh_current_context() if refresh else self._current_context
        return ctx.upper().startswith("WEBVIEW")

    def _resolve_webview_overlay_rect(
        self,
        screenshot_png: bytes | None,
    ) -> tuple[float, float, float | None, float | None]:
        """Compute `(offset_x, offset_y, content_width, content_height)` in screenshot pixels."""
        if not self._last_native_source or screenshot_png is None:
            return (0.0, 0.0, None, None)
        wv_bounds = extract_webview_bounds_from_xml(
            self._last_native_source,
            platform=self._config.platform,
        )
        if wv_bounds is None:
            return (0.0, 0.0, None, None)

        img_w = 0
        img_h = 0
        with contextlib.suppress(Exception):
            from PIL import Image

            with Image.open(io.BytesIO(screenshot_png)) as img:
                img_w, img_h = img.width, img.height
        if img_w <= 0 or img_h <= 0:
            return (wv_bounds.x, wv_bounds.y, wv_bounds.width, wv_bounds.height)

        native_w = 0.0
        native_h = 0.0
        if self._last_native_viewport is not None:
            native_w = float(self._last_native_viewport[0])
            native_h = float(self._last_native_viewport[1])
        elif self._config.platform == MobilePlatform.IOS:
            inferred_ios = _infer_viewport_from_xml(
                self._last_native_source,
                MobilePlatform.IOS,
            )
            if inferred_ios is not None:
                native_w, native_h = float(inferred_ios[0]), float(inferred_ios[1])
            elif self._pixel_ratio is not None and self._pixel_ratio > 0.0:
                native_w = float(img_w) / self._pixel_ratio
                native_h = float(img_h) / self._pixel_ratio
            else:
                native_w, native_h = float(img_w), float(img_h)
        elif self._device_screen_size is not None:
            native_w = float(self._device_screen_size[0])
            native_h = float(self._device_screen_size[1])
        else:
            native_w, native_h = float(img_w), float(img_h)

        # Guard against Chromedriver returning a WebView-only screenshot (without native
        # status bar / app bar): do not double-offset when image already matches WebView rect.
        if (wv_bounds.x > 0.0 or wv_bounds.y > 0.0) and wv_bounds.width > 0.0 and wv_bounds.height > 0.0:
            exact_wv_dims = (
                abs(img_w - wv_bounds.width) <= 4.0 and abs(img_h - wv_bounds.height) <= 4.0
            )
            wv_ratio = wv_bounds.width / wv_bounds.height
            img_ratio = img_w / float(img_h)
            cropped_to_wv = (
                native_h > 0.0
                and img_h < native_h * 0.95
                and abs(img_ratio - wv_ratio) <= 0.12
                and abs(img_ratio - (native_w / native_h)) > 0.12
            )
            if exact_wv_dims or cropped_to_wv:
                return (0.0, 0.0, None, None)

        scale_x = (img_w / native_w) if native_w > 0.0 else 1.0
        scale_y = (img_h / native_h) if native_h > 0.0 else 1.0

        ox = max(0.0, min(float(img_w - 1), wv_bounds.x * scale_x))
        oy = max(0.0, min(float(img_h - 1), wv_bounds.y * scale_y))
        cw = max(1.0, min(float(img_w) - ox, wv_bounds.width * scale_x))
        ch = max(1.0, min(float(img_h) - oy, wv_bounds.height * scale_y))
        return (ox, oy, cw, ch)

    def _snapshot_webview(
        self,
        sid: str,
        *,
        include_screenshot: bool,
        annotate_som: bool,
    ) -> PageSnapshot:
        """Extract a DOM-grounded `PageSnapshot` inside a `WEBVIEW_*` context via `/execute/sync`."""
        dom_data: dict[str, Any] = {}
        try:
            evaluated = self._request_json(
                "POST",
                f"/session/{sid}/execute/sync",
                json_body={
                    "script": _WEBVIEW_DOM_EXTRACT_SCRIPT,
                    "args": [
                        {
                            "maxElements": self._grounding.max_elements,
                            "pierceShadowDom": True,
                        }
                    ],
                },
            )
            if isinstance(evaluated, dict):
                dom_data = evaluated
        except Exception:
            dom_data = {}

        marks: list[ElementMark] = []
        raw_elements = dom_data.get("elements")
        if isinstance(raw_elements, Sequence) and not isinstance(raw_elements, (str, bytes)):
            _append_webview_dom_elements(
                marks,
                raw_elements,
                max_elements=self._grounding.max_elements,
            )

        text_excerpt = str(dom_data.get("textExcerpt") or "")
        raw_offscreen = dom_data.get("offscreenSummary") or []
        offscreen_summary: list[str] = (
            [str(item) for item in raw_offscreen if isinstance(item, str) and item.strip()]
            if isinstance(raw_offscreen, Sequence) and not isinstance(raw_offscreen, (str, bytes))
            else []
        )

        screenshot_png = self._capture_raw_screenshot() if include_screenshot else None

        raw_vw = int(dom_data.get("viewportWidth") or 0)
        raw_vh = int(dom_data.get("viewportHeight") or 0)
        vw = raw_vw if raw_vw > 0 else 0
        vh = raw_vh if raw_vh > 0 else 0
        if (vw <= 0 or vh <= 0) and screenshot_png:
            with contextlib.suppress(Exception):
                from PIL import Image

                with Image.open(io.BytesIO(screenshot_png)) as img:
                    vw = vw or img.width
                    vh = vh or img.height
        if vw <= 0:
            vw = self._last_viewport[0]
        if vh <= 0:
            vh = self._last_viewport[1]

        ox, oy, cw, ch = self._resolve_webview_overlay_rect(screenshot_png)
        self._webview_overlay_rect = (ox, oy, cw, ch)

        screenshot_b64 = PageSnapshot.encode_png(screenshot_png)
        annotated_b64: str | None = None
        if screenshot_png is not None:
            if annotate_som and marks:
                try:
                    annotated_png = annotate_mobile_screenshot(
                        screenshot_png,
                        marks,
                        viewport_width=vw,
                        viewport_height=vh,
                        offset_x=ox,
                        offset_y=oy,
                        content_width=cw,
                        content_height=ch,
                    )
                    annotated_b64 = PageSnapshot.encode_png(annotated_png)
                except Exception:
                    annotated_b64 = screenshot_b64
            else:
                annotated_b64 = screenshot_b64

        url = self.current_url() or str(dom_data.get("url") or "")
        title = self.title() or str(dom_data.get("title") or "")
        self._last_viewport = (vw, vh)
        return PageSnapshot(
            url=url,
            title=title,
            viewport_width=vw,
            viewport_height=vh,
            marks=marks,
            offscreen_summary=offscreen_summary,
            text_excerpt=text_excerpt,
            screenshot_b64=screenshot_b64,
            annotated_screenshot_b64=annotated_b64,
        )

    def snapshot(
        self,
        *,
        include_screenshot: bool | None = None,
        annotate_som: bool | None = None,
    ) -> PageSnapshot:
        """Capture native XML or WebView JS DOM + screenshot and build a grounded `PageSnapshot`."""
        resolved_screenshot = (
            self._include_screenshots if include_screenshot is None else include_screenshot
        )
        resolved_som = self._annotate_som if annotate_som is None else annotate_som

        sid = self._ensure_session()
        if self._is_webview_context(refresh=True):
            return self._snapshot_webview(
                sid,
                include_screenshot=resolved_screenshot,
                annotate_som=resolved_som,
            )

        xml_source = self.page_source()
        screenshot_png = self._capture_raw_screenshot() if resolved_screenshot else None

        vw_arg: int | None = None
        vh_arg: int | None = None
        if self._device_screen_size is not None and screenshot_png is None:
            raw_w, raw_h = self._device_screen_size
            if self._config.platform == MobilePlatform.IOS:
                if self._pixel_ratio is not None and self._pixel_ratio > 1.0:
                    vw_arg = int(round(raw_w / self._pixel_ratio))
                    vh_arg = int(round(raw_h / self._pixel_ratio))
            else:
                vw_arg, vh_arg = raw_w, raw_h

        snap = self._grounding.build_snapshot(
            xml_source=xml_source,
            screenshot_png=screenshot_png,
            url=self.current_url(),
            title=self.title(),
            platform=self._config.platform,
            annotate_som=resolved_som,
            viewport_width=vw_arg,
            viewport_height=vh_arg,
            scale_factor=self._pixel_ratio,
        )
        self._last_viewport = (snap.viewport_width, snap.viewport_height)
        self._last_native_viewport = self._last_viewport
        self._webview_overlay_rect = None
        return snap

    def _perform_w3c_actions(self, actions: list[dict[str, Any]]) -> None:
        if not actions:
            return
        sid = self._ensure_session()
        self._request_json("POST", f"/session/{sid}/actions", json_body={"actions": actions})

    def _w3c_tap(self, x: float, y: float) -> None:
        self._perform_w3c_actions(build_tap_actions(x, y))

    def _w3c_long_press(self, x: float, y: float, *, duration_ms: int = 800) -> None:
        self._perform_w3c_actions(build_long_press_actions(x, y, duration_ms=duration_ms))

    def _w3c_swipe(
        self,
        start_x: float,
        start_y: float,
        end_x: float,
        end_y: float,
        *,
        duration_ms: int = 400,
    ) -> None:
        self._perform_w3c_actions(
            build_swipe_actions(start_x, start_y, end_x, end_y, duration_ms=duration_ms)
        )

    def _w3c_pinch(
        self,
        center_x: float,
        center_y: float,
        *,
        zoom_in: bool = False,
        distance: int = 120,
        duration_ms: int = 400,
    ) -> None:
        vw, vh = self._last_viewport
        self._perform_w3c_actions(
            build_pinch_actions(
                center_x,
                center_y,
                viewport_width=vw,
                viewport_height=vh,
                zoom_in=zoom_in,
                distance=distance,
                duration_ms=duration_ms,
            )
        )

    def _poll_active_element(self) -> str | None:
        """Poll `GET /session/{sid}/element/active` briefly for focused input after a tap."""
        sid = self._ensure_session()
        deadline = time.monotonic() + self._focus_timeout_s
        interval = self._focus_poll_interval_s
        max_polls = 20
        for poll_idx in range(max_polls):
            try:
                resp = self._client.get(f"/session/{sid}/element/active")
            except httpx.HTTPError:
                return None

            if resp.status_code == 200 and resp.content:
                with contextlib.suppress(ValueError):
                    body = resp.json()
                    val = body.get("value") if isinstance(body, dict) else None
                    if isinstance(val, dict):
                        raw_eid = val.get(_W3C_ELEMENT_KEY) or val.get("ELEMENT")
                        if isinstance(raw_eid, str) and raw_eid:
                            return raw_eid
            elif resp.status_code in (405, 501):
                return None
            elif resp.status_code == 404:
                err, _ = self._extract_w3c_error(resp)
                # Return immediately if endpoint is unsupported/unhandled rather than "no such element".
                if err.lower() != "no such element":
                    return None
            elif resp.status_code >= 400:
                return None

            remaining = deadline - time.monotonic()
            if remaining <= 0.0 or poll_idx + 1 >= max_polls:
                return None
            if interval > 0.0:
                time.sleep(min(interval, remaining))
        return None

    def _clear_active_element(self) -> bool:
        """Poll active element and clear it via native W3C `/clear` (with `mobile: replaceElementValue` fallback)."""
        sid = self._ensure_session()
        eid = self._poll_active_element()
        if eid is None:
            return False
        try:
            clear_resp = self._client.post(f"/session/{sid}/element/{eid}/clear", json={})
            if clear_resp.status_code == 200:
                return True
        except httpx.HTTPError:
            pass
        if not self._is_webview_context():
            with contextlib.suppress(Exception):
                self._request_json(
                    "POST",
                    f"/session/{sid}/execute/sync",
                    json_body={
                        "script": "mobile: replaceElementValue",
                        "args": [{"elementId": eid, "text": ""}],
                    },
                )
                return True
        return False

    def _w3c_clear_focused_input(self, *, existing_text: str = "") -> None:
        """Clear focused mobile input via active element `/clear` or bounded backspaces (never Ctrl+A/Cmd+A)."""
        if self._clear_active_element():
            return
        backspace_count = (
            min(max(len(existing_text) + 4, _DEFAULT_FALLBACK_BACKSPACES), 64)
            if existing_text
            else _DEFAULT_FALLBACK_BACKSPACES
        )
        self._perform_w3c_actions(build_backspace_actions(backspace_count))

    def _w3c_send_keys(self, text: str) -> None:
        self._perform_w3c_actions(build_send_keys_actions(text))

    def _find_element(self, mark: ElementMark) -> str | None:
        """Attempt W3C element lookup by CSS selector (WebView), accessibility id, resource id, or xpath."""
        sid = self._ensure_session()
        strategies: list[tuple[str, str]] = []
        if self._is_webview_context() and mark.selector:
            strategies.append(("css selector", mark.selector))
        if mark.accessibility_id:
            strategies.append(("accessibility id", mark.accessibility_id))
        if mark.resource_id:
            strategies.append(("id", mark.resource_id))
        if mark.platform_xpath:
            strategies.append(("xpath", mark.platform_xpath))

        for using, value in strategies:
            try:
                resp = self._client.post(
                    f"/session/{sid}/element",
                    json={"using": using, "value": value},
                )
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            try:
                body = resp.json()
            except ValueError:
                continue
            val = body.get("value") if isinstance(body, dict) else None
            if isinstance(val, dict):
                eid = val.get(_W3C_ELEMENT_KEY) or val.get("ELEMENT")
                if isinstance(eid, str) and eid:
                    return eid
        return None

    def _click_element_with_recovery(self, sid: str, mark: ElementMark) -> bool:
        """Click an element by locator, retrying once on W3C `stale element reference`."""
        eid = self._find_element(mark)
        if eid is None:
            return False
        for attempt in range(2):
            try:
                self._request_json("POST", f"/session/{sid}/element/{eid}/click", json_body={})
                return True
            except httpx.HTTPStatusError as exc:
                if self._is_stale_element_error(exc) and attempt == 0:
                    eid = self._find_element(mark)
                    if eid is None:
                        return False
                    continue
                return False
            except httpx.HTTPError:
                return False
        return False

    def _fill_element_by_id(
        self,
        sid: str,
        eid: str,
        text: str,
        *,
        clear_first: bool,
    ) -> None:
        """Replace or type text into *eid* using Appium 2 `mobile: replaceElementValue` with W3C fallback."""
        if clear_first and not self._is_webview_context():
            try:
                self._request_json(
                    "POST",
                    f"/session/{sid}/execute/sync",
                    json_body={
                        "script": "mobile: replaceElementValue",
                        "args": [{"elementId": eid, "text": text}],
                    },
                )
                return
            except httpx.HTTPStatusError as exc:
                if not self._is_unsupported_command_error(exc):
                    raise

        if clear_first:
            try:
                self._request_json("POST", f"/session/{sid}/element/{eid}/clear", json_body={})
            except httpx.HTTPStatusError as exc:
                if self._is_stale_element_error(exc) or not self._is_unsupported_command_error(exc):
                    raise
            except httpx.HTTPError:
                raise
        self._request_json(
            "POST",
            f"/session/{sid}/element/{eid}/value",
            json_body={"text": text, "value": list(text)},
        )

    def _fill_element_with_recovery(
        self,
        sid: str,
        mark: ElementMark | None,
        text: str,
        *,
        clear_first: bool,
    ) -> bool:
        """Fill/type an element by locator, retrying once on `stale element reference`."""
        if mark is None:
            return False
        eid = self._find_element(mark)
        if eid is None:
            return False
        for attempt in range(2):
            try:
                self._fill_element_by_id(sid, eid, text, clear_first=clear_first)
                return True
            except httpx.HTTPStatusError as exc:
                if not self._is_stale_element_error(exc):
                    raise
                if attempt == 0:
                    eid = self._find_element(mark)
                    if eid is None:
                        return False
                    continue
                return False
        return False

    def _capture_action_screenshot(
        self,
        action: AgentAction,
        target_x: float | None,
        target_y: float | None,
    ) -> str | None:
        if not self._include_screenshots or not self._capture_action_screenshots:
            return None
        try:
            raw_png = self._capture_raw_screenshot()
        except Exception:
            return None
        if raw_png is None:
            return None
        if target_x is not None and target_y is not None:
            label = action.action.value.upper()
            if action.mark_id is not None:
                label = f"{label} #{action.mark_id}"
            ox, oy, cw, ch = (
                self._webview_overlay_rect
                if (self._is_webview_context() and self._webview_overlay_rect is not None)
                else (0.0, 0.0, None, None)
            )
            with contextlib.suppress(Exception):
                raw_png = draw_mobile_action_marker(
                    raw_png,
                    target_x,
                    target_y,
                    label=label,
                    viewport_width=self._last_viewport[0],
                    viewport_height=self._last_viewport[1],
                    offset_x=ox,
                    offset_y=oy,
                    content_width=cw,
                    content_height=ch,
                )
        return PageSnapshot.encode_png(raw_png)

    def _action_tap(self, ctx: _MobileActionContext) -> str | None:
        clicked = False
        mark = ctx.mark
        if mark is not None and (
            mark.accessibility_id
            or mark.resource_id
            or (self._is_webview_context() and mark.selector)
        ):
            clicked = self._click_element_with_recovery(ctx.sid, mark)
        if not clicked:
            if ctx.target_x is None or ctx.target_y is None:
                raise ValueError(
                    f"{ctx.action.action.value.upper()} requires a valid mark_id or (x, y) coordinates"
                )
            self._w3c_tap(ctx.target_x, ctx.target_y)
        return None

    def _action_long_press(self, ctx: _MobileActionContext) -> str | None:
        if ctx.target_x is None or ctx.target_y is None:
            raise ValueError("LONG_PRESS action requires a valid mark_id or (x, y) coordinates")
        hold_ms = max(
            50, int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 800)
        )
        self._w3c_long_press(ctx.target_x, ctx.target_y, duration_ms=hold_ms)
        return None

    def _action_swipe(self, ctx: _MobileActionContext) -> str | None:
        action = ctx.action
        vw, vh = ctx.viewport_width, ctx.viewport_height
        direction = (action.direction or action.text or "up").strip().lower()
        has_explicit_dest = action.target_mark_id is not None or (
            action.target_x is not None and action.target_y is not None
        )
        if ctx.target_x is not None and ctx.target_y is not None and has_explicit_dest:
            sx, sy = ctx.target_x, ctx.target_y
            if action.target_mark_id is not None:
                dest = next((m for m in ctx.marks if m.mark_id == action.target_mark_id), None)
                if dest is None:
                    raise ValueError(f"Destination target_mark_id={action.target_mark_id} not found")
                ex, ey = dest.bbox.center_x, dest.bbox.center_y
            else:
                ex = float(action.target_x) if action.target_x is not None else sx
                ey = float(action.target_y) if action.target_y is not None else sy
        else:
            sx = ctx.target_x if ctx.target_x is not None else vw / 2.0
            sy = ctx.target_y if ctx.target_y is not None else vh / 2.0
            dist = (
                int(action.amount)
                if action.amount is not None
                else max(60, int(min(vw, vh) * 0.45))
            )
            if direction == "up":
                ex, ey = sx, max(10.0, sy - dist)
            elif direction == "down":
                ex, ey = sx, min(float(vh - 10), sy + dist)
            elif direction == "left":
                ex, ey = max(10.0, sx - dist), sy
            elif direction == "right":
                ex, ey = min(float(vw - 10), sx + dist), sy
            else:
                ex, ey = sx, max(10.0, sy - dist)
        dur = int(action.duration_ms if action.duration_ms is not None else 400)
        self._w3c_swipe(sx, sy, ex, ey, duration_ms=dur)
        return ctx.target_desc or f"{action.action.value}:{direction}"

    def _action_pinch(self, ctx: _MobileActionContext) -> str | None:
        action = ctx.action
        cx = ctx.target_x if ctx.target_x is not None else ctx.viewport_width / 2.0
        cy = ctx.target_y if ctx.target_y is not None else ctx.viewport_height / 2.0
        direction = (action.direction or action.text or "out").strip().lower()
        zoom_in = direction in ("in", "zoom_in", "expand", "open")
        dist = int(action.amount if action.amount is not None else 120)
        dur = int(action.duration_ms if action.duration_ms is not None else 400)
        self._w3c_pinch(cx, cy, zoom_in=zoom_in, distance=dist, duration_ms=dur)
        return ctx.target_desc or f"pinch:{'in' if zoom_in else 'out'}"

    def _action_fill_or_type(self, ctx: _MobileActionContext) -> str | None:
        action = ctx.action
        text = "" if action.text is None else action.text
        is_fill = action.action == ActionType.FILL
        if self._fill_element_with_recovery(ctx.sid, ctx.mark, text, clear_first=is_fill):
            return None

        if ctx.target_x is not None and ctx.target_y is not None:
            self._w3c_tap(ctx.target_x, ctx.target_y)
        if is_fill:
            existing = ctx.mark.value if ctx.mark is not None else ""
            self._w3c_clear_focused_input(existing_text=existing)
        self._w3c_send_keys(text)
        return None

    def _action_select(self, ctx: _MobileActionContext) -> str | None:
        mark = ctx.mark
        option_text = "" if ctx.action.text is None else ctx.action.text
        if (
            self._is_webview_context()
            and mark is not None
            and mark.tag.lower() == "select"
            and mark.selector
        ):
            selected = self._request_json(
                "POST",
                f"/session/{ctx.sid}/execute/sync",
                json_body={
                    "script": (
                        "const el = document.querySelector(arguments[0]);"
                        "const wanted = String(arguments[1] || '').trim();"
                        "if (!el) return false;"
                        "const opts = Array.from(el.options || []);"
                        "const match = opts.find(o => o.text.trim() === wanted || o.value === wanted)"
                        "  || opts.find(o => o.text.trim().toLowerCase() === wanted.toLowerCase());"
                        "if (match) { el.value = match.value; }"
                        "else { el.value = wanted; }"
                        "el.dispatchEvent(new Event('input', {bubbles: true}));"
                        "el.dispatchEvent(new Event('change', {bubbles: true}));"
                        "return true;"
                    ),
                    "args": [mark.selector, option_text],
                },
            )
            if selected is False:
                raise ValueError(f"WebView <select> element not found for selector {mark.selector!r}")
            return None

        # On native mobile (Android EditText / iOS TextField), forms frequently
        # use plain text inputs for fields like Country/State where LLMs may
        # emit `select`. Handle text-input marks identically to FILL; for native
        # pickers/spinners, tap to open.
        is_text_input = mark is None or (
            mark.tag.lower() in ("input", "textarea")
            or (mark.element_class or "")
            .lower()
            .endswith(("edittext", "textfield", "securetextfield", "searchfield"))
        )
        if is_text_input and option_text:
            if self._fill_element_with_recovery(ctx.sid, mark, option_text, clear_first=True):
                return None
            if ctx.target_x is not None and ctx.target_y is not None:
                self._w3c_tap(ctx.target_x, ctx.target_y)
            existing = mark.value if mark is not None else ""
            self._w3c_clear_focused_input(existing_text=existing)
            self._w3c_send_keys(option_text)
        else:
            clicked = mark is not None and self._click_element_with_recovery(ctx.sid, mark)
            if not clicked:
                if ctx.target_x is not None and ctx.target_y is not None:
                    self._w3c_tap(ctx.target_x, ctx.target_y)
                else:
                    raise ValueError(
                        "SELECT action requires a valid mark_id or (x, y) coordinates"
                    )
        return None

    def _action_press(self, ctx: _MobileActionContext) -> str | None:
        raw_key = "space" if ctx.action.key == " " else (ctx.action.key or "Enter").strip()
        mapped = W3C_KEY_CODES.get(raw_key.lower(), raw_key)
        self._w3c_send_keys(mapped)
        return ctx.target_desc or f"press:{raw_key}"

    def _action_press_back(self, ctx: _MobileActionContext) -> str | None:
        self._request_json("POST", f"/session/{ctx.sid}/back", json_body={})
        return ctx.target_desc or "press_back"

    def _action_hide_keyboard(self, ctx: _MobileActionContext) -> str | None:
        try:
            self._request_json(
                "POST",
                f"/session/{ctx.sid}/execute/sync",
                json_body={"script": "mobile: hideKeyboard", "args": []},
            )
        except httpx.HTTPStatusError as exc:
            if not self._is_keyboard_not_present_error(exc):
                raise
        return ctx.target_desc or "hide_keyboard"

    def _action_deep_link(self, ctx: _MobileActionContext) -> str | None:
        url = (ctx.action.url or ctx.action.text or "").strip()
        if not url:
            raise ValueError(f"{ctx.action.action.value.upper()} action requires `url`")
        self.open_deep_link(url)
        safe_url = redact_inline_secrets(redact_url(url))
        return ctx.target_desc or f"deep_link:{safe_url}"

    def _action_background_app(self, ctx: _MobileActionContext) -> str | None:
        seconds = max(
            1,
            int(
                round(
                    (ctx.action.duration_ms if ctx.action.duration_ms is not None else 1000)
                    / 1000.0
                )
            ),
        )
        self._request_json(
            "POST",
            f"/session/{ctx.sid}/execute/sync",
            json_body={"script": "mobile: backgroundApp", "args": [{"seconds": seconds}]},
        )
        return ctx.target_desc or f"background_app:{seconds}s"

    def _action_wait(self, ctx: _MobileActionContext) -> str | None:
        ms = max(
            0,
            min(
                int(ctx.action.duration_ms if ctx.action.duration_ms is not None else 500),
                10_000,
            ),
        )
        if ms > 0:
            time.sleep(ms / 1000.0)
        return ctx.target_desc or f"wait:{ms}ms"

    _ACTION_HANDLERS: ClassVar[
        dict[ActionType, Callable[[AppiumW3CDriver, _MobileActionContext], str | None]]
    ] = {
        ActionType.TAP: _action_tap,
        ActionType.CLICK: _action_tap,
        ActionType.LONG_PRESS: _action_long_press,
        ActionType.SWIPE: _action_swipe,
        ActionType.SCROLL: _action_swipe,
        ActionType.PINCH: _action_pinch,
        ActionType.FILL: _action_fill_or_type,
        ActionType.TYPE: _action_fill_or_type,
        ActionType.SELECT: _action_select,
        ActionType.PRESS: _action_press,
        ActionType.PRESS_BACK: _action_press_back,
        ActionType.HIDE_KEYBOARD: _action_hide_keyboard,
        ActionType.DEEP_LINK: _action_deep_link,
        ActionType.NAVIGATE: _action_deep_link,
        ActionType.BACKGROUND_APP: _action_background_app,
        ActionType.WAIT: _action_wait,
    }

    def execute_action(
        self,
        action: AgentAction,
        marks: Sequence[ElementMark],
        *,
        capture_screenshot: bool | None = None,
    ) -> ActionOutcome:
        """Execute a single proposed `AgentAction` via Appium 2 W3C WebDriver endpoints."""
        start = time.perf_counter()
        mark, target_x, target_y, target_desc, resolve_error = _resolve_target_mark(action, marks)

        if action.action == ActionType.DONE:
            return ActionOutcome(
                success=True,
                target_description="done",
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if action.action == ActionType.FAIL:
            return ActionOutcome(
                success=False,
                error=action.reason or "AI reported failure",
                target_description="fail",
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if resolve_error is not None:
            return ActionOutcome(
                success=False,
                error=resolve_error,
                target_description=target_desc,
                url_after=self._last_url,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        try:
            sid = self._ensure_session()
            vw, vh = self._last_viewport
            handler = self._ACTION_HANDLERS.get(action.action)
            if handler is None:
                raise ValueError(f"Unsupported mobile action type: {action.action}")
            ctx = _MobileActionContext(
                sid=sid,
                viewport_width=vw,
                viewport_height=vh,
                action=action,
                marks=marks,
                mark=mark,
                target_x=target_x,
                target_y=target_y,
                target_desc=target_desc,
            )
            updated_desc = handler(self, ctx)
            if updated_desc is not None:
                target_desc = updated_desc
        except ValueError as exc:
            # Local validation failure (e.g. blocked deep link scheme): avoid extra HTTP calls.
            return ActionOutcome(
                success=False,
                error=redact_inline_secrets(str(exc)),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=self._last_url,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        except Exception as exc:
            shot = (
                None
                if capture_screenshot is False
                else self._capture_action_screenshot(action, target_x, target_y)
            )
            return ActionOutcome(
                success=False,
                error=redact_inline_secrets(str(exc)),
                target_x=target_x,
                target_y=target_y,
                target_description=target_desc,
                url_after=self.current_url(),
                duration_ms=(time.perf_counter() - start) * 1000.0,
                screenshot_b64=shot,
            )

        shot = (
            None
            if capture_screenshot is False
            else self._capture_action_screenshot(action, target_x, target_y)
        )
        return ActionOutcome(
            success=True,
            target_x=target_x,
            target_y=target_y,
            target_description=target_desc,
            url_after=self.current_url(),
            duration_ms=(time.perf_counter() - start) * 1000.0,
            screenshot_b64=shot,
        )

    # -- Navigation, Context Switching, App Lifecycle & Logs -----------------

    def open_deep_link(self, url: str) -> None:
        """Open a mobile deep link, universal link, or WebView URL."""
        validated_url = _validate_mobile_deep_link_url(url)
        sid = self._ensure_session()
        if self._current_context.upper().startswith("WEBVIEW"):
            self._request_json("POST", f"/session/{sid}/url", json_body={"url": validated_url})
            self._last_url = validated_url
            return

        resolved_pkg = self._resolved_app_package or self._config.app_package
        if self._config.platform == MobilePlatform.ANDROID and resolved_pkg:
            resp = self._send_with_retry(
                "POST",
                f"/session/{sid}/execute/sync",
                json_body={
                    "script": "mobile: deepLink",
                    "args": [{"url": validated_url, "package": resolved_pkg}],
                },
            )
            if resp.status_code not in (404, 405, 501):
                self._raise_for_w3c_status(resp)
                self._last_url = validated_url
                return

        self._request_json("POST", f"/session/{sid}/url", json_body={"url": validated_url})
        self._last_url = validated_url

    def goto(self, url: str) -> None:
        """Navigate to `url` (delegates to `open_deep_link`)."""
        self.open_deep_link(url)

    def contexts(self) -> list[str]:
        """Return available Appium contexts via `GET /session/{id}/contexts`."""
        sid = self._ensure_session()
        value = self._request_json("GET", f"/session/{sid}/contexts")
        if isinstance(value, list):
            return [str(c) for c in value]
        return [self._current_context]

    def switch_context(self, context_name: str) -> None:
        """Switch active Appium context via `POST /session/{id}/context`."""
        sid = self._ensure_session()
        self._request_json("POST", f"/session/{sid}/context", json_body={"name": context_name})
        self._current_context = context_name
        if not context_name.upper().startswith("WEBVIEW"):
            self._webview_overlay_rect = None
            self._last_url = self._default_app_url()

    def launch_app(self, app_id: str | None = None) -> None:
        """Activate / foreground the application via `mobile: activateApp`."""
        sid = self._ensure_session()
        target = (
            app_id
            or self._resolved_app_package
            or self._config.app_package
            or self._resolved_bundle_id
            or self._config.bundle_id
        )
        if not target:
            raise ValueError(
                "launch_app requires `app_id`, `config.app_package`, or `config.bundle_id`"
            )
        arg_key = "bundleId" if self._config.platform == MobilePlatform.IOS else "appId"
        self._request_json(
            "POST",
            f"/session/{sid}/execute/sync",
            json_body={"script": "mobile: activateApp", "args": [{arg_key: target}]},
        )

    def terminate_app(self, app_id: str | None = None) -> None:
        """Terminate the application via `mobile: terminateApp`."""
        sid = self._ensure_session()
        target = (
            app_id
            or self._resolved_app_package
            or self._config.app_package
            or self._resolved_bundle_id
            or self._config.bundle_id
        )
        if not target:
            raise ValueError(
                "terminate_app requires `app_id`, `config.app_package`, or `config.bundle_id`"
            )
        arg_key = "bundleId" if self._config.platform == MobilePlatform.IOS else "appId"
        self._request_json(
            "POST",
            f"/session/{sid}/execute/sync",
            json_body={"script": "mobile: terminateApp", "args": [{arg_key: target}]},
        )

    def start_logs_broadcast(self) -> None:
        """Start Appium 2 WebSocket log streaming via `mobile: startLogsBroadcast`."""
        sid = self._ensure_session()
        self._request_json(
            "POST",
            f"/session/{sid}/execute/sync",
            json_body={"script": "mobile: startLogsBroadcast", "args": []},
        )
        self._logs_broadcasting = True

    def stop_logs_broadcast(self) -> None:
        """Stop Appium 2 WebSocket log streaming via `mobile: stopLogsBroadcast`."""
        sid = self._ensure_session()
        self._request_json(
            "POST",
            f"/session/{sid}/execute/sync",
            json_body={"script": "mobile: stopLogsBroadcast", "args": []},
        )
        self._logs_broadcasting = False

    def _append_log_record(self, rec: AppLogRecord) -> None:
        """Append *rec* to the bounded ring buffer while preserving evicted crash/ANR incidents."""
        if (
            self._log_buffer.maxlen is not None
            and len(self._log_buffer) >= self._log_buffer.maxlen
            and _classify_mobile_log(self._log_buffer[0]) is not None
        ):
            self._incident_log_buffer.append(self._log_buffer[0])
        self._log_buffer.append(rec)

    def ingest_log_lines(
        self,
        lines: Sequence[str | dict[str, Any] | AppLogRecord] | str,
    ) -> list[AppLogRecord]:
        """Parse and buffer streamed logcat/syslog lines into the bounded log ring buffer."""
        raw_items: Sequence[str | dict[str, Any] | AppLogRecord] = (
            lines.splitlines() if isinstance(lines, str) else lines
        )
        ingested: list[AppLogRecord] = []
        for item in raw_items:
            if isinstance(item, str) and not item.strip():
                continue
            rec = _parse_log_entry(item, self._config.platform)
            self._append_log_record(rec)
            ingested.append(rec)
        return ingested

    def device_logs(self, *, clear: bool = False) -> list[AppLogRecord]:
        """Fetch Android `logcat` or iOS `syslog` entries via Appium 2 `mobile: getLogs`.

        Maintains a bounded `deque` ring buffer (pinning evicted crash/ANR incidents so
        noisy bursts never hide crashes) and fails closed on live transport/session errors
        while returning buffered logs when `mobile: getLogs` is unsupported.
        """
        sid = self._ensure_session()
        log_type = "syslog" if self._config.platform == MobilePlatform.IOS else "logcat"
        fetched: list[AppLogRecord] = []
        fetch_ok = False
        try:
            entries = self._request_json(
                "POST",
                f"/session/{sid}/execute/sync",
                json_body={"script": "mobile: getLogs", "args": [{"type": log_type}]},
            )
            if isinstance(entries, list):
                fetched = [_parse_log_entry(entry, self._config.platform) for entry in entries]
                fetch_ok = True
            elif isinstance(entries, str):
                raw_lines = [ln for ln in entries.splitlines() if ln.strip()]
                fetched = [_parse_log_entry(ln, self._config.platform) for ln in raw_lines]
                fetch_ok = True
        except httpx.HTTPStatusError as exc:
            if not self._is_unsupported_command_error(exc):
                raise
            fetched = []

        if fetch_ok:
            batch_seen: dict[tuple[str, str, str, str], int] = {}
            for rec in fetched:
                key = (rec.timestamp, rec.level, rec.tag, rec.message)
                count_in_batch = batch_seen.get(key, 0) + 1
                batch_seen[key] = count_in_batch
                prev_seen = self._seen_log_counts.get(key, 0)
                if count_in_batch > prev_seen:
                    self._append_log_record(rec)
            # Replace _seen_log_counts with the current poll's counts so when Appium drains
            # its log buffer (returning [] or only newly emitted lines), previously drained
            # entries are forgotten and repeated identical log lines on later polls are kept.
            while len(batch_seen) > 10_000:
                oldest = next(iter(batch_seen))
                batch_seen.pop(oldest, None)
            self._seen_log_counts = batch_seen

        out = [*self._incident_log_buffer, *self._log_buffer]
        if clear:
            self._incident_log_buffer.clear()
            self._log_buffer.clear()
        return out

    def current_url(self) -> str:
        """Return the active WebView URL or dynamically resolved native Android/iOS screen URI."""
        if self._session_id is None:
            return self._last_url or self._default_app_url()

        if self._current_context.upper().startswith("WEBVIEW"):
            with contextlib.suppress(Exception):
                val = self._request_json("GET", f"/session/{self._session_id}/url")
                if val:
                    self._last_url = str(val)
            return self._last_url

        if self._config.platform == MobilePlatform.ANDROID:
            activity = ""
            with contextlib.suppress(Exception):
                val = self._request_json(
                    "POST",
                    f"/session/{self._session_id}/execute/sync",
                    json_body={"script": "mobile: getCurrentActivity", "args": []},
                )
                if isinstance(val, str) and val.strip():
                    activity = val.strip()

            if activity:
                pkg = self._resolved_app_package or self._config.app_package
                if not pkg:
                    with contextlib.suppress(Exception):
                        pkg_val = self._request_json(
                            "POST",
                            f"/session/{self._session_id}/execute/sync",
                            json_body={"script": "mobile: getCurrentPackage", "args": []},
                        )
                        if isinstance(pkg_val, str) and pkg_val.strip():
                            self._resolved_app_package = pkg_val.strip()
                            pkg = self._resolved_app_package
                pkg = pkg or self._config.device_name or "app"
                clean_act = activity.lstrip("/")
                self._resolved_app_activity = activity
                self._last_url = (
                    f"android://{pkg}/{clean_act}" if clean_act else f"android://{pkg}"
                )
                return self._last_url

            return self._last_url or self._default_app_url()

        if self._config.platform == MobilePlatform.IOS:
            bundle_resolved_from_api = False
            with contextlib.suppress(Exception):
                info = self._request_json(
                    "POST",
                    f"/session/{self._session_id}/execute/sync",
                    json_body={"script": "mobile: activeAppInfo", "args": []},
                )
                if isinstance(info, dict):
                    bid = info.get("bundleId")
                    if isinstance(bid, str) and bid.strip():
                        self._resolved_bundle_id = bid.strip()
                        bundle_resolved_from_api = True

            bundle = (
                self._resolved_bundle_id
                or self._config.bundle_id
                or self._config.device_name
                or "app"
            )
            suffix = (
                _compute_ios_screen_suffix(self._last_native_source)
                if self._last_native_source
                else ""
            )
            if suffix:
                self._last_url = f"ios://{bundle}/{suffix}"
            elif bundle_resolved_from_api or not self._last_url or self._last_url.startswith("ios://"):
                self._last_url = f"ios://{bundle}"
            return self._last_url

        return self._last_url or self._default_app_url()

    def title(self) -> str:
        """Return the active WebView title or configured native app/activity identifier."""
        if self._current_context.upper().startswith("WEBVIEW") and self._session_id:
            with contextlib.suppress(Exception):
                val = self._request_json("GET", f"/session/{self._session_id}/title")
                if val:
                    return str(val)
        return (
            self._resolved_app_activity
            or self._config.app_activity
            or self._resolved_bundle_id
            or self._config.bundle_id
            or self._config.device_name
            or ""
        )

    def page_text(self) -> str:
        """Return visible screen text from WebView DOM or native XML hierarchy."""
        if self._is_webview_context(refresh=True) and self._session_id:
            with contextlib.suppress(Exception):
                val = self._request_json(
                    "POST",
                    f"/session/{self._session_id}/execute/sync",
                    json_body={"script": _WEBVIEW_PAGE_TEXT_SCRIPT, "args": []},
                )
                if isinstance(val, str):
                    return val
            return ""
        source = self.page_source()
        return extract_page_text_from_xml(source, platform=self._config.platform)

    def cookies(self) -> list[dict[str, Any]]:
        """Return WebView cookies when in a WebView context, otherwise an empty list."""
        if self._current_context.upper().startswith("WEBVIEW") and self._session_id:
            with contextlib.suppress(Exception):
                val = self._request_json("GET", f"/session/{self._session_id}/cookie")
                if isinstance(val, list):
                    return [dict(c) for c in val if isinstance(c, dict)]
        return []

    def local_storage(self) -> dict[str, str]:
        """Return WebView `window.localStorage` key/value pairs, or `{}` in native contexts."""
        if not self._is_webview_context(refresh=True) or not self._session_id:
            return {}
        try:
            result = self._request_json(
                "POST",
                f"/session/{self._session_id}/execute/sync",
                json_body={"script": _WEBVIEW_LOCAL_STORAGE_SCRIPT, "args": []},
            )
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        except Exception as exc:
            logging.getLogger(__name__).debug("Failed to read WebView localStorage: %s", exc)
        return {}

    def attach_observer(
        self,
        *,
        on_network: Callable[[NetworkRecord], None] | None = None,
        on_console_error: Callable[[str], None] | None = None,
        on_page_error: Callable[[str], None] | None = None,
    ) -> None:
        """Register runtime observers and emit a warning because native Appium transport does not stream browser events."""
        attached: list[str] = []
        if on_network is not None:
            self._network_callbacks.append(on_network)
            attached.append("on_network")
        if on_console_error is not None:
            self._console_callbacks.append(on_console_error)
            attached.append("on_console_error")
        if on_page_error is not None:
            self._page_error_callbacks.append(on_page_error)
            attached.append("on_page_error")

        hooks = ", ".join(attached) if attached else "runtime observers"
        msg = (
            f"AppiumW3CDriver.attach_observer() does not capture live native {hooks}; "
            "callbacks will not fire over pure W3C Appium transport (use device_logs() "
            "or a network proxy for native mobile telemetry)."
        )
        logging.getLogger(__name__).warning("%s", msg)
        warnings.warn(msg, UserWarning, stacklevel=2)

    def close(self) -> None:
        """Delete the active Appium session (`DELETE /session/{id}`) and close HTTP client."""
        if self._closed:
            return
        self._closed = True
        sid = self._session_id
        self._session_id = None
        if sid is not None:
            with contextlib.suppress(Exception):
                self._client.delete(f"/session/{sid}")
        with contextlib.suppress(Exception):
            self._client.close()

    def __enter__(self) -> AppiumW3CDriver:
        self._ensure_session()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


__all__ = [
    "AppiumW3CDriver",
    "FakeMobileDriver",
    "default_mobile_marks",
]
