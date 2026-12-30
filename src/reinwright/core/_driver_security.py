"""Device profiles, JS constants, and URL/upload security validators for Playwright drivers."""

from __future__ import annotations

import contextlib
import functools
import importlib.resources
import os
import re
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from reinwright.redaction import is_safe_hostname, safe_urlsplit
from reinwright.types import ActionType, DeviceProfile

DEVICE_PROFILES: dict[str, DeviceProfile] = {
    "iPhone 15": DeviceProfile(
        name="iPhone 15",
        platform="web",
        viewport_width=393,
        viewport_height=852,
        device_scale_factor=3.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
            "Mobile/15E148 Safari/604.1"
        ),
        locale="en-US",
    ),
    "iPhone 15 Pro": DeviceProfile(
        name="iPhone 15 Pro",
        platform="web",
        viewport_width=393,
        viewport_height=852,
        device_scale_factor=3.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 "
            "Mobile/15E148 Safari/604.1"
        ),
        locale="en-US",
    ),
    "Pixel 7": DeviceProfile(
        name="Pixel 7",
        platform="web",
        viewport_width=412,
        viewport_height=915,
        device_scale_factor=2.625,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (Linux; Android 14; Pixel 7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 "
            "Mobile Safari/537.36"
        ),
        locale="en-US",
    ),
    "Pixel 8": DeviceProfile(
        name="Pixel 8",
        platform="web",
        viewport_width=412,
        viewport_height=915,
        device_scale_factor=2.625,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 "
            "Mobile Safari/537.36"
        ),
        locale="en-US",
    ),
    "Galaxy S24": DeviceProfile(
        name="Galaxy S24",
        platform="web",
        viewport_width=360,
        viewport_height=780,
        device_scale_factor=3.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (Linux; Android 14; SM-S921B) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 "
            "Mobile Safari/537.36"
        ),
        locale="en-US",
    ),
    "iPad Air": DeviceProfile(
        name="iPad Air",
        platform="web",
        viewport_width=820,
        viewport_height=1180,
        device_scale_factor=2.0,
        is_mobile=True,
        has_touch=True,
        user_agent=(
            "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
            "Mobile/15E148 Safari/604.1"
        ),
        locale="en-US",
    ),
}

_DEVICE_PROFILE_LOOKUP: dict[str, DeviceProfile] = {
    re.sub(r"[\s_-]+", " ", key.strip().lower()): profile
    for key, profile in DEVICE_PROFILES.items()
}


def resolve_device_profile(device: str | DeviceProfile) -> DeviceProfile:
    """Resolve a preset device name (case-insensitive) or return a `DeviceProfile` directly."""
    if isinstance(device, DeviceProfile):
        return device
    if not isinstance(device, str) or not device.strip():
        raise ValueError("Device profile name must be a non-empty string or DeviceProfile")

    if (direct := DEVICE_PROFILES.get(device)) is not None:
        return direct
    normalized = re.sub(r"[\s_-]+", " ", device.strip().lower())
    if (matched := _DEVICE_PROFILE_LOOKUP.get(normalized)) is not None:
        return matched
    available = ", ".join(sorted(DEVICE_PROFILES.keys()))
    raise ValueError(f"Unknown device profile {device!r}. Available profiles: {available}")


def build_device_context_options(
    device: str | DeviceProfile,
    *,
    viewport: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build Playwright `browser.new_context(...)` kwargs from a `DeviceProfile`."""
    profile = resolve_device_profile(device)
    options: dict[str, Any] = {
        "viewport": viewport
        or {"width": profile.viewport_width, "height": profile.viewport_height},
        "device_scale_factor": profile.device_scale_factor,
        "is_mobile": profile.is_mobile,
        "has_touch": profile.has_touch,
    }
    if profile.user_agent:
        options["user_agent"] = profile.user_agent
    if profile.locale:
        options["locale"] = profile.locale
    if profile.timezone_id:
        options["timezone_id"] = profile.timezone_id
    return options


def _context_kwargs_for_profile(
    profile: DeviceProfile | None, viewport: dict[str, int] | None = None
) -> dict[str, Any]:
    if profile is not None:
        return build_device_context_options(profile, viewport=viewport)
    return {"viewport": viewport or {"width": 1280, "height": 720}}


_SELECT_BY_POINT_JS = """([x, y, desired]) => {
  const deepestElementFromPoint = (px, py) => {
    let root = document;
    let current = null;
    let depth = 0;
    while (root && depth < 16) {
      let hit = null;
      if (typeof root.elementsFromPoint === 'function') {
        const stack = root.elementsFromPoint(px, py);
        if (Array.isArray(stack) && stack.length > 0) hit = stack[0];
      }
      if (!hit && typeof root.elementFromPoint === 'function') hit = root.elementFromPoint(px, py);
      if (!hit || hit === current) break;
      current = hit;
      if (hit.shadowRoot) { root = hit.shadowRoot; depth += 1; } else { break; }
    }
    return current;
  };
  const findSelect = (el) => {
    let cur = el;
    let depth = 0;
    while (cur && depth < 32) {
      if (cur.tagName && cur.tagName.toLowerCase() === 'select') return cur;
      if (typeof cur.closest === 'function') {
        const found = cur.closest('select');
        if (found) return found;
      }
      const root = typeof cur.getRootNode === 'function' ? cur.getRootNode() : null;
      cur = (root && root.host) ? root.host : null;
      depth += 1;
    }
    return null;
  };
  const target = deepestElementFromPoint(x, y);
  if (!target) return { ok: false, error: 'No element at target coordinates' };
  const selectEl = findSelect(target);
  if (!selectEl) return { ok: false, error: 'Target element is not a <select>' };
  if (selectEl.disabled || selectEl.getAttribute('aria-disabled') === 'true') {
    return { ok: false, error: 'Target <select> element is disabled' };
  }
  const needle = String(desired || '').trim();
  const needleLower = needle.toLowerCase();
  let matched = null;
  for (const opt of selectEl.options) {
    if (opt.value === needle || opt.text.trim() === needle) { matched = opt; break; }
  }
  if (!matched) {
    for (const opt of selectEl.options) {
      if (opt.value.toLowerCase() === needleLower || opt.text.trim().toLowerCase() === needleLower) {
        matched = opt; break;
      }
    }
  }
  if (!matched) return { ok: false, error: `Option "${needle}" not found in <select>` };
  selectEl.value = matched.value;
  matched.selected = true;
  selectEl.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
  selectEl.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  return { ok: true };
}"""


@functools.lru_cache(maxsize=1)
def _load_spa_settle_assets() -> tuple[str, str]:
    raw = (
        importlib.resources.files("reinwright.core")
        .joinpath("assets/spa_settle.js")
        .read_text(encoding="utf-8")
    )
    tracker_js, settle_js = raw.split("/* __SPA_SETTLE_SPLIT__ */", 1)
    return tracker_js.strip(), settle_js.strip()


_SPA_ACTIVITY_TRACKER_JS, _SPA_SETTLE_JS = _load_spa_settle_assets()

MAX_ROUTE_DELAY_MS: int = 30_000
MAX_RESPONSE_BODY_BYTES: int = 1024 * 1024
_SPA_SETTLE_QUIET_MS: int = 40
_SPA_SETTLE_MAX_WAIT_MS: int = 1_200
_NO_BODY_HTTP_STATUSES: frozenset[int] = frozenset({204, 301, 302, 303, 304, 307, 308})
_EXTENDED_TEXT_CONTENT_TYPES: tuple[str, ...] = ("text/html", "xml", "javascript", "ecmascript")

_FRAME_INDEX_RE = re.compile(r"^frame_(\d+)$")
_IFRAME_NTH_RE = re.compile(r"^iframe\s*>>\s*nth=(\d+)$", re.IGNORECASE)
_IFRAME_NTH_OF_TYPE_RE = re.compile(r"^iframe:nth-of-type\((\d+)\)$", re.IGNORECASE)
_IFRAME_ID_RE = re.compile(r"^iframe#(.+)$", re.IGNORECASE)
_IFRAME_ATTR_RE = re.compile(r"""^iframe\[([A-Za-z0-9_-]+)=["']([^"']+)["']\]$""", re.IGNORECASE)

_DISABLED_GUARDED_ACTIONS: frozenset[ActionType] = frozenset(
    {
        ActionType.CLICK,
        ActionType.FILL,
        ActionType.TYPE,
        ActionType.DOUBLE_CLICK,
        ActionType.RIGHT_CLICK,
        ActionType.SELECT,
        ActionType.DRAG_AND_DROP,
        ActionType.PRESS,
        ActionType.UPLOAD_FILE,
    }
)

_LOCAL_STORAGE_JS = """() => {
  const out = {};
  try {
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key !== null) out[key] = window.localStorage.getItem(key) ?? '';
    }
  } catch (e) {}
  return out;
}"""
_SESSION_STORAGE_JS = _LOCAL_STORAGE_JS.replace("localStorage", "sessionStorage")

_PAGE_TEXT_JS = "() => (document.body && document.body.innerText) ? document.body.innerText : ''"

_SENSITIVE_UPLOAD_PARTS: frozenset[str] = frozenset({".ssh", ".aws", ".gnupg", ".kube"})
_SENSITIVE_UPLOAD_FILENAMES: frozenset[str] = frozenset(
    {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".envrc", ".netrc", ".npmrc", ".pgpass"}
)
_DEFAULT_BLOCKED_UPLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks"}
)


def _default_upload_roots() -> tuple[Path, ...]:
    """Return default safe upload roots (`cwd`, system tempdir, and POSIX `/tmp`)."""
    home_resolved: Path | None = None
    with contextlib.suppress(Exception):
        home_resolved = Path.home().resolve()
    candidates: list[Path] = [Path.cwd(), Path(tempfile.gettempdir())]
    if os.name == "posix":
        posix_tmp = Path("/tmp")
        with contextlib.suppress(Exception):
            if posix_tmp.is_dir():
                candidates.append(posix_tmp)
    roots: list[Path] = []
    for candidate in candidates:
        with contextlib.suppress(Exception):
            resolved = candidate.resolve()
            if resolved == resolved.parent:
                continue
            if home_resolved is not None and resolved == home_resolved:
                continue
            if resolved not in roots:
                roots.append(resolved)
    return tuple(roots)


def _is_sensitive_default_upload_path(resolved: Path) -> bool:
    if {part.lower() for part in resolved.parts} & _SENSITIVE_UPLOAD_PARTS:
        return True
    name_lower = resolved.name.lower()
    if name_lower in _SENSITIVE_UPLOAD_FILENAMES:
        return True
    return name_lower == ".env" or name_lower.startswith(".env.")


def _normalize_extension(ext: str) -> str:
    cleaned = ext.strip().lower()
    if not cleaned:
        return ""
    return cleaned if cleaned.startswith(".") else f".{cleaned}"


def validate_upload_paths(
    file_paths: Sequence[str],
    allowed_upload_dirs: Sequence[str | Path] | None,
    *,
    allowed_extensions: Sequence[str] | None = None,
    blocked_extensions: Sequence[str] | None = None,
) -> list[str]:
    """Unified, fail-closed file upload validator shared by `AIDriver` and Playwright drivers."""
    if not allowed_upload_dirs:
        raise ValueError(
            "UPLOAD_FILE blocked by Zero-Trust guardrail: configure "
            "allowed_upload_dirs to permit file uploads (disabled by default)"
        )
    if not file_paths:
        raise ValueError("UPLOAD_FILE blocked: file_paths must be non-empty")

    resolved_roots = [
        Path(root).expanduser().resolve()
        for root in allowed_upload_dirs
        if root is not None and not (isinstance(root, str) and not root.strip())
    ]
    if not resolved_roots:
        raise ValueError(
            "UPLOAD_FILE blocked by Zero-Trust guardrail: configure "
            "allowed_upload_dirs to permit file uploads (disabled by default)"
        )

    normalized_allowed_exts = (
        {e for e in (_normalize_extension(x) for x in allowed_extensions) if e}
        if allowed_extensions is not None
        else None
    )
    normalized_blocked_exts = (
        {e for e in (_normalize_extension(x) for x in blocked_extensions) if e}
        if blocked_extensions is not None
        else set(_DEFAULT_BLOCKED_UPLOAD_EXTENSIONS)
    )

    validated: list[str] = []
    for raw in file_paths:
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise ValueError(f"UPLOAD_FILE blocked: invalid path {raw!r}")
        if ".." in raw.replace("\\", "/").split("/"):
            raise ValueError(f"UPLOAD_FILE blocked: path traversal ('..') is forbidden in {raw!r}")
        p = Path(raw).expanduser()
        if ".." in p.parts:
            raise ValueError(f"UPLOAD_FILE blocked: path traversal ('..') is forbidden in {raw!r}")
        resolved = p.resolve()
        if not any(resolved.is_relative_to(root) for root in resolved_roots):
            raise ValueError(
                f"UPLOAD_FILE blocked: {raw!r} is outside configured allowed_upload_dirs"
            )
        if _is_sensitive_default_upload_path(resolved):
            raise ValueError(
                f"UPLOAD_FILE blocked: {raw!r} points to a sensitive credential file or directory"
            )
        if not resolved.exists() or not resolved.is_file():
            raise ValueError(
                f"UPLOAD_FILE blocked: {raw!r} does not exist or is not a regular file"
            )
        suffix = resolved.suffix.lower()
        if normalized_allowed_exts is not None:
            if suffix not in normalized_allowed_exts:
                raise ValueError(
                    f"UPLOAD_FILE blocked: extension {suffix or '(none)'!r} is not in allowed extensions for {raw!r}"
                )
        elif suffix in normalized_blocked_exts:
            raise ValueError(f"UPLOAD_FILE blocked: extension {suffix!r} is forbidden for {raw!r}")
        validated.append(str(resolved))
    return validated


def _normalize_origin_tuple(raw: str) -> tuple[str, str, int] | None:
    if any(ch == "\\" or ord(ch) < 0x20 or ch == "\x7f" for ch in raw):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        parsed = safe_urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    host = is_safe_hostname(parsed.hostname, parsed.netloc) if parsed.hostname else None
    if scheme not in ("http", "https") or host is None:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, effective_port)


def _domain_matches(host: str, raw_pattern: str) -> bool:
    pat = raw_pattern.strip().lower()
    if not pat:
        return False
    if "://" in pat:
        try:
            pat = (safe_urlsplit(pat).hostname or "").lower()
        except ValueError:
            return False
    elif "/" in pat:
        pat = pat.split("/", 1)[0]
    if ":" in pat and not pat.startswith("["):
        pat = pat.split(":", 1)[0]
    pat = pat.rstrip(".")
    if not pat:
        return False
    if pat.startswith("*."):
        base = pat[2:].lstrip(".")
        return bool(base) and host.endswith(f".{base}")
    base = pat.lstrip(".")
    return bool(base) and (host == base or host.endswith(f".{base}"))


def validate_navigate_url(
    url: str | None,
    *,
    allowed_origins: Sequence[str] | None = None,
    allowed_domains: Sequence[str] | None = None,
) -> str:
    """Validate a `NAVIGATE` URL against http/https scheme and optional origin/domain allowlists."""
    raw_in = url or ""
    if any(ch == "\\" or ord(ch) < 0x20 or ch == "\x7f" for ch in raw_in):
        raise ValueError(f"invalid URL {url!r}")
    raw = raw_in.strip()
    if not raw:
        raise ValueError(f"invalid URL {url!r}")
    try:
        parsed = safe_urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid URL {raw!r}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"scheme {scheme!r} is not allowed (only http/https)")
    host = is_safe_hostname(parsed.hostname, parsed.netloc) if parsed.hostname else None
    if host is None:
        raise ValueError(f"URL {raw!r} is missing a valid hostname")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    target_origin = (scheme, host, effective_port)

    if allowed_origins is not None:
        normalized_origins = {
            norm for item in allowed_origins if (norm := _normalize_origin_tuple(item)) is not None
        }
        if target_origin not in normalized_origins:
            raise ValueError(
                f"origin '{scheme}://{host}:{effective_port}' is not in allowed_navigate_origins"
            )

    if allowed_domains is not None and not any(
        _domain_matches(host, dom) for dom in allowed_domains
    ):
        raise ValueError(f"domain {host!r} is not in allowed_navigate_domains")
    return raw
