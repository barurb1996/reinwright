"""AST architecture & integration guards for the standalone ``reinwright-mobile`` package.

Enforces non-negotiable production invariants:
1. Zero imports from private ``reinwright`` internals (no ``reinwright.core.*``,
   ``reinwright.harness.*``, etc., and no ``_*`` symbol imports from ``reinwright``,
   checked across static imports and dynamic ``importlib.import_module`` / ``__import__``).
2. Zero deprecated Appium 1.x endpoint strings (``/appium/device/``, ``/appium/app/``,
   ``/se/log``) in ``src/reinwright_mobile/``.
3. Zero eager top-level imports of optional runtime dependencies (``PIL``,
   ``mitmproxy``, ``playwright``), including inside module-level ``if``/``try``/``class`` blocks.
4. Curated ``reinwright_mobile.__all__`` integrity and end-to-end WebView SoM
   coordinate offset wiring between ``AppiumW3CDriver`` and ``grounding.py``.
"""

from __future__ import annotations

import ast
import base64
import io
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import httpx
import pytest
import reinwright_mobile
from reinwright_mobile import AppiumW3CDriver, MobileDeviceConfig, MobilePlatform, MobilePlugin

from conftest import make_png_bytes

MOBILE_SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "reinwright_mobile"

ALLOWED_CORE_MODULES: frozenset[str] = frozenset(
    {
        "reinwright.plugins",
        "reinwright.protocols",
        "reinwright.types",
        "reinwright.exceptions",
        "reinwright.redaction",
    }
)

DEPRECATED_APPIUM1_SUBSTRINGS: tuple[str, ...] = (
    "/appium/device/",
    "/appium/app/",
    "/se/log",
)

OPTIONAL_TOP_LEVEL_DEPS: frozenset[str] = frozenset({"PIL", "mitmproxy", "playwright"})


def _source_files() -> list[Path]:
    return sorted(p for p in MOBILE_SRC_DIR.rglob("*.py") if "__pycache__" not in p.parts)


def _iter_dynamic_import_targets(node: ast.AST) -> list[tuple[int, str]]:
    """Find string-literal targets passed to ``importlib.import_module`` or ``__import__``."""
    found: list[tuple[int, str]] = []
    for child in ast.walk(node):
        if not isinstance(child, ast.Call) or not child.args:
            continue
        arg0 = child.args[0]
        if not (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)):
            continue
        func = child.func
        is_dynamic = (
            (isinstance(func, ast.Name) and func.id in {"__import__", "import_module"})
            or (isinstance(func, ast.Attribute) and func.attr == "import_module")
        )
        if is_dynamic:
            found.append((child.lineno, arg0.value))
    return found


def _iter_eager_module_nodes(stmts: list[ast.stmt]) -> list[ast.AST]:
    """Collect AST nodes executed at module import time (excluding ``def``/``if TYPE_CHECKING``)."""
    eager: list[ast.AST] = []
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(stmt, ast.If):
            test = stmt.test
            is_tc = (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
                isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
            )
            if is_tc:
                continue
            eager.append(stmt)
            eager.extend(_iter_eager_module_nodes(stmt.body))
            eager.extend(_iter_eager_module_nodes(stmt.orelse))
            continue
        if isinstance(stmt, ast.Try):
            eager.append(stmt)
            eager.extend(_iter_eager_module_nodes(stmt.body))
            for handler in stmt.handlers:
                eager.extend(_iter_eager_module_nodes(handler.body))
            eager.extend(_iter_eager_module_nodes(stmt.orelse))
            eager.extend(_iter_eager_module_nodes(stmt.finalbody))
            continue
        if isinstance(stmt, ast.ClassDef):
            eager.append(stmt)
            eager.extend(_iter_eager_module_nodes(stmt.body))
            continue
        eager.append(stmt)
    return eager


def test_zero_private_reinwright_imports() -> None:
    """Every import from ``reinwright`` must target public Foundation/Plugin API only."""
    violations: list[str] = []
    for path in _source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(MOBILE_SRC_DIR)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if (
                        alias.name == "reinwright" or alias.name.startswith("reinwright.")
                    ) and alias.name not in ALLOWED_CORE_MODULES:
                        violations.append(f"{rel}:{node.lineno} import {alias.name}")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (node.module == "reinwright" or node.module.startswith("reinwright."))
            ):
                if node.module not in ALLOWED_CORE_MODULES:
                    violations.append(f"{rel}:{node.lineno} from {node.module} import ...")
                for alias in node.names:
                    if alias.name.startswith("_"):
                        violations.append(
                            f"{rel}:{node.lineno} private symbol {node.module}.{alias.name}"
                        )
        for lineno, mod_name in _iter_dynamic_import_targets(tree):
            if (
                mod_name == "reinwright" or mod_name.startswith("reinwright.")
            ) and mod_name not in ALLOWED_CORE_MODULES:
                violations.append(f"{rel}:{lineno} dynamic import {mod_name}")
    assert not violations, "Private/internal reinwright imports found:\n" + "\n".join(violations)


def test_zero_deprecated_appium1_endpoints() -> None:
    """No deprecated Appium 1.x endpoint paths may appear anywhere in package source."""
    violations: list[str] = []
    for path in _source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(MOBILE_SRC_DIR)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for forbidden in DEPRECATED_APPIUM1_SUBSTRINGS:
                    if forbidden in node.value:
                        violations.append(
                            f"{rel}:{node.lineno} contains deprecated {forbidden!r}"
                        )
    assert not violations, "Deprecated Appium 1.x endpoints found:\n" + "\n".join(violations)


def test_zero_top_level_optional_imports() -> None:
    """Optional extras (Pillow, mitmproxy, Playwright) must never be imported at module load time."""
    violations: list[str] = []
    for path in _source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(MOBILE_SRC_DIR)
        for node in _iter_eager_module_nodes(tree.body):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".", 1)[0]
                    if root_pkg in OPTIONAL_TOP_LEVEL_DEPS:
                        violations.append(f"{rel}:{node.lineno} eager import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_pkg = node.module.split(".", 1)[0]
                if root_pkg in OPTIONAL_TOP_LEVEL_DEPS:
                    violations.append(f"{rel}:{node.lineno} eager from {node.module}")
            elif isinstance(node, ast.Expr):
                for lineno, mod_name in _iter_dynamic_import_targets(node):
                    if mod_name.split(".", 1)[0] in OPTIONAL_TOP_LEVEL_DEPS:
                        violations.append(f"{rel}:{lineno} eager dynamic import {mod_name}")
    assert not violations, "Eager optional-dependency imports found:\n" + "\n".join(violations)


def test_version_lockstep_and_metadata() -> None:
    """Package version in pyproject.toml, __version__, and MobilePlugin.version must match."""
    pkg_root = MOBILE_SRC_DIR.parents[1]
    pyproject = tomllib.loads((pkg_root / "pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    assert re.match(r"^\d+\.\d+\.\d+(?:[a-zA-Z0-9.-]*)?$", version), f"Invalid semver: {version!r}"
    assert reinwright_mobile.__version__ == version
    assert MobilePlugin.version == version
    assert (pkg_root / "LICENSE").is_file()
    assert (pkg_root / "README.md").is_file()
    assert (pkg_root / "CHANGELOG.md").is_file()


def test_top_level_all_exports_valid_and_unique() -> None:
    """Every symbol listed in ``reinwright_mobile.__all__`` must exist and be unique."""
    exports = reinwright_mobile.__all__
    assert len(exports) == len(set(exports)), "Duplicate entries in reinwright_mobile.__all__"
    missing = [name for name in exports if not hasattr(reinwright_mobile, name)]
    assert not missing, f"Missing exported symbols: {missing}"


def test_appium_driver_webview_snapshot_applies_native_webview_som_offset() -> None:
    """Switching from native XML with a WebView header offset shifts WebView SoM boxes accurately."""
    pil_image = pytest.importorskip("PIL.Image")

    native_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hierarchy rotation="0">'
        '<android.widget.FrameLayout bounds="[0,0][400,800]" displayed="true">'
        '<android.widget.TextView text="Top Bar" bounds="[0,0][400,200]" displayed="true"/>'
        '<android.webkit.WebView bounds="[0,200][400,800]" displayed="true"/>'
        "</android.widget.FrameLayout>"
        "</hierarchy>"
    )
    blank_png = make_png_bytes(width=400, height=800, color=(255, 255, 255))
    png_b64 = base64.b64encode(blank_png).decode("ascii")
    ctx_state = {"name": "NATIVE_APP"}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body: Any = json.loads(request.content.decode("utf-8")) if request.content else None
        if request.method == "POST" and path == "/session":
            return httpx.Response(
                200,
                json={
                    "value": {
                        "sessionId": "sid-wv",
                        "capabilities": {
                            "appPackage": "com.example.hybrid",
                            "appActivity": ".HybridActivity",
                            "deviceScreenSize": "400x800",
                        },
                    }
                },
            )
        if path.endswith("/context") and request.method == "GET":
            return httpx.Response(200, json={"value": ctx_state["name"]})
        if path.endswith("/context") and request.method == "POST":
            ctx_state["name"] = body["name"]
            return httpx.Response(200, json={"value": None})
        if path.endswith("/source"):
            return httpx.Response(200, json={"value": native_xml})
        if path.endswith("/screenshot"):
            return httpx.Response(200, json={"value": png_b64})
        if path.endswith("/url"):
            return httpx.Response(200, json={"value": "https://shop.example/checkout"})
        if path.endswith("/title"):
            return httpx.Response(200, json={"value": "Hybrid Checkout"})
        if path.endswith("/execute/sync"):
            script = body.get("script", "") if isinstance(body, dict) else ""
            if script == "mobile: getCurrentActivity":
                return httpx.Response(200, json={"value": ".HybridActivity"})
            return httpx.Response(
                200,
                json={
                    "value": {
                        "url": "https://shop.example/checkout",
                        "title": "Hybrid Checkout",
                        "viewportWidth": 400,
                        "viewportHeight": 600,
                        "textExcerpt": "Pay Now",
                        "offscreenSummary": [],
                        "elements": [
                            {
                                "tag": "button",
                                "role": "button",
                                "name": "Pay Now",
                                "text": "Pay Now",
                                "selector": "#pay-btn",
                                "bbox": {"x": 40, "y": 20, "width": 200, "height": 60},
                            }
                        ],
                    }
                },
            )
        if request.method == "DELETE":
            return httpx.Response(200, json={"value": None})
        return httpx.Response(200, json={"value": None})

    cfg = MobileDeviceConfig(platform=MobilePlatform.ANDROID, appium_url="http://127.0.0.1:4723")
    with AppiumW3CDriver(cfg, transport=httpx.MockTransport(handler)) as drv:
        drv.snapshot(annotate_som=False)
        drv.switch_context("WEBVIEW_com.example.hybrid")
        wv_snap = drv.snapshot(annotate_som=True)
        assert wv_snap.annotated_screenshot_b64 is not None
        assert len(wv_snap.marks) == 1

        annotated_bytes = base64.b64decode(wv_snap.annotated_screenshot_b64)
        with pil_image.open(io.BytesIO(annotated_bytes)) as img:
            rgb = img.convert("RGB")
            assert rgb.getpixel((100, 20)) == (255, 255, 255)
            assert rgb.getpixel((100, 50)) == (255, 255, 255)
            assert rgb.getpixel((100, 220)) != (255, 255, 255)
            assert rgb.getpixel((100, 250)) != (255, 255, 255)
