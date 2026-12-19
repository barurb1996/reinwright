"""AST Architecture Guard & Zero-Bloat / Zero-Trust Verification for Reinwright v1.8.0.

Enforces:
1. Foundation isolation (`__init__.py` top-level, `types.py`, `protocols.py`, `exceptions.py`,
   `oracle_guard.py`, `redaction.py`, `xml_safe.py`).
2. Strict acyclicity across the 6 independent pillars (`core`, `api`, `contracts`, `perf`,
   `audits`, `reporter`) — none may import each other or `harness` anywhere in the AST,
   including nested subpackages (e.g. `core/mobile/`, `reporter/sections/`).
3. Zero-Trust separation of powers — `core/` and `api/` (including `AIDriver` and
   `AIAPIExplorer`) MUST NOT define `assert_that`, `verify`, `ai_assert`, `judge`,
   `check_that`, `assert_page`, or `llm_judge`.
4. Zero-Bloat packaging — `pyproject.toml` pins `version = "1.8.0"`, core dependencies
   contain ONLY `playwright`, `pydantic`, `httpx`, `pillow`, and `pyyaml` lives strictly
   in `[project.optional-dependencies]`.
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

import reinwright
from reinwright.api.explorer import AIAPIExplorer
from reinwright.core.agent import AIDriver

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "reinwright"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

FOUNDATION_MODULES = frozenset(
    {"types", "protocols", "exceptions", "oracle_guard", "redaction", "xml_safe"}
)
INDEPENDENT_PILLARS = frozenset({"core", "api", "contracts", "perf", "audits", "reporter"})
FORBIDDEN_ZERO_TRUST_NAMES = frozenset(
    {
        "assert_that",
        "verify",
        "ai_assert",
        "judge",
        "check_that",
        "assert_page",
        "llm_judge",
    }
)
EXPECTED_CORE_DEPS = frozenset({"playwright", "pydantic", "httpx", "pillow"})


def _module_parts_for_file(py_file: Path) -> list[str]:
    """Return dotted module path segments under `reinwright` for *py_file*."""
    rel = py_file.relative_to(SRC_ROOT)
    parts = list(rel.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1].removesuffix(".py")
    return ["reinwright", *parts]


def _resolve_import_from(py_file: Path, node: ast.ImportFrom) -> list[str]:
    """Resolve an `ast.ImportFrom` node into fully-qualified module names."""
    if node.level == 0:
        return [node.module] if node.module else []

    file_parts = _module_parts_for_file(py_file)
    # Package parts for relative resolution:
    # For `reinwright/foo/bar.py`, package is `["reinwright", "foo"]`.
    # For `reinwright/foo/__init__.py`, package is `["reinwright", "foo"]`.
    pkg_parts = file_parts if py_file.name == "__init__.py" else file_parts[:-1]
    up = node.level - 1
    if up > len(pkg_parts):
        base_parts: list[str] = []
    else:
        base_parts = pkg_parts[: len(pkg_parts) - up]

    if node.module:
        return [".".join([*base_parts, node.module])]
    return [".".join([*base_parts, alias.name]) for alias in node.names]


def _collect_all_imports(py_file: Path) -> list[tuple[int, str]]:
    """Return `(lineno, imported_module)` pairs for every import in *py_file*."""
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            for mod in _resolve_import_from(py_file, node):
                found.append((node.lineno, mod))
    return found


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


def _collect_top_level_runtime_imports(py_file: Path) -> list[tuple[int, str]]:
    """Collect module-level imports excluding `if TYPE_CHECKING:` blocks."""
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: list[tuple[int, str]] = []

    def _visit(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.If):
                if _is_type_checking_guard(stmt.test):
                    _visit(stmt.orelse)
                else:
                    _visit(stmt.body)
                    _visit(stmt.orelse)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    found.append((stmt.lineno, alias.name))
            elif isinstance(stmt, ast.ImportFrom):
                for mod in _resolve_import_from(py_file, stmt):
                    found.append((stmt.lineno, mod))
            elif isinstance(stmt, (ast.Try, ast.With, ast.For, ast.While)):
                _visit(getattr(stmt, "body", []))
                _visit(getattr(stmt, "orelse", []))
                _visit(getattr(stmt, "finalbody", []))
                for handler in getattr(stmt, "handlers", []):
                    _visit(handler.body)

    _visit(tree.body)
    return found


def _normalize_pkg_name(requirement: str) -> str:
    """Extract PEP 503 normalized package name from a dependency specifier."""
    match = re.match(r"^\s*([A-Za-z0-9_.-]+)", requirement)
    assert match is not None, f"Unparseable dependency string: {requirement!r}"
    return re.sub(r"[-_.]+", "-", match.group(1)).lower()


def test_foundation_isolation() -> None:
    """Foundation modules must only depend on stdlib, pydantic, and foundation modules."""
    forbidden_subsystems = INDEPENDENT_PILLARS | {"harness"}
    allowed_top_roots = sys.stdlib_module_names | {"pydantic", "reinwright"}

    for mod_name in sorted(FOUNDATION_MODULES):
        py_file = SRC_ROOT / f"{mod_name}.py"
        assert py_file.exists(), f"Missing foundation file: {py_file}"
        for lineno, imported in _collect_all_imports(py_file):
            root = imported.split(".", 1)[0]
            assert root in allowed_top_roots, (
                f"{py_file.name}:{lineno} imports non-foundation dependency {imported!r}"
            )
            if imported.startswith("reinwright."):
                sub = imported.split(".", 2)[1]
                assert sub in FOUNDATION_MODULES, (
                    f"{py_file.name}:{lineno} imports forbidden subsystem {imported!r}"
                )

    init_file = SRC_ROOT / "__init__.py"
    assert init_file.exists()
    for lineno, imported in _collect_top_level_runtime_imports(init_file):
        if imported == "reinwright" or imported.startswith("reinwright."):
            parts = imported.split(".")
            sub = parts[1] if len(parts) > 1 else ""
            assert sub not in forbidden_subsystems, (
                f"__init__.py:{lineno} eagerly imports {imported!r} outside TYPE_CHECKING"
            )


def test_independent_pillars_are_acyclic_and_never_import_siblings_or_harness() -> None:
    """Each of the 6 pillars must never import sibling pillars or `harness`."""
    all_py_files = sorted(SRC_ROOT.rglob("*.py"))
    assert all_py_files, "No Python files discovered under src/reinwright"

    for pillar in sorted(INDEPENDENT_PILLARS):
        pillar_dir = SRC_ROOT / pillar
        pillar_files = sorted(pillar_dir.rglob("*.py"))
        assert pillar_files, f"Expected Python files under {pillar_dir}"

        forbidden = (INDEPENDENT_PILLARS - {pillar}) | {"harness"}
        for py_file in pillar_files:
            for lineno, imported in _collect_all_imports(py_file):
                if imported == "reinwright":
                    raise AssertionError(
                        f"{py_file.relative_to(REPO_ROOT)}:{lineno} imports top-level 'reinwright'"
                    )
                if imported.startswith("reinwright."):
                    sub = imported.split(".", 2)[1]
                    assert sub not in forbidden, (
                        f"{py_file.relative_to(REPO_ROOT)}:{lineno} ({pillar}) "
                        f"has forbidden import {imported!r}"
                    )


def test_zero_trust_no_oracle_methods_in_core_or_api() -> None:
    """`core/` and `api/` (including AIDriver & AIAPIExplorer) must have no judge/assert methods."""
    for pillar in ("core", "api"):
        pillar_dir = SRC_ROOT / pillar
        for py_file in sorted(pillar_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    assert node.name not in FORBIDDEN_ZERO_TRUST_NAMES, (
                        f"Zero-Trust violation: {py_file.relative_to(REPO_ROOT)}:{node.lineno} "
                        f"defines forbidden oracle function/method {node.name!r}"
                    )

    for cls in (AIDriver, AIAPIExplorer):
        for forbidden_attr in FORBIDDEN_ZERO_TRUST_NAMES:
            assert not hasattr(cls, forbidden_attr), (
                f"Zero-Trust violation: {cls.__name__} exposes forbidden attribute {forbidden_attr!r}"
            )


def test_zero_bloat_pyproject_dependencies_and_version() -> None:
    """`pyproject.toml` and `reinwright.__version__` must stay in sync with strictly 4 core dependencies."""
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    project = data["project"]

    assert project["version"] == "1.8.1"
    assert reinwright.__version__ == project["version"]

    raw_deps: list[str] = project["dependencies"]
    normalized_deps = {_normalize_pkg_name(dep) for dep in raw_deps}
    assert normalized_deps == EXPECTED_CORE_DEPS, (
        f"Expected core dependencies {sorted(EXPECTED_CORE_DEPS)}, got {sorted(normalized_deps)}"
    )
    assert len(raw_deps) == len(EXPECTED_CORE_DEPS)

    optional_deps: dict[str, list[str]] = project.get("optional-dependencies", {})
    all_optional = {_normalize_pkg_name(dep) for group in optional_deps.values() for dep in group}
    assert "pyyaml" not in normalized_deps
    assert "pyyaml" in all_optional


def test_recursive_subpackage_relative_import_resolution() -> None:
    """Nested subpackages under pillars (e.g. `core/mobile/`) resolve relative imports accurately."""
    nested_file = SRC_ROOT / "core" / "mobile" / "appium_driver.py"
    nested_init = SRC_ROOT / "core" / "mobile" / "__init__.py"

    assert _module_parts_for_file(nested_file) == ["reinwright", "core", "mobile", "appium_driver"]
    assert _module_parts_for_file(nested_init) == ["reinwright", "core", "mobile"]

    # Sibling within core/mobile
    node_local = ast.ImportFrom(module="gestures", names=[ast.alias(name="tap")], level=1)
    assert _resolve_import_from(nested_file, node_local) == ["reinwright.core.mobile.gestures"]

    # Parent within core
    node_core = ast.ImportFrom(module="agent", names=[ast.alias(name="AIDriver")], level=2)
    assert _resolve_import_from(nested_file, node_core) == ["reinwright.core.agent"]

    # Forbidden cross-pillar / harness relative import from nested subpackage
    node_harness = ast.ImportFrom(
        module="harness.assertions",
        names=[ast.alias(name="AssertionHarness")],
        level=3,
    )
    assert _resolve_import_from(nested_file, node_harness) == ["reinwright.harness.assertions"]

    # Re-export from nested __init__.py
    node_init_local = ast.ImportFrom(
        module=None,
        names=[ast.alias(name="appium_driver")],
        level=1,
    )
    assert _resolve_import_from(nested_init, node_init_local) == [
        "reinwright.core.mobile.appium_driver"
    ]
