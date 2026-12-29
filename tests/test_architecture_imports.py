"""AST Architecture Guard & Zero-Bloat / Zero-Trust Verification for Reinwright.

Enforces:
1. Foundation isolation (`__init__.py` top-level, `types.py`, `protocols.py`, `exceptions.py`,
   `oracle_guard.py`, `redaction.py`, `_sans_io.py`).
2. Strict acyclicity across the 4 independent pillars (`core`, `api`, `audits`,
   `reporter`) — none may import each other or `harness` anywhere in the AST,
   including nested subpackages (e.g. `core/providers/`, `reporter/sections/`) and dynamic
   `importlib.import_module(...)` / `__import__(...)` calls.
3. Zero-Trust separation of powers — `core/` and `api/` (including `AIDriver` and
   `AIAPIExplorer`) MUST NOT define `assert_that`, `verify`, `ai_assert`, `judge`,
   `check_that`, `assert_page`, or `llm_judge`.
4. Zero-Bloat Core + Optional Extras packaging — `reinwright.__version__` matches
   `pyproject.toml`'s `[project].version` (a valid semver string), core dependencies
   contain ONLY `pydantic` and `httpx`, optional extras (`web`, `a11y`, `mcp`, `all`,
   `dev`) are declared in `[project.optional-dependencies]` (with `openapi`/`contracts`
   removed), PyPI status is Beta (`Development Status :: 4 - Beta`), optional libraries
   are never eagerly imported at module top-level outside `if TYPE_CHECKING:`, and
   `reinwright.__all__` stays slim (<= 30 curated entrypoints) with zero
   `_COMPAT_LAZY_EXPORTS` shims.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest

import reinwright
from reinwright.api.explorer import AIAPIExplorer, AsyncAIAPIExplorer
from reinwright.core.agent import AIDriver
from reinwright.core.async_agent import AsyncAIDriver

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "reinwright"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

FOUNDATION_MODULES = frozenset(
    {"types", "protocols", "exceptions", "oracle_guard", "redaction", "_sans_io"}
)
INDEPENDENT_PILLARS = frozenset({"core", "api", "audits", "reporter"})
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
EXPECTED_CORE_DEPS = frozenset({"pydantic", "httpx"})
OPTIONAL_RUNTIME_PACKAGES = frozenset(
    {"playwright", "pillow", "axe-playwright-python", "mcp"}
)
EXPECTED_OPTIONAL_GROUPS: dict[str, frozenset[str]] = {
    "web": frozenset({"playwright", "pillow", "axe-playwright-python"}),
    "a11y": frozenset({"axe-playwright-python"}),
    "mcp": frozenset({"mcp"}),
    "all": OPTIONAL_RUNTIME_PACKAGES,
    "dev": frozenset({"pytest", "pytest-asyncio", "ruff", "mypy"}),
}
LAZY_ONLY_OPTIONAL_MODULES = frozenset(
    {
        "playwright",
        "PIL",
        "axe_playwright_python",
        "mcp",
        "sqlalchemy",
        "asyncpg",
        "psycopg",
        "psycopg2",
    }
)
INIT_FORBIDDEN_OPTIONAL_MODULES = LAZY_ONLY_OPTIONAL_MODULES
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _module_parts_for_file(py_file: Path) -> list[str]:
    """Return dotted module path segments under `reinwright` for *py_file*."""
    rel = py_file.relative_to(SRC_ROOT)
    parts = list(rel.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1].removesuffix(".py")
    return ["reinwright", *parts]


def _package_parts_for_file(py_file: Path) -> list[str]:
    """Return dotted package path segments for *py_file* (empty if outside ``SRC_ROOT``)."""
    try:
        file_parts = _module_parts_for_file(py_file)
    except ValueError:
        return []
    return file_parts if py_file.name == "__init__.py" else file_parts[:-1]


def _resolve_import_from(py_file: Path, node: ast.ImportFrom) -> list[str]:
    """Resolve an `ast.ImportFrom` node into fully-qualified module names."""
    if node.level == 0:
        return [node.module] if node.module else []

    pkg_parts = _package_parts_for_file(py_file)
    up = node.level - 1
    if up > len(pkg_parts):
        base_parts: list[str] = []
    else:
        base_parts = pkg_parts[: len(pkg_parts) - up]

    if node.module:
        return [".".join([*base_parts, node.module])]
    return [".".join([*base_parts, alias.name]) for alias in node.names]


def _collect_dynamic_import_aliases(
    tree: ast.AST,
) -> tuple[set[str], set[str], set[str], set[str]]:
    """Return ``(importlib_aliases, import_module_aliases, builtins_aliases, dunder_import_aliases)``."""
    importlib_aliases: set[str] = {"importlib"}
    import_module_aliases: set[str] = set()
    builtins_aliases: set[str] = {"builtins"}
    dunder_import_aliases: set[str] = {"__import__"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "importlib":
                    importlib_aliases.add(bound)
                elif alias.name == "builtins":
                    builtins_aliases.add(bound)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if node.module == "importlib":
                for alias in node.names:
                    if alias.name == "import_module":
                        import_module_aliases.add(alias.asname or alias.name)
            elif node.module == "builtins":
                for alias in node.names:
                    if alias.name == "__import__":
                        dunder_import_aliases.add(alias.asname or alias.name)
    return importlib_aliases, import_module_aliases, builtins_aliases, dunder_import_aliases


def _string_literal(expr: ast.expr | None) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    return None


def _int_literal(expr: ast.expr | None) -> int | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, int) and not isinstance(expr.value, bool):
        return expr.value
    return None


def _keyword_arg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _resolve_relative_module_name(py_file: Path, name: str, package_expr: ast.expr | None) -> list[str]:
    """Resolve a relative module name like ``'.sub'`` given *package_expr* or *py_file*."""
    pkg: str | None = _string_literal(package_expr)
    if pkg is None and isinstance(package_expr, ast.Name) and package_expr.id == "__package__":
        pkg_parts = _package_parts_for_file(py_file)
        pkg = ".".join(pkg_parts) if pkg_parts else None
    if not pkg:
        return []
    try:
        return [importlib.util.resolve_name(name, pkg)]
    except ValueError:
        return []


def _resolve_dynamic_import_call(
    py_file: Path,
    call: ast.Call,
    importlib_aliases: set[str],
    import_module_aliases: set[str],
    builtins_aliases: set[str],
    dunder_import_aliases: set[str],
) -> list[str]:
    """Resolve ``importlib.import_module(...)`` and ``__import__(...)`` calls with literal names."""
    func = call.func
    is_import_module = (
        isinstance(func, ast.Attribute)
        and func.attr == "import_module"
        and isinstance(func.value, ast.Name)
        and func.value.id in importlib_aliases
    ) or (isinstance(func, ast.Name) and func.id in import_module_aliases)

    if is_import_module:
        name_expr = call.args[0] if call.args else _keyword_arg(call, "name")
        name = _string_literal(name_expr)
        if not name:
            return []
        if not name.startswith("."):
            return [name]
        pkg_expr = call.args[1] if len(call.args) > 1 else _keyword_arg(call, "package")
        return _resolve_relative_module_name(py_file, name, pkg_expr)

    is_dunder_import = (isinstance(func, ast.Name) and func.id in dunder_import_aliases) or (
        isinstance(func, ast.Attribute)
        and func.attr == "__import__"
        and isinstance(func.value, ast.Name)
        and func.value.id in builtins_aliases
    )
    if is_dunder_import:
        name_expr = call.args[0] if call.args else _keyword_arg(call, "name")
        name = _string_literal(name_expr)
        if name is None:
            return []
        fromlist_expr = call.args[3] if len(call.args) > 3 else _keyword_arg(call, "fromlist")
        level_expr = call.args[4] if len(call.args) > 4 else _keyword_arg(call, "level")
        level = _int_literal(level_expr) or 0

        from_names: list[str] = []
        if isinstance(fromlist_expr, (ast.Tuple, ast.List)):
            for elt in fromlist_expr.elts:
                lit = _string_literal(elt)
                if lit:
                    from_names.append(lit)

        if level > 0:
            synthetic = ast.ImportFrom(
                module=name or None,
                names=[ast.alias(name=item) for item in (from_names or [""])],
                level=level,
            )
            resolved = [m.rstrip(".") for m in _resolve_import_from(py_file, synthetic) if m.rstrip(".")]
            return resolved

        if not name:
            return []
        results = [name]
        for item in from_names:
            results.append(f"{name}.{item}")
        return results

    return []


def _collect_all_imports_from_source(source: str, py_file: Path) -> list[tuple[int, str]]:
    """Return ``(lineno, imported_module)`` pairs for all static and dynamic imports in *source*."""
    tree = ast.parse(source, filename=str(py_file))
    (
        importlib_aliases,
        import_module_aliases,
        builtins_aliases,
        dunder_import_aliases,
    ) = _collect_dynamic_import_aliases(tree)
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            for mod in _resolve_import_from(py_file, node):
                found.append((node.lineno, mod))
        elif isinstance(node, ast.Call):
            for mod in _resolve_dynamic_import_call(
                py_file,
                node,
                importlib_aliases,
                import_module_aliases,
                builtins_aliases,
                dunder_import_aliases,
            ):
                found.append((node.lineno, mod))
    return found


def _collect_all_imports(py_file: Path) -> list[tuple[int, str]]:
    """Return `(lineno, imported_module)` pairs for every import in *py_file*."""
    return _collect_all_imports_from_source(py_file.read_text(encoding="utf-8"), py_file)


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


def _iter_immediate_calls(node: ast.AST) -> Iterator[ast.Call]:
    """Yield ``ast.Call`` nodes evaluated immediately inside *node* (skipping defs/classes/lambdas)."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(child, ast.Call):
            yield child
        yield from _iter_immediate_calls(child)


def _collect_top_level_runtime_imports_from_source(
    source: str, py_file: Path
) -> list[tuple[int, str]]:
    """Collect module-level runtime imports (static & dynamic, including class bodies) excluding ``if TYPE_CHECKING:``."""
    tree = ast.parse(source, filename=str(py_file))
    (
        importlib_aliases,
        import_module_aliases,
        builtins_aliases,
        dunder_import_aliases,
    ) = _collect_dynamic_import_aliases(tree)
    found: list[tuple[int, str]] = []

    def _scan_node_calls(node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            for mod in _resolve_dynamic_import_call(
                py_file,
                node,
                importlib_aliases,
                import_module_aliases,
                builtins_aliases,
                dunder_import_aliases,
            ):
                found.append((node.lineno, mod))
        for call in _iter_immediate_calls(node):
            for mod in _resolve_dynamic_import_call(
                py_file,
                call,
                importlib_aliases,
                import_module_aliases,
                builtins_aliases,
                dunder_import_aliases,
            ):
                found.append((call.lineno, mod))

    def _visit(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.If):
                if _is_type_checking_guard(stmt.test):
                    _visit(stmt.orelse)
                else:
                    _scan_node_calls(stmt.test)
                    _visit(stmt.body)
                    _visit(stmt.orelse)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    found.append((stmt.lineno, alias.name))
            elif isinstance(stmt, ast.ImportFrom):
                for mod in _resolve_import_from(py_file, stmt):
                    found.append((stmt.lineno, mod))
            elif isinstance(stmt, (ast.Try, ast.TryStar, ast.With, ast.For, ast.While)):
                _visit(getattr(stmt, "body", []))
                _visit(getattr(stmt, "orelse", []))
                _visit(getattr(stmt, "finalbody", []))
                for handler in getattr(stmt, "handlers", []):
                    _visit(handler.body)
            elif isinstance(stmt, ast.ClassDef):
                for expr in (*stmt.decorator_list, *stmt.bases, *(kw.value for kw in stmt.keywords)):
                    _scan_node_calls(expr)
                _visit(stmt.body)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            else:
                _scan_node_calls(stmt)

    _visit(tree.body)
    return found


def _collect_top_level_runtime_imports(py_file: Path) -> list[tuple[int, str]]:
    """Collect module-level imports excluding `if TYPE_CHECKING:` blocks."""
    return _collect_top_level_runtime_imports_from_source(
        py_file.read_text(encoding="utf-8"), py_file
    )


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
        root = imported.split(".", 1)[0]
        assert root not in INIT_FORBIDDEN_OPTIONAL_MODULES, (
            f"__init__.py:{lineno} eagerly imports optional dependency {imported!r} outside TYPE_CHECKING"
        )
        if imported == "reinwright" or imported.startswith("reinwright."):
            parts = imported.split(".")
            sub = parts[1] if len(parts) > 1 else ""
            assert sub not in forbidden_subsystems, (
                f"__init__.py:{lineno} eagerly imports {imported!r} outside TYPE_CHECKING"
            )


def test_independent_pillars_are_acyclic_and_never_import_siblings_or_harness() -> None:
    """Each of the 4 pillars must never import sibling pillars or `harness`."""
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

    for cls in (AIDriver, AsyncAIDriver, AIAPIExplorer, AsyncAIAPIExplorer):
        for forbidden_attr in FORBIDDEN_ZERO_TRUST_NAMES:
            assert not hasattr(cls, forbidden_attr), (
                f"Zero-Trust violation: {cls.__name__} exposes forbidden attribute {forbidden_attr!r}"
            )


def test_contracts_pillar_and_openapi_extras_removed() -> None:
    """`contracts/` pillar, OpenAPI extras, and `diff_api_contract` MCP tool must be removed."""
    from reinwright.harness.mcp.framing import CORE_TOOL_DEFINITIONS

    assert not (SRC_ROOT / "contracts").exists(), "src/reinwright/contracts/ must be removed"
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    optional_deps: dict[str, list[str]] = data["project"].get("optional-dependencies", {})
    assert "openapi" not in optional_deps, "[openapi] extra must be removed from pyproject.toml"
    assert "contracts" not in optional_deps, (
        "[contracts] extra must be removed from pyproject.toml"
    )
    assert "jsonschema" not in LAZY_ONLY_OPTIONAL_MODULES
    assert "yaml" not in LAZY_ONLY_OPTIONAL_MODULES
    assert len(CORE_TOOL_DEFINITIONS) == 3, (
        f"Expected 3 MCP tools, got {len(CORE_TOOL_DEFINITIONS)}: "
        f"{[t['name'] for t in CORE_TOOL_DEFINITIONS]}"
    )
    assert {t["name"] for t in CORE_TOOL_DEFINITIONS} == {
        "verify_url",
        "verify_flow",
        "inspect_failure",
    }


def test_zero_bloat_pyproject_dependencies_and_version() -> None:
    """`pyproject.toml` keeps lightweight Core deps (`pydantic`, `httpx`) and clean optional extras."""
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    project = data["project"]

    version = project["version"]
    assert isinstance(version, str) and version.strip() != ""
    assert SEMVER_RE.fullmatch(version) is not None, (
        f"Expected valid semver-like version string in pyproject.toml, got {version!r}"
    )
    assert reinwright.__version__ == version

    classifiers: list[str] = project.get("classifiers", [])
    assert "Development Status :: 4 - Beta" in classifiers
    assert "Development Status :: 5 - Production/Stable" not in classifiers

    raw_deps: list[str] = project["dependencies"]
    normalized_deps = {_normalize_pkg_name(dep) for dep in raw_deps}
    assert normalized_deps == EXPECTED_CORE_DEPS, (
        f"Expected core dependencies {sorted(EXPECTED_CORE_DEPS)}, got {sorted(normalized_deps)}"
    )
    assert len(raw_deps) == len(EXPECTED_CORE_DEPS)
    assert normalized_deps.isdisjoint(OPTIONAL_RUNTIME_PACKAGES), (
        f"Optional extras leaked into core dependencies: "
        f"{sorted(normalized_deps & OPTIONAL_RUNTIME_PACKAGES)}"
    )

    optional_deps: dict[str, list[str]] = project.get("optional-dependencies", {})
    for group_name, expected_pkgs in EXPECTED_OPTIONAL_GROUPS.items():
        assert group_name in optional_deps, (
            f"Missing optional-dependencies group {group_name!r} in pyproject.toml"
        )
        actual_pkgs = {_normalize_pkg_name(dep) for dep in optional_deps[group_name]}
        assert actual_pkgs == expected_pkgs, (
            f"Optional group {group_name!r} mismatch: expected {sorted(expected_pkgs)}, "
            f"got {sorted(actual_pkgs)}"
        )

    assert "openapi" not in optional_deps
    assert "contracts" not in optional_deps


def test_perf_pillar_removed_and_web_vitals_relocated_to_audits() -> None:
    """`perf/` load pillar and `core/cache.py` are removed; `web_vitals` & `_sans_io` are relocated."""
    from reinwright.harness.async_harness import AsyncAssertionHarness
    from reinwright.types import AgentConfig, TestEvidence

    assert not (SRC_ROOT / "perf").exists(), "src/reinwright/perf/ must be removed"
    assert (SRC_ROOT / "audits" / "web_vitals.py").is_file()
    assert (SRC_ROOT / "audits" / "assets" / "web_vitals.js").is_file()
    assert not (SRC_ROOT / "core" / "_sans_io.py").exists()
    assert (SRC_ROOT / "_sans_io.py").is_file()
    assert not (SRC_ROOT / "core" / "cache.py").exists()
    assert not (SRC_ROOT / "harness" / "cli" / "cmd_perf.py").exists()
    assert "locust" not in LAZY_ONLY_OPTIONAL_MODULES
    assert "enable_batching" not in AgentConfig.model_fields
    assert "load_results" not in TestEvidence.model_fields
    assert not hasattr(TestEvidence, "_drop_legacy_fields")

    removed_assert_aliases = (
        "assert_no_5xx",
        "assert_no_console_errors",
        "assert_no_page_errors",
        "assert_network_called",
        "assert_api",
        "assert_url",
        "assert_title",
        "assert_text_visible",
        "assert_selector_visible",
        "assert_cookie",
        "assert_local_storage",
        "assert_session_storage",
    )
    for alias in removed_assert_aliases:
        assert not hasattr(AsyncAssertionHarness, alias), (
            f"Legacy alias AsyncAssertionHarness.{alias} must be removed in v4"
        )

    sans_io_file = SRC_ROOT / "_sans_io.py"
    dup_re = re.compile(r"^\s*(?:async\s+)?def\s+(?:_run_gen_sync|_run_gen_async|_run_sync|_run_async|_maybe_await)\s*\(", re.MULTILINE)
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        if py_file == sans_io_file:
            continue
        match = dup_re.search(py_file.read_text(encoding="utf-8"))
        assert match is None, (
            f"Duplicate sans-io helper in {py_file.relative_to(REPO_ROOT)}: {match.group(0).strip()!r}"
        )


def test_slim_public_api_all_and_zero_compat_lazy_exports() -> None:
    """`reinwright.__all__` stays curated (<= 30 entrypoints) with zero `_COMPAT_LAZY_EXPORTS`."""
    init_lines = (SRC_ROOT / "__init__.py").read_text(encoding="utf-8").splitlines()
    assert len(init_lines) <= 200, f"src/reinwright/__init__.py has {len(init_lines)} LOC (> 200)"
    assert not hasattr(reinwright, "_COMPAT_LAZY_EXPORTS"), (
        "_COMPAT_LAZY_EXPORTS must be removed in v4"
    )

    public_all = reinwright.__all__
    assert 15 <= len(public_all) <= 30, (
        f"Expected slim curated __all__ (15..30 symbols), got {len(public_all)}"
    )
    assert len(public_all) == len(set(public_all)), "Duplicate entries found in reinwright.__all__"

    expected_curated = {
        "__version__",
        "ReinwrightError",
        "ZeroTrustViolationError",
        "AIOracleForbiddenError",
        "AgentConfig",
        "ProviderConfig",
        "ProviderName",
        "TestEvidence",
        "VerificationReport",
        "NetworkRecord",
        "A11yReport",
        "SecurityReport",
        "AIDriver",
        "PlaywrightDriver",
        "create_provider",
        "ReinwrightAPIClient",
        "APIResponse",
        "AssertionHarness",
        "ZeroTrustEvaluator",
        "HTMLReportSink",
        "SARIFSink",
        "JUnitXMLSink",
    }
    assert expected_curated <= set(public_all), (
        f"Missing curated entrypoints in __all__: {sorted(expected_curated - set(public_all))}"
    )

    for symbol in public_all:
        resolved = getattr(reinwright, symbol)
        assert resolved is not None, f"Curated __all__ symbol {symbol!r} resolved to None"

    removed_top_level_symbols = (
        "SLABudget",
        "LoadRunner",
        "SLAGate",
        "SLABudgetError",
        "LoadProfile",
        "LoadTarget",
        "LoadTestConfig",
        "LoadTestResult",
        "PerfRegressionDiff",
        "compare_perf_baselines",
        "records_to_k6_script",
        "records_to_locust_file",
        "MockProvider",
        "ChaosConfig",
        "TrendReport",
        "SQLOracle",
        "NetworkExpectation",
        "CacheMode",
        "SecurityViolationError",
        "BrowserDriver",
        "validate_no_ai_oracle",
        "ReplayCacheStore",
        "merge_evidences",
        "ReinwrightMCPServer",
        "PlaywrightZeroTrustBridge",
    )
    for symbol in removed_top_level_symbols:
        assert symbol not in public_all, f"Removed symbol {symbol!r} must not be in __all__"
        with pytest.raises(AttributeError):
            _ = getattr(reinwright, symbol)

    with pytest.raises(AttributeError):
        _ = reinwright.__getattr__("__nonexistent_reinwright_symbol__")


def test_optional_dependencies_never_eagerly_imported_at_top_level() -> None:
    """Optional extras (`playwright`, `axe_playwright_python`, `mcp`) must stay lazy."""
    all_py_files = sorted(SRC_ROOT.rglob("*.py"))
    assert all_py_files, "No Python files discovered under src/reinwright"

    for py_file in all_py_files:
        for lineno, imported in _collect_top_level_runtime_imports(py_file):
            root = imported.split(".", 1)[0]
            assert root not in LAZY_ONLY_OPTIONAL_MODULES, (
                f"{py_file.relative_to(REPO_ROOT)}:{lineno} eagerly imports optional dependency "
                f"{imported!r} at module top level (outside TYPE_CHECKING)"
            )


def test_recursive_subpackage_relative_import_resolution() -> None:
    """Nested subpackages under pillars (e.g. `core/providers/`) resolve relative imports accurately."""
    nested_file = SRC_ROOT / "core" / "providers" / "openai.py"
    nested_init = SRC_ROOT / "core" / "providers" / "__init__.py"

    assert _module_parts_for_file(nested_file) == ["reinwright", "core", "providers", "openai"]
    assert _module_parts_for_file(nested_init) == ["reinwright", "core", "providers"]

    # Sibling within core/providers
    node_local = ast.ImportFrom(module="base", names=[ast.alias(name="BaseLLMProvider")], level=1)
    assert _resolve_import_from(nested_file, node_local) == ["reinwright.core.providers.base"]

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
        names=[ast.alias(name="openai")],
        level=1,
    )
    assert _resolve_import_from(nested_init, node_init_local) == [
        "reinwright.core.providers.openai"
    ]


def test_dynamic_importlib_import_module_detection() -> None:
    """`importlib.import_module(...)` and aliased `import_module(...)` calls are detected."""
    fake_file = SRC_ROOT / "core" / "agent.py"
    source = """
import importlib
import importlib as il
from importlib import import_module
from importlib import import_module as load_mod

m1 = importlib.import_module("reinwright.harness.assertions")
m2 = il.import_module(name="reinwright.perf.load_runner")

def _lazy():
    m3 = import_module("reinwright.core.driver")
    m4 = load_mod("reinwright.audits.security")
    return m3, m4
"""
    all_mods = {mod for _ln, mod in _collect_all_imports_from_source(source, fake_file)}
    assert "reinwright.harness.assertions" in all_mods
    assert "reinwright.perf.load_runner" in all_mods
    assert "reinwright.core.driver" in all_mods
    assert "reinwright.audits.security" in all_mods

    top_level_mods = {
        mod for _ln, mod in _collect_top_level_runtime_imports_from_source(source, fake_file)
    }
    assert "reinwright.harness.assertions" in top_level_mods
    assert "reinwright.perf.load_runner" in top_level_mods
    # Function-scoped dynamic imports are NOT eagerly executed at module import time
    assert "reinwright.core.driver" not in top_level_mods
    assert "reinwright.audits.security" not in top_level_mods


def test_dynamic_relative_import_module_resolution() -> None:
    """Relative `importlib.import_module('.sub', package=...)` resolves to fully-qualified paths."""
    fake_file = SRC_ROOT / "core" / "providers" / "openai.py"
    source = """
import importlib
from importlib import import_module

a = importlib.import_module(".sub", package="reinwright.core")
b = importlib.import_module(".base", __package__)
c = import_module("..harness.assertions", "reinwright.core")
"""
    mods = [mod for _ln, mod in _collect_all_imports_from_source(source, fake_file)]
    assert "reinwright.core.sub" in mods
    assert "reinwright.core.providers.base" in mods
    assert "reinwright.harness.assertions" in mods


def test_dynamic_dunder_import_detection() -> None:
    """`__import__(...)` and `builtins.__import__(...)` calls are detected accurately."""
    fake_file = SRC_ROOT / "api" / "client.py"
    source = """
import builtins
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    _ignored = __import__("reinwright.harness.assertions")

a = __import__("reinwright.contracts.openapi")
b = builtins.__import__("reinwright", fromlist=("reporter",))

def _helper():
    return __import__("perf.sla", globals(), locals(), (), 2)
"""
    all_mods = {mod for _ln, mod in _collect_all_imports_from_source(source, fake_file)}
    assert "reinwright.harness.assertions" in all_mods
    assert "reinwright.contracts.openapi" in all_mods
    assert "reinwright.reporter" in all_mods
    assert "reinwright.perf.sla" in all_mods

    top_level_mods = {
        mod for _ln, mod in _collect_top_level_runtime_imports_from_source(source, fake_file)
    }
    assert "reinwright.contracts.openapi" in top_level_mods
    assert "reinwright.reporter" in top_level_mods
    # Inside `if TYPE_CHECKING:` or `def _helper():` must be excluded from top-level runtime imports
    assert "reinwright.harness.assertions" not in top_level_mods
    assert "reinwright.perf.sla" not in top_level_mods


def test_aliased_builtins_dunder_import_and_class_body_imports_detected() -> None:
    """`from builtins import __import__ as imp` and `class` body imports are both detected."""
    fake_file = SRC_ROOT / "core" / "agent.py"
    source = """
from builtins import __import__ as imp
import builtins as bi

m1 = imp("reinwright.harness.assertions")
m2 = bi.__import__("reinwright.perf.sla")

class EagerClass:
    import playwright
    helper = imp("jsonschema")

    def deferred_method(self):
        import mcp
        return imp("yaml")
"""
    all_mods = {mod for _ln, mod in _collect_all_imports_from_source(source, fake_file)}
    assert {
        "reinwright.harness.assertions",
        "reinwright.perf.sla",
        "playwright",
        "jsonschema",
        "mcp",
        "yaml",
    } <= all_mods

    top_level_mods = {
        mod for _ln, mod in _collect_top_level_runtime_imports_from_source(source, fake_file)
    }
    assert "reinwright.harness.assertions" in top_level_mods
    assert "reinwright.perf.sla" in top_level_mods
    assert "playwright" in top_level_mods
    assert "jsonschema" in top_level_mods
    # Method-scoped imports inside a class remain lazy
    assert "mcp" not in top_level_mods
    assert "yaml" not in top_level_mods


def test_init_getattr_caches_resolved_attribute_and_docstring_matches_all() -> None:
    """`reinwright.__getattr__` caches resolved symbols in module globals and docstring lists `__all__`."""
    symbol = "AssertionHarness"
    reinwright.__dict__.pop(symbol, None)
    resolved = getattr(reinwright, symbol)
    assert symbol in reinwright.__dict__
    assert reinwright.__dict__[symbol] is resolved

    doc = reinwright.__doc__ or ""
    for exported in reinwright.__all__:
        assert f"`{exported}`" in doc, f"Symbol {exported!r} in __all__ missing from __init__ docstring"


_FORBIDDEN_CORE_MOBILE_PATHS = (
    SRC_ROOT / "core" / "mobile",
    SRC_ROOT / "audits" / "mobile_a11y.py",
    SRC_ROOT / "xml_safe.py",
    SRC_ROOT / "harness" / "invariants" / "mobile.py",
    SRC_ROOT / "reporter" / "sections" / "mobile.py",
)
_FORBIDDEN_CORE_IMPORT_RE = re.compile(
    r"(?:^|\.)(?:appium|mobile_a11y|xml_safe|reinwright_mobile)(?:\.|$)"
)
_FORBIDDEN_CORE_IDENT_RE = re.compile(
    r"^(?:.*appium.*|.*mobile_a11y.*|.*xml_safe.*|safe_parse_xml|no_app_crashes|no_anr"
    r"|MobileDriver|MobilePlatform|MobileDeviceConfig|AppLogRecord|MobileA11y.*)$",
    re.IGNORECASE,
)


def test_core_has_zero_mobile_or_xml_safe_references() -> None:
    """Core `src/reinwright/` must contain zero native mobile, `plugins.py`, or `xml_safe` code/imports."""
    from reinwright.core import DEVICE_PROFILES
    from reinwright.harness.plugin import options as plugin_options_mod
    from reinwright.types import ActionType, ElementMark, InvariantConfig, TestEvidence

    assert not (REPO_ROOT / "packages" / "reinwright-mobile").exists(), (
        "Native mobile package packages/reinwright-mobile must be removed"
    )
    assert not (SRC_ROOT / "plugins.py").exists(), "src/reinwright/plugins.py must be removed"
    assert not (
        {a.value for a in ActionType}
        & {
            "tap",
            "long_press",
            "swipe",
            "pinch",
            "press_back",
            "hide_keyboard",
            "deep_link",
            "background_app",
        }
    ), "Native mobile ActionType members must be removed"
    assert {
        "accessibility_id",
        "resource_id",
        "element_class",
        "platform_xpath",
    }.isdisjoint(ElementMark.model_fields), "Native mobile ElementMark fields must be removed"
    assert "extensions" not in TestEvidence.model_fields, (
        "TestEvidence.extensions must be removed"
    )
    assert "plugin_options" not in InvariantConfig.model_fields, (
        "InvariantConfig.plugin_options must be removed"
    )
    assert len(DEVICE_PROFILES) > 0, "Playwright DEVICE_PROFILES must be preserved"

    class _FakeGroup:
        def __init__(self) -> None:
            self.flags: set[str] = set()

        def addoption(self, *names: str, **_kwargs: object) -> None:
            self.flags.update(names)

    class _FakeParser:
        def __init__(self) -> None:
            self.group = _FakeGroup()

        def getgroup(self, *_args: object, **_kwargs: object) -> _FakeGroup:
            return self.group

        def addini(self, *_args: object, **_kwargs: object) -> None:
            pass

    fake_parser = _FakeParser()
    plugin_options_mod.pytest_addoption(fake_parser)  # type: ignore[arg-type]
    assert "--reinwright-device" in fake_parser.group.flags, (
        "--reinwright-device must remain registered"
    )
    assert "--reinwright-platform" not in fake_parser.group.flags, (
        "--reinwright-platform must be removed"
    )

    for path in _FORBIDDEN_CORE_MOBILE_PATHS:
        assert not path.exists(), f"Removed mobile module still exists in core: {path}"

    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        for lineno, imported in _collect_all_imports(py_file):
            assert _FORBIDDEN_CORE_IMPORT_RE.search(imported) is None, (
                f"{py_file.relative_to(REPO_ROOT)}:{lineno} imports forbidden module {imported!r}"
            )

        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(node.name)
            elif isinstance(node, ast.Name):
                names.append(node.id)
            elif isinstance(node, ast.Attribute):
                names.append(node.attr)
            elif isinstance(node, ast.arg):
                names.append(node.arg)
            for ident in names:
                if _FORBIDDEN_CORE_IDENT_RE.fullmatch(ident):
                    raise AssertionError(
                        f"{py_file.relative_to(REPO_ROOT)}:{getattr(node, 'lineno', 0)} "
                        f"contains forbidden mobile/xml_safe identifier {ident!r}"
                    )


# ---------------------------------------------------------------------------
# v3.1+ Zero-Bloat Formatted LOC + AST Statement Ratchet, Parity & Blocking Guards
# ---------------------------------------------------------------------------

_MAX_TOTAL_SRC_LOC = 49_500
_MAX_TOTAL_AST_STMTS = 22_800
_MAX_ASSETS_LOC = 3_750
_NEW_FILE_MAX_LOC = 600
_MAX_COMPAT_LAZY_EXPORTS = 0

# Ratchet ceilings for existing `ruff format`-compliant files > 600 LOC (must only decrease over time).
_LEGACY_LARGE_FILE_CEILINGS: dict[str, int] = {
    "core/compiler.py": 2245,
    "core/replay_cache.py": 2023,
    "harness/async_harness.py": 1572,
    "harness/assertions.py": 1373,
    "core/providers/base.py": 1258,
    "audits/security.py": 1212,
    "harness/mcp/tools_verify.py": 1121,
    "core/grounding.py": 1072,
    "reporter/trends.py": 1053,
    "oracle_guard.py": 750,
    "harness/oracles.py": 942,
    "redaction.py": 904,
    "core/extraction_recipes.py": 893,
    "types.py": 890,
    "reporter/summary.py": 889,
    "core/_agent_flows.py": 817,
    "api/security_probes.py": 813,
    "core/_agent_core.py": 801,
    "reporter/sections/common.py": 790,
    "harness/plugin/lifecycle.py": 768,
    "harness/mcp/ssrf.py": 768,
    "harness/plugin/fixtures.py": 721,
    "core/async_driver.py": 706,
    "harness/plugin/options.py": 621,
    "core/chaos.py": 607,
}

# Methods on AssertionHarness that AsyncAssertionHarness must mirror with
# compatible parameter names and explicit typing (never `**kwargs: Any` only).
_REQUIRED_HARNESS_PARITY_METHODS: frozenset[str] = frozenset(
    {
        "invariants",
        "expect_network",
        "expect_url",
        "expect_title",
        "expect_text",
        "expect_cookie",
        "expect_local_storage",
        "expect_auth_matrix",
        "expect_idempotent",
        "expect_sql_row",
        "expect_visual_match",
        "audit_a11y",
        "audit_security",
        "collect_web_vitals",
        "mock_network",
        "clear_network_mocks",
        "mock_upstream",
        "capture_webhooks",
        "simulate_network",
        "build_evidence",
    }
)

def test_src_loc_budget_and_file_size_ratchet() -> None:
    """Enforce a strict downward-only formatted LOC & AST-statement ratchet across `src/reinwright/`."""
    seen_files: set[str] = set()
    total_src_loc = 0
    total_ast_stmts = 0
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        seen_files.add(rel)
        source = py_file.read_text(encoding="utf-8")
        loc = len(source.splitlines())
        total_src_loc += loc
        tree = ast.parse(source, filename=str(py_file))
        total_ast_stmts += sum(1 for node in ast.walk(tree) if isinstance(node, ast.stmt))
        ceiling = _LEGACY_LARGE_FILE_CEILINGS.get(rel, _NEW_FILE_MAX_LOC)
        assert loc <= ceiling, (
            f"LOC ratchet violated: src/reinwright/{rel} has {loc} LOC (ceiling={ceiling}). "
            "Consolidate or split instead of growing monoliths."
        )

    stale_ceilings = sorted(set(_LEGACY_LARGE_FILE_CEILINGS) - seen_files)
    assert not stale_ceilings, f"Stale entries in _LEGACY_LARGE_FILE_CEILINGS: {stale_ceilings}"

    assert total_src_loc <= _MAX_TOTAL_SRC_LOC, (
        f"Total src/reinwright formatted LOC budget exceeded: {total_src_loc} > {_MAX_TOTAL_SRC_LOC}."
    )
    assert total_ast_stmts <= _MAX_TOTAL_AST_STMTS, (
        f"Total src/reinwright AST statement budget exceeded: "
        f"{total_ast_stmts} > {_MAX_TOTAL_AST_STMTS}."
    )

    total_assets_loc = sum(
        len(asset.read_text(encoding="utf-8").splitlines())
        for asset in sorted(SRC_ROOT.rglob("*"))
        if asset.is_file() and asset.suffix in {".js", ".css"}
    )
    assert total_assets_loc <= _MAX_ASSETS_LOC, (
        f"Total JS/CSS asset LOC exceeded: {total_assets_loc} > {_MAX_ASSETS_LOC} "
        "(do not hide Python bloat by moving it into assets)."
    )


def test_no_new_compat_lazy_exports() -> None:
    """Freeze `_COMPAT_LAZY_EXPORTS` size so legacy top-level surface can only shrink."""
    compat = getattr(reinwright, "_COMPAT_LAZY_EXPORTS", {})
    assert len(compat) <= _MAX_COMPAT_LAZY_EXPORTS, (
        f"_COMPAT_LAZY_EXPORTS grew to {len(compat)} > {_MAX_COMPAT_LAZY_EXPORTS}. "
        "Keep new helpers in their canonical submodules."
    )


def test_sync_async_harness_api_parity() -> None:
    """Guard method presence, param names/kinds/defaults, and live fail_fast=False parity."""
    import asyncio
    import base64
    import inspect
    import sqlite3
    import tempfile
    from types import SimpleNamespace

    import httpx

    from reinwright.api.async_client import AsyncReinwrightAPIClient
    from reinwright.api.client import ReinwrightAPIClient
    from reinwright.audits.a11y import arun_a11y_audit
    from reinwright.exceptions import (
        SecurityViolationError,
        VisualRegressionError,
        ZeroTrustViolationError,
    )
    from reinwright.harness.assertions import AssertionHarness
    from reinwright.harness.async_harness import AsyncAssertionHarness
    from reinwright.harness.oracles import WebhookCall
    from reinwright.harness.upstream_mock import AsyncUpstreamMockServer, UpstreamMockServer
    from reinwright.types import AuthMatrixCase, PageSnapshot

    assert inspect.iscoroutinefunction(arun_a11y_audit)
    assert issubclass(AsyncUpstreamMockServer, UpstreamMockServer)
    assert isinstance(AssertionHarness.driver, property)
    assert AssertionHarness.driver.fset is None
    assert inspect.iscoroutinefunction(AsyncAssertionHarness.averify)
    assert inspect.iscoroutinefunction(AsyncAssertionHarness.afinalize)
    assert inspect.iscoroutinefunction(AsyncAssertionHarness.require_url)

    async_harness_inst = AsyncAssertionHarness(test_name="upstream_type_check")
    assert isinstance(async_harness_inst.mock_upstream(), AsyncUpstreamMockServer)

    for method_name in sorted(_REQUIRED_HARNESS_PARITY_METHODS):
        sync_fn = getattr(AssertionHarness, method_name, None)
        async_fn = getattr(AsyncAssertionHarness, method_name, None)
        assert sync_fn is not None, f"AssertionHarness missing {method_name!r}"
        assert async_fn is not None, f"AsyncAssertionHarness missing {method_name!r}"

        sync_params = {
            name: p for name, p in inspect.signature(sync_fn).parameters.items() if name != "self"
        }
        async_params = {
            name: p for name, p in inspect.signature(async_fn).parameters.items() if name != "self"
        }

        if not any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sync_params.values()):
            assert not (
                len(async_params) <= 2
                and any(p.kind == inspect.Parameter.VAR_KEYWORD for p in async_params.values())
                and len(sync_params) > 3
            ), f"AsyncAssertionHarness.{method_name} collapses typed parameters into **kwargs"

        missing = sorted(set(sync_params) - set(async_params))
        assert not missing, (
            f"AsyncAssertionHarness.{method_name} missing sync parameter(s): {missing}"
        )

        # Verify Parameter.kind and default value match for every shared parameter
        for pname, sp in sync_params.items():
            ap = async_params[pname]
            assert ap.kind == sp.kind, (
                f"{method_name}({pname}): sync kind={sp.kind.name} != async kind={ap.kind.name}"
            )
            assert type(ap.default) is type(sp.default) and ap.default == sp.default, (
                f"{method_name}({pname}): sync default={sp.default!r} ({type(sp.default).__name__}) "
                f"!= async default={ap.default!r} ({type(ap.default).__name__})"
            )

    # Every shared expect_* method must default to fail_fast=False and NOT raise until verify()/averify()
    shared_expect_methods = (
        "expect_url",
        "expect_title",
        "expect_text",
        "expect_cookie",
        "expect_local_storage",
        "expect_sql_row",
        "expect_webhook",
        "expect_auth_matrix",
        "expect_idempotent",
        "expect_visual_match",
    )
    for ename in shared_expect_methods:
        for cls in (AssertionHarness, AsyncAssertionHarness):
            p = inspect.signature(getattr(cls, ename)).parameters.get("fail_fast")
            assert p is not None and p.default is False, (
                f"{cls.__name__}.{ename} must declare fail_fast: bool = False"
            )

    png_a = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
    )
    png_b = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    )

    class _SyncDrv:
        def attach_observer(self, **_kw: object) -> None:
            pass

        def current_url(self) -> str:
            return "https://app.test/actual"

        def title(self) -> str:
            return "Actual"

        def page_text(self) -> str:
            return "Actual body"

        def cookies(self) -> list[dict[str, object]]:
            return [{"name": "sid", "value": "wrong"}]

        def local_storage(self) -> dict[str, str]:
            return {"k": "wrong"}

        def session_storage(self) -> dict[str, str]:
            return {"s": "wrong"}

        def snapshot(self) -> PageSnapshot:
            return PageSnapshot(
                url="https://app.test/actual",
                title="Actual",
                text_excerpt="Actual body",
                screenshot_b64=base64.b64encode(png_b).decode("ascii"),
            )

    class _AsyncDrv:
        def __init__(self) -> None:
            self.page = SimpleNamespace(url="https://app.test/actual")

        def attach_observer(self, **_kw: object) -> None:
            pass

        def detach_observer(self, **_kw: object) -> None:
            pass

        async def current_url(self) -> str:
            return "https://app.test/actual"

        async def title(self) -> str:
            return "Actual"

        async def page_text(self) -> str:
            return "Actual body"

        async def cookies(self) -> list[dict[str, object]]:
            return [{"name": "sid", "value": "wrong"}]

        async def local_storage(self) -> dict[str, str]:
            return {"k": "wrong"}

        async def session_storage(self) -> dict[str, str]:
            return {"s": "wrong"}

        async def snapshot(self) -> PageSnapshot:
            return PageSnapshot(
                url="https://app.test/actual",
                title="Actual",
                text_excerpt="Actual body",
                screenshot_b64=base64.b64encode(png_b).decode("ascii"),
            )

    def _bad_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/secret":
            return httpx.Response(200, json={"leaked": True})
        return httpx.Response(200, json={"id": req.headers.get("x-seq", "dup")})

    auth_cases = [
        AuthMatrixCase(
            name="deny_anon",
            method="GET",
            path="/secret",
            expected_statuses={"anon": {401}},
        )
    ]
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE t (id INTEGER)")
    conn.commit()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            baseline_dir = Path(tmp)
            (baseline_dir / "vis.png").write_bytes(png_a)

            # Sync harness: fail_fast=False never raises; verify() raises
            sh = AssertionHarness(_SyncDrv(), test_name="sync_fail_fast")  # type: ignore[arg-type]
            assert sh.driver is not None
            assert sh.expect_url("/missing").passed is False
            assert sh.expect_title("Missing").passed is False
            assert sh.expect_text("Missing").passed is False
            assert sh.expect_cookie("sid", value="right").passed is False
            assert sh.expect_local_storage("k", value="right").passed is False
            assert sh.expect_sql_row(conn, "SELECT id FROM t", min_rows=1).passed is False
            assert sh.expect_webhook([WebhookCall(method="POST", path="/a")], "/b").passed is False
            has_pil = importlib.util.find_spec("PIL") is not None
            if has_pil:
                assert (
                    sh.expect_visual_match("vis", baseline_dir=baseline_dir, threshold=0.0).passed
                    is False
                )
            with ReinwrightAPIClient(
                base_url="https://api.test", transport=httpx.MockTransport(_bad_handler)
            ) as sc:
                assert sh.expect_auth_matrix(sc, auth_cases, roles={"anon": {}}).passed is False
                assert (
                    sh.expect_idempotent(
                        sc, "POST", "/pay", concurrency=2, allowed_statuses={201}
                    ).passed
                    is False
                )
            with pytest.raises(ZeroTrustViolationError):
                sh.verify()

            # Async harness: fail_fast=False never raises; fail_fast=True raises immediately
            async def _check_async() -> None:
                ah = AsyncAssertionHarness(test_name="async_fail_fast")
                ah.attach_async_driver(_AsyncDrv())
                assert (await ah.expect_url("/missing")).passed is False
                assert (await ah.expect_title("Missing")).passed is False
                assert (await ah.expect_text("Missing")).passed is False
                assert (await ah.expect_cookie("sid", value="right")).passed is False
                assert (await ah.expect_local_storage("k", value="right")).passed is False
                assert (await ah.expect_sql_row(conn, "SELECT id FROM t", min_rows=1)).passed is False
                assert (
                    ah.expect_webhook([WebhookCall(method="POST", path="/a")], "/b").passed
                    is False
                )
                if has_pil:
                    assert (
                        await ah.expect_visual_match(
                            "vis", baseline_dir=baseline_dir, threshold=0.0
                        )
                    ).passed is False
                async with AsyncReinwrightAPIClient(
                    base_url="https://api.test", transport=httpx.MockTransport(_bad_handler)
                ) as ac:
                    assert (
                        await ah.expect_auth_matrix(ac, auth_cases, roles={"anon": {}})
                    ).passed is False
                    assert (
                        await ah.expect_idempotent(
                            ac, "POST", "/pay", concurrency=2, allowed_statuses={201}
                        )
                    ).passed is False
                    with pytest.raises(SecurityViolationError):
                        await ah.expect_auth_matrix(
                            ac, auth_cases, roles={"anon": {}}, fail_fast=True
                        )
                with pytest.raises(ZeroTrustViolationError):
                    await ah.expect_url("/missing", fail_fast=True)
                with pytest.raises(ZeroTrustViolationError):
                    await ah.require_url("/missing")
                if has_pil:
                    with pytest.raises(VisualRegressionError):
                        await ah.expect_visual_match(
                            "vis", baseline_dir=baseline_dir, threshold=0.0, fail_fast=True
                        )
                with pytest.raises(ZeroTrustViolationError):
                    await ah.averify()

            asyncio.run(_check_async())
    finally:
        conn.close()


def test_no_blocking_calls_in_async_functions() -> None:
    """Forbid obvious blocking sync calls directly inside `async def` functions."""
    forbidden_attr_calls: dict[tuple[str, str], str] = {
        ("time", "sleep"): "time.sleep",
        ("subprocess", "run"): "subprocess.run",
        ("subprocess", "Popen"): "subprocess.Popen",
        ("socket", "getaddrinfo"): "socket.getaddrinfo",
        ("httpx", "Client"): "httpx.Client",
    }

    violations: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        direct_aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                for alias in node.names:
                    key = (node.module, alias.name)
                    if key in forbidden_attr_calls:
                        direct_aliases[alias.asname or alias.name] = forbidden_attr_calls[key]

        for node in ast.walk(tree):
            if not isinstance(node, ast.AsyncFunctionDef):
                continue
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call):
                    continue
                fn = sub.func
                if (
                    isinstance(fn, ast.Attribute)
                    and isinstance(fn.value, ast.Name)
                    and (fn.value.id, fn.attr) in forbidden_attr_calls
                ):
                    violations.append(
                        f"{py_file.relative_to(REPO_ROOT)}:{sub.lineno} "
                        f"in async def {node.name}(): {forbidden_attr_calls[(fn.value.id, fn.attr)]}"
                    )
                elif isinstance(fn, ast.Name) and fn.id in direct_aliases:
                    violations.append(
                        f"{py_file.relative_to(REPO_ROOT)}:{sub.lineno} "
                        f"in async def {node.name}(): {direct_aliases[fn.id]}"
                    )

    assert not violations, "Blocking sync calls inside `async def`:\n" + "\n".join(violations)


def test_no_locals_forwarding_in_harness() -> None:
    """Forbid `locals()` calls anywhere under `src/reinwright/harness/`."""
    harness_dir = SRC_ROOT / "harness"
    violations: list[str] = []
    for py_file in sorted(harness_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "locals"
            ):
                violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}")
    assert not violations, "Forbidden `locals()` call(s) in harness:\n" + "\n".join(violations)
