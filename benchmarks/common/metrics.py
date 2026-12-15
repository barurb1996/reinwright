"""Shared metrics schema, JSON I/O, token pricing, and code-metric helpers.

Used identically by all three benchmark contenders (`playwright`, `reinwright`,
`ai_stuff`) and by the final report aggregator so every metric is apples-to-apples.
"""

from __future__ import annotations

import ast
import io
import json
import os
import tempfile
import tokenize
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Contender = Literal["playwright", "reinwright", "ai_stuff"]
RunMode = Literal["standard", "record", "replay", "heal"]
ScenarioId = Literal["S1", "S2a", "S2b", "S2c", "S3", "S4", "S5", "S6", "S7", "S8"]
Outcome = Literal["PASS", "FAIL", "ERROR"]
GroundTruthMatch = Literal["TP", "TN", "FP", "FN"]

CONTENDERS: tuple[Contender, ...] = ("playwright", "reinwright", "ai_stuff")
BENCHMARK_SCENARIOS: tuple[ScenarioId, ...] = ("S1", "S2a", "S2b", "S2c", "S3", "S4", "S5")
EXTENDED_BENCHMARK_SCENARIOS: tuple[ScenarioId, ...] = ("S6", "S7", "S8")
ALL_BENCHMARK_SCENARIOS: tuple[ScenarioId, ...] = BENCHMARK_SCENARIOS + EXTENDED_BENCHMARK_SCENARIOS
EXPECTED_PASS_SCENARIOS: frozenset[str] = frozenset({"S1", "S3", "S4", "S5", "S6", "S7", "S8"})
EXPECTED_FAIL_SCENARIOS: frozenset[str] = frozenset({"S2a", "S2b", "S2c"})

BENCHMARKS_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = BENCHMARKS_ROOT / "results"

# Mirrors `reinwright.core.providers.base.MODEL_PRICING_PER_1M` (USD per 1M tokens: input, output).
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    # OpenAI
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1-nano": (0.10, 0.40),
    "o3-mini": (1.10, 4.40),
    # Anthropic
    "claude-haiku-4-5-20251001": (1.00, 5.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "claude-3-5-sonnet-latest": (3.00, 15.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-3-7-sonnet-latest": (3.00, 15.00),
    "claude-3-7-sonnet": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-3-5-haiku-latest": (0.80, 4.00),
    "claude-3-5-haiku": (0.80, 4.00),
    "claude-opus-4": (15.00, 75.00),
    # Google Gemini
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-pro": (1.25, 10.00),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-1.5-flash": (0.075, 0.30),
    "gemini-1.5-pro": (1.25, 5.00),
}


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(UTC).isoformat()


def _normalize_model_name(model: str) -> str:
    """Normalize `provider/model` or bare model names for pricing lookup."""
    normalized = model.strip().lower()
    if "/" in normalized:
        provider_prefix, bare = normalized.split("/", 1)
        if provider_prefix in {"ollama", "local"}:
            return "ollama"
        normalized = bare.strip()
    return normalized


def estimate_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
) -> float:
    """Estimate USD cost for LLM token usage using shared pricing table.

    Accepts either bare model IDs (e.g. ``gpt-4o-mini``) or provider-prefixed IDs
    (e.g. ``openai/gpt-4o-mini``, ``gemini/gemini-2.5-flash``, ``ollama/llama3.2-vision``).
    Returns ``0.0`` for local/mock/unknown models.
    """
    normalized = _normalize_model_name(model)
    if not normalized or normalized in {"mock", "ollama", "none"}:
        return 0.0

    rates = MODEL_PRICING_PER_1M.get(normalized)
    if rates is None:
        best_key = ""
        for key in MODEL_PRICING_PER_1M:
            if normalized.startswith(key) and len(key) > len(best_key):
                best_key = key
        if best_key:
            rates = MODEL_PRICING_PER_1M[best_key]

    if rates is None:
        return 0.0

    in_rate, out_rate = rates
    cost = (max(0, int(prompt_tokens)) * in_rate + max(0, int(completion_tokens)) * out_rate) / 1_000_000.0
    return round(cost, 8)


def compute_ground_truth_match(
    scenario: ScenarioId,
    outcome: Outcome,
    *,
    infra_error: bool = False,
) -> GroundTruthMatch:
    """Map ``(scenario, outcome)`` to its unambiguous confusion-matrix label.

    Semantics:
    - **Expected PASS scenarios** (``S1``, ``S3``, ``S4``, ``S5``):
      - ``PASS``  -> ``TP`` (True Positive: healthy flow verified)
      - ``FAIL``  -> ``FN`` (False Negative: missed/broken healthy flow)
      - ``ERROR`` -> ``FN`` (False Negative: errored out on healthy flow)
    - **Expected FAIL scenarios** (``S2a``, ``S2b``, ``S2c`` — known defect present):
      - ``FAIL``  -> ``TN`` (True Negative: defect caught!)
      - ``PASS``  -> ``FP`` (**Silent False Positive**: defect silently slipped through!)
      - ``ERROR`` -> ``TN`` if caused by the defective app/action failing at runtime
        (``infra_error=False``); ``FN`` if caused by harness/provider infrastructure
        failure unrelated to defect detection (``infra_error=True``). Always document
        any ``ERROR`` cause in ``BenchmarkRunRecord.notes``.
    """
    if scenario in EXPECTED_PASS_SCENARIOS:
        return "TP" if outcome == "PASS" else "FN"

    if scenario in EXPECTED_FAIL_SCENARIOS:
        if outcome == "PASS":
            return "FP"
        if outcome == "FAIL":
            return "TN"
        # outcome == "ERROR"
        return "FN" if infra_error else "TN"

    raise ValueError(f"Unknown benchmark scenario: {scenario!r}")


class BenchmarkRunRecord(BaseModel):
    """Single scenario execution record for one contender and run index."""

    model_config = ConfigDict(extra="forbid")

    contender: Contender
    mode: RunMode = "standard"
    scenario: ScenarioId
    run_idx: int = Field(ge=1)
    outcome: Outcome
    ground_truth_match: GroundTruthMatch
    duration_s: float = Field(ge=0.0)
    loc: int = Field(ge=0)
    selector_count: int = Field(ge=0)
    llm_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    artifacts: list[str] = Field(default_factory=list)
    notes: str = ""
    # Optional metadata for richer analysis (does not replace required fields)
    model: str = ""
    timestamp_utc: str = Field(default_factory=utc_now_iso)
    details: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_ground_truth_consistency(self) -> BenchmarkRunRecord:
        if self.scenario in EXPECTED_PASS_SCENARIOS:
            expected = "TP" if self.outcome == "PASS" else "FN"
            if self.ground_truth_match != expected:
                raise ValueError(
                    f"Inconsistent ground_truth_match={self.ground_truth_match!r} for "
                    f"scenario={self.scenario!r}, outcome={self.outcome!r}; expected {expected!r}"
                )
        elif self.scenario in EXPECTED_FAIL_SCENARIOS:
            if self.outcome == "PASS" and self.ground_truth_match != "FP":
                raise ValueError(
                    f"Expected-FAIL scenario {self.scenario!r} with outcome='PASS' MUST have "
                    f"ground_truth_match='FP' (got {self.ground_truth_match!r})"
                )
            if self.outcome == "FAIL" and self.ground_truth_match != "TN":
                raise ValueError(
                    f"Expected-FAIL scenario {self.scenario!r} with outcome='FAIL' MUST have "
                    f"ground_truth_match='TN' (got {self.ground_truth_match!r})"
                )
            if self.outcome == "ERROR" and self.ground_truth_match not in {"TN", "FN"}:
                raise ValueError(
                    f"Expected-FAIL scenario {self.scenario!r} with outcome='ERROR' must have "
                    f"ground_truth_match in ('TN', 'FN') (got {self.ground_truth_match!r})"
                )
        return self


class BenchmarkResultFile(BaseModel):
    """Top-level JSON container stored in `benchmarks/results/<contender>.json`."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    contender: Contender
    model: str = ""
    environment: dict[str, Any] = Field(default_factory=dict)
    updated_at_utc: str = Field(default_factory=utc_now_iso)
    runs: list[BenchmarkRunRecord] = Field(default_factory=list)


def result_path_for(contender: Contender, results_dir: Path | None = None) -> Path:
    """Return the canonical JSON path for *contender*."""
    base = results_dir if results_dir is not None else RESULTS_DIR
    return base / f"{contender}.json"


def save_results(
    contender: Contender,
    runs: Sequence[BenchmarkRunRecord],
    *,
    model: str = "",
    environment: dict[str, Any] | None = None,
    results_dir: Path | None = None,
) -> Path:
    """Atomically write validated benchmark results for *contender* to JSON."""
    for rec in runs:
        if rec.contender != contender:
            raise ValueError(
                f"Record contender {rec.contender!r} does not match file contender {contender!r}"
            )

    path = result_path_for(contender, results_dir)
    path.parent.mkdir(parents=True, exist_ok=True)

    payload = BenchmarkResultFile(
        contender=contender,
        model=model,
        environment=dict(environment or {}),
        updated_at_utc=utc_now_iso(),
        runs=list(runs),
    )
    serialized = payload.model_dump_json(indent=2) + "\n"

    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".tmp-{contender}-",
        suffix=".json",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return path


def load_results(
    contender: Contender,
    *,
    results_dir: Path | None = None,
) -> BenchmarkResultFile:
    """Load and validate a contender's JSON result file (returns empty container if missing)."""
    path = result_path_for(contender, results_dir)
    if not path.exists():
        return BenchmarkResultFile(contender=contender, runs=[])
    raw = json.loads(path.read_text(encoding="utf-8"))
    return BenchmarkResultFile.model_validate(raw)


def append_result(
    record: BenchmarkRunRecord,
    *,
    model: str | None = None,
    environment: dict[str, Any] | None = None,
    results_dir: Path | None = None,
    replace_existing: bool = True,
) -> Path:
    """Append (or upsert by `(scenario, mode, run_idx)`) one record into the contender JSON."""
    existing = load_results(record.contender, results_dir=results_dir)
    runs = list(existing.runs)
    if replace_existing:
        runs = [
            r
            for r in runs
            if not (
                r.scenario == record.scenario
                and r.mode == record.mode
                and r.run_idx == record.run_idx
            )
        ]
    runs.append(record)
    runs.sort(key=lambda r: (ALL_BENCHMARK_SCENARIOS.index(r.scenario), r.mode, r.run_idx))

    merged_env = dict(existing.environment)
    if environment:
        merged_env.update(environment)

    return save_results(
        record.contender,
        runs,
        model=model if model is not None else (existing.model or record.model),
        environment=merged_env,
        results_dir=results_dir,
    )


def load_all_results(
    *,
    results_dir: Path | None = None,
) -> dict[Contender, BenchmarkResultFile]:
    """Load result files for all three contenders."""
    return {c: load_results(c, results_dir=results_dir) for c in CONTENDERS}


# ---------------------------------------------------------------------------
# Deterministic LOC and Explicit Selector Counting (Apples-to-Apples)
# ---------------------------------------------------------------------------

# Playwright & DOM locator/selector method names counted as explicit selectors.
_PLAYWRIGHT_SELECTOR_METHODS: frozenset[str] = frozenset(
    {
        "locator",
        "frame_locator",
        "get_by_role",
        "get_by_text",
        "get_by_label",
        "get_by_placeholder",
        "get_by_alt_text",
        "get_by_title",
        "get_by_test_id",
        "query_selector",
        "query_selector_all",
        "wait_for_selector",
        "eval_on_selector",
        "eval_on_selector_all",
    }
)

# Direct Playwright Page action methods that accept a CSS/XPath selector as arg 0.
# (Excludes Locator methods called with 0 positional args like `loc.click()`.)
_PAGE_ACTION_WITH_SELECTOR_ARG: frozenset[str] = frozenset(
    {
        "click",
        "dblclick",
        "fill",
        "type",
        "press",
        "select_option",
        "check",
        "uncheck",
        "hover",
        "focus",
        "tap",
        "inner_text",
        "inner_html",
        "text_content",
        "input_value",
        "get_attribute",
        "is_visible",
        "is_enabled",
        "is_checked",
        "set_input_files",
    }
)


def _read_source(path_or_source: Path | str) -> str:
    if isinstance(path_or_source, Path):
        return path_or_source.read_text(encoding="utf-8")
    # Treat as path only if it looks like an existing file path without newlines.
    if "\n" not in path_or_source:
        candidate = Path(path_or_source)
        if candidate.exists() and candidate.is_file():
            return candidate.read_text(encoding="utf-8")
    return path_or_source


def _docstring_lines(tree: ast.AST) -> set[int]:
    """Collect 1-based line numbers belonging strictly to module/class/function docstrings."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.body:
                continue
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                start = getattr(first, "lineno", None)
                end = getattr(first, "end_lineno", start)
                if start is not None and end is not None:
                    lines.update(range(start, end + 1))
    return lines


def count_loc(path_or_source: Path | str) -> int:
    """Count non-blank, non-comment, non-docstring physical Python lines of code.

    Deterministic and formatting-fair across all contenders.
    """
    source = _read_source(path_or_source)
    if not source.strip():
        return 0

    try:
        tree = ast.parse(source)
        doc_lines = _docstring_lines(tree)
    except SyntaxError:
        doc_lines = set()

    code_lines: set[int] = set()
    ignored_types = {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
    reader = io.StringIO(source).readline
    for tok in tokenize.generate_tokens(reader):
        if tok.type in ignored_types:
            continue
        start_line = tok.start[0]
        end_line = tok.end[0]
        for ln in range(start_line, end_line + 1):
            if ln not in doc_lines:
                code_lines.add(ln)
    return len(code_lines)


def _has_selector_argument(call: ast.Call) -> bool:
    """Return True if a Page action call explicitly supplies a selector argument."""
    if call.args:
        return True
    return any(kw.arg == "selector" for kw in call.keywords)


def count_explicit_selectors(path_or_source: Path | str) -> int:
    """Count explicit CSS/XPath/ARIA/test-id selector usages in Python test source.

    Counts:
    - Playwright locator factory calls (`locator`, `get_by_role`, `get_by_test_id`,
      `get_by_text`, `get_by_label`, `get_by_placeholder`, `query_selector`, etc.).
    - Direct `page.<action>(selector, ...)` calls where a selector string/expr is
      passed as the first positional argument or `selector=` keyword (for `fill`/`type`/
      `press`/`select_option`/`get_attribute` only when called with >=2 args or on a
      `page`/`frame` receiver, avoiding double-counting `locator(...).fill("val")`).
    """
    source = _read_source(path_or_source)
    if not source.strip():
        return 0

    tree = ast.parse(source)
    count = 0

    # Methods where `locator.fill(value)` takes 1 positional arg (value, not selector),
    # whereas `page.fill(selector, value)` takes 2 positional args.
    two_arg_page_methods = frozenset({"fill", "type", "press", "select_option", "get_attribute", "set_input_files"})

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        method = func.attr

        if method in _PLAYWRIGHT_SELECTOR_METHODS:
            count += 1
            continue

        if method in _PAGE_ACTION_WITH_SELECTOR_ARG:
            # Exclude calls chained directly on a locator call (already counted above),
            # e.g. `page.locator("#btn").click()`.
            receiver = func.value
            if (
                isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Attribute)
                and receiver.func.attr in _PLAYWRIGHT_SELECTOR_METHODS
            ):
                continue

            if method in two_arg_page_methods:
                has_selector_kw = any(kw.arg == "selector" for kw in node.keywords)
                if has_selector_kw or len(node.args) >= 2:
                    count += 1
            elif _has_selector_argument(node):
                count += 1

    return count


def summarize_code_metrics(paths: Iterable[Path | str]) -> dict[str, int]:
    """Return aggregate `{"loc": ..., "selector_count": ...}` across one or more files."""
    total_loc = 0
    total_selectors = 0
    for item in paths:
        total_loc += count_loc(item)
        total_selectors += count_explicit_selectors(item)
    return {"loc": total_loc, "selector_count": total_selectors}
