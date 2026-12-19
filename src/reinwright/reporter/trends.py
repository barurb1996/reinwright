"""Historical trend aggregation, flakiness scoring, CI gates, and offline HTML/SVG dashboards.

Pure Python stdlib + Pydantic v2 + inline SVG HTML5 (zero external CDNs, zero third-party JS,
zero new dependencies). All dynamic text rendered in HTML/SVG is strictly escaped with
`html.escape(..., quote=True)`.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from reinwright.redaction import redact_inline_secrets as _redact_inline_secrets
from reinwright.reporter.summary import load_evidence
from reinwright.types import TestEvidence, TestStatus

_WORKER_SHARD_RE = re.compile(r"^evidence\..+\.json$", re.IGNORECASE)
DEFAULT_MIN_FLAKY_TRANSITIONS = 2
DEFAULT_MIN_COST_DELTA_USD = 0.001


class TestTrendSummary(BaseModel):
    """Aggregated chronological reliability, cost, and performance trend for a single test."""

    __test__: ClassVar[bool] = False
    model_config = ConfigDict(extra="forbid")

    test_name: str
    runs: int
    passed: int
    failed: int
    skipped: int
    pass_rate: float
    flakiness_score: float
    is_flaky: bool
    transitions: int = 0
    statuses: list[str]
    first_duration_ms: float
    latest_duration_ms: float
    duration_delta_ms: float
    duration_delta_pct: float | None = None
    first_cost_usd: float
    latest_cost_usd: float
    cost_delta_usd: float
    cost_delta_pct: float | None = None
    first_p95_ms: float | None = None
    latest_p95_ms: float | None = None
    p95_delta_ms: float | None = None
    first_lcp_ms: float | None = None
    latest_lcp_ms: float | None = None
    lcp_delta_ms: float | None = None
    first_cls: float | None = None
    latest_cls: float | None = None
    cls_delta: float | None = None


class RunSnapshot(BaseModel):
    """Per-run summary metrics extracted from a single chronological evidence file."""

    model_config = ConfigDict(extra="forbid")

    label: str
    source_path: str
    total_tests: int
    passed: int
    failed: int
    skipped: int
    pass_rate: float
    total_duration_ms: float
    total_cost_usd: float


class TrendReport(BaseModel):
    """Complete multi-run historical trend report across chronological Reinwright evidence files."""

    model_config = ConfigDict(extra="forbid")

    title: str = "Reinwright Historical Trends"
    run_count: int
    runs: list[RunSnapshot] = Field(default_factory=list)
    tests: list[TestTrendSummary] = Field(default_factory=list)
    flaky_tests: list[str] = Field(default_factory=list)
    overall_pass_rate: float = 1.0
    first_total_cost_usd: float = 0.0
    latest_total_cost_usd: float = 0.0
    cost_delta_usd: float = 0.0
    cost_increase_pct: float | None = None


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def _md_inline(text: str) -> str:
    redacted = _redact_inline_secrets(text)
    return redacted.replace("`", "\\`").replace("\r", " ").replace("\n", " ")


def _md_cell(text: str) -> str:
    return _md_inline(text).replace("|", "\\|")


def _effective_status(ev: TestEvidence) -> str:
    """Return effective status enforcing Zero-Trust verification over AI status claims."""
    if ev.status in (TestStatus.FAILED, TestStatus.ERROR) or (
        ev.verification is not None and not ev.verification.passed
    ):
        return "failed"
    if ev.status == TestStatus.SKIPPED:
        return "skipped"
    return "passed"


def _extract_cost_usd(ev: TestEvidence) -> float:
    if ev.token_usage is not None:
        return float(ev.token_usage.cost_usd)
    total = 0.0
    for step in ev.steps:
        if step.token_usage is not None:
            total += float(step.token_usage.cost_usd)
    for ext in ev.extractions:
        if ext.token_usage is not None:
            total += float(ext.token_usage.cost_usd)
    return total


def _extract_p95_ms(ev: TestEvidence) -> float | None:
    results = list(ev.load_results)
    if ev.verification is not None and ev.verification.sla_results:
        results.extend(ev.verification.sla_results)
    if not results:
        return None
    return max(float(r.p95_ms) for r in results)


def _extract_lcp_ms(ev: TestEvidence) -> float | None:
    values = [float(w.lcp_ms) for w in ev.web_vitals if w.lcp_ms is not None]
    if not values:
        return None
    return max(values)


def _extract_cls(ev: TestEvidence) -> float | None:
    values = [float(w.cls) for w in ev.web_vitals if w.cls is not None]
    if not values:
        return None
    return max(values)


def _compute_pct_delta(first: float, latest: float) -> float:
    """Compute percentage delta from *first* to *latest*.

    - When `first > 0`: `((latest - first) / first) * 100.0`
    - When `first == 0.0` and `latest > 0.0`: `100.0`
    - When both are `0.0`: `0.0`
    """
    if first > 0.0:
        return ((latest - first) / first) * 100.0
    if latest > 0.0:
        return 100.0
    return 0.0


def _compute_cost_pct_delta(
    first: float,
    latest: float,
    *,
    min_cost_delta_usd: float = DEFAULT_MIN_COST_DELTA_USD,
) -> float:
    """Compute percentage cost delta while avoiding false 100% spikes from $0.00 baselines.

    When `first <= 0.0` and the absolute increase is strictly below `min_cost_delta_usd`,
    returns `0.0` instead of reporting a spurious `100.0%` spike.
    """
    if first > 0.0:
        return ((latest - first) / first) * 100.0
    delta = latest - first
    if delta <= 0.0 or delta < min_cost_delta_usd:
        return 0.0
    return 100.0


def _count_status_transitions(statuses: Sequence[str]) -> int:
    """Count status transitions across non-skipped chronological statuses."""
    effective = [s for s in statuses if s in ("passed", "failed")]
    if len(effective) < 2:
        return 0
    return sum(1 for a, b in zip(effective, effective[1:], strict=False) if a != b)


def _compute_flakiness(
    statuses: Sequence[str],
    *,
    min_transitions: int = DEFAULT_MIN_FLAKY_TRANSITIONS,
) -> float:
    """Compute flakiness score in [0.0, 1.0] over non-skipped chronological statuses.

    Requires at least ``min_transitions`` status flips (default 2: true oscillation
    such as ``PASS -> FAIL -> PASS``) so a single bugfix (``FAIL -> PASS``) or clean
    regression (``PASS -> FAIL``) is not misclassified as flaky.
    """
    effective = [s for s in statuses if s in ("passed", "failed")]
    if len(effective) < 2:
        return 0.0
    transitions = sum(1 for a, b in zip(effective, effective[1:], strict=False) if a != b)
    if transitions < min_transitions:
        return 0.0
    return transitions / (len(effective) - 1)


def _is_worker_shard_file(path: Path) -> bool:
    """Return True if *path* is an xdist worker shard like ``evidence.gw0.json``."""
    return bool(_WORKER_SHARD_RE.match(path.name))


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _extract_file_started_at(path: Path) -> datetime | None:
    """Return the earliest ``started_at`` UTC timestamp found in an evidence JSON file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None

    records: list[Any]
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        if isinstance(data.get("evidences"), list):
            records = data["evidences"]
        elif isinstance(data.get("tests"), list):
            records = data["tests"]
        else:
            records = [data]
    else:
        return None

    timestamps: list[datetime] = []
    for item in records:
        if isinstance(item, dict):
            ts = _parse_iso_utc(item.get("started_at"))
            if ts is not None:
                timestamps.append(ts)
    return min(timestamps) if timestamps else None


def _build_run_labels(paths: Sequence[Path]) -> list[str]:
    """Generate concise, unique display labels for chronological evidence file paths."""
    stems = [p.stem for p in paths]
    stem_counts: dict[str, int] = {}
    for s in stems:
        stem_counts[s] = stem_counts.get(s, 0) + 1

    raw_labels: list[str] = []
    for p, stem in zip(paths, stems, strict=True):
        if stem_counts[stem] == 1:
            raw_labels.append(stem)
        elif p.parent.name:
            raw_labels.append(f"{p.parent.name}/{stem}")
        else:
            raw_labels.append(p.name)

    # Disambiguate any remaining collisions deterministically
    seen: dict[str, int] = {}
    labels: list[str] = []
    for lbl in raw_labels:
        count = seen.get(lbl, 0) + 1
        seen[lbl] = count
        if count == 1 and raw_labels.count(lbl) == 1:
            labels.append(lbl)
        else:
            labels.append(f"{lbl} #{count}")
    return labels


def discover_evidence_files(sources: Sequence[str | Path]) -> list[Path]:
    """Discover `.json` evidence files from explicit paths and/or directories.

    - Explicit file paths preserve their exact provided order.
    - Directory paths are expanded recursively for `*.json` files, excluding
      xdist worker shard files (`evidence.<worker>.json`), and sorted chronologically
      by each file's earliest `started_at` timestamp (falling back to mtime and
      relative POSIX path for tie-breaking).
    - Raises `FileNotFoundError` if any source path does not exist.
    """
    normalized: Sequence[str | Path] = [sources] if isinstance(sources, (str, Path)) else sources
    discovered: list[Path] = []
    for src in normalized:
        path = Path(src)
        if not path.exists():
            raise FileNotFoundError(f"Evidence source does not exist: {path}")
        if path.is_dir():
            candidates = [
                p for p in path.rglob("*.json") if p.is_file() and not _is_worker_shard_file(p)
            ]

            def _sort_key(p: Path, base: Path = path) -> tuple[int, datetime, str]:
                rel = p.relative_to(base).as_posix()
                ts = _extract_file_started_at(p)
                if ts is not None:
                    return (0, ts, rel)
                try:
                    mtime = datetime.fromtimestamp(p.stat().st_mtime, tz=UTC)
                except OSError:
                    mtime = datetime.max.replace(tzinfo=UTC)
                return (1, mtime, rel)

            discovered.extend(sorted(candidates, key=_sort_key))
        else:
            discovered.append(path)
    return discovered


def compute_trends(
    evidence_files: Sequence[str | Path],
    *,
    title: str = "Reinwright Historical Trends",
    min_transitions: int = DEFAULT_MIN_FLAKY_TRANSITIONS,
    min_cost_delta_usd: float = DEFAULT_MIN_COST_DELTA_USD,
) -> TrendReport:
    """Compute multi-run reliability, flakiness, cost, and performance trends.

    Accepts chronological evidence JSON files (or directories expanded via
    `discover_evidence_files`). Loads each file via `load_evidence` and enforces
    Zero-Trust verification failures (`ev.verification.passed is False`).
    """
    if min_transitions < 1:
        raise ValueError(f"min_transitions must be >= 1, got {min_transitions}")
    if min_cost_delta_usd < 0.0:
        raise ValueError(f"min_cost_delta_usd must be >= 0.0, got {min_cost_delta_usd}")

    safe_title = _redact_inline_secrets(title)
    resolved_files = discover_evidence_files(evidence_files)
    if not resolved_files:
        return TrendReport(
            title=safe_title,
            run_count=0,
            runs=[],
            tests=[],
            flaky_tests=[],
            overall_pass_rate=1.0,
            first_total_cost_usd=0.0,
            latest_total_cost_usd=0.0,
            cost_delta_usd=0.0,
            cost_increase_pct=None,
        )

    labels = _build_run_labels(resolved_files)
    run_snapshots: list[RunSnapshot] = []

    # Per-test chronological accumulators
    test_statuses: dict[str, list[str]] = {}
    test_durations: dict[str, list[float]] = {}
    test_costs: dict[str, list[float]] = {}
    test_p95s: dict[str, list[float]] = {}
    test_lcps: dict[str, list[float]] = {}
    test_clss: dict[str, list[float]] = {}

    total_passed_all = 0
    total_failed_all = 0

    for file_path, label in zip(resolved_files, labels, strict=True):
        evidences = load_evidence(file_path)
        run_passed = 0
        run_failed = 0
        run_skipped = 0
        run_duration = 0.0
        run_cost = 0.0

        for ev in evidences:
            status = _effective_status(ev)
            dur_ms = float(ev.duration_ms)
            cost_usd = _extract_cost_usd(ev)
            p95_ms = _extract_p95_ms(ev)
            lcp_ms = _extract_lcp_ms(ev)
            cls_val = _extract_cls(ev)

            if status == "passed":
                run_passed += 1
                total_passed_all += 1
            elif status == "failed":
                run_failed += 1
                total_failed_all += 1
            else:
                run_skipped += 1

            run_duration += dur_ms
            run_cost += cost_usd

            name = _redact_inline_secrets(ev.test_name)
            test_statuses.setdefault(name, []).append(status)
            test_durations.setdefault(name, []).append(dur_ms)
            test_costs.setdefault(name, []).append(cost_usd)
            if p95_ms is not None:
                test_p95s.setdefault(name, []).append(p95_ms)
            if lcp_ms is not None:
                test_lcps.setdefault(name, []).append(lcp_ms)
            if cls_val is not None:
                test_clss.setdefault(name, []).append(cls_val)

        effective_run = run_passed + run_failed
        run_pass_rate = (run_passed / effective_run) if effective_run > 0 else 1.0
        run_snapshots.append(
            RunSnapshot(
                label=_redact_inline_secrets(label),
                source_path=_redact_inline_secrets(str(file_path)),
                total_tests=len(evidences),
                passed=run_passed,
                failed=run_failed,
                skipped=run_skipped,
                pass_rate=run_pass_rate,
                total_duration_ms=run_duration,
                total_cost_usd=run_cost,
            )
        )

    test_summaries: list[TestTrendSummary] = []
    for name in sorted(test_statuses):
        statuses = test_statuses[name]
        durations = test_durations[name]
        costs = test_costs[name]
        p95s = test_p95s.get(name, [])
        lcps = test_lcps.get(name, [])
        clss = test_clss.get(name, [])

        passed_cnt = sum(1 for s in statuses if s == "passed")
        failed_cnt = sum(1 for s in statuses if s == "failed")
        skipped_cnt = sum(1 for s in statuses if s == "skipped")
        effective_cnt = passed_cnt + failed_cnt
        pass_rate = (passed_cnt / effective_cnt) if effective_cnt > 0 else 1.0
        transitions = _count_status_transitions(statuses)
        flakiness = _compute_flakiness(statuses, min_transitions=min_transitions)
        is_flaky = transitions >= min_transitions

        first_dur = durations[0]
        latest_dur = durations[-1]
        dur_delta = latest_dur - first_dur
        dur_delta_pct = _compute_pct_delta(first_dur, latest_dur)

        first_cost = costs[0]
        latest_cost = costs[-1]
        cost_delta = latest_cost - first_cost
        cost_delta_pct = _compute_cost_pct_delta(
            first_cost,
            latest_cost,
            min_cost_delta_usd=min_cost_delta_usd,
        )

        first_p95 = p95s[0] if p95s else None
        latest_p95 = p95s[-1] if p95s else None
        p95_delta = (latest_p95 - first_p95) if (first_p95 is not None and latest_p95 is not None) else None

        first_lcp = lcps[0] if lcps else None
        latest_lcp = lcps[-1] if lcps else None
        lcp_delta = (latest_lcp - first_lcp) if (first_lcp is not None and latest_lcp is not None) else None

        first_cls = clss[0] if clss else None
        latest_cls = clss[-1] if clss else None
        cls_delta = (latest_cls - first_cls) if (first_cls is not None and latest_cls is not None) else None

        test_summaries.append(
            TestTrendSummary(
                test_name=name,
                runs=len(statuses),
                passed=passed_cnt,
                failed=failed_cnt,
                skipped=skipped_cnt,
                pass_rate=pass_rate,
                flakiness_score=flakiness,
                is_flaky=is_flaky,
                transitions=transitions,
                statuses=statuses,
                first_duration_ms=first_dur,
                latest_duration_ms=latest_dur,
                duration_delta_ms=dur_delta,
                duration_delta_pct=dur_delta_pct,
                first_cost_usd=first_cost,
                latest_cost_usd=latest_cost,
                cost_delta_usd=cost_delta,
                cost_delta_pct=cost_delta_pct,
                first_p95_ms=first_p95,
                latest_p95_ms=latest_p95,
                p95_delta_ms=p95_delta,
                first_lcp_ms=first_lcp,
                latest_lcp_ms=latest_lcp,
                lcp_delta_ms=lcp_delta,
                first_cls=first_cls,
                latest_cls=latest_cls,
                cls_delta=cls_delta,
            )
        )

    flaky_tests = [
        t.test_name
        for t in sorted(test_summaries, key=lambda item: (-item.flakiness_score, item.test_name))
        if t.is_flaky
    ]

    effective_total = total_passed_all + total_failed_all
    overall_pass_rate = (total_passed_all / effective_total) if effective_total > 0 else 1.0

    first_total_cost = run_snapshots[0].total_cost_usd
    latest_total_cost = run_snapshots[-1].total_cost_usd
    cost_delta_usd = latest_total_cost - first_total_cost
    cost_increase_pct = _compute_cost_pct_delta(
        first_total_cost,
        latest_total_cost,
        min_cost_delta_usd=min_cost_delta_usd,
    )

    return TrendReport(
        title=safe_title,
        run_count=len(run_snapshots),
        runs=run_snapshots,
        tests=test_summaries,
        flaky_tests=flaky_tests,
        overall_pass_rate=overall_pass_rate,
        first_total_cost_usd=first_total_cost,
        latest_total_cost_usd=latest_total_cost,
        cost_delta_usd=cost_delta_usd,
        cost_increase_pct=cost_increase_pct,
    )


def evaluate_trend_gates(
    report: TrendReport,
    *,
    fail_on_flaky: bool = False,
    max_cost_increase_pct: float | None = None,
    min_cost_delta_usd: float = DEFAULT_MIN_COST_DELTA_USD,
) -> list[str]:
    """Evaluate CI quality gates against a `TrendReport`.

    Returns a list of human-readable failure reasons (empty list indicates PASS).
    """
    failures: list[str] = []

    if fail_on_flaky and report.flaky_tests:
        score_by_name = {t.test_name: t.flakiness_score for t in report.tests}
        details = ", ".join(
            f"{_redact_inline_secrets(name)} (score={score_by_name.get(name, 0.0):.2f})"
            for name in report.flaky_tests
        )
        failures.append(
            f"Flaky tests detected ({len(report.flaky_tests)}): {details}"
        )

    below_zero_baseline_floor = (
        report.first_total_cost_usd <= 0.0 and report.cost_delta_usd < min_cost_delta_usd
    )
    if (
        max_cost_increase_pct is not None
        and report.cost_increase_pct is not None
        and not below_zero_baseline_floor
        and report.cost_increase_pct > max_cost_increase_pct
    ):
        failures.append(
            f"LLM cost increased by {report.cost_increase_pct:+.1f}% "
            f"(${report.first_total_cost_usd:.4f} -> ${report.latest_total_cost_usd:.4f}), "
            f"exceeding max allowed {max_cost_increase_pct:.1f}%"
        )

    return failures


def _fmt_signed_ms(delta: float | None) -> str:
    if delta is None:
        return "—"
    return f"{delta:+.0f}ms"


def _fmt_signed_pct(pct: float | None) -> str:
    if pct is None:
        return ""
    return f" ({pct:+.1f}%)"


def _fmt_duration_delta(t: TestTrendSummary) -> str:
    return f"{t.duration_delta_ms:+.0f}ms{_fmt_signed_pct(t.duration_delta_pct)}"


def _fmt_cost_delta(t: TestTrendSummary) -> str:
    return f"{t.cost_delta_usd:+.4f}${_fmt_signed_pct(t.cost_delta_pct)}"


def _fmt_lcp_cls_delta(t: TestTrendSummary) -> str:
    if t.lcp_delta_ms is None and t.cls_delta is None:
        return "—"
    lcp_part = f"LCP {t.lcp_delta_ms:+.0f}ms" if t.lcp_delta_ms is not None else "LCP —"
    cls_part = f"CLS {t.cls_delta:+.3f}" if t.cls_delta is not None else "CLS —"
    return f"{lcp_part} / {cls_part}"


def format_trends_markdown(report: TrendReport) -> str:
    """Format a `TrendReport` as a clean GitHub-Flavored Markdown report."""
    cost_pct_str = (
        f" ({report.cost_increase_pct:+.1f}%)"
        if report.cost_increase_pct is not None
        else ""
    )
    lines: list[str] = [
        f"# {_md_inline(report.title)}",
        "",
        (
            f"**Runs:** {report.run_count} | "
            f"**Overall Pass Rate:** {report.overall_pass_rate * 100:.1f}% | "
            f"**Flaky Tests:** {len(report.flaky_tests)} | "
            f"**Total Cost:** ${report.first_total_cost_usd:.4f} -> "
            f"${report.latest_total_cost_usd:.4f} ({report.cost_delta_usd:+.4f}${cost_pct_str})"
        ),
        "",
    ]

    if not report.tests:
        lines.append("_No test evidence records found across the provided runs._")
        lines.append("")
        return "\n".join(lines)

    lines.extend(
        [
            "| Test | Runs | Pass Rate | Flakiness | Duration Δ | Cost Δ | p95 Δ | LCP / CLS Δ |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
    )

    for t in report.tests:
        flaky_str = f"{t.flakiness_score * 100:.0f}% (FLAKY)" if t.is_flaky else "0%"
        lines.append(
            f"| `{_md_cell(t.test_name)}` | {t.runs} | {t.pass_rate * 100:.1f}% | "
            f"{flaky_str} | {_fmt_duration_delta(t)} | {_fmt_cost_delta(t)} | "
            f"{_fmt_signed_ms(t.p95_delta_ms)} | {_fmt_lcp_cls_delta(t)} |"
        )

    if report.flaky_tests:
        by_name = {t.test_name: t for t in report.tests}
        lines.extend(["", "## Flaky Tests", ""])
        for name in report.flaky_tests:
            item = by_name.get(name)
            if item is None:
                continue
            history = " -> ".join(s.upper() for s in item.statuses)
            lines.append(
                f"- **`{_md_inline(name)}`** — flakiness `{item.flakiness_score:.2f}` "
                f"({item.flakiness_score * 100:.0f}%), pass rate `{item.pass_rate * 100:.1f}%`, "
                f"history: `{history}`"
            )

    lines.append("")
    return "\n".join(lines)


def _sanitize_trend_report(report: TrendReport) -> TrendReport:
    return report.model_copy(
        update={
            "title": _redact_inline_secrets(report.title),
            "runs": [
                r.model_copy(
                    update={
                        "label": _redact_inline_secrets(r.label),
                        "source_path": _redact_inline_secrets(r.source_path),
                    }
                )
                for r in report.runs
            ],
            "tests": [
                t.model_copy(update={"test_name": _redact_inline_secrets(t.test_name)})
                for t in report.tests
            ],
            "flaky_tests": [_redact_inline_secrets(n) for n in report.flaky_tests],
        }
    )


def format_trends_json(report: TrendReport) -> str:
    """Serialize a `TrendReport` to pretty-printed JSON."""
    return _sanitize_trend_report(report).model_dump_json(indent=2) + "\n"


def _render_pass_rate_cost_svg(runs: Sequence[RunSnapshot]) -> str:
    """Render an inline SVG combo chart: run-over-run Pass Rate polyline + LLM Cost bars."""
    width = 760
    height = 280
    pad_left = 56
    pad_right = 68
    pad_top = 40
    pad_bottom = 52
    chart_w = width - pad_left - pad_right
    chart_h = height - pad_top - pad_bottom

    parts: list[str] = [
        f'<svg class="rw-svg-chart rw-trend-svg" viewBox="0 0 {width} {height}" '
        'role="img" aria-label="Run-over-run Pass Rate and LLM Cost Trend Chart">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="var(--surface-alt)" />',
        '<text x="16" y="23" fill="var(--text)" font-size="12.5" font-weight="700">'
        "Pass Rate (%) &amp; LLM Cost (USD) Across Runs</text>",
        # Legend
        f'<rect x="{width - 235}" y="13" width="10" height="10" rx="2" fill="#2563eb" opacity="0.55" />',
        f'<text x="{width - 220}" y="22" fill="var(--text-muted)" font-size="10.5">LLM Cost ($)</text>',
        f'<line x1="{width - 132}" y1="18" x2="{width - 114}" y2="18" stroke="#16a34a" stroke-width="2.5" />',
        f'<circle cx="{width - 123}" cy="18" r="3" fill="#16a34a" />',
        f'<text x="{width - 108}" y="22" fill="var(--text-muted)" font-size="10.5">Pass Rate (%)</text>',
    ]

    if not runs:
        parts.append(
            f'<text x="{width / 2:.1f}" y="{height / 2:.1f}" text-anchor="middle" '
            'fill="var(--text-muted)" font-size="12">No runs available to chart.</text>'
        )
        parts.append("</svg>")
        return "".join(parts)

    max_cost = max((r.total_cost_usd for r in runs), default=0.0)
    cost_scale_max = max_cost * 1.15 if max_cost > 0.0 else 1.0

    # Horizontal gridlines & dual Y-axes
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        y = pad_top + (1.0 - frac) * chart_h
        parts.append(
            f'<line x1="{pad_left}" y1="{y:.1f}" x2="{pad_left + chart_w}" y2="{y:.1f}" '
            'stroke="var(--border)" stroke-dasharray="3,3" />'
        )
        parts.append(
            f'<text x="{pad_left - 8}" y="{y + 3.5:.1f}" text-anchor="end" '
            f'fill="var(--text-muted)" font-size="10" font-family="monospace">'
            f"{int(round(frac * 100))}%</text>"
        )
        cost_tick = cost_scale_max * frac
        parts.append(
            f'<text x="{pad_left + chart_w + 8}" y="{y + 3.5:.1f}" text-anchor="start" '
            f'fill="var(--text-muted)" font-size="10" font-family="monospace">'
            f"${cost_tick:.3f}</text>"
        )

    n = len(runs)
    bar_slot = chart_w / max(n, 1)
    bar_w = min(44.0, max(12.0, bar_slot * 0.48))

    points: list[tuple[float, float, RunSnapshot]] = []
    for idx, run in enumerate(runs):
        cx = pad_left + chart_w / 2.0 if n == 1 else pad_left + (idx + 0.5) * bar_slot

        # Cost bar
        cost_ratio = min(1.0, max(0.0, run.total_cost_usd / cost_scale_max))
        bh = cost_ratio * chart_h
        by = pad_top + chart_h - bh
        safe_label = _redact_inline_secrets(run.label)
        if bh > 0.0:
            cost_tip = f"{safe_label}: LLM cost ${run.total_cost_usd:.4f}"
            parts.append(
                f'<rect x="{cx - bar_w / 2.0:.1f}" y="{by:.1f}" width="{bar_w:.1f}" '
                f'height="{max(2.0, bh):.1f}" rx="3" fill="#2563eb" opacity="0.45">'
                f"<title>{_esc(cost_tip)}</title></rect>"
            )

        # Pass rate point
        pr = min(1.0, max(0.0, run.pass_rate))
        py = pad_top + (1.0 - pr) * chart_h
        points.append((cx, py, run))

        # X-axis label
        short_label = _truncate(safe_label, 14)
        parts.append(
            f'<text x="{cx:.1f}" y="{pad_top + chart_h + 18}" text-anchor="middle" '
            f'fill="var(--text-muted)" font-size="10.5" font-family="monospace">'
            f"{_esc(short_label)}</text>"
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{pad_top + chart_h + 33}" text-anchor="middle" '
            f'fill="var(--text-muted)" font-size="9.5" font-family="monospace">'
            f"{run.passed}/{run.total_tests}</text>"
        )

    # Pass rate polyline
    if len(points) >= 2:
        poly_pts = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in points)
        parts.append(
            f'<polyline fill="none" stroke="#16a34a" stroke-width="2.5" '
            f'stroke-linejoin="round" stroke-linecap="round" points="{poly_pts}" />'
        )

    # Pass rate markers & tooltips
    for cx, py, run in points:
        color = "#16a34a" if run.failed == 0 else ("#d97706" if run.pass_rate >= 0.5 else "#dc2626")
        safe_label = _redact_inline_secrets(run.label)
        tip = (
            f"{safe_label}: {run.pass_rate * 100:.1f}% pass rate "
            f"({run.passed} passed, {run.failed} failed, {run.skipped} skipped) · "
            f"cost ${run.total_cost_usd:.4f}"
        )
        parts.append(
            f'<circle cx="{cx:.1f}" cy="{py:.1f}" r="4.5" fill="{color}" '
            f'stroke="var(--surface)" stroke-width="1.5"><title>{_esc(tip)}</title></circle>'
        )

    parts.append("</svg>")
    return "".join(parts)


def _render_flakiness_svg(tests: Sequence[TestTrendSummary]) -> str:
    """Render an inline SVG horizontal flakiness bar chart."""
    width = 760
    top_pad = 36
    bottom_pad = 18
    row_h = 28
    label_w = 260
    chart_w = 390

    ranked = sorted(tests, key=lambda t: (-t.flakiness_score, t.test_name))[:20]

    if not ranked:
        height = 110
        return (
            f'<svg class="rw-svg-chart rw-flakiness-svg" viewBox="0 0 {width} {height}" '
            'role="img" aria-label="Test Flakiness Score Chart">'
            f'<rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="var(--surface-alt)" />'
            '<text x="16" y="23" fill="var(--text)" font-size="12.5" font-weight="700">'
            "Flakiness Score by Test</text>"
            f'<text x="{width / 2:.1f}" y="68" text-anchor="middle" fill="var(--text-muted)" '
            'font-size="12">No tests recorded.</text></svg>'
        )

    height = top_pad + len(ranked) * row_h + bottom_pad
    parts: list[str] = [
        f'<svg class="rw-svg-chart rw-flakiness-svg" viewBox="0 0 {width} {height}" '
        'role="img" aria-label="Test Flakiness Score Chart">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="var(--surface-alt)" />',
        '<text x="16" y="23" fill="var(--text)" font-size="12.5" font-weight="700">'
        "Flakiness Score by Test (0% = Stable, 100% = Flips Every Run)</text>",
    ]

    for idx, t in enumerate(ranked):
        y = top_pad + idx * row_h
        score = min(1.0, max(0.0, t.flakiness_score))
        if not t.is_flaky or score == 0.0:
            bar_color = "#16a34a"
            bar_w = 4.0
            val_label = "0% (stable)"
        elif score < 0.5:
            bar_color = "#d97706"
            bar_w = max(8.0, score * chart_w)
            val_label = f"{score * 100:.0f}% (flaky)"
        else:
            bar_color = "#dc2626"
            bar_w = max(8.0, score * chart_w)
            val_label = f"{score * 100:.0f}% (flaky)"

        safe_name = _redact_inline_secrets(t.test_name)
        short_name = _truncate(safe_name, 34)
        tip = (
            f"{safe_name}: flakiness {score * 100:.1f}% "
            f"({t.passed}P/{t.failed}F/{t.skipped}S across {t.runs} runs)"
        )
        parts.append(
            f'<text x="14" y="{y + 17}" fill="var(--text)" font-size="11" '
            f'font-family="monospace">{_esc(short_name)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 6}" width="{chart_w}" height="14" rx="3" '
            'fill="rgba(148,163,184,0.18)" />'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 6}" width="{bar_w:.1f}" height="14" rx="3" '
            f'fill="{bar_color}"><title>{_esc(tip)}</title></rect>'
        )
        parts.append(
            f'<text x="{label_w + chart_w + 10}" y="{y + 17}" fill="var(--text-muted)" '
            f'font-size="10.5" font-family="monospace">{_esc(val_label)}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


_TRENDS_CSS: str = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --text-muted: #475569;
  --header-bg: #0f172a;
  --header-text: #f8fafc;
  --accent: #2563eb;
  --pass-bg: #dcfce7;
  --pass-fg: #166534;
  --fail-bg: #fee2e2;
  --fail-fg: #991b1b;
  --warn-bg: #fef3c7;
  --warn-fg: #92400e;
  --skip-bg: #e2e8f0;
  --skip-fg: #475569;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0b1120;
    --surface: #111827;
    --surface-alt: #1e293b;
    --border: #273449;
    --text: #f1f5f9;
    --text-muted: #94a3b8;
    --header-bg: #020617;
    --header-text: #f8fafc;
    --accent: #60a5fa;
    --pass-bg: rgba(22, 163, 74, 0.22);
    --pass-fg: #86efac;
    --fail-bg: rgba(220, 38, 38, 0.24);
    --fail-fg: #fca5a5;
    --warn-bg: rgba(217, 119, 6, 0.24);
    --warn-fg: #fcd34d;
    --skip-bg: #1e293b;
    --skip-fg: #cbd5e1;
    --shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  font-size: 14px;
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
header {
  background: var(--header-bg);
  color: var(--header-text);
  padding: 22px 28px;
  border-bottom: 1px solid var(--border);
}
header h1 {
  margin: 0 0 4px 0;
  font-size: 20px;
  font-weight: 700;
}
header .subtitle {
  margin: 0;
  font-size: 12.5px;
  color: #94a3b8;
}
main {
  max-width: 1220px;
  margin: 0 auto;
  padding: 24px 20px 48px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 14px;
  margin-bottom: 22px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
  box-shadow: var(--shadow);
}
.kpi-label {
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  margin-bottom: 6px;
  font-weight: 600;
}
.kpi-value {
  font-size: 24px;
  font-weight: 700;
  line-height: 1.2;
}
.kpi-sub {
  font-size: 12px;
  color: var(--text-muted);
  margin-top: 4px;
}
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px;
  margin-bottom: 20px;
  box-shadow: var(--shadow);
}
.panel h2 {
  margin: 0 0 12px 0;
  font-size: 15.5px;
  font-weight: 700;
}
.charts-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 18px;
  margin-bottom: 20px;
}
.rw-svg-chart {
  width: 100%;
  height: auto;
  display: block;
}
.table-wrap {
  overflow-x: auto;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
th, td {
  padding: 10px 10px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: middle;
}
th {
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  color: var(--text-muted);
  background: var(--surface-alt);
  white-space: nowrap;
}
td.num, th.num {
  text-align: right;
  white-space: nowrap;
}
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  white-space: nowrap;
}
.badge-pass { background: var(--pass-bg); color: var(--pass-fg); }
.badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-skip { background: var(--skip-bg); color: var(--skip-fg); }
.status-strip {
  display: inline-flex;
  gap: 4px;
  align-items: center;
  flex-wrap: wrap;
}
.dot {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 18px;
  height: 18px;
  padding: 0 4px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 700;
}
.dot-passed { background: var(--pass-bg); color: var(--pass-fg); }
.dot-failed { background: var(--fail-bg); color: var(--fail-fg); }
.dot-skipped { background: var(--skip-bg); color: var(--skip-fg); }
.empty-state {
  color: var(--text-muted);
  font-style: italic;
  margin: 8px 0;
}
footer {
  text-align: center;
  font-size: 12px;
  color: var(--text-muted);
  margin-top: 24px;
}
"""


def _render_status_dots(statuses: Sequence[str]) -> str:
    dots: list[str] = []
    for idx, st in enumerate(statuses, start=1):
        norm = st if st in ("passed", "failed", "skipped") else "skipped"
        short = "P" if norm == "passed" else ("F" if norm == "failed" else "S")
        label = norm.upper()
        dots.append(
            f'<span class="dot dot-{norm}" title="{_esc(f"Run {idx}: {label}")}">'
            f"{_esc(short)}</span>"
        )
    return f'<span class="status-strip">{"".join(dots)}</span>'


def render_trends_html(report: TrendReport) -> str:
    """Render a self-contained single-file offline HTML5 historical trends dashboard.

    Zero external CDNs, fonts, or scripts are referenced. All dynamic content is
    escaped via `html.escape(..., quote=True)`.
    """
    cost_pct_label = (
        f"{report.cost_increase_pct:+.1f}%"
        if report.cost_increase_pct is not None
        else "n/a"
    )
    flaky_count = len(report.flaky_tests)
    pass_cls = (
        "badge-pass"
        if report.overall_pass_rate >= 0.95
        else ("badge-warn" if report.overall_pass_rate >= 0.7 else "badge-fail")
    )
    flaky_cls = "badge-pass" if flaky_count == 0 else "badge-fail"

    trend_svg = _render_pass_rate_cost_svg(report.runs)
    flakiness_svg = _render_flakiness_svg(report.tests)

    rows_html: list[str] = []
    for t in report.tests:
        flaky_badge = (
            f'<span class="badge badge-fail">FLAKY {t.flakiness_score * 100:.0f}%</span>'
            if t.is_flaky
            else '<span class="badge badge-pass">Stable</span>'
        )
        rows_html.append(
            "<tr>"
            f'<td class="mono">{_esc(_redact_inline_secrets(t.test_name))}</td>'
            f'<td class="num mono">{t.runs}</td>'
            f'<td class="num mono">{t.pass_rate * 100:.1f}%</td>'
            f"<td>{_render_status_dots(t.statuses)}</td>"
            f"<td>{flaky_badge}</td>"
            f'<td class="num mono">{_esc(_fmt_duration_delta(t))}</td>'
            f'<td class="num mono">{_esc(_fmt_cost_delta(t))}</td>'
            f'<td class="num mono">{_esc(_fmt_signed_ms(t.p95_delta_ms))}</td>'
            f'<td class="mono">{_esc(_fmt_lcp_cls_delta(t))}</td>'
            "</tr>"
        )

    if rows_html:
        table_section = (
            '<div class="table-wrap">'
            "<table>"
            "<thead><tr>"
            "<th>Test</th>"
            '<th class="num">Runs</th>'
            '<th class="num">Pass Rate</th>'
            "<th>History</th>"
            "<th>Flakiness</th>"
            '<th class="num">Duration Δ</th>'
            '<th class="num">Cost Δ</th>'
            '<th class="num">p95 Δ</th>'
            "<th>LCP / CLS Δ</th>"
            "</tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody>"
            "</table>"
            "</div>"
        )
    else:
        table_section = '<p class="empty-state">No test evidence records found.</p>'

    escaped_title = _esc(_redact_inline_secrets(report.title))
    cost_sub = (
        f"First ${report.first_total_cost_usd:.4f} -> Latest ${report.latest_total_cost_usd:.4f} "
        f"({report.cost_delta_usd:+.4f}$, {cost_pct_label})"
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        f"<title>{escaped_title}</title>\n"
        f"<style>{_TRENDS_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        "<header>\n"
        f"<h1>{escaped_title}</h1>\n"
        '<p class="subtitle">Reinwright Zero-Trust Historical Trends Dashboard (Offline Self-Contained HTML5)</p>\n'
        "</header>\n"
        "<main>\n"
        '<section class="kpi-grid" aria-label="Summary KPIs">\n'
        '<div class="kpi-card">'
        '<div class="kpi-label">Chronological Runs</div>'
        f'<div class="kpi-value mono">{report.run_count}</div>'
        f'<div class="kpi-sub">{len(report.tests)} unique test(s) tracked</div>'
        "</div>\n"
        '<div class="kpi-card">'
        '<div class="kpi-label">Overall Pass Rate</div>'
        f'<div class="kpi-value mono">{report.overall_pass_rate * 100:.1f}%</div>'
        f'<div class="kpi-sub"><span class="badge {pass_cls}">Zero-Trust Verified</span></div>'
        "</div>\n"
        '<div class="kpi-card">'
        '<div class="kpi-label">Flaky Tests</div>'
        f'<div class="kpi-value mono">{flaky_count}</div>'
        f'<div class="kpi-sub"><span class="badge {flaky_cls}">'
        f'{"Action Required" if flaky_count > 0 else "Zero Flakiness"}</span></div>'
        "</div>\n"
        '<div class="kpi-card">'
        '<div class="kpi-label">Latest Run LLM Cost</div>'
        f'<div class="kpi-value mono">${report.latest_total_cost_usd:.4f}</div>'
        f'<div class="kpi-sub mono">{_esc(cost_sub)}</div>'
        "</div>\n"
        "</section>\n"
        '<section class="charts-grid">\n'
        f'<div class="panel"><h2>Run-over-Run Pass Rate &amp; Cost</h2>{trend_svg}</div>\n'
        f'<div class="panel"><h2>Test Flakiness Distribution</h2>{flakiness_svg}</div>\n'
        "</section>\n"
        '<section class="panel">\n'
        "<h2>Per-Test Historical Trends</h2>\n"
        f"{table_section}\n"
        "</section>\n"
        "<footer>Generated by Reinwright Historical Trends — Pure Offline HTML5 + Inline SVG</footer>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


__all__ = [
    "RunSnapshot",
    "TestTrendSummary",
    "TrendReport",
    "compute_trends",
    "discover_evidence_files",
    "evaluate_trend_gates",
    "format_trends_json",
    "format_trends_markdown",
    "render_trends_html",
]
