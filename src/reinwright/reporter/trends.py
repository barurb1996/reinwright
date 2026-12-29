"""Historical trend aggregation, flakiness scoring, CI gates, and offline HTML/SVG dashboards.

Pure Python stdlib + Pydantic v2 + inline SVG HTML5 (zero external CDNs, zero third-party JS,
zero new dependencies). All dynamic text rendered in HTML/SVG is strictly escaped with
`html.escape(..., quote=True)`.
"""

from __future__ import annotations

import functools
import html
import importlib.resources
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

_WORKER_SHARD_RE = re.compile(r"^evidence\..+\.jsonl?$", re.IGNORECASE)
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
    return sum(
        (float(s.token_usage.cost_usd) for s in ev.steps if s.token_usage is not None),
        start=sum(
            float(e.token_usage.cost_usd) for e in ev.extractions if e.token_usage is not None
        ),
    )


def _extract_max_vital(ev: TestEvidence, attr: str) -> float | None:
    values = [float(val) for w in ev.web_vitals if (val := getattr(w, attr)) is not None]
    return max(values) if values else None


def _series_delta(vals: Sequence[float]) -> tuple[float | None, float | None, float | None]:
    return (vals[0], vals[-1], vals[-1] - vals[0]) if vals else (None, None, None)


def _kpi_card(label: str, value: str, sub: str) -> str:
    return (
        f'<div class="kpi-card"><div class="kpi-label">{label}</div>'
        f'<div class="kpi-value mono">{value}</div>{sub}</div>\n'
    )


def _compute_pct_delta(first: float, latest: float) -> float:
    return ((latest - first) / first) * 100.0 if first > 0.0 else (100.0 if latest > 0.0 else 0.0)


def _compute_cost_pct_delta(
    first: float, latest: float, *, min_cost_delta_usd: float = DEFAULT_MIN_COST_DELTA_USD
) -> float:
    if first > 0.0:
        return ((latest - first) / first) * 100.0
    delta = latest - first
    return 0.0 if delta <= 0.0 or delta < min_cost_delta_usd else 100.0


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
    """Compute flakiness score in [0.0, 1.0] requiring >= ``min_transitions`` flips."""
    effective = [s for s in statuses if s in ("passed", "failed")]
    transitions = _count_status_transitions(effective)
    return (
        0.0
        if len(effective) < 2 or transitions < min_transitions
        else transitions / (len(effective) - 1)
    )


def _is_worker_shard_file(path: Path) -> bool:
    """Return True if *path* is an xdist worker shard like ``evidence.gw0.json``."""
    return bool(_WORKER_SHARD_RE.match(path.name))


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not (text := raw.strip()):
        return None
    try:
        dt = datetime.fromisoformat(f"{text[:-1]}+00:00" if text.endswith("Z") else text)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _extract_file_started_at(path: Path) -> datetime | None:
    """Return the earliest ``started_at`` UTC timestamp found in an evidence JSON/JSONL file."""
    try:
        raw_text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".jsonl":
            records: list[Any] = [
                json.loads(line) for line in raw_text.splitlines() if line.strip()
            ]
        else:
            data = json.loads(raw_text)
            if isinstance(data, list):
                records = data
            elif isinstance(data, dict):
                ev = (
                    data.get("evidences")
                    if isinstance(data.get("evidences"), list)
                    else data.get("tests")
                )
                records = ev if isinstance(ev, list) else [data]
            else:
                return None
    except Exception:
        return None
    timestamps = [
        ts
        for item in records
        if isinstance(item, dict) and (ts := _parse_iso_utc(item.get("started_at"))) is not None
    ]
    return min(timestamps) if timestamps else None


def _build_run_labels(paths: Sequence[Path]) -> list[str]:
    """Generate concise, unique display labels for chronological evidence file paths."""
    stem_counts: dict[str, int] = {}
    for p in paths:
        stem_counts[p.stem] = stem_counts.get(p.stem, 0) + 1
    raw_labels = [
        p.stem
        if stem_counts[p.stem] == 1
        else (f"{p.parent.name}/{p.stem}" if p.parent.name else p.name)
        for p in paths
    ]
    seen: dict[str, int] = {}
    labels: list[str] = []
    for lbl in raw_labels:
        seen[lbl] = (count := seen.get(lbl, 0) + 1)
        labels.append(lbl if count == 1 and raw_labels.count(lbl) == 1 else f"{lbl} #{count}")
    return labels


def discover_evidence_files(sources: Sequence[str | Path]) -> list[Path]:
    """Discover `.json` and `.jsonl` evidence files from explicit paths and/or directories.

    - Explicit file paths preserve their exact provided order.
    - Directory paths are expanded recursively for `*.json` and `*.jsonl` files,
      excluding xdist worker shard files (`evidence.<worker>.json` / `.jsonl`)
      and hidden files, sorted chronologically by each file's earliest `started_at`
      timestamp (falling back to mtime and relative POSIX path for tie-breaking).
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
                p
                for p in path.rglob("*")
                if p.is_file()
                and p.suffix.lower() in (".json", ".jsonl")
                and not p.name.startswith(".")
                and not _is_worker_shard_file(p)
            ]
            jsonl_dirs = {p.parent for p in candidates if p.name.lower() == "evidence.jsonl"}
            candidates = [
                p
                for p in candidates
                if not (p.name.lower() == "evidence.json" and p.parent in jsonl_dirs)
            ]

            def _sort_key(p: Path, base: Path = path) -> tuple[int, datetime, str]:
                rel = p.relative_to(base).as_posix()
                if (ts := _extract_file_started_at(p)) is not None:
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
        return TrendReport(title=safe_title, run_count=0)

    labels = _build_run_labels(resolved_files)
    run_snapshots: list[RunSnapshot] = []

    # Per-test chronological accumulators
    test_statuses: dict[str, list[str]] = {}
    test_durations: dict[str, list[float]] = {}
    test_costs: dict[str, list[float]] = {}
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
            lcp_ms = _extract_max_vital(ev, "lcp_ms")
            cls_val = _extract_max_vital(ev, "cls")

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
        durations, costs = test_durations[name], test_costs[name]
        first_lcp, latest_lcp, lcp_delta = _series_delta(test_lcps.get(name, ()))
        first_cls, latest_cls, cls_delta = _series_delta(test_clss.get(name, ()))
        passed_cnt = statuses.count("passed")
        failed_cnt = statuses.count("failed")
        skipped_cnt = statuses.count("skipped")
        effective_cnt = passed_cnt + failed_cnt
        transitions = _count_status_transitions(statuses)
        test_summaries.append(
            TestTrendSummary(
                test_name=name,
                runs=len(statuses),
                passed=passed_cnt,
                failed=failed_cnt,
                skipped=skipped_cnt,
                pass_rate=(passed_cnt / effective_cnt) if effective_cnt > 0 else 1.0,
                flakiness_score=_compute_flakiness(statuses, min_transitions=min_transitions),
                is_flaky=transitions >= min_transitions,
                transitions=transitions,
                statuses=statuses,
                first_duration_ms=durations[0],
                latest_duration_ms=durations[-1],
                duration_delta_ms=durations[-1] - durations[0],
                duration_delta_pct=_compute_pct_delta(durations[0], durations[-1]),
                first_cost_usd=costs[0],
                latest_cost_usd=costs[-1],
                cost_delta_usd=costs[-1] - costs[0],
                cost_delta_pct=_compute_cost_pct_delta(
                    costs[0], costs[-1], min_cost_delta_usd=min_cost_delta_usd
                ),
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
        failures.append(f"Flaky tests detected ({len(report.flaky_tests)}): {details}")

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


def _fmt_signed_pct(pct: float | None) -> str:
    return "" if pct is None else f" ({pct:+.1f}%)"


def _fmt_duration_delta(t: TestTrendSummary) -> str:
    return f"{t.duration_delta_ms:+.0f}ms{_fmt_signed_pct(t.duration_delta_pct)}"


def _fmt_cost_delta(t: TestTrendSummary) -> str:
    return f"{t.cost_delta_usd:+.4f}${_fmt_signed_pct(t.cost_delta_pct)}"


def _fmt_lcp_cls_delta(t: TestTrendSummary) -> str:
    if t.lcp_delta_ms is None and t.cls_delta is None:
        return "—"
    lcp = f"LCP {t.lcp_delta_ms:+.0f}ms" if t.lcp_delta_ms is not None else "LCP —"
    cls = f"CLS {t.cls_delta:+.3f}" if t.cls_delta is not None else "CLS —"
    return f"{lcp} / {cls}"


def format_trends_markdown(report: TrendReport) -> str:
    """Format a `TrendReport` as a clean GitHub-Flavored Markdown report."""
    lines = [
        f"# {_md_inline(report.title)}",
        "",
        f"**Runs:** {report.run_count} | **Overall Pass Rate:** {report.overall_pass_rate * 100:.1f}% | "
        f"**Flaky Tests:** {len(report.flaky_tests)} | **Total Cost:** ${report.first_total_cost_usd:.4f} -> "
        f"${report.latest_total_cost_usd:.4f} ({report.cost_delta_usd:+.4f}${_fmt_signed_pct(report.cost_increase_pct)})",
        "",
    ]
    if not report.tests:
        return "\n".join([*lines, "_No test evidence records found across the provided runs._", ""])
    lines.extend(
        [
            "| Test | Runs | Pass Rate | Flakiness | Duration Δ | Cost Δ | LCP / CLS Δ |",
            "| --- | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
    )
    lines.extend(
        f"| `{_md_cell(t.test_name)}` | {t.runs} | {t.pass_rate * 100:.1f}% | "
        f"{f'{t.flakiness_score * 100:.0f}% (FLAKY)' if t.is_flaky else '0%'} | "
        f"{_fmt_duration_delta(t)} | {_fmt_cost_delta(t)} | {_fmt_lcp_cls_delta(t)} |"
        for t in report.tests
    )
    if report.flaky_tests:
        by_name = {t.test_name: t for t in report.tests}
        lines.extend(["", "## Flaky Tests", ""])
        lines.extend(
            f"- **`{_md_inline(name)}`** — flakiness `{item.flakiness_score:.2f}` ({item.flakiness_score * 100:.0f}%), "
            f"pass rate `{item.pass_rate * 100:.1f}%`, history: `{' -> '.join(s.upper() for s in item.statuses)}`"
            for name in report.flaky_tests
            if (item := by_name.get(name)) is not None
        )
    return "\n".join([*lines, ""])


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


def _svg_shell(cls: str, width: int, height: int, aria: str, title: str, extra: str = "") -> str:
    return (
        f'<svg class="rw-svg-chart {cls}" viewBox="0 0 {width} {height}" role="img" aria-label="{aria}">'
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="var(--surface-alt)" />'
        f'<text x="16" y="23" fill="var(--text)" font-size="12.5" font-weight="700">{title}</text>{extra}'
    )


def _svg_txt(
    x: float,
    y: float,
    text: str,
    *,
    anchor: str = "start",
    size: str = "10.5",
    fill: str = "var(--text-muted)",
    mono: bool = True,
) -> str:
    font = ' font-family="monospace"' if mono else ""
    return f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" fill="{fill}" font-size="{size}"{font}>{text}</text>'


def _render_pass_rate_cost_svg(runs: Sequence[RunSnapshot]) -> str:
    """Render an inline SVG combo chart: run-over-run Pass Rate polyline + LLM Cost bars."""
    width, height, pad_left, pad_right, pad_top, pad_bottom = 760, 280, 56, 68, 40, 52
    chart_w, chart_h = width - pad_left - pad_right, height - pad_top - pad_bottom
    legend = (
        f'<rect x="{width - 235}" y="13" width="10" height="10" rx="2" fill="#2563eb" opacity="0.55" />'
        + _svg_txt(width - 220, 22, "LLM Cost ($)", mono=False)
        + f'<line x1="{width - 132}" y1="18" x2="{width - 114}" y2="18" stroke="#16a34a" stroke-width="2.5" />'
        + f'<circle cx="{width - 123}" cy="18" r="3" fill="#16a34a" />'
        + _svg_txt(width - 108, 22, "Pass Rate (%)", mono=False)
    )
    parts: list[str] = [
        _svg_shell(
            "rw-trend-svg",
            width,
            height,
            "Run-over-run Pass Rate and LLM Cost Trend Chart",
            "Pass Rate (%) &amp; LLM Cost (USD) Across Runs",
            legend,
        )
    ]
    if not runs:
        parts.append(
            _svg_txt(
                width / 2.0,
                height / 2.0,
                "No runs available to chart.",
                anchor="middle",
                size="12",
                mono=False,
            )
            + "</svg>"
        )
        return "".join(parts)

    max_cost = max((r.total_cost_usd for r in runs), default=0.0)
    cost_scale_max = max_cost * 1.15 if max_cost > 0.0 else 1.0
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        y = pad_top + (1.0 - frac) * chart_h
        parts.append(
            f'<line x1="{pad_left}" y1="{y:.1f}" x2="{pad_left + chart_w}" y2="{y:.1f}" stroke="var(--border)" stroke-dasharray="3,3" />'
            + _svg_txt(pad_left - 8, y + 3.5, f"{int(round(frac * 100))}%", anchor="end", size="10")
            + _svg_txt(pad_left + chart_w + 8, y + 3.5, f"${cost_scale_max * frac:.3f}", size="10")
        )

    n = len(runs)
    bar_slot = chart_w / max(n, 1)
    bar_w = min(44.0, max(12.0, bar_slot * 0.48))
    points: list[tuple[float, float, RunSnapshot]] = []
    for idx, run in enumerate(runs):
        cx = pad_left + chart_w / 2.0 if n == 1 else pad_left + (idx + 0.5) * bar_slot
        bh = min(1.0, max(0.0, run.total_cost_usd / cost_scale_max)) * chart_h
        safe_label = _redact_inline_secrets(run.label)
        if bh > 0.0:
            parts.append(
                f'<rect x="{cx - bar_w / 2.0:.1f}" y="{pad_top + chart_h - bh:.1f}" width="{bar_w:.1f}" height="{max(2.0, bh):.1f}" rx="3" fill="#2563eb" opacity="0.45"><title>{_esc(f"{safe_label}: LLM cost ${run.total_cost_usd:.4f}")}</title></rect>'
            )
        points.append((cx, pad_top + (1.0 - min(1.0, max(0.0, run.pass_rate))) * chart_h, run))
        parts.append(
            _svg_txt(cx, pad_top + chart_h + 18, _esc(_truncate(safe_label, 14)), anchor="middle")
            + _svg_txt(
                cx,
                pad_top + chart_h + 33,
                f"{run.passed}/{run.total_tests}",
                anchor="middle",
                size="9.5",
            )
        )

    if len(points) >= 2:
        poly_pts = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in points)
        parts.append(
            f'<polyline fill="none" stroke="#16a34a" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" points="{poly_pts}" />'
        )
    for cx, py, run in points:
        color = "#16a34a" if run.failed == 0 else ("#d97706" if run.pass_rate >= 0.5 else "#dc2626")
        tip = f"{_redact_inline_secrets(run.label)}: {run.pass_rate * 100:.1f}% pass rate ({run.passed} passed, {run.failed} failed, {run.skipped} skipped) · cost ${run.total_cost_usd:.4f}"
        parts.append(
            f'<circle cx="{cx:.1f}" cy="{py:.1f}" r="4.5" fill="{color}" stroke="var(--surface)" stroke-width="1.5"><title>{_esc(tip)}</title></circle>'
        )
    parts.append("</svg>")
    return "".join(parts)


def _render_flakiness_svg(tests: Sequence[TestTrendSummary]) -> str:
    """Render an inline SVG horizontal flakiness bar chart."""
    width, top_pad, bottom_pad, row_h, label_w, chart_w = 760, 36, 18, 28, 260, 390
    ranked = sorted(tests, key=lambda t: (-t.flakiness_score, t.test_name))[:20]
    if not ranked:
        return (
            _svg_shell(
                "rw-flakiness-svg",
                width,
                110,
                "Test Flakiness Score Chart",
                "Flakiness Score by Test",
            )
            + _svg_txt(
                width / 2.0, 68, "No tests recorded.", anchor="middle", size="12", mono=False
            )
            + "</svg>"
        )

    parts: list[str] = [
        _svg_shell(
            "rw-flakiness-svg",
            width,
            top_pad + len(ranked) * row_h + bottom_pad,
            "Test Flakiness Score Chart",
            "Flakiness Score by Test (0% = Stable, 100% = Flips Every Run)",
        )
    ]
    for idx, t in enumerate(ranked):
        y, score = top_pad + idx * row_h, min(1.0, max(0.0, t.flakiness_score))
        bar_color, bar_w, val_label = (
            ("#16a34a", 4.0, "0% (stable)")
            if (not t.is_flaky or score == 0.0)
            else (
                ("#d97706" if score < 0.5 else "#dc2626"),
                max(8.0, score * chart_w),
                f"{score * 100:.0f}% (flaky)",
            )
        )
        safe_name = _redact_inline_secrets(t.test_name)
        tip = f"{safe_name}: flakiness {score * 100:.1f}% ({t.passed}P/{t.failed}F/{t.skipped}S across {t.runs} runs)"
        parts.append(
            _svg_txt(14, y + 17, _esc(_truncate(safe_name, 34)), size="11", fill="var(--text)")
            + f'<rect x="{label_w}" y="{y + 6}" width="{chart_w}" height="14" rx="3" fill="rgba(148,163,184,0.18)" />'
            + f'<rect x="{label_w}" y="{y + 6}" width="{bar_w:.1f}" height="14" rx="3" fill="{bar_color}"><title>{_esc(tip)}</title></rect>'
            + _svg_txt(label_w + chart_w + 10, y + 17, _esc(val_label))
        )
    parts.append("</svg>")
    return "".join(parts)


@functools.lru_cache(maxsize=1)
def _load_trends_css() -> str:
    """Load the Historical Trends dashboard CSS stylesheet from package assets."""
    return (
        importlib.resources.files("reinwright.reporter")
        .joinpath("assets/trends.css")
        .read_text(encoding="utf-8")
    )


_TRENDS_CSS: str = _load_trends_css()


def _render_status_dots(statuses: Sequence[str]) -> str:
    dots = [
        f'<span class="dot dot-{norm}" title="{_esc(f"Run {idx}: {norm.upper()}")}">'
        f"{'P' if norm == 'passed' else ('F' if norm == 'failed' else 'S')}</span>"
        for idx, st in enumerate(statuses, start=1)
        for norm in (st if st in ("passed", "failed", "skipped") else "skipped",)
    ]
    return f'<span class="status-strip">{"".join(dots)}</span>'


def render_trends_html(report: TrendReport) -> str:
    """Render a self-contained single-file offline HTML5 historical trends dashboard.

    Zero external CDNs, fonts, or scripts are referenced. All dynamic content is
    escaped via `html.escape(..., quote=True)`.
    """
    cost_pct_label = (
        f"{report.cost_increase_pct:+.1f}%" if report.cost_increase_pct is not None else "n/a"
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

    kpi_html = (
        _kpi_card(
            "Chronological Runs",
            str(report.run_count),
            f'<div class="kpi-sub">{len(report.tests)} unique test(s) tracked</div>',
        )
        + _kpi_card(
            "Overall Pass Rate",
            f"{report.overall_pass_rate * 100:.1f}%",
            f'<div class="kpi-sub"><span class="badge {pass_cls}">Zero-Trust Verified</span></div>',
        )
        + _kpi_card(
            "Flaky Tests",
            str(flaky_count),
            f'<div class="kpi-sub"><span class="badge {flaky_cls}">'
            f"{'Action Required' if flaky_count > 0 else 'Zero Flakiness'}</span></div>",
        )
        + _kpi_card(
            "Latest Run LLM Cost",
            f"${report.latest_total_cost_usd:.4f}",
            f'<div class="kpi-sub mono">{_esc(cost_sub)}</div>',
        )
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        f"<title>{escaped_title}</title>\n<style>{_TRENDS_CSS}</style>\n</head>\n"
        f"<body>\n<header>\n<h1>{escaped_title}</h1>\n"
        '<p class="subtitle">Reinwright Zero-Trust Historical Trends Dashboard (Offline Self-Contained HTML5)</p>\n'
        "</header>\n<main>\n"
        f'<section class="kpi-grid" aria-label="Summary KPIs">\n{kpi_html}</section>\n'
        '<section class="charts-grid">\n'
        f'<div class="panel"><h2>Run-over-Run Pass Rate &amp; Cost</h2>{trend_svg}</div>\n'
        f'<div class="panel"><h2>Test Flakiness Distribution</h2>{flakiness_svg}</div>\n'
        f'</section>\n<section class="panel">\n<h2>Per-Test Historical Trends</h2>\n{table_section}\n</section>\n'
        "<footer>Generated by Reinwright Historical Trends — Pure Offline HTML5 + Inline SVG</footer>\n"
        "</main>\n</body>\n</html>\n"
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
