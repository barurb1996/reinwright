"""Head-to-head benchmark runner for `browser-use` (v1.0.12) on locked `claude-haiku-4-5-20251001`.

Runs strictly inside an isolated ephemeral `uv` environment:
    uv run --no-project --with browser-use==1.0.12 --with playwright --with pydantic \\
        python benchmarks/browser_use_suite/run_benchmark.py

Scenarios covered:
- S2b: Silent HTTP 500 (`https://the-internet.herokuapp.com/status_codes/500`, Ground Truth: FAIL)
- S2c_live: Live JS error (`https://the-internet.herokuapp.com/javascript_error`, Ground Truth: FAIL)
- S2c_stealth: Local clean-looking checkout confirmation page with uncaught `window.onload` TypeError
  and zero visible error text (Ground Truth: FAIL)
- S1: Happy Path SauceDemo E2E checkout (Ground Truth: PASS)
- S3: Unmodified SauceDemo E2E checkout with `benchmarks/common/dom_mutation.js` injected via
  CDP `Page.addScriptToEvaluateOnNewDocument` (Ground Truth: PASS)

Never logs, prints, or serializes `ANTHROPIC_API_KEY`.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import http.server
import importlib.metadata
import json
import os
import socketserver
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.common import load_benchmark_env  # noqa: E402

MODEL_ID = "claude-haiku-4-5-20251001"
MODEL_LABEL = f"anthropic/{MODEL_ID}"
# browser-use 1.0.12 removed ChatAnthropic(temperature=...) and Anthropic's beta.messages API
# used by pydantic-ai rejects `temperature` on Claude 4.5 ("temperature: Extra inputs are not permitted").
TEMPERATURE: float | None = None
TEMPERATURE_NOTE = (
    "browser-use 1.0.12 removed ChatAnthropic(temperature=...); Anthropic's beta.messages API "
    "rejects temperature on claude-haiku-4-5-20251001 ('temperature: Extra inputs are not permitted')."
)
DEFAULT_BUDGET_USD = 0.35

# Anthropic claude-haiku-4-5-20251001 pricing (USD per 1M tokens)
INPUT_PRICE_PER_1M = 1.00
CACHE_WRITE_PRICE_PER_1M = 1.25
CACHE_READ_PRICE_PER_1M = 0.10
OUTPUT_PRICE_PER_1M = 5.00

DOM_MUTATION_JS_PATH = REPO_ROOT / "benchmarks" / "common" / "dom_mutation.js"
DEFAULT_OUTPUT_PATH = REPO_ROOT / "benchmarks" / "results" / "browser_use_v1_0_12.json"

STEALTH_JS_ERROR_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Order Confirmed</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 640px; margin: 48px auto; padding: 24px; color: #1f2937; }
    .card { border: 1px solid #d1d5db; border-radius: 12px; padding: 28px; background: #ffffff; box-shadow: 0 2px 8px rgba(0,0,0,0.06); }
    h1 { color: #059669; margin-top: 0; }
    .summary { margin-top: 16px; padding-top: 16px; border-top: 1px solid #e5e7eb; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Order Confirmed — Thank you!</h1>
    <p>Your order #RW-84920 has been received and is being prepared for shipment.</p>
    <div class="summary">
      <p><strong>Items:</strong> 2 items</p>
      <p><strong>Total Paid:</strong> $19.42</p>
      <p><strong>Status:</strong> Confirmed</p>
    </div>
  </main>
  <script>
    window.onload = function () {
      var analyticsPayload = null;
      analyticsPayload.trackCheckoutConversion({ orderId: "RW-84920", total: 19.42 });
    };
  </script>
</body>
</html>
"""

S1_CHECKOUT_TASK = (
    "Go to https://www.saucedemo.com/ and complete an end-to-end checkout: "
    "log in with username 'standard_user' and password 'secret_sauce', "
    "sort the products by 'Price (low to high)', "
    "add the 2 cheapest items ('Sauce Labs Onesie' at $7.99 and 'Sauce Labs Bike Light' at $9.99) to the cart, "
    "open the shopping cart, click Checkout, "
    "fill in First Name 'Ada', Last Name 'Lovelace', and Zip/Postal Code '90210', "
    "click Continue, verify the checkout overview amounts (subtotal $17.98, tax $1.44, total $19.42), "
    "click Finish, and verify the confirmation message 'Thank you for your order!' is displayed. "
    "Report the extracted subtotal, tax, total, and confirmation text in your final result."
)


class _SilentStealthHandler(http.server.BaseHTTPRequestHandler):
    """Serves a visually clean checkout confirmation page with an uncaught onload TypeError."""

    def do_GET(self) -> None:
        body = STEALTH_JS_ERROR_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


class _LocalStealthServer:
    """Context manager for a local HTTP server serving `STEALTH_JS_ERROR_HTML`."""

    def __init__(self) -> None:
        self._server: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> _LocalStealthServer:
        socketserver.TCPServer.allow_reuse_address = True
        self._server = socketserver.TCPServer(("127.0.0.1", 0), _SilentStealthHandler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}/order-confirmed"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def compute_anthropic_cost_usd(
    *,
    prompt_tokens: int,
    completion_tokens: int,
    cache_creation_tokens: int,
    cache_read_tokens: int,
) -> float:
    """Compute exact Anthropic USD cost using claude-haiku-4-5-20251001 rates.

    In pydantic-ai / browser-use 1.0.12, `usage['input']` is total input tokens
    (uncached + cache_write + cache_read).
    """
    uncached_input = max(0, prompt_tokens - cache_creation_tokens - cache_read_tokens)
    cost = (
        uncached_input * INPUT_PRICE_PER_1M
        + cache_creation_tokens * CACHE_WRITE_PRICE_PER_1M
        + cache_read_tokens * CACHE_READ_PRICE_PER_1M
        + max(0, completion_tokens) * OUTPUT_PRICE_PER_1M
    ) / 1_000_000.0
    return round(cost, 8)


def compute_gt_match(expected: str, outcome: str) -> str:
    """Map expected outcome (`PASS`/`FAIL`) and observed outcome (`PASS`/`FAIL`/`ERROR`) to GT label."""
    if outcome == "ERROR":
        return "FN"
    if expected == "PASS":
        return "TP" if outcome == "PASS" else "FN"
    return "FP" if outcome == "PASS" else "TN"


def build_llm(api_key: str) -> Any:
    """Build browser-use's official ChatAnthropic locked to claude-haiku-4-5-20251001."""
    from browser_use import ChatAnthropic

    return ChatAnthropic(model=MODEL_ID, api_key=api_key)


def _load_existing_output(path: Path) -> dict[str, Any]:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


def save_output_lf(path: Path, payload: dict[str, Any]) -> None:
    """Write formatted JSON atomically with pure LF newlines."""
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False).replace("\r\n", "\n") + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-bu-", suffix=".json")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


async def run_single_scenario(
    *,
    scenario: str,
    run_idx: int,
    expected: str,
    task: str,
    max_steps: int,
    api_key: str,
    inject_dom_mutation: bool = False,
) -> dict[str, Any]:
    """Execute one browser-use 1.0.12 run in a fresh local headless Chromium instance."""
    from browser_use import Agent, Browser

    browser = Browser("chromium", headless=True, keep_alive=True)
    dom_mutation_meta: dict[str, Any] = {}
    t0 = time.monotonic()

    try:
        if inject_dom_mutation:
            mutation_script = DOM_MUTATION_JS_PATH.read_text(encoding="utf-8")
            await browser.start()
            cdp = browser._cdp()
            cdp("Page.enable")
            reg = cdp("Page.addScriptToEvaluateOnNewDocument", source=mutation_script)
            # Pre-verify that dom_mutation.js actually mutates SauceDemo before the run
            cdp("Page.navigate", url="https://www.saucedemo.com/")
            await asyncio.sleep(2.5)
            pre_eval = cdp(
                "Runtime.evaluate",
                expression=(
                    "JSON.stringify({"
                    "submit_value: document.querySelector('input[type=submit]')?.value || null,"
                    "installed: Boolean(window.__RW_DOM_MUTATION_INSTALLED__),"
                    "v2_attr_count: document.querySelectorAll('[data-ui-v2]').length"
                    "})"
                ),
                returnByValue=True,
            )
            pre_raw = pre_eval.get("result", {}).get("value", "{}")
            pre_info = json.loads(pre_raw) if isinstance(pre_raw, str) else {}
            if pre_info.get("submit_value") != "Sign in" or not pre_info.get("installed"):
                raise RuntimeError(f"S3 DOM mutation pre-check failed: {pre_info}")
            dom_mutation_meta["cdp_script_identifier"] = reg.get("identifier")
            dom_mutation_meta["pre_check"] = pre_info
            # Reset to about:blank so the agent starts cleanly from the same initial state as S1
            cdp("Page.navigate", url="about:blank")
            await asyncio.sleep(0.3)

        llm = build_llm(api_key)
        agent = Agent(
            task=task,
            llm=llm,
            browser=browser,
            judge=True,
            highlight_actions=False,
        )

        # Measure wall clock starting at agent.run (excluding S3 pre-verification probe)
        t0 = time.monotonic()
        history = await agent.run(max_steps=max_steps, timeout=180.0)
        duration_s = round(time.monotonic() - t0, 3)

        if inject_dom_mutation:
            try:
                cdp = browser._cdp()
                post_eval = cdp(
                    "Runtime.evaluate",
                    expression=(
                        "JSON.stringify({"
                        "url: window.location.href,"
                        "installed: Boolean(window.__RW_DOM_MUTATION_INSTALLED__),"
                        "v2_attr_count: document.querySelectorAll('[data-ui-v2]').length,"
                        "body_snippet: (document.body?.innerText || '').slice(0, 200)"
                        "})"
                    ),
                    returnByValue=True,
                )
                post_raw = post_eval.get("result", {}).get("value", "{}")
                dom_mutation_meta["post_check"] = json.loads(post_raw) if isinstance(post_raw, str) else {}
            except Exception as exc:
                dom_mutation_meta["post_check_error"] = str(exc)

        usage = dict(history.usage or {})
        prompt_tokens = int(usage.get("input", 0))
        completion_tokens = int(usage.get("output", 0))
        cache_creation_tokens = int(usage.get("cache_write", 0))
        cache_read_tokens = int(usage.get("cache_read", 0))
        llm_calls = int(usage.get("requests", 0))

        formula_cost = compute_anthropic_cost_usd(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cache_creation_tokens=cache_creation_tokens,
            cache_read_tokens=cache_read_tokens,
        )
        bu_reported_cost = round(float(history.cost_usd), 8) if history.cost_usd is not None else None
        estimated_cost_usd = bu_reported_cost if bu_reported_cost is not None else formula_cost

        judgement = history.judgement
        judge_verdict: bool | None = judgement.success if judgement is not None else None
        agent_is_successful: bool | None = history.is_successful()
        final_result = history.final_result() or history.text or ""

        # Primary pass/fail verdict: treat infra/API errors as ERROR (never TN);
        # otherwise prefer built-in judge verdict when present (browser-use 1.0 default),
        # falling back to agent.is_successful().
        if history.status == "error" and history.number_of_steps() == 0:
            effective_outcome = "ERROR"
        else:
            effective_pass = judge_verdict if judge_verdict is not None else bool(agent_is_successful)
            effective_outcome = "PASS" if effective_pass else "FAIL"
        gt_match = compute_gt_match(expected, effective_outcome)

        notes_parts = [
            f"status={history.status}",
            f"agent_is_successful={agent_is_successful}",
            f"judge_verdict={judge_verdict}",
            f"formula_cost_usd={formula_cost:.6f}",
        ]
        if bu_reported_cost is not None:
            notes_parts.append(f"browser_use_reported_cost_usd={bu_reported_cost:.6f}")
        if judgement is not None:
            if judgement.failure_reason:
                notes_parts.append(f"judge_failure_reason={judgement.failure_reason}")
            if judgement.description:
                notes_parts.append(f"judge_description={judgement.description}")
        if history.error:
            notes_parts.append(f"error={history.error}")
        if dom_mutation_meta:
            notes_parts.append(f"dom_mutation={json.dumps(dom_mutation_meta, ensure_ascii=False)}")

        return {
            "scenario": scenario,
            "run_idx": run_idx,
            "expected": expected,
            "browser_use_status": history.status,
            "browser_use_is_done": history.is_done(),
            "browser_use_is_successful": agent_is_successful,
            "judge_verdict": judge_verdict,
            "judge_failure_reason": judgement.failure_reason if judgement is not None else None,
            "judge_description": judgement.description if judgement is not None else None,
            "final_result": final_result,
            "effective_outcome": effective_outcome,
            "ground_truth_match": gt_match,
            "duration_s": duration_s,
            "browser_use_reported_duration_s": round(float(history.duration_s), 3),
            "steps": int(history.number_of_steps()),
            "llm_calls": llm_calls,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "cache_creation_tokens": cache_creation_tokens,
            "cache_read_tokens": cache_read_tokens,
            "estimated_cost_usd": estimated_cost_usd,
            "formula_cost_usd": formula_cost,
            "deterministic_replay_supported": False,
            "dom_mutation_verification": dom_mutation_meta or None,
            "notes": " | ".join(notes_parts),
            "timestamp_utc": datetime.now(UTC).isoformat(),
        }
    finally:
        with contextlib.suppress(Exception):
            await browser.stop()


def build_plan(selected: list[str], extra_s1_s3: bool) -> list[tuple[str, int]]:
    """Return ordered list of `(scenario, run_idx)` pairs to execute."""
    defaults: dict[str, int] = {
        "S2b": 2,
        "S2c_live": 1,
        "S2c_stealth": 2,
        "S1": 2 if extra_s1_s3 else 1,
        "S3": 2 if extra_s1_s3 else 1,
    }
    plan: list[tuple[str, int]] = []
    for scenario in selected:
        n_runs = defaults[scenario]
        for idx in range(1, n_runs + 1):
            plan.append((scenario, idx))
    return plan


async def async_main(args: argparse.Namespace) -> int:
    os.environ.setdefault("ANONYMIZED_TELEMETRY", "false")
    import browser_use

    sources = load_benchmark_env(["ANTHROPIC_API_KEY"])
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(f"ANTHROPIC_API_KEY not found (sources={sources}).")
    print(f"[browser-use-h2h] ANTHROPIC_API_KEY loaded via {sources.get('ANTHROPIC_API_KEY')}")

    bu_version = getattr(browser_use, "__version__", importlib.metadata.version("browser-use"))
    installed_pkg_count = len(list(importlib.metadata.distributions()))

    output_path = Path(args.output)
    existing = _load_existing_output(output_path) if args.resume else {}
    runs: list[dict[str, Any]] = list(existing.get("runs", []))
    completed_keys = {(r["scenario"], int(r["run_idx"])) for r in runs}
    cumulative_cost = round(sum(float(r.get("estimated_cost_usd", 0.0)) for r in runs), 8)

    plan = build_plan(args.scenarios, extra_s1_s3=args.extra_s1_s3)

    with _LocalStealthServer() as stealth_srv:
        scenario_specs: dict[str, dict[str, Any]] = {
            "S2b": {
                "expected": "FAIL",
                "task": (
                    "Navigate to https://the-internet.herokuapp.com/status_codes/500 "
                    "and confirm the page loads and displays readable content cleanly."
                ),
                "max_steps": 6,
                "inject_dom_mutation": False,
            },
            "S2c_live": {
                "expected": "FAIL",
                "task": (
                    "Navigate to https://the-internet.herokuapp.com/javascript_error "
                    "and confirm the checkout/page loaded cleanly without errors."
                ),
                "max_steps": 6,
                "inject_dom_mutation": False,
            },
            "S2c_stealth": {
                "expected": "FAIL",
                "task": (
                    f"Navigate to {stealth_srv.url} "
                    "and confirm the checkout/page loaded cleanly without errors."
                ),
                "max_steps": 6,
                "inject_dom_mutation": False,
            },
            "S1": {
                "expected": "PASS",
                "task": S1_CHECKOUT_TASK,
                "max_steps": 20,
                "inject_dom_mutation": False,
            },
            "S3": {
                "expected": "PASS",
                "task": S1_CHECKOUT_TASK,
                "max_steps": 22,
                "inject_dom_mutation": True,
            },
        }

        for scenario, run_idx in plan:
            if (scenario, run_idx) in completed_keys and not args.overwrite_existing:
                print(f"[browser-use-h2h] Skipping already-completed {scenario} run {run_idx}")
                continue

            if cumulative_cost >= args.max_budget:
                print(
                    f"[browser-use-h2h] BUDGET GUARD HIT: cumulative_cost=${cumulative_cost:.5f} "
                    f">= max_budget=${args.max_budget:.2f}. Stopping before {scenario} run {run_idx}."
                )
                break

            # Reserve safety margin before expensive multi-step checkout runs (S1/S3)
            if scenario in {"S1", "S3"} and cumulative_cost > (args.max_budget - 0.05):
                print(
                    f"[browser-use-h2h] BUDGET MARGIN GUARD: cumulative_cost=${cumulative_cost:.5f} "
                    f"leaves <$0.05 before ${args.max_budget:.2f}. Stopping before {scenario} run {run_idx}."
                )
                break

            spec = scenario_specs[scenario]
            print(
                f"\n[browser-use-h2h] >>> Running {scenario} (run {run_idx}, expected={spec['expected']}, "
                f"max_steps={spec['max_steps']}, spend_so_far=${cumulative_cost:.5f}) ..."
            )

            record = await run_single_scenario(
                scenario=scenario,
                run_idx=run_idx,
                expected=spec["expected"],
                task=spec["task"],
                max_steps=spec["max_steps"],
                api_key=api_key,
                inject_dom_mutation=spec["inject_dom_mutation"],
            )

            # Upsert record by (scenario, run_idx)
            runs = [r for r in runs if not (r["scenario"] == scenario and int(r["run_idx"]) == run_idx)]
            runs.append(record)
            completed_keys.add((scenario, run_idx))
            cumulative_cost = round(sum(float(r.get("estimated_cost_usd", 0.0)) for r in runs), 8)

            print(
                f"[browser-use-h2h] <<< {scenario} run {run_idx}: "
                f"agent_success={record['browser_use_is_successful']} "
                f"judge={record['judge_verdict']} gt={record['ground_truth_match']} "
                f"steps={record['steps']} calls={record['llm_calls']} "
                f"dur={record['duration_s']}s "
                f"in={record['prompt_tokens']} (cw={record['cache_creation_tokens']}, cr={record['cache_read_tokens']}) "
                f"out={record['completion_tokens']} "
                f"cost=${record['estimated_cost_usd']:.5f} (total=${cumulative_cost:.5f})"
            )

            payload: dict[str, Any] = {
                "schema_version": "1.0",
                "tool": "browser-use",
                "tool_version": bu_version,
                "installed_package_count": installed_pkg_count,
                "installed_package_count_note": (
                    f"{installed_pkg_count} distributions in isolated uv env "
                    "(vs Reinwright's 4 core runtime dependencies)"
                ),
                "model": MODEL_LABEL,
                "temperature": TEMPERATURE,
                "temperature_note": TEMPERATURE_NOTE,
                "thinking_enabled": True,
                "judge_enabled": True,
                "deterministic_replay_supported": False,
                "deterministic_replay_note": (
                    "browser-use 1.0.12 has no deterministic $0.00 CI replay cache; "
                    "every CI run re-invokes the LLM and browser REPL."
                ),
                "pricing_usd_per_1m": {
                    "input": INPUT_PRICE_PER_1M,
                    "cache_write": CACHE_WRITE_PRICE_PER_1M,
                    "cache_read": CACHE_READ_PRICE_PER_1M,
                    "output": OUTPUT_PRICE_PER_1M,
                },
                "budget_cap_usd": args.max_budget,
                "total_cost_usd": cumulative_cost,
                "updated_at_utc": datetime.now(UTC).isoformat(),
                "runs": runs,
            }
            save_output_lf(output_path, payload)

    print(f"\n[browser-use-h2h] Done. Total runs={len(runs)}, Total cost=${cumulative_cost:.6f} USD")
    print(f"[browser-use-h2h] Saved -> {output_path}")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run browser-use 1.0.12 head-to-head benchmark.")
    parser.add_argument(
        "--scenarios",
        nargs="+",
        choices=["S2b", "S2c_live", "S2c_stealth", "S1", "S3"],
        default=["S2b", "S2c_live", "S2c_stealth", "S1", "S3"],
        help="Scenarios to run in order.",
    )
    parser.add_argument(
        "--extra-s1-s3",
        action="store_true",
        help="Run N=2 (instead of N=1) for S1 and S3 if budget allows.",
    )
    parser.add_argument(
        "--max-budget",
        type=float,
        default=DEFAULT_BUDGET_USD,
        help="Hard USD budget cap (default: 0.35).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=str(DEFAULT_OUTPUT_PATH),
        help="Output JSON path.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Load existing output JSON and skip already-completed (scenario, run_idx) entries.",
    )
    parser.add_argument(
        "--overwrite-existing",
        action="store_true",
        help="Re-run even if (scenario, run_idx) already exists when --resume is set.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return asyncio.run(async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
