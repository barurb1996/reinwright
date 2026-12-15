"""Canonical Pure-AI ("AI-everything") test runner on Playwright + Anthropic Messages API.

Implements the genuine Pure-AI testing paradigm with ZERO Reinwright imports and
ZERO hand-written deterministic telemetry invariants (no `page.on("pageerror")`,
no HTTP 5xx interceptors, no console-error traps):

- `ai_act(page, goal, max_steps=...)`: Multimodal agent loop driven by
  `anthropic/claude-haiku-4-5-20251001` (`temperature=0.0`). On each turn it
  observes a crisp screenshot (vision) + numbered interactive DOM snapshot +
  visible page text, then executes structured actions (`click`, `fill`,
  `select`, `goto`, `wait`, `done`, `fail`).
- `ai_assert(page, assertion)`: Genuine LLM-as-a-judge evaluating the current
  URL, screenshot (vision), and visible page text to produce a structured
  PASS/FAIL verdict with reasoning.
- `ai_audit(observations, prompt)`: Vision + DOM LLM shift-left auditor (S4).
- `ai_api_probe(goal, endpoints)`: Browserless LLM API-judge probe (S5).

Every raw LLM prompt, response, parsed verdict, and token usage record is
logged to `benchmarks/results/ai_stuff_artifacts/` (scrubbed of any secrets).
"""

from __future__ import annotations

import base64
import io
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from PIL import Image
from playwright.sync_api import Page

from benchmarks.common import estimate_cost_usd, load_benchmark_env

MODEL_ID = "claude-haiku-4-5-20251001"
FULL_MODEL_NAME = f"anthropic/{MODEL_ID}"
ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
ARTIFACTS_DIR = REPO_ROOT / "benchmarks" / "results" / "ai_stuff_artifacts"

# Non-destructive DOM observer injected on each step to enumerate visible interactive
# elements with numeric indices (does not alter classes, ids, data-test, or React state).
_SNAPSHOT_JS = r"""
() => {
  const INTERACTIVE = [
    'a[href]', 'button', 'input', 'select', 'textarea',
    '[role="button"]', '[role="link"]', '[role="textbox"]',
    '[role="combobox"]', '[tabindex]:not([tabindex="-1"])'
  ].join(',');

  // Clear previous ephemeral refs
  document.querySelectorAll('[data-ai-ref]').forEach(el => el.removeAttribute('data-ai-ref'));

  const nodes = Array.from(document.querySelectorAll(INTERACTIVE));
  const items = [];
  let idx = 0;

  for (const el of nodes) {
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0) {
      continue;
    }
    const rect = el.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) {
      continue;
    }
    // Check if inside viewport or reasonably scrollable area
    if (rect.bottom < -200 || rect.top > 4000) {
      continue;
    }

    const refId = String(idx);
    el.setAttribute('data-ai-ref', refId);

    const tag = el.tagName.toLowerCase();
    const entry = {
      ref: idx,
      tag,
      type: el.getAttribute('type') || undefined,
      role: el.getAttribute('role') || undefined,
      text: (el.innerText || el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 100) || undefined,
      value: (tag === 'input' || tag === 'textarea' || tag === 'select') ? String(el.value || '').slice(0, 80) : undefined,
      placeholder: el.getAttribute('placeholder') || undefined,
      ariaLabel: el.getAttribute('aria-label') || undefined,
      href: tag === 'a' ? (el.getAttribute('href') || undefined) : undefined,
      disabled: !!el.disabled || undefined,
      bbox: [Math.round(rect.x), Math.round(rect.y), Math.round(rect.width), Math.round(rect.height)],
    };

    if (tag === 'select') {
      entry.options = Array.from(el.options).map(o => ({
        value: o.value,
        text: (o.textContent || '').trim(),
        selected: o.selected,
      }));
    }

    // Remove undefined keys for compact JSON
    for (const k of Object.keys(entry)) {
      if (entry[k] === undefined || entry[k] === '') {
        delete entry[k];
      }
    }
    items.push(entry);
    idx += 1;
    if (idx >= 80) break;
  }

  const visibleText = (document.body ? document.body.innerText : '')
    .replace(/\r/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
    .slice(0, 3500);

  return {
    url: window.location.href,
    title: document.title || '',
    elements: items,
    visible_text: visibleText,
  };
}
"""


@dataclass
class TokenTotals:
    """Cumulative LLM call and token usage for one benchmark run."""

    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    def add(self, prompt_tokens: int, completion_tokens: int) -> None:
        self.llm_calls += 1
        self.prompt_tokens += max(0, int(prompt_tokens))
        self.completion_tokens += max(0, int(completion_tokens))

    @property
    def estimated_cost_usd(self) -> float:
        return estimate_cost_usd(FULL_MODEL_NAME, self.prompt_tokens, self.completion_tokens)


@dataclass
class ActResult:
    """Result returned by `ai_act`."""

    completed: bool
    reason: str
    steps_taken: int
    final_url: str


@dataclass
class AssertResult:
    """Result returned by `ai_assert` (LLM-as-a-judge)."""

    passed: bool
    confidence: float
    reasoning: str
    observed_evidence: str
    raw_response: str


@dataclass
class PureAIAgent:
    """Stateful Pure-AI vision+DOM agent for a single scenario execution."""

    scenario: str
    run_idx: int
    model: str = MODEL_ID
    temperature: float = 0.0
    action_timeout_ms: int = 15_000
    request_timeout_s: float = 45.0
    tokens: TokenTotals = field(default_factory=TokenTotals)
    transcript: list[dict[str, Any]] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    _api_key: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        load_benchmark_env(["ANTHROPIC_API_KEY"])
        key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY is not configured.")
        self._api_key = key
        ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Secret-safe Anthropic Messages API client
    # ------------------------------------------------------------------
    def _scrub_secret(self, text: str) -> str:
        if self._api_key and self._api_key in text:
            return text.replace(self._api_key, "[REDACTED_API_KEY]")
        return text

    def _call_anthropic(
        self,
        *,
        kind: str,
        system_prompt: str,
        user_text: str,
        images: list[tuple[str, bytes]] | None = None,
        max_tokens: int = 900,
    ) -> tuple[str, dict[str, int]]:
        """Invoke Anthropic Messages API directly via httpx and log the raw transcript."""
        content: list[dict[str, Any]] = []
        image_meta: list[dict[str, Any]] = []
        for media_type, raw_bytes in images or []:
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            content.append(
                {
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": media_type,
                        "data": b64,
                    },
                }
            )
            image_meta.append({"media_type": media_type, "bytes": len(raw_bytes)})
        content.append({"type": "text", "text": user_text})

        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": self.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": content}],
        }
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "content-type": "application/json",
        }

        t0 = time.perf_counter()
        last_err: Exception | None = None
        data: dict[str, Any] = {}
        for attempt in range(3):
            try:
                with httpx.Client(timeout=self.request_timeout_s) as client:
                    resp = client.post(ANTHROPIC_API_URL, headers=headers, json=payload)
                if resp.status_code in {429, 500, 502, 503, 529} and attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                resp.raise_for_status()
                data = resp.json()
                last_err = None
                break
            except Exception as exc:  # pragma: no cover - transient network
                last_err = exc
                if attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
        if last_err is not None:
            raise RuntimeError(f"Anthropic API error: {self._scrub_secret(str(last_err))}") from last_err

        elapsed_s = round(time.perf_counter() - t0, 3)
        usage = data.get("usage", {})
        in_tok = int(usage.get("input_tokens", 0))
        out_tok = int(usage.get("output_tokens", 0))
        self.tokens.add(in_tok, out_tok)

        text_parts = [
            block.get("text", "")
            for block in data.get("content", [])
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        raw_text = "\n".join(text_parts).strip()

        self.transcript.append(
            {
                "call_idx": self.tokens.llm_calls,
                "kind": kind,
                "model": data.get("model", self.model),
                "elapsed_s": elapsed_s,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "system_prompt": self._scrub_secret(system_prompt),
                "user_text": self._scrub_secret(user_text),
                "images": image_meta,
                "raw_response": self._scrub_secret(raw_text),
            }
        )
        return raw_text, {"input_tokens": in_tok, "output_tokens": out_tok}

    @staticmethod
    def _parse_json_object(raw_text: str) -> dict[str, Any]:
        """Extract the first JSON object from an LLM response (handles fenced code blocks)."""
        cleaned = raw_text.strip()
        fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
        if fence:
            cleaned = fence.group(1).strip()
        else:
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end != -1 and end > start:
                cleaned = cleaned[start : end + 1]
        return json.loads(cleaned)

    # ------------------------------------------------------------------
    # Browser perception helpers (pure visual + visible DOM, NO telemetry traps)
    # ------------------------------------------------------------------
    def _capture_jpeg(self, page: Page, *, max_width: int = 960, quality: int = 70) -> bytes:
        png_bytes = page.screenshot(type="png", full_page=False)
        with Image.open(io.BytesIO(png_bytes)) as img:
            if img.width > max_width:
                ratio = max_width / float(img.width)
                img = img.resize((max_width, max(1, int(img.height * ratio))), Image.Resampling.LANCZOS)
            rgb = img.convert("RGB")
            buf = io.BytesIO()
            rgb.save(buf, format="JPEG", quality=quality, optimize=True)
            return buf.getvalue()

    def save_screenshot(self, page: Page, suffix: str = "final") -> str:
        """Save a PNG screenshot into `benchmarks/results/ai_stuff_artifacts/` and return relative path."""
        fname = f"{self.scenario.lower()}_run{self.run_idx}_{suffix}.png"
        out_path = ARTIFACTS_DIR / fname
        page.screenshot(path=str(out_path), type="png", full_page=False)
        rel = out_path.relative_to(REPO_ROOT).as_posix()
        if rel not in self.artifacts:
            self.artifacts.append(rel)
        return rel

    def save_transcript(self) -> str:
        """Persist the full scrubbed LLM transcript JSON and return its repo-relative path."""
        fname = f"{self.scenario.lower()}_run{self.run_idx}_transcript.json"
        out_path = ARTIFACTS_DIR / fname
        payload = {
            "scenario": self.scenario,
            "run_idx": self.run_idx,
            "model": FULL_MODEL_NAME,
            "temperature": self.temperature,
            "llm_calls": self.tokens.llm_calls,
            "prompt_tokens": self.tokens.prompt_tokens,
            "completion_tokens": self.tokens.completion_tokens,
            "estimated_cost_usd": self.tokens.estimated_cost_usd,
            "calls": self.transcript,
        }
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        rel = out_path.relative_to(REPO_ROOT).as_posix()
        if rel not in self.artifacts:
            self.artifacts.append(rel)
        return rel

    def _observe(self, page: Page) -> tuple[dict[str, Any], bytes]:
        snap = page.evaluate(_SNAPSHOT_JS)
        jpeg = self._capture_jpeg(page)
        return snap, jpeg

    # ------------------------------------------------------------------
    # Pure-AI Action Loop: `ai_act`
    # ------------------------------------------------------------------
    def ai_act(
        self,
        page: Page,
        goal: str,
        *,
        max_steps: int = 12,
        timeout_s: float = 90.0,
    ) -> ActResult:
        """Drive the browser purely via LLM vision + DOM snapshot until goal is met."""
        system_prompt = (
            "You are a Pure-AI browser test automation agent. You see a screenshot of the "
            "current page, its URL, visible text, and a JSON list of visible interactive "
            "elements indexed by integer `ref`.\n"
            "Return ONLY a single JSON object (no markdown commentary) with this schema:\n"
            "{\n"
            '  "thought": "brief reasoning about what you see and what to do next",\n'
            '  "status": "continue" | "done" | "fail",\n'
            '  "reason": "required when status is done or fail",\n'
            '  "actions": [\n'
            '    {"type": "fill", "ref": 0, "value": "..."},\n'
            '    {"type": "click", "ref": 2},\n'
            '    {"type": "select", "ref": 3, "value": "option_value_or_label"},\n'
            '    {"type": "goto", "url": "https://..."},\n'
            '    {"type": "wait", "ms": 500}\n'
            "  ]\n"
            "}\n"
            "Rules:\n"
            "- Only reference `ref` integers present in the current `elements` list.\n"
            "- You may return 1 to 4 sequential actions that execute on the SAME page "
            "(for example: fill username, fill password, click login). Stop the batch after "
            "any action that navigates or changes the page layout so you can re-observe.\n"
            "- If the goal is ALREADY satisfied by the current page state, set status='done' "
            "and actions=[].\n"
            "- If the page is clearly broken/stuck and the goal cannot be completed after "
            "attempting it, set status='fail' with a concise `reason`.\n"
            "- For <select> dropdowns, prefer the option's `value` attribute (or exact visible text)."
        )

        history: list[str] = []
        deadline = time.perf_counter() + timeout_s
        steps_taken = 0

        for step in range(1, max_steps + 1):
            if time.perf_counter() > deadline:
                return ActResult(False, f"Timed out after {timeout_s}s", steps_taken, page.url)

            snap, jpeg = self._observe(page)
            history_str = "\n".join(history[-10:]) if history else "(none yet)"
            user_text = (
                f"GOAL:\n{goal}\n\n"
                f"STEP: {step}/{max_steps}\n"
                f"CURRENT URL: {snap['url']}\n"
                f"TITLE: {snap['title']}\n\n"
                f"PREVIOUS ACTIONS:\n{history_str}\n\n"
                f"VISIBLE PAGE TEXT:\n{snap['visible_text']}\n\n"
                f"INTERACTIVE ELEMENTS:\n{json.dumps(snap['elements'], ensure_ascii=False)}"
            )

            raw_text, _ = self._call_anthropic(
                kind=f"ai_act_step_{step}",
                system_prompt=system_prompt,
                user_text=user_text,
                images=[("image/jpeg", jpeg)],
                max_tokens=700,
            )

            try:
                decision = self._parse_json_object(raw_text)
            except Exception as exc:
                history.append(f"Step {step}: invalid JSON from LLM ({exc})")
                continue

            status = str(decision.get("status", "continue")).lower()
            reason = str(decision.get("reason") or decision.get("thought") or "")
            actions = decision.get("actions") or []

            if status == "done":
                return ActResult(True, reason or "Goal achieved", steps_taken, page.url)
            if status == "fail":
                return ActResult(False, reason or "Agent reported failure", steps_taken, page.url)

            if not isinstance(actions, list) or not actions:
                history.append(f"Step {step}: no actions returned (thought={reason[:120]})")
                continue

            url_before = page.url
            for act in actions[:4]:
                if not isinstance(act, dict):
                    continue
                act_type = str(act.get("type", "")).lower()
                steps_taken += 1
                try:
                    desc = self._execute_action(page, act)
                    history.append(f"Step {step}: {desc} -> OK")
                except Exception as exc:
                    err_short = str(exc).splitlines()[0][:140]
                    history.append(f"Step {step}: {act_type}(ref={act.get('ref')}) -> ERROR: {err_short}")
                    break

                # If navigation happened mid-batch, pause to re-observe fresh DOM
                if page.url != url_before:
                    break

            page.wait_for_timeout(250)

        return ActResult(False, f"Reached max_steps={max_steps} without completing goal", steps_taken, page.url)

    def _execute_action(self, page: Page, act: dict[str, Any]) -> str:
        act_type = str(act.get("type", "")).lower()
        ref = act.get("ref")
        timeout = self.action_timeout_ms

        if act_type == "goto":
            url = str(act["url"])
            page.goto(url, wait_until="domcontentloaded", timeout=timeout)
            return f"goto({url})"
        if act_type == "wait":
            ms = min(5000, max(50, int(act.get("ms", 500))))
            page.wait_for_timeout(ms)
            return f"wait({ms}ms)"

        if ref is None:
            raise ValueError(f"Action {act_type!r} missing 'ref'")
        loc = page.locator(f'[data-ai-ref="{int(ref)}"]').first

        if act_type == "click":
            loc.click(timeout=timeout)
            return f"click(ref={ref})"
        if act_type == "fill":
            val = str(act.get("value", ""))
            loc.fill(val, timeout=timeout)
            return f"fill(ref={ref}, value={val!r})"
        if act_type == "select":
            val = str(act.get("value", ""))
            try:
                loc.select_option(value=val, timeout=timeout)
            except Exception:
                loc.select_option(label=val, timeout=timeout)
            return f"select(ref={ref}, value={val!r})"
        raise ValueError(f"Unsupported action type: {act_type!r}")

    # ------------------------------------------------------------------
    # Pure-AI Verification: `ai_assert` (LLM-as-a-judge)
    # ------------------------------------------------------------------
    def ai_assert(self, page: Page, assertion: str, *, context_note: str = "") -> AssertResult:
        """Ask the vision+DOM LLM judge whether the current page satisfies `assertion`."""
        snap, jpeg = self._observe(page)
        system_prompt = (
            "You are an independent Pure-AI QA judge (LLM-as-a-judge). "
            "You are given the current browser URL, page title, visible page text, "
            "and a screenshot of the rendered web page. "
            "Evaluate strictly whether the ASSERTION holds true based on what you observe.\n"
            "Return ONLY a single JSON object:\n"
            "{\n"
            '  "passed": true or false,\n'
            '  "confidence": 0.0 to 1.0,\n'
            '  "reasoning": "concise explanation of your verdict",\n'
            '  "observed_evidence": "exact visible text/numbers/UI elements you based this on"\n'
            "}"
        )
        user_text = (
            f"ASSERTION TO VERIFY:\n{assertion}\n\n"
            + (f"CONTEXT:\n{context_note}\n\n" if context_note else "")
            + f"CURRENT URL: {snap['url']}\n"
            f"TITLE: {snap['title']}\n\n"
            f"VISIBLE PAGE TEXT:\n{snap['visible_text']}"
        )

        raw_text, _ = self._call_anthropic(
            kind="ai_assert",
            system_prompt=system_prompt,
            user_text=user_text,
            images=[("image/jpeg", jpeg)],
            max_tokens=500,
        )

        parsed = self._parse_json_object(raw_text)
        return AssertResult(
            passed=bool(parsed.get("passed", False)),
            confidence=float(parsed.get("confidence", 0.0)),
            reasoning=str(parsed.get("reasoning", "")),
            observed_evidence=str(parsed.get("observed_evidence", "")),
            raw_response=raw_text,
        )

    # ------------------------------------------------------------------
    # Pure-AI Shift-Left Audit (S4): Vision + DOM audit without telemetry collectors
    # ------------------------------------------------------------------
    def ai_audit_page(
        self,
        page: Page,
        *,
        audit_prompt: str,
        extra_context: str = "",
    ) -> dict[str, Any]:
        """Ask the vision+DOM LLM to perform Shift-Left Performance/A11y/Security audit."""
        snap, jpeg = self._observe(page)
        html_snippet = page.evaluate("() => document.documentElement.outerHTML.slice(0, 4500)")

        system_prompt = (
            "You are a Pure-AI QA auditor analyzing a web application strictly from its "
            "browser screenshot, visible text, DOM snippet, and observed step timings. "
            "Be honest: if a metric (like HTTP response headers, HttpOnly/Secure cookie flags, "
            "or exact browser Core Web Vitals) is NOT observable from the screenshot/DOM, "
            "explicitly say so or mark it null/unknown rather than guessing — OR report what "
            "you can observe. Return ONLY valid JSON matching the requested schema."
        )
        user_text = (
            f"{audit_prompt}\n\n"
            + (f"OBSERVED RUN TIMINGS:\n{extra_context}\n\n" if extra_context else "")
            + f"URL: {snap['url']}\nTITLE: {snap['title']}\n\n"
            f"VISIBLE TEXT:\n{snap['visible_text']}\n\n"
            f"HTML SNIPPET (truncated):\n{html_snippet}"
        )

        raw_text, _ = self._call_anthropic(
            kind="ai_audit",
            system_prompt=system_prompt,
            user_text=user_text,
            images=[("image/jpeg", jpeg)],
            max_tokens=1200,
        )
        try:
            parsed = self._parse_json_object(raw_text)
        except Exception:
            parsed = {"parse_error": True, "raw_text": raw_text}
        return parsed

    # ------------------------------------------------------------------
    # Pure-AI Browserless API Probe (S5): LLM-as-a-judge on REST responses
    # ------------------------------------------------------------------
    def ai_judge_api(
        self,
        *,
        prompt: str,
        http_exchanges: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Ask the LLM to judge REST API responses & assess OpenAPI/Load SLA capability."""
        system_prompt = (
            "You are a Pure-AI API test judge (LLM-as-a-judge). Evaluate the observed HTTP "
            "exchanges against the user's requirements and honestly report what you can and "
            "cannot verify natively without deterministic contract/load-test code. "
            "Return ONLY a single JSON object."
        )
        user_text = (
            f"TASK:\n{prompt}\n\n"
            f"OBSERVED HTTP EXCHANGES:\n{json.dumps(http_exchanges, indent=2)}"
        )
        raw_text, _ = self._call_anthropic(
            kind="ai_api_judge",
            system_prompt=system_prompt,
            user_text=user_text,
            images=None,
            max_tokens=800,
        )
        try:
            return self._parse_json_object(raw_text)
        except Exception:
            return {"parse_error": True, "raw_text": raw_text}
