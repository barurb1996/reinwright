# Reinwright Zero-Dependency MCP Server (`reinwright mcp`)

Reinwright ships a built-in **Model Context Protocol (MCP)** server over `stdio` (JSON-RPC 2.0, protocol version `2024-11-05`) implemented with **Python stdlib only** — zero extra dependencies.

Connect it to **Claude Code**, **Cursor**, **Antigravity**, or any MCP-compatible AI coding agent so your assistant can deterministically probe live pages at **$0.00 LLM cost**, execute Zero-Trust pytest suites in replay mode, inspect redacted evidence failures, and generate PR-ready summaries.

---

## Quick Start

Start the server directly over `stdio`:

```bash
reinwright mcp
```

Or via Python module invocation:

```bash
python -m reinwright.harness.cli mcp
```

> **Stdio Framing:** The server accepts standard newline-delimited JSON-RPC 2.0 messages (and gracefully accepts optional `Content-Length:` headers), emits clean newline-delimited JSON responses flushed immediately to `stdout`, and writes any internal diagnostics strictly to `stderr`.

---

## Client Configuration Snippets

### Claude Code

Add to your project `.mcp.json` or `~/.claude.json`:

```json
{
  "mcpServers": {
    "reinwright": {
      "command": "reinwright",
      "args": ["mcp"]
    }
  }
}
```

Or using `uv` in a project virtual environment:

```json
{
  "mcpServers": {
    "reinwright": {
      "command": "uv",
      "args": ["run", "reinwright", "mcp"]
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "reinwright": {
      "command": "reinwright",
      "args": ["mcp"],
      "env": {
        "REINWRIGHT_CACHE": "replay"
      }
    }
  }
}
```

### Antigravity

Add to your Antigravity MCP server configuration (`mcp_config.json`):

```json
{
  "mcpServers": {
    "reinwright": {
      "command": "reinwright",
      "args": ["mcp"],
      "env": {
        "REINWRIGHT_CACHE": "replay"
      }
    }
  }
}
```

---

## Available MCP Tools

### 1. `probe_url_zero_trust`

Runs a live headless Chromium Zero-Trust probe against an HTTP/HTTPS URL with **0 LLM calls (`$0.00`)**. Uses `PlaywrightDriver` + `AssertionHarness` to capture HTTP 5xx/4xx responses, failed requests, console & uncaught page errors, Core Web Vitals, WCAG 2.1 Level A/AA accessibility violations, and security hygiene findings.

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `url` | `string` | Yes | — | Target `http://` or `https://` URL to probe (`file://`, `javascript:`, etc. are rejected). |
| `check_a11y` | `boolean` | No | `true` | Run deterministic WCAG 2.1 Level A/AA accessibility audit. |
| `check_security` | `boolean` | No | `true` | Run deterministic security header, cookie flag, and secret leak scan (redacted evidence only). |
| `check_web_vitals` | `boolean` | No | `true` | Collect Core Web Vitals (`lcp_ms`, `cls`, `fcp_ms`, `ttfb_ms`, `dom_nodes`, `transfer_kb`). |
| `timeout_ms` | `integer` | No | `15000` | Browser launch and navigation timeout in milliseconds. |

#### Example Response

```json
{
  "url": "https://app.example.com/checkout",
  "final_url": "https://app.example.com/checkout",
  "title": "Checkout — Example Store",
  "passed": false,
  "cost_usd": 0.0,
  "llm_calls": 0,
  "http_5xx": [
    {
      "method": "GET",
      "url": "https://app.example.com/api/shipping-rates",
      "status": 502,
      "duration_ms": 142.8,
      "resource_type": "fetch"
    }
  ],
  "http_4xx": [],
  "failed_requests": [],
  "console_errors": [
    "Failed to load shipping rates: HTTP 502"
  ],
  "page_errors": [],
  "web_vitals": {
    "url": "https://app.example.com/checkout",
    "lcp_ms": 410.5,
    "cls": 0.0,
    "inp_ms": null,
    "fcp_ms": 220.1,
    "ttfb_ms": 64.2,
    "dom_nodes": 184,
    "js_heap_mb": 12.4,
    "transfer_kb": 95.3
  },
  "a11y": {
    "passed": true,
    "min_impact": "serious",
    "violation_count": 0,
    "checked_rules": [
      "img-alt",
      "form-label",
      "button-name",
      "link-name",
      "html-has-lang",
      "duplicate-id",
      "heading-order",
      "color-contrast"
    ],
    "violations": []
  },
  "security": {
    "passed": true,
    "finding_count": 0,
    "headers_checked": {
      "strict-transport-security": true,
      "content-security-policy": true,
      "x-content-type-options": true,
      "x-frame-options": true,
      "referrer-policy": true
    },
    "cookies_checked": 1,
    "secrets_scanned": 6,
    "findings": []
  },
  "invariant_violations": [
    {
      "rule": "no_5xx",
      "message": "Observed 1 HTTP 5xx response(s): GET https://app.example.com/api/shipping-rates -> 502",
      "details": {}
    },
    {
      "rule": "no_console_errors",
      "message": "Observed 1 browser console error(s).",
      "details": {}
    }
  ]
}
```

---

### 2. `run_zero_trust_tests`

Safely executes a Reinwright `pytest` target via `subprocess.run(..., shell=False)` with strict input validation and replay-first defaults (`--reinwright-cache=replay`).

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `target` | `string` | Yes | — | Pytest file, directory, or nodeid (e.g. `tests/test_checkout.py::test_order`). Must not contain `..`, leading `-`, null bytes, or shell metacharacters. |
| `cache_mode` | `string` | No | `"replay"` | Replay cache mode: `"off"`, `"record"`, `"replay"`, or `"heal"`. |
| `report_dir` | `string` | No | `".reinwright-report"` | Directory for `evidence.json` and `report.html`. Must not contain `..` or leading `-`. |
| `extra_args` | `string[]` | No | `null` | Optional allowlisted pytest flags only: `-k`, `-m`, `-q`, `-v`, `-vv`, `-s`, `-x`, `--maxfail=<N>`, `--tb=<style>`, `--lf`, `--ff`, `--no-header`, `--reinwright-trace=<mode>`, `--reinwright-screenshots=<mode>`, `--reinwright-browser=<engine>`, `--reinwright-max-steps=<N>`, `--reinwright-timeout=<seconds>`. |

#### Example Response

```json
{
  "exit_code": 0,
  "passed": true,
  "command": [
    "/usr/bin/python3",
    "-m",
    "pytest",
    "tests/test_checkout.py",
    "--reinwright-cache=replay",
    "--reinwright-report-dir=.reinwright-report",
    "-q"
  ],
  "report_dir": ".reinwright-report",
  "evidence_path": ".reinwright-report/evidence.json",
  "report_html_path": ".reinwright-report/report.html",
  "summary": {
    "title": "Reinwright Zero-Trust Test Summary",
    "status": "passed",
    "summary": {
      "total": 2,
      "passed": 2,
      "failed": 0,
      "error": 0,
      "skipped": 0,
      "duration_ms": 842.5,
      "steps": 6,
      "cache_hits": 6,
      "healed_steps": 0,
      "total_tokens": 0,
      "cost_usd": 0.0,
      "zero_trust_violations": 0,
      "a11y_violations": 0,
      "security_findings": 0
    }
  },
  "stdout_tail": "2 passed in 0.85s",
  "stderr_tail": ""
}
```

---

### 3. `inspect_evidence`

Loads `evidence.json` (or a report directory with `pytest-xdist` shards) and returns a structured, anonymized, secret-redacted diagnostic report without raw screenshots or unmasked credentials.

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | `string` | No | `".reinwright-report/evidence.json"` | Path to `evidence.json` or report directory. |
| `only_failed` | `boolean` | No | `false` | When `true`, filters `tests` to only failed, errored, or Zero-Trust-violated tests. |

#### Example Response

```json
{
  "path": ".reinwright-report/evidence.json",
  "status": "failed",
  "only_failed": true,
  "total_tests": 3,
  "returned_tests": 1,
  "summary": {
    "total": 3,
    "passed": 2,
    "failed": 1,
    "error": 0,
    "skipped": 0,
    "duration_ms": 1420.0,
    "steps": 5,
    "cache_hits": 4,
    "healed_steps": 1,
    "total_tokens": 920,
    "cost_usd": 0.00184,
    "zero_trust_violations": 1,
    "a11y_violations": 1,
    "security_findings": 1
  },
  "tests": [
    {
      "test_name": "tests/test_checkout.py::test_submit_order",
      "status": "zero_trust_failed",
      "zero_trust_violation": true,
      "duration_ms": 612.4,
      "steps_count": 3,
      "cache_hits": 2,
      "healed_steps": [
        {
          "step_index": 2,
          "action": "click (mark #7)",
          "url": "https://app.example.com/checkout",
          "reason": "Re-grounded Pay Now button after layout shift"
        }
      ],
      "token_usage": {
        "prompt_tokens": 700,
        "completion_tokens": 220,
        "total_tokens": 920,
        "cost_usd": 0.00184,
        "model": "gpt-4o-mini",
        "provider": "openai",
        "cache_creation_tokens": 0,
        "cache_read_tokens": 0
      },
      "violations": [
        {
          "category": "invariant",
          "rule": "no_5xx",
          "message": "Observed 1 HTTP 5xx response(s)"
        }
      ],
      "failed_requests": [
        {
          "method": "POST",
          "url": "https://app.example.com/api/orders",
          "status": 500,
          "failed": false,
          "failure_text": null,
          "duration_ms": 184.2,
          "resource_type": "fetch",
          "request_headers": {
            "authorization": "[REDACTED]",
            "content-type": "application/json"
          },
          "response_headers": {
            "content-type": "application/json"
          }
        }
      ],
      "console_errors": [],
      "page_errors": [],
      "a11y_violations": [
        {
          "rule_id": "img-alt",
          "wcag": "2.1-A",
          "impact": "serious",
          "selector": "img.hero-banner",
          "message": "Image element is missing an alt attribute.",
          "help_url": "https://dequeuniversity.com/rules/axe/4.9/image-alt"
        }
      ],
      "security_findings": [
        {
          "rule_id": "secret-leak-openai-key",
          "category": "secrets",
          "severity": "critical",
          "location": "network:response:GET https://app.example.com/api/config",
          "message": "Potential OpenAI API key exposed in response.",
          "redacted_evidence": "sk-p***90ab"
        }
      ],
      "error_message": "Invariant violation: no_5xx",
      "trace_path": ".reinwright-report/traces/test_submit_order.zip"
    }
  ]
}
```

---

### 4. `summarize_evidence`

Formats Reinwright evidence into a ready-to-paste Markdown PR comment, structured JSON payload, or terminal text summary.

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | `string` | No | `".reinwright-report/evidence.json"` | Path to `evidence.json` or report directory. |
| `format` | `string` | No | `"markdown"` | Output format: `"markdown"`, `"json"`, or `"text"`. |

#### Example Response (`format="markdown"`)

```markdown
## ✅ Reinwright Zero-Trust Test Summary — PASS

**Status:** `PASS` | **Tests:** 2 total (2 passed, 0 failed, 0 error, 0 skipped) | **Duration:** 842ms
**Cache Hits:** 6 | **Healed Steps (`heal`):** 0 | **LLM Cost:** 0 tokens ($0.0000) | **Zero-Trust Violations:** 0
```

---

## Zero-Trust Security Guarantees

1. **$0.00 Deterministic Live Probing:** `probe_url_zero_trust` never instantiates or calls an LLM (`llm_calls: 0`, `cost_usd: 0.0`). Only deterministic Playwright runtime telemetry, WCAG 2.1 DOM rules, and security checks run.
2. **Strict Scheme Filtering:** `probe_url_zero_trust` strictly accepts `http://` and `https://` URLs and rejects `file://`, `javascript:`, `data:`, and malformed schemes.
3. **Zero Secret Leaks:**
   - Sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, tokens, etc.) are always replaced with `[REDACTED]`.
   - Security findings expose only `redacted_evidence` — never raw credentials or private keys.
   - Inline secret patterns in URLs, error strings, and subprocess output tails are masked prior to returning JSON-RPC responses.
   - Server diagnostics are written strictly to `sys.stderr`, keeping `sys.stdout` pure JSON-RPC 2.0.
4. **Hardened Subprocess Execution:** `run_zero_trust_tests` invokes `subprocess.run(..., shell=False)` with a strict flag allowlist. Path traversal (`..`), leading-dash targets, shell metacharacters, and dangerous pytest flags (`-c`, `-o`, `--confcutdir`, `--rootdir`, `-p`, etc.) are unconditionally rejected.
5. **Zero Extra Dependencies:** Built entirely on Python stdlib (`json`, `re`, `subprocess`, `sys`, `pathlib`, `urllib.parse`), preserving Reinwright's 4-dependency Zero-Bloat core.
