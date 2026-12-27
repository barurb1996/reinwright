# Reinwright MCP Verification Gate Server (`reinwright mcp`)

Reinwright ships a deterministic **Model Context Protocol (MCP) Verification Gate Server** over `stdio` so AI coding agents (**Claude Code**, **Cursor**, **Antigravity**, and any MCP-compatible client) can verify application changes in a closed loop at **$0.00 LLM cost**.

---

## Package & Transport Architecture

Reinwright's MCP server is organized under `src/reinwright/harness/mcp/` (with `src/reinwright/harness/mcp_server.py` preserved as a thin backward-compatible facade for imports and `python -m reinwright.harness.mcp_server`):

| Module | Responsibility |
| --- | --- |
| `mcp/server.py` | `ReinwrightMCPServer`, official `mcp` SDK transport (with `asyncio.to_thread` offload, `notifications/progress` forwarding, and thread-local `stdout` -> `stderr` isolation), stdlib JSON-RPC 2.0 stdio loop, `atexit`/clean shutdown, and CLI parser (`--legacy-tools`). |
| `mcp/browser_pool.py` | `MCPBrowserPool`: thread-safe, lazily started warm headless Chromium pool pinned to a single dedicated `ThreadPoolExecutor(max_workers=1)` OS thread, per-request isolated `BrowserContext`, crash recovery, and clean shutdown. |
| `mcp/ssrf.py` | SSRF URL/IP/DNS validation (fail-closed DNS, hop-by-hop HTTP redirect guard), `REINWRIGHT_MCP_ROOT` workspace confinement, pytest flag allowlisting (including plugin-registered platforms), and secret/PII redaction. |
| `mcp/framing.py` | MCP protocol negotiation, `Content-Length`/NDJSON framing (`10 MiB` body cap, `64`-line header cap, strict UTF-8 byte boundary checks), `CORE_TOOL_DEFINITIONS` / `LEGACY_TOOL_DEFINITIONS` split, and JSON Schema argument validation (`type`, `enum`, `minimum`, finite numbers rejecting `NaN`/`Inf`). |
| `mcp/tools_verify.py` | `verify_url`, `verify_flow` (streaming `Popen` with secret-redacted progress callbacks & heartbeats), and legacy `probe_url_zero_trust` / `run_zero_trust_tests`. |
| `mcp/tools_diff.py` | `diff_api_contract` (OpenAPI spec-vs-spec including `requestBody` & `parameters`, spec-vs-traffic, and traffic snapshot vs spec/traffic). |
| `mcp/tools_diagnose.py` | `inspect_failure`, and legacy `inspect_evidence` / `summarize_evidence`. |

Reinwright supports **two stdio transports** sharing one canonical tool registry (`ReinwrightMCPServer`):

1. **Official Python `mcp` SDK Transport (Recommended):**
   Install the optional `mcp` extra (supports `mcp>=1.0.0`, including `mcp 2.x`):

   ```bash
   pip install "reinwright[mcp]"
   ```

   When installed, `reinwright mcp` automatically uses the official `mcp` SDK (`mcp.server.lowlevel.Server` + `mcp.server.stdio.stdio_server`) lazily imported at runtime so Reinwright's core stays zero-bloat (`pydantic` + `httpx` only). All synchronous tool handlers execute off the event loop via `await asyncio.to_thread(...)`, preventing `Playwright Sync API inside the asyncio loop` crashes and keeping the event loop responsive during `subprocess.run` pytest runs.

2. **Zero-Dependency Stdlib JSON-RPC 2.0 Fallback:**
   If `reinwright[mcp]` is not installed (or when `--transport stdlib` is selected, or when custom streams are passed programmatically to `run_stdio_server` / `serve_stdio`), Reinwright falls back cleanly to its hardened Python stdlib JSON-RPC 2.0 transport supporting both NDJSON and `Content-Length` framing.

### Protocol Version Negotiation

During `initialize`, Reinwright negotiates `params.protocolVersion` against `SUPPORTED_MCP_PROTOCOL_VERSIONS`:

- `2025-06-18`
- `2025-03-26`
- `2024-11-05`

If the client requests any supported version, Reinwright replies with that exact version. If omitted, Reinwright defaults to `2024-11-05` for legacy compatibility; if an unrecognized version is sent, Reinwright responds with its latest supported version (`2025-06-18`).

---

## Quick Start

Start the server directly over `stdio`:

```bash
reinwright mcp
```

Or via Python module invocation with explicit transport selection:

```bash
# Auto-detect official mcp SDK, fall back to stdlib JSON-RPC 2.0 (default)
python -m reinwright.harness.mcp_server --transport auto

# Require official mcp SDK
python -m reinwright.harness.mcp_server --transport sdk

# Force built-in zero-dependency stdlib JSON-RPC 2.0 transport
python -m reinwright.harness.mcp_server --transport stdlib

# Opt in to RFC 1918 / loopback / CGNAT private network probing (metadata/multicast/reserved remain blocked)
python -m reinwright.harness.mcp_server --allow-private-network

# Expose deprecated v1 legacy tools alongside the 4 default Verification Gate tools
python -m reinwright.harness.mcp_server --legacy-tools
```

### Warm Chromium Browser Pool (`MCPBrowserPool`)

In MCP v2.3.0, `ReinwrightMCPServer` owns a thread-safe **`MCPBrowserPool`** that keeps headless Chromium warm across `verify_url` (and legacy `probe_url_zero_trust`) invocations:

- **Lazy start:** No worker thread or Chromium process is launched on server startup or non-browser tool calls (`verify_flow`, `diff_api_contract`, `inspect_failure`).
- **Single-thread greenlet affinity:** All Playwright Sync API operations run on one dedicated `ThreadPoolExecutor(max_workers=1, thread_name_prefix="reinwright-mcp-browser")` OS thread.
- **Per-request isolation:** Every request gets a fresh `BrowserContext` and `Page` with its SSRF route guard attached; closing the driver never closes the shared `Browser`, and `page`/`context` are always closed in `finally`.
- **Crash recovery:** Before creating a context, the pool checks `browser.is_connected()`; if disconnected or if `new_context()` throws a browser-closed/crashed error, it tears down the dead session on the pool thread, relaunches Chromium, and retries once.
- **Clean shutdown:** `server.close()` and `pool.close()` close Chromium/Playwright on the pool thread and shut down the executor. Both `run_stdio_server` and `run_mcp_sdk_stdio` close the server in `finally:` and register/unregister `atexit` cleanup cleanly.

### Progress Notifications during `verify_flow`

`verify_flow` streams pytest output via `subprocess.Popen` (with process-group termination on timeout) and emits **secret-redacted MCP `notifications/progress` events** whenever the client supplies `params._meta.progressToken`:

- Start notification (`Starting verification for <target>`)
- Pytest progress lines (`collecting`, `collected`, `PASSED`, `FAILED`, `ERROR`, `SKIPPED`, nodeids)
- Periodic heartbeat every ~`2s` while running (`Running <target>... (<elapsed>s elapsed)`)
- Completion notification (`Finished <target> (exit_code=<code>)`)

Both the stdlib JSON-RPC 2.0 transport (mirroring incoming NDJSON / `Content-Length` framing) and the official `mcp` SDK transport (`session.send_progress_notification` scheduled on the asyncio loop via `asyncio.run_coroutine_threadsafe`) support progress notifications.

> **Stdio Discipline:** All server diagnostics and per-thread captured tool `stdout` are routed strictly to `sys.stderr` via a thread-local proxy (never mutating global `sys.stdout` unsafely across worker threads). `sys.stdout` is reserved exclusively for MCP JSON-RPC frames.

---

## Client Configuration Snippets

### Claude Code

Add to your project `.mcp.json` or `~/.claude.json`:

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

Or using `uv` in a project virtual environment:

```json
{
  "mcpServers": {
    "reinwright": {
      "command": "uv",
      "args": ["run", "python", "-m", "reinwright.harness.mcp_server", "--transport", "auto"],
      "env": {
        "REINWRIGHT_CACHE": "replay"
      }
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

## Closed-Loop Coding-Agent Verification Workflow

Use Reinwright's 4 **Verification Gate** tools to build a deterministic edit-verify-fix loop with zero LLM judge hallucinations:

```text
1. Agent edits application code (frontend / backend / OpenAPI serializer)
        │
        ▼
2. Call `verify_url` (fast $0.00 live check on http://127.0.0.1:3000/checkout)
   and/or `verify_flow` (replay pytest flow or .reinwright-cache/*.json)
        │
        ├── gate_status == "FAIL" ──▶ 3. Call `inspect_failure`
        │                                 - Reads `primary_category` + prioritized `actionable_fixes`
        │                                 - Surfaces Playwright Trace `.zip` & screenshots
        │                                 - Fix exact root cause in code & re-run step 2
        │
        ▼
4. Call `diff_api_contract` (compare captured traffic or current OpenAPI spec vs baseline)
        │
        ├── breaking_count > 0 ────▶ Fix breaking API schema/status/header drift & re-run
        │
        ▼
5. Green Gate (`PASS` across `verify_url`, `verify_flow`, and `diff_api_contract`) -> Ready for PR!
```

---

## Coding-Agent Verification Gate Tools

### 1. `verify_url`

Fast deterministic verification gate for coding agents at **`$0.00` LLM cost** (`llm_cost_usd: 0.0`). Checks HTTP 4xx/5xx, transport/connection failures (`network_failure`, never misclassified as `http_4xx`), `console.error`, uncaught `pageerror`, `axe-core` WCAG 2.1 A/AA accessibility (failing closed with actionable install guidance if `reinwright[a11y]` / `reinwright[web]` is not installed), security headers & hygiene, and Core Web Vitals with optional `max_lcp_ms` / `max_cls` ceilings.

> **Fail-Closed Audits:** If `audit_a11y`, `audit_security`, or `collect_web_vitals` raises an error while its `check_*` flag is enabled, `verify_url` (and `probe_url_zero_trust`) fails closed (`gate_status: "FAIL"`, `passed: false`) with an `audit_error` description rather than silently returning `PASS`.

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `url` | `string` | Yes | — | Target `http://` or `https://` URL (SSRF-validated). |
| `timeout_s` | `number` | No | `15.0` | Browser launch and navigation timeout in seconds. |
| `wait_until` | `string` | No | `"load"` | Playwright wait state: `"load"`, `"domcontentloaded"`, `"networkidle"`, or `"commit"`. |
| `check_a11y` | `boolean` | No | `true` | Run WCAG 2.1 Level A/AA accessibility audit (`axe-core`). |
| `check_security` | `boolean` | No | `true` | Run deterministic security headers, cookies, and secret leak scan. |
| `check_vitals` | `boolean` | No | `true` | Collect Core Web Vitals (`lcp_ms`, `cls`, `fcp_ms`, `ttfb_ms`, `dom_nodes`). |
| `check_4xx` | `boolean` | No | `true` | Fail the verification gate on HTTP 4xx responses. |
| `max_lcp_ms` | `number` | No | `null` | Optional LCP threshold ceiling in milliseconds. |
| `max_cls` | `number` | No | `null` | Optional CLS threshold ceiling. |
| `allow_private_hosts` | `boolean` | No | `false` | Permit RFC 1918 / loopback / CGNAT hosts (requires starting the MCP server with `--allow-private-network`; explicit `false` always fails closed even on an opt-in server; cloud metadata, multicast, and reserved ranges are always blocked). |

#### Example Response

```json
{
  "gate_status": "FAIL",
  "passed": false,
  "url": "http://127.0.0.1:3000/checkout",
  "final_url": "http://127.0.0.1:3000/checkout",
  "title": "Checkout",
  "summary": "FAIL: http://127.0.0.1:3000/checkout failed verification gate — 1 HTTP/network error(s), 1 A11y violation(s), 1 security finding(s).",
  "http_errors": [
    {
      "kind": "http_5xx",
      "method": "POST",
      "url": "http://127.0.0.1:3000/api/pay",
      "status": 500,
      "duration_ms": 112.4,
      "resource_type": "fetch"
    }
  ],
  "console_errors": [],
  "page_errors": [],
  "a11y": {
    "passed": false,
    "engine": "axe",
    "min_impact": "serious",
    "violation_count": 1,
    "items": [
      {
        "rule_id": "img-alt",
        "wcag": "2.1-A",
        "impact": "serious",
        "selector": "img.product-thumb",
        "message": "Image element is missing an alt attribute",
        "help_url": "https://dequeuniversity.com/rules/axe/4.9/image-alt"
      }
    ]
  },
  "security_headers": {
    "passed": false,
    "finding_count": 1,
    "headers_checked": {
      "content-security-policy": false
    },
    "cookies_checked": 0,
    "secrets_scanned": 5,
    "findings": [
      {
        "rule_id": "missing-header-content-security-policy",
        "category": "headers",
        "severity": "medium",
        "location": "http://127.0.0.1:3000/checkout",
        "message": "Missing Content-Security-Policy response header.",
        "redacted_evidence": "content-security-policy: missing"
      }
    ]
  },
  "web_vitals": {
    "lcp_ms": 340.5,
    "cls": 0.01,
    "ttfb_ms": 22.0
  },
  "actionable_issues": [
    {
      "category": "backend_5xx",
      "severity": "critical",
      "target": "POST http://127.0.0.1:3000/api/pay",
      "problem": "Server returned HTTP 500 for POST http://127.0.0.1:3000/api/pay.",
      "suggested_fix": "Inspect server route handler and application logs to fix the unhandled 5xx error."
    }
  ],
  "llm_cost_usd": 0.0
}
```

---

### 2. `verify_flow`

Executes a specific pytest test target (`tests/test_checkout.py::test_pay`) OR schema-validates/replays a recorded `.reinwright-cache/*.json` flow with strict workspace confinement, allowlisted arguments, replay-first defaults (`--reinwright-cache=replay`), and automatic Playwright Trace `.zip` path discovery.

- **Pytest mode:** Purges stale `evidence.json` and `*.zip` trace files in `evidence_dir` *before* launching `pytest` (so collection errors never report stale artifacts from an earlier run) and evaluates `ev.error_message` per failing test.
- **Replay cache JSON mode:** Without a custom `replay_runner`, returns `mode: "schema_validation_only"`, `browser_replayed: false`, `passed: false`, and `gate_status: "SCHEMA_VALID_ONLY"` (when valid) or `"FAIL"` — never faking a browser `PASS`. Pass a pytest target to run a real browser replay.

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `target` | `string` | Yes | — | Pytest nodeid/file OR `.reinwright-cache/*.json` replay cache file. |
| `cache_mode` | `string` | No | `"replay"` | Replay cache mode: `"off"`, `"record"`, `"replay"`, or `"heal"`. |
| `trace` | `string` | No | `"on-failure"` | Playwright trace capture mode: `"off"`, `"on-failure"`, or `"all"`. |
| `evidence_dir` | `string` | No | `".reinwright-report"` | Workspace-confined directory for `evidence.json` and `.zip` traces. |
| `extra_args` | `string[]` | No | `null` | Optional allowlisted pytest flags only. |
| `timeout_s` | `number` | No | `120.0` | Execution timeout in seconds. |

#### Example Response

```json
{
  "gate_status": "FAIL",
  "passed": false,
  "mode": "pytest",
  "target": "tests/test_checkout.py::test_pay",
  "exit_code": 1,
  "summary": "FAIL: tests/test_checkout.py::test_pay exited with code 1 (1 failure(s), trace attached).",
  "failures": [
    {
      "test_name": "tests/test_checkout.py::test_pay",
      "category": "invariant",
      "rule": "no_5xx",
      "message": "Observed 1 HTTP 5xx response(s): POST /api/orders -> 500"
    }
  ],
  "trace_paths": [
    "/workspace/.reinwright-report/traces/test_pay.zip"
  ],
  "primary_trace_path": "/workspace/.reinwright-report/traces/test_pay.zip",
  "evidence_path": "/workspace/.reinwright-report/evidence.json",
  "stdout_tail": "1 failed in 1.24s",
  "stderr_tail": ""
}
```

---

### 3. `diff_api_contract`

Compares captured API traffic (`evidence_path` or explicit `records`) or a current OpenAPI 3.x spec (`current_spec_path` / `current_spec`) against a baseline OpenAPI 3.x spec (`baseline_spec_path` / `baseline_spec`) or baseline traffic snapshot (`baseline_snapshot_path`, compatible with both traffic and `current_spec_path`/`current_spec`). Reuses `reinwright.contracts.openapi.OpenAPIValidator` and `reinwright.contracts.snapshot` to categorize **breaking** vs **non-breaking** API contract drift — including `requestBody` schemas, `parameters` (`query`/`header`/`path`/`cookie`), response schema removal, and `additionalProperties: false` enforcement — with full secret redaction.

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `baseline_spec_path` | `string` | No* | `null` | Workspace path to baseline OpenAPI 3.x JSON/YAML spec. |
| `baseline_spec` | `object` | No* | `null` | Inline baseline OpenAPI 3.x spec dict. |
| `baseline_snapshot_path` | `string` | No* | `null` | Workspace path to baseline traffic schema snapshot JSON. |
| `evidence_path` | `string` | No** | `null` | Workspace path to `evidence.json`, evidence directory, or network records JSON. |
| `records` | `object[]` | No** | `null` | Explicit list of `NetworkRecord` dicts. |
| `current_spec_path` | `string` | No** | `null` | Workspace path to current OpenAPI 3.x spec (spec-vs-spec diff). |
| `current_spec` | `object` | No** | `null` | Inline current OpenAPI 3.x spec dict (spec-vs-spec diff). |
| `check_removed_endpoints` | `boolean` | No | `false` | When comparing traffic vs OpenAPI spec, flag unobserved baseline endpoints as removed. |

*\*Provide at least one baseline (`baseline_spec_path`, `baseline_spec`, or `baseline_snapshot_path`).*
*\*\*Provide at least one current input (`evidence_path`, `records`, `current_spec_path`, or `current_spec`).*

#### Example Response

```json
{
  "gate_status": "FAIL",
  "passed": false,
  "breaking_count": 2,
  "non_breaking_count": 1,
  "breaking_changes": [
    {
      "kind": "schema_violation",
      "method": "GET",
      "endpoint": "/api/orders",
      "path": "responseBody.total_cents",
      "expected": "integer",
      "actual": "not-an-int",
      "message": "Expected integer at responseBody.total_cents"
    },
    {
      "kind": "missing_required_header",
      "method": "GET",
      "endpoint": "/api/orders",
      "path": "responseHeaders.X-Request-Id",
      "expected": "required header",
      "actual": null,
      "message": "Missing required response header 'X-Request-Id'"
    }
  ],
  "non_breaking_changes": [
    {
      "kind": "added_optional_field",
      "method": "GET",
      "endpoint": "/api/orders",
      "path": "responseBody.currency",
      "message": "Observed extra response field 'currency' on GET /api/orders not in baseline schema."
    }
  ],
  "checked_requests": 1,
  "spec_source": "/workspace/openapi.json"
}
```

---

### 4. `inspect_failure`

Transforms Reinwright `evidence.json` (or an evidence directory) into compact, coding-agent-ready diagnostics telling the assistant **exactly what failed, why, and what to change in code** — with strict redaction of Bearer tokens, API keys, cookies, passwords, and email addresses.

#### Parameters

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `evidence_path` | `string` | No | `".reinwright-report/evidence.json"` | Path to `evidence.json` or report directory. |
| `test_name` | `string` | No | `null` | Optional exact or substring test name filter. |

#### Failure Categories (`primary_category`)

`backend_5xx`, `auth_matrix_violation`, `frontend_page_error`, `fuzz_finding`, `idempotency_violation`, `contract_violation`, `security_header`, `network_failure`, `network_assertion`, `http_4xx`, `console_error`, `a11y_violation`, `visual_regression`, `perf_budget`, `assertion_failure`, `unknown`.

`inspect_failure` deduplicates SLA violations across `load_results` and `verification.sla_results`, covers all core Reinwright verification pillars (`network_results`, `visual_diffs`, `auth_matrix_reports`, `fuzz_reports`, `idempotency_reports`), and skips intentional 4xx traffic (`is_negative_probe=True`, `no_4xx=False`, and `ignore_http_urls`). Platform-specific diagnostics from optional plugins (such as `reinwright-mobile`) flow through `TestEvidence.extensions`.

#### Example Response

```json
{
  "status": "failed",
  "failed_tests_count": 1,
  "total_tests": 2,
  "evidence_path": "/workspace/.reinwright-report/evidence.json",
  "tests": [
    {
      "test_name": "tests/test_checkout.py::test_checkout_broken",
      "status": "zero_trust_failed",
      "primary_category": "backend_5xx",
      "root_causes": [
        "HTTP 500 on POST https://app.example.com/api/orders?api_key=[REDACTED]",
        "Uncaught page error: TypeError: null deref with Bearer [REDACTED]"
      ],
      "actionable_fixes": [
        {
          "priority": "critical",
          "category": "backend_5xx",
          "target": "POST https://app.example.com/api/orders?api_key=[REDACTED]",
          "problem": "Backend returned HTTP 500 for POST https://app.example.com/api/orders?api_key=[REDACTED].",
          "suggested_fix": "Inspect the server route handler and stack trace for this endpoint to resolve the 5xx error.",
          "evidence_excerpt": "POST https://app.example.com/api/orders?api_key=[REDACTED] -> 500 (145.0ms)"
        }
      ],
      "artifacts": {
        "trace_path": "/workspace/.reinwright-report/traces/test_checkout_broken.zip",
        "screenshot_paths": [
          "/workspace/.reinwright-report/screenshots/test_checkout_broken_step1.png"
        ],
        "evidence_path": "/workspace/.reinwright-report/evidence.json"
      }
    }
  ]
}
```

---

## Deprecated Legacy Tools (`--legacy-tools`)

Starting in **Reinwright v2.3.0**, `tools/list` exposes **only the 4 core Verification Gate tools** (`verify_url`, `verify_flow`, `diff_api_contract`, `inspect_failure`) by default so coding agents have a crisp, low-overhead tool surface. Calling a deprecated v1 tool without `--legacy-tools` returns a JSON-RPC `-32602` (`Invalid params`) error instructing the user to pass `--legacy-tools` or switch to the replacement tool.

Pass `--legacy-tools` (`reinwright mcp --legacy-tools`, or `ReinwrightMCPServer(include_legacy_tools=True)`) to expose all 8 tools:

| Legacy Tool | Replacement | Description Prefix |
| --- | --- | --- |
| `probe_url_zero_trust` | `verify_url` | `[DEPRECATED: use verify_url instead]` |
| `run_zero_trust_tests` | `verify_flow` | `[DEPRECATED: use verify_flow instead]` |
| `inspect_evidence` | `inspect_failure` | `[DEPRECATED: use inspect_failure instead]` |
| `summarize_evidence` | `inspect_failure` | `[DEPRECATED: use inspect_failure instead]` |

---

## Zero-Trust Security Guarantees

1. **$0.00 Deterministic Verification:** `verify_url` and `probe_url_zero_trust` never instantiate or call an LLM (`llm_cost_usd: 0.0`).
2. **SSRF Defense-in-Depth:**
   - Strictly allows `http://` and `https://` URLs; rejects `file://`, `javascript:`, `data:`, and malformed schemes.
   - Unconditionally blocks cloud metadata, link-local, multicast, and reserved ranges (`169.254.0.0/16`, `100.100.100.200/32`, `224.0.0.0/4`, `240.0.0.0/4`, `fe80::/10`, `fd00:ec2::254`, `ff00::/8`, `metadata.google.internal`, wildcard DNS metadata domains, and DNS rebinding).
   - **Fail-Closed DNS & Hop-by-Hop Redirect Guard:** Unresolvable hostnames (`socket.getaddrinfo` `OSError`) fail closed; Playwright `context.route("**/*")` intercepts HTTP `301`/`302`/`303`/`307`/`308` redirects with `route.fetch(max_redirects=0)` and validates every `Location` hop against SSRF policy before connecting.
   - Blocks loopback, RFC 1918, CGNAT, and private NAT64 ranges (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, `fc00::/7`, `64:ff9b:1::/48`) by default; an MCP client cannot escalate `allow_private_hosts=True` unless the server operator explicitly passed `--allow-private-network`, and passing `allow_private_hosts=False` always fails closed.
3. **Framing & Schema Hardening:** Enforces a `10 MiB` message limit, `64`-line header cap (anti-header-flood DoS), strict UTF-8 byte boundary verification in text streams, and JSON Schema `type` / `enum` / `minimum` / finite-number (`NaN`/`Infinity` rejected) validation.
4. **Workspace Confinement (`REINWRIGHT_MCP_ROOT`):** All evidence paths, OpenAPI spec paths, replay cache files, report directories, and pytest targets are resolved and confined strictly within `REINWRIGHT_MCP_ROOT` (defaults to `cwd`), blocking `..` traversal, out-of-root absolute paths, and escaping symlinks.
5. **Strict Secret & PII Redaction:** Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`), inline API keys, Bearer JWTs, database URIs, PEM blocks, passwords, session cookies, and email addresses are redacted before returning any MCP response.
6. **Hardened Subprocess Execution:** `verify_flow` and `run_zero_trust_tests` invoke `subprocess.run(..., shell=False)` with a strict pytest flag allowlist — dangerous flags (`-c`, `-o`, `--confcutdir`, `--rootdir`, `-p`) and shell metacharacters are unconditionally rejected.
