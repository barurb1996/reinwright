# Reinwright MCP Verification Gate Server (`reinwright mcp`)

> **Note:** This page mirrors [MCP Verification Gate](mcp-verification-gate.md) for backward compatibility with existing inbound links.

Reinwright v4.0.0 ships a focused **Model Context Protocol (MCP) Verification Gate Server** powered exclusively by the **official Python `mcp` SDK** (`pip install "reinwright[mcp]"`). AI coding agents (**Claude Code**, **Cursor**, **Antigravity**, and any MCP-compatible client) can verify web pages, pytest flows, and failures in a closed loop at **`$0.00` LLM cost**.

---

## Architecture (v4.0.0)

Reinwright's MCP server lives under `src/reinwright/harness/mcp/` (`python -m reinwright.harness.mcp` / `reinwright mcp`):

| Module | Responsibility |
| :--- | :--- |
| `mcp/server.py` | `ReinwrightMCPServer`, official `mcp` SDK stdio transport (`run_mcp_sdk_stdio` / `run_stdio_server`) with `asyncio.to_thread` offload, `notifications/progress` forwarding, thread-local `stdout` -> `stderr` isolation, and clean `atexit` shutdown. |
| `mcp/browser_pool.py` | `MCPBrowserPool`: lazily started warm headless Chromium pool pinned to a single dedicated `ThreadPoolExecutor(max_workers=1)` thread, isolated per-request `BrowserContext`, crash recovery, and clean shutdown. |
| `mcp/ssrf.py` | Fail-closed SSRF URL/IP/DNS validation, hop-by-hop redirect guard, `REINWRIGHT_MCP_ROOT` workspace confinement, pytest flag allowlist, and secret redaction. |
| `mcp/_ssrf_route.py` | Playwright HTTP/WebSocket + per-page CDP redirect SSRF route-guard helpers for MCP. |
| `mcp/_stdio.py` | Thread-safe per-thread `stdout` -> `stderr` redirection shared by MCP server and browser pool. |
| `mcp/framing.py` | Canonical 3-tool JSON Schema definitions (`CORE_TOOL_DEFINITIONS` / `TOOL_DEFINITIONS`) and strict argument validation (`type`, `enum`, `minimum`, finite numbers). |
| `mcp/tools_verify.py` | `verify_url` and `verify_flow` (streaming `Popen` with redacted progress notifications & heartbeats). |
| `mcp/tools_diagnose.py` | `inspect_failure` (redacted root causes, `primary_category`, `actionable_fixes`, trace & screenshot paths). |

!!! info "v4.0.0 Changes"
    - Removed `diff_api_contract` along with the `contracts/` OpenAPI pillar; `reinwright mcp` now exposes **3 tools** (`verify_url`, `verify_flow`, `inspect_failure`).
    - Core `reinwright` still imports cleanly without `mcp` installed (`core-only-install` safe); only starting the stdio server imports `mcp` lazily.

---

## Quick Start & Client Config

```bash
pip install "reinwright[mcp]"
reinwright mcp
# Optional private/loopback network opt-in:
reinwright mcp --allow-private-network
```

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

See [MCP Verification Gate](mcp-verification-gate.md) for the complete tool reference, workflow diagram, and SSRF security policy, or [Migration Guide](migration.md) if upgrading from v2.x legacy tools or `--transport stdlib`.
