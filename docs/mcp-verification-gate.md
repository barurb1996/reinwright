# MCP Verification Gate (`reinwright mcp`)

Reinwright v4.0.0 ships a focused, deterministic **Model Context Protocol (MCP) Verification Gate Server** powered exclusively by the **official Python `mcp` SDK** (`pip install "reinwright[mcp]"`). AI coding agents (**Claude Code**, **Cursor**, **Antigravity**, and any MCP client) verify web pages, pytest flows, and failure evidence in a closed loop at **`$0.00` LLM cost**.

---

## What Changed in v4.0.0

- **3 Focused Verification Gate Tools Only:** Removed `diff_api_contract` along with the `contracts/` OpenAPI pillar. Remaining tools: `verify_url`, `verify_flow`, `inspect_failure`.
- **Official `mcp` SDK Exclusively:** Core `reinwright` imports cleanly without `mcp` installed; starting `reinwright mcp` lazily imports the official SDK and raises a clear `ImportError` pointing to `pip install "reinwright[mcp]"` if absent.

---

## Installation & Quick Start

```bash
# Minimal MCP server (verify_flow, inspect_failure)
pip install "reinwright[mcp]"

# Full MCP server including live Chromium verification (verify_url)
pip install "reinwright[mcp,web]"
playwright install chromium
```

Start over stdio:

```bash
reinwright mcp

# Opt in to RFC 1918 / loopback / CGNAT private network probing
# (cloud metadata, link-local, multicast, and reserved ranges remain unconditionally blocked)
reinwright mcp --allow-private-network
```

---

## Client Configuration

=== "Claude Code (`.mcp.json`)"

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

=== "Cursor (`.cursor/mcp.json`)"

    ```json
    {
      "mcpServers": {
        "reinwright": {
          "command": "uv",
          "args": ["run", "reinwright", "mcp"],
          "env": {
            "REINWRIGHT_CACHE": "replay"
          }
        }
      }
    }
    ```

=== "Antigravity (`mcp_config.json`)"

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

Ready-to-copy starter files and a sample flow live under [`examples/starters/mcp_coding_agent/`](https://github.com/barurb1996/reinwright/tree/main/examples/starters/mcp_coding_agent).

---

## Closed-Loop Coding-Agent Workflow

```mermaid
flowchart TD
    E["1. Coding agent edits frontend / backend code"] --> V["2. Call verify_url and/or verify_flow ($0.00)"]
    V -->|"gate_status == FAIL"| I["3. Call inspect_failure (redacted root causes + Playwright trace .zip)"]
    I --> E
    V -->|"gate_status == PASS"| G["4. Green Verification Gate -> Ready for PR"]
```

---

## The 3 Verification Gate Tools

| Tool | Purpose | Key Capabilities |
| :--- | :--- | :--- |
| **`verify_url`** | Live Zero-Trust URL gate (`$0.00` LLM cost) | Checks HTTP 4xx/5xx, transport failures, `console.error`, uncaught `pageerror`, `axe-core` WCAG 2.1 A/AA, security headers/cookies/secrets, and Core Web Vitals (`max_lcp_ms`, `max_cls`). Backed by a lazy **warm Chromium pool (`MCPBrowserPool`)** with isolated per-request `BrowserContext` and automatic crash recovery. Fails closed if an enabled audit errors. |
| **`verify_flow`** | Deterministic pytest or replay-cache flow gate | Runs an allowlisted pytest target (`tests/test_checkout.py::test_pay`) with replay-first defaults (`cache_mode="replay"`, `trace="on-failure"`), purges stale `evidence.json`/`.zip` before running, streams **secret-redacted MCP `notifications/progress`** updates with ~2s heartbeats, and surfaces Playwright Trace `.zip` paths. |
| **`inspect_failure`** | Coding-agent failure diagnostics | Converts `.reinwright-report/evidence.json(l)` into compact, secret-redacted `primary_category`, `root_causes`, prioritized `actionable_fixes`, and trace/screenshot artifact paths. |

---

## Security & Defense-in-Depth Guarantees

1. **SSRF Defense-in-Depth (`mcp/ssrf.py`):**
   - Allows only `http://` and `https://` schemes.
   - Unconditionally blocks cloud metadata, link-local, multicast, and reserved IP ranges (`169.254.0.0/16`, `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`, wildcard DNS metadata hosts, DNS rebinding).
   - Fail-closed DNS resolution plus Playwright HTTP/WebSocket interception and per-page CDP `Fetch.enable`/`Network.enable` hop-by-hop redirect validation (`max_redirects=0`, since Playwright `context.route` skips Chromium `3xx` follow-ups).
   - Private/loopback ranges (`localhost`, `127.0.0.0/8`, RFC 1918, CGNAT, `fc00::/7`) are blocked unless the server operator explicitly passes `--allow-private-network` AND the caller requests `allow_private_hosts=true`.
2. **Workspace Confinement (`REINWRIGHT_MCP_ROOT`):** All test targets, replay caches, and evidence paths are resolved strictly within `REINWRIGHT_MCP_ROOT` (defaults to `cwd`), blocking `..` traversal and escaping symlinks.
3. **Subprocess Flag Allowlisting:** `verify_flow` runs `subprocess.Popen(..., shell=False)` with a strict pytest flag allowlist (blocking `-c`, `-o`, `-p`, `--rootdir`, `--confcutdir`, and shell metacharacters).
4. **End-to-End Redaction & Stdio Discipline:** Every response passes through `reinwright.redaction`, and tool stdout is captured thread-locally to `sys.stderr` so `sys.stdout` carries strictly MCP SDK frames.
