# Reinwright CI & Self-Healing Playbook

Reinwright enforces **Zero-Trust AI Testing ("AI Drives & Probes, Human Judges")** in CI without paying LLM costs on every pull request. This guide covers the Record -> Replay -> Self-Heal lifecycle, parallel execution with `pytest-xdist`, PR Markdown summaries, SARIF 2.1.0 Code Scanning, and incremental Playwright adoption.

---

## 1. Record -> Replay ($0.00 CI) -> Self-Heal Lifecycle

Reinwright persists deterministic page-state -> action mappings (and live-DOM extraction recipes) as readable JSON files in `.reinwright-cache/`.

| Mode | Flag | LLM Calls | When to Use |
| --- | --- | --- | --- |
| **Record** | `--reinwright-cache=record` | Full | Locally when authoring a new test; commit `.reinwright-cache/*.json` to Git. |
| **Replay** | `--reinwright-cache=replay` | **0 ($0.00)** | Default for every PR & push in CI. Fails deterministically on cache miss or Zero-Trust invariant failure. |
| **Self-Heal** | `--reinwright-cache=heal` | Broken steps only | Triggered via PR label (`reinwright:heal`) or `workflow_dispatch` after UI layout changes. Replays intact steps at $0.00 and calls the LLM only for broken steps, atomically updating `.reinwright-cache/`. |

```bash
# 1. Author & record locally once
pytest --reinwright-provider=anthropic --reinwright-cache=record tests/
git add .reinwright-cache/ && git commit -m "test: record reinwright replay cache"

# 2. Run on every PR in CI at $0.00 LLM cost (no API key required)
pytest -n auto --reinwright-cache=replay --reinwright-screenshots=on-failure

# 3. Heal only broken steps after an intentional UI redesign
pytest -n auto --reinwright-provider=anthropic --reinwright-cache=heal
```

> **Zero-Trust Guarantee:** Even during `--reinwright-cache=heal`, the LLM **never** determines pass/fail. Deterministic `AssertionHarness` invariants (`no_console_errors`, `no_5xx`, network contracts, A11y/Security audits, and human `assert` statements) remain the sole judge.

---

## 2. Parallel Execution (`pytest-xdist`) & Atomic Locking

Reinwright supports parallel test execution via `pytest -n auto` without corrupting evidence reports or replay cache JSON files.

### Worker Shards & Controller Merge (`evidence.<worker_id>.json`)

1. Before tests run on the controller, stale shards (`evidence.*.json` and legacy `workers/*.json`) are cleared via `cleanup_stale_shards()`.
2. Each xdist worker (`PYTEST_XDIST_WORKER=gw0`, `gw1`, ...) atomically writes its shard to `.reinwright-report/evidence.<worker_id>.json` (and legacy `.reinwright-report/workers/<worker_id>.json` for backwards compatibility) using a same-directory temp file + `os.replace`.
3. At session end on the controller, `merge_worker_shards()` / `generate_merged_reports()` discovers all worker shards, deduplicates deterministically by `(test_name, started_at)`, sorts chronologically, and produces unified:
   - `.reinwright-report/evidence.json`
   - `.reinwright-report/report.html`
   - Optional `--reinwright-junit=<path>` (JUnit XML)
   - Optional `--reinwright-sarif=<path>` (SARIF 2.1.0)

### Cross-Process Atomic Replay Cache (`FileLock`)

During parallel `--reinwright-cache=record` or `--reinwright-cache=heal` runs, multiple `pytest -n auto` worker processes may update `.reinwright-cache/*.json` concurrently.

`ReplayCacheStore` (importable from `reinwright.core.cache` or `reinwright.core.replay_cache`) protects every `get_action`, `put_action`, `get_extraction`, `put_extraction`, and `invalidate` operation with:

- **`FileLock`** — combines an in-process per-path `threading.RLock` with a cross-process stdlib `os.open(..., os.O_CREAT | os.O_EXCL | os.O_WRONLY)` lockfile, exponential backoff retry, stale-lock recovery (default 30s), and owner-verified cleanup on exit. Works identically on Linux, macOS, Windows, and WSL/UNC filesystems with zero third-party dependencies.
- **`atomic_write_json`** — writes to a temp file in the same directory, flushes + `os.fsync()`, and swaps via `os.replace()` with Windows `PermissionError` retry so readers never observe truncated JSON.

---

## 3. PR Comments & GitHub Step Summaries (`reinwright summary`)

Generate a PR-ready Markdown report (or `text` / `json`) from a unified `evidence.json` file or directly from a report directory containing `evidence.*.json` shards:

```bash
reinwright summary \
  --evidence .reinwright-report/evidence.json \
  --format markdown \
  --no-fail > .reinwright-report/summary.md

# Append directly to GitHub Actions Step Summary
cat .reinwright-report/summary.md >> "$GITHUB_STEP_SUMMARY"
```

### Options

- `--evidence <path>` (or positional `<path>`): Path to `evidence.json` or a report directory (auto-merges `evidence.*.json` and `workers/*.json` shards). Defaults to `.reinwright-report/evidence.json`.
- `--format {markdown,text,json}`: Output format (default: `markdown`).
- `-o, --output <path>`: Write the rendered summary to a file in addition to stdout.
- `--title <str>`: Custom headline title (default: `Reinwright Zero-Trust Test Summary`).
- `--no-fail`: Exit `0` even when tests failed so CI summary/comment steps do not mask real pytest exit codes (still exits `2` if the evidence path is missing).

The Markdown output includes:
- Headline `PASS` / `FAIL` status badge and KPI bar (pass/fail counts, duration, cache hits, healed steps, LLM tokens + USD cost, Zero-Trust violations).
- Per-test table with steps, cache/heal counts, LLM cost, duration, and violations.
- **Self-Healed Steps** table whenever any step was repaired in `heal` mode.
- **Zero-Trust, A11y & Security Violations** breakdown (using redacted evidence only — never raw secrets).

See [`examples/ci/github-actions-reinwright.yml`](../examples/ci/github-actions-reinwright.yml) for a complete, ready-to-copy GitHub Actions workflow with both `e2e-replay` ($0.00 PR checks) and `self-heal` (PR label `reinwright:heal` / `workflow_dispatch`).

---

## 4. GitHub Code Scanning (SARIF 2.1.0)

Pass `--reinwright-sarif=.reinwright-report/results.sarif` to emit deterministic Accessibility (WCAG 2.1), Security hygiene (headers, cookies, HTTPS, redacted secret leaks), and API Contract violations in SARIF 2.1.0 format, then upload via `github/codeql-action/upload-sarif@v3`:

```yaml
- name: Upload SARIF 2.1.0 to GitHub Code Scanning
  if: always() && hashFiles('.reinwright-report/results.sarif') != ''
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: .reinwright-report/results.sarif
    category: reinwright-zero-trust
```

Findings appear natively as inline annotations on pull requests under the GitHub **Security -> Code scanning** tab.

---

## 5. Drop-In Playwright Zero-Trust Adoption

You do not need to rewrite existing Playwright suites to get Zero-Trust runtime invariants, network contracts, SARIF reporting, and `reinwright summary` PR comments.

### Option A: Use the `zero_trust_page` fixture

Replace `page` with `zero_trust_page` in any existing `pytest-playwright` test. Every console error, uncaught exception, HTTP 5xx response, or failed network request is automatically enforced on teardown:

```python
def test_existing_checkout(zero_trust_page, harness):
    harness.invariants(no_console_errors=True, no_5xx=True, no_secret_leaks=True)
    zero_trust_page.goto("https://app.example.com/checkout")
    zero_trust_page.get_by_role("button", name="Pay Now").click()
    harness.expect_network("/api/orders", method="POST", status=201)
```

### Option B: Attach `harness` to an existing Playwright `page`

Keep your existing browser fixtures and attach the Zero-Trust observer directly:

```python
def test_attach_existing_page(page, harness):
    harness.attach(page)
    harness.invariants(no_console_errors=True, no_page_errors=True, no_5xx=True)
    page.goto("https://app.example.com/dashboard")
    harness.verify()
```

Both patterns emit standard `TestEvidence` records compatible with `pytest -n auto`, `reinwright summary`, HTML evidence reports, JUnit XML, and SARIF 2.1.0 uploads.
