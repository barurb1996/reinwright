# Reinwright CI & Self-Healing Playbook

Reinwright enforces **Zero-Trust AI Testing ("AI Drives & Probes, Human Judges")** in CI without paying LLM costs on every pull request. This guide covers the Record -> Replay -> Self-Heal lifecycle, parallel execution with `pytest-xdist`, PR Markdown summaries, SARIF 2.1.0 Code Scanning, and the reusable GitHub Action.

---

## 1. Record -> Replay ($0.00 CI) -> Self-Heal Lifecycle

Reinwright persists deterministic page-state -> action mappings (and live-DOM extraction recipes) as readable JSON files in `.reinwright-cache/` with zero plaintext secrets on disk.

| Mode | Flag | LLM Calls | When to Use |
| :--- | :--- | :---: | :--- |
| **Record** | `--reinwright-cache=record` | Full | Locally when authoring a new test; commit `.reinwright-cache/*.json` to Git. |
| **Replay** | `--reinwright-cache=replay` | **0 ($0.00)** | Default for every PR & push in CI (no LLM API key required). Fails deterministically on cache miss or Zero-Trust invariant failure. |
| **Self-Heal** | `--reinwright-cache=heal` | Broken steps only | Triggered via PR label (`reinwright:heal`) or `workflow_dispatch` after UI layout changes. Replays intact steps at `$0.00` and calls the LLM only for broken steps, atomically updating `.reinwright-cache/`. |

```bash
# 1. Author & record locally once
pytest --reinwright-provider=anthropic --reinwright-cache=record tests/
git add .reinwright-cache/ && git commit -m "test: record reinwright replay cache"

# 2. Run on every PR in CI at $0.00 LLM cost (no API key required)
pytest -n auto --reinwright-cache=replay --reinwright-screenshots=on-failure

# 3. Heal only broken steps after an intentional UI redesign
pytest -n auto --reinwright-provider=anthropic --reinwright-cache=heal
```

> **Zero-Trust Guarantee:** Even during `--reinwright-cache=heal`, the LLM **never** determines pass/fail. Deterministic `AssertionHarness` / `AsyncAssertionHarness` invariants (`no_console_errors`, `no_5xx`, network contracts, A11y/Security audits, and human `assert` statements) remain the sole judge.

---

## 2. Parallel Execution (`pytest-xdist`), Streaming JSONL & Atomic Locking

Reinwright supports parallel test execution via `pytest -n auto` without corrupting evidence reports or replay cache JSON files.

### Streaming `evidence.jsonl` & Worker Shards

1. Before tests run on the controller, stale shards (`evidence.*.jsonl` / `evidence.*.json`) are cleared via `cleanup_stale_shards()`.
2. Each test flushes immediately on teardown to `evidence.jsonl` (or `evidence.<worker_id>.jsonl` under `pytest -n auto`), keeping memory flat on large suites.
3. At session end on the controller, `merge_worker_shards()` / `generate_merged_reports()` merges all worker shards, deduplicates reruns deterministically, and produces unified:
   - `.reinwright-report/evidence.json` & `evidence.jsonl`
   - `.reinwright-report/report.html` (auto-selecting external `assets/` for large suites, or `--single-file`)
   - Optional `--reinwright-junit=<path>` (JUnit XML)
   - Optional `--reinwright-sarif=<path>` (SARIF 2.1.0)

### Cross-Process Atomic Replay Cache (`FileLock`)

During parallel `--reinwright-cache=record` or `--reinwright-cache=heal` runs, `ReplayCacheStore` protects every mutation with a PID-aware stdlib `FileLock` (`os.open(..., O_CREAT | O_EXCL)`) and `atomic_write_json` (`os.fsync` + `os.replace`).

---

## 3. Reusable GitHub Action, PR Summaries & SARIF 2.1.0

For turnkey CI integration (running pytest with `--reinwright-zero-trust`, writing `$GITHUB_STEP_SUMMARY`, posting a deduplicated PR comment, and uploading SARIF 2.1.0 to GitHub Code Scanning), use the [Reusable Reinwright GitHub Action](github-action.md) (`barurb1996/reinwright/action@v4`).

Or invoke `reinwright summary` directly:

```bash
reinwright summary \
  --evidence .reinwright-report/ \
  --format markdown \
  --no-fail -o .reinwright-report/summary.md
cat .reinwright-report/summary.md >> "$GITHUB_STEP_SUMMARY"
```

See the full dual-job workflow (`e2e-replay` + `self-heal`) on GitHub at [`examples/ci/github-actions-reinwright.yml`](https://github.com/barurb1996/reinwright/blob/main/examples/ci/github-actions-reinwright.yml).

---

## 4. Drop-In Playwright Zero-Trust Adoption

You do not need to rewrite existing Playwright suites to get Zero-Trust runtime invariants, network contracts, SARIF reporting, and PR comments. Pass `--reinwright-zero-trust` on any existing sync or async `pytest-playwright` run, use the managed `zero_trust_page` fixture, or attach explicitly via `harness.attach(page)` / `async_harness.attach_async_page(page)`. See [Drop-In Playwright](drop-in-playwright.md).
