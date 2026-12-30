# Reinwright GitHub Action

Reusable composite GitHub Action for running **Reinwright v4.0.0** Zero-Trust tests in CI with automatic HTML5 Evidence Reports, `$GITHUB_STEP_SUMMARY`, deduplicated Pull Request comments, and **SARIF 2.1.0** GitHub Code Scanning uploads.

## Quick Usage

```yaml
name: Zero-Trust QA

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  zero-trust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Run Reinwright Zero-Trust Suite
        uses: barurb1996/reinwright/action@v4
        with:
          target: tests/
          extras: web
          zero-trust: "true"
          trace: on-failure
          pytest-args: "--reinwright-cache=replay -q"
```

### Browserless API-Only CI (2 Core Deps, 0 Chromium Download)

```yaml
      - name: Run Zero-Trust API Suite
        uses: barurb1996/reinwright/action@v4
        with:
          target: tests/api/
          extras: ""
          install-playwright: "false"
          zero-trust: "false"
```

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `target` | `tests` | Pytest target path or nodeid. |
| `python-version` | `3.12` | Python version passed to `actions/setup-python@v7`. |
| `extras` | `web` | Reinwright extras (`web`, `a11y`, `mcp`, `all`, or empty for 2-dep core). |
| `reinwright-version` | `""` | Optional PEP 440 version constraint for Reinwright (e.g. `==4.0.0` or `>=4.0.0,<5.0.0`). Empty installs latest. |
| `install-command` | `""` | Optional shell command run after installing Reinwright and **before** `playwright install --with-deps chromium` so custom Playwright versions stay aligned (e.g. `pip install -e . pytest-playwright pytest-asyncio`). |
| `install-playwright` | `auto` | Install Chromium with OS dependencies (`playwright install --with-deps chromium`): `auto` (installs when `extras` includes `web`/`a11y`/`all`), `true`, or `false`. |
| `zero-trust` | `true` | Pass `--reinwright-zero-trust` to auto-attach runtime invariants to Playwright `page` fixtures. |
| `trace` | `on-failure` | Playwright trace recording mode (`off`, `on-failure`, `all`). |
| `report-dir` | `.reinwright-report` | Directory for evidence, HTML5 report, SARIF, and Markdown summary. |
| `pytest-args` | `""` | Additional pytest flags (safely parsed with Python `shlex.split`). |
| `comment-pr` | `true` | Post or update a single PR comment tagged with `<!-- reinwright-zero-trust-summary -->` (`continue-on-error: true` so read-only fork PR tokens do not fail the job). |
| `upload-sarif` | `true` | Upload `results.sarif` via `github/codeql-action/upload-sarif@v4` (authenticated with `token: ${{ inputs.github-token }}`, `continue-on-error: true` for fork PR safety). |
| `sarif-category` | `reinwright-zero-trust` | Category label passed to `github/codeql-action/upload-sarif@v4` (useful for matrix jobs). |
| `fail-on-error` | `true` | Fail the step if pytest or Zero-Trust invariants fail (report generation passes `--no-fail` so `fail-on-error: "false"` succeeds while still producing HTML/SARIF/summary artifacts). |
| `github-token` | `${{ github.token }}` | Token for PR comments and SARIF upload. |

## Outputs

| Output | Description |
| :--- | :--- |
| `passed` | `"true"` if pytest and Zero-Trust verification passed, otherwise `"false"`. |
| `report-html` | Path to the generated HTML5 Evidence Report (`<report-dir>/report.html`). |
| `sarif-path` | Path to the generated SARIF 2.1.0 file (`<report-dir>/results.sarif`). |
| `evidence-path` | Path to `evidence.jsonl` or `evidence.json`. |
| `summary-markdown` | Path to the rendered Markdown summary (`<report-dir>/summary.md`). |

## Security Notes

- Every user input is passed to shell steps strictly through `env:` variables (zero `${{ inputs.* }}` interpolation inside `run:` blocks) and `pytest-args` is parsed via `shlex.split` with `subprocess.run(..., shell=False)`.
- Secrets, `Authorization` headers, cookies, and API keys are automatically redacted by `reinwright.redaction` before any evidence, Markdown summary, or SARIF artifact is written.
