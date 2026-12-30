# Reusable Reinwright GitHub Action

Drop Reinwright Zero-Trust verification, HTML5 Evidence Reports, `$GITHUB_STEP_SUMMARY`, deduplicated PR comments, and **SARIF 2.1.0** GitHub Code Scanning into any repository in 10 lines of YAML using [`action/action.yml`](https://github.com/barurb1996/reinwright/blob/main/action/action.yml).

---

## Workflow Examples

=== "Drop-In Playwright + Replay CI (`$0.00`)"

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
            id: reinwright
            uses: barurb1996/reinwright/action@v4
            with:
              target: tests/
              extras: web
              zero-trust: "true"
              trace: on-failure
              pytest-args: "--reinwright-cache=replay -q"

          - name: Upload HTML5 Report & Traces
            if: always()
            uses: actions/upload-artifact@v7
            with:
              name: reinwright-report-${{ github.run_id }}
              path: .reinwright-report/
    ```

=== "Browserless API / ASGI Zero-Trust CI (0 Chromium Download)"

    ```yaml
    jobs:
      api-zero-trust:
        runs-on: ubuntu-latest
        permissions:
          contents: read
          pull-requests: write
          security-events: write
        steps:
          - uses: actions/checkout@v7

          - name: Run Browserless API Zero-Trust Suite
            uses: barurb1996/reinwright/action@v4
            with:
              target: tests/api/
              extras: ""
              install-playwright: "false"
              zero-trust: "false"
    ```

---

## Inputs & Outputs Reference

### Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `target` | `tests` | Pytest target path or nodeid. |
| `python-version` | `3.12` | Python version configured via `actions/setup-python@v7`. |
| `extras` | `web` | Comma-separated extras (`web`, `a11y`, `mcp`, `all`, or empty for 2-dep core). |
| `reinwright-version` | `""` | Optional PEP 440 version constraint for Reinwright (e.g. `==4.0.0` or `>=4.0.0,<5.0.0`). Empty installs latest. |
| `install-command` | `""` | Optional shell command run after installing Reinwright and before `playwright install --with-deps chromium` and pytest to install your project and test dependencies (e.g. `pip install -e . pytest-playwright pytest-asyncio` when tests use `pytest-playwright`'s `page` fixture or async tests). |
| `install-playwright` | `auto` | Run `playwright install --with-deps chromium`: `auto` (installs when `extras` includes `web`/`a11y`/`all`), `true`, or `false`. |
| `zero-trust` | `true` | Pass `--reinwright-zero-trust` to auto-attach invariants to Playwright `page` fixtures. |
| `trace` | `on-failure` | Playwright trace recording mode (`off`, `on-failure`, `all`). |
| `report-dir` | `.reinwright-report` | Directory for evidence, HTML5 report, SARIF 2.1.0, and summary Markdown. |
| `pytest-args` | `""` | Additional pytest flags (safely parsed with Python `shlex.split`, `shell=False`). |
| `comment-pr` | `true` | Post or update a single PR comment tagged with `<!-- reinwright-zero-trust-summary -->` (`continue-on-error: true` so read-only fork PR tokens do not fail the job). |
| `upload-sarif` | `true` | Upload `results.sarif` via `github/codeql-action/upload-sarif@v4` (authenticated with `token: ${{ inputs.github-token }}`, `continue-on-error: true` for fork PR safety). |
| `sarif-category` | `reinwright-zero-trust` | Category label passed to `github/codeql-action/upload-sarif@v4` (useful for matrix jobs). |
| `fail-on-error` | `true` | Exit non-zero if pytest or Zero-Trust invariants fail (report generation passes `--no-fail` so `fail-on-error: "false"` succeeds while still producing HTML/SARIF/summary artifacts). |
| `github-token` | `${{ github.token }}` | Token for PR comments and SARIF upload. |

### Outputs

| Output | Description |
| :--- | :--- |
| `passed` | `"true"` when pytest and Zero-Trust verification succeeded, else `"false"`. |
| `report-html` | Path to generated `<report-dir>/report.html`. |
| `sarif-path` | Path to generated `<report-dir>/results.sarif`. |
| `evidence-path` | Path to `<report-dir>/evidence.jsonl` or `evidence.json`. |
| `summary-markdown` | Path to `<report-dir>/summary.md`. |

---

## Security Hardening

- **Zero Script Injection:** All action inputs are passed into shell steps strictly via `env:` variables (never interpolated via `${{ inputs.* }}` inside `run:` blocks), and `pytest-args` is tokenized via Python `shlex.split` with `subprocess.run(..., shell=False)`.
- **Zero Secret Leakage:** Every evidence file, PR Markdown summary, and SARIF 2.1.0 alert is redacted through `reinwright.redaction` prior to upload.
