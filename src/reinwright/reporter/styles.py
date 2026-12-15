"""Inline CSS stylesheet for the self-contained Reinwright HTML5 report."""

from __future__ import annotations

REPORT_CSS: str = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --text-muted: #475569;
  --header-bg: #0f172a;
  --header-text: #f8fafc;
  --accent: #2563eb;
  --pass-bg: #dcfce7;
  --pass-fg: #166534;
  --pass-border: #86efac;
  --fail-bg: #fee2e2;
  --fail-fg: #991b1b;
  --fail-border: #fca5a5;
  --zt-bg: #7f1d1d;
  --zt-fg: #fef2f2;
  --warn-bg: #fef3c7;
  --warn-fg: #92400e;
  --warn-border: #fcd34d;
  --neutral-bg: #e2e8f0;
  --neutral-fg: #334155;
  --code-bg: #f1f5f9;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
}
[data-theme="dark"] {
  --bg: #0b1120;
  --surface: #111827;
  --surface-alt: #1e293b;
  --border: #273449;
  --text: #f1f5f9;
  --text-muted: #94a3b8;
  --header-bg: #020617;
  --header-text: #f8fafc;
  --accent: #60a5fa;
  --pass-bg: rgba(22, 163, 74, 0.2);
  --pass-fg: #86efac;
  --pass-border: rgba(34, 197, 94, 0.35);
  --fail-bg: rgba(220, 38, 38, 0.22);
  --fail-fg: #fca5a5;
  --fail-border: rgba(248, 113, 113, 0.35);
  --zt-bg: #dc2626;
  --zt-fg: #ffffff;
  --warn-bg: rgba(217, 119, 6, 0.22);
  --warn-fg: #fcd34d;
  --warn-border: rgba(251, 191, 36, 0.35);
  --neutral-bg: #1e293b;
  --neutral-fg: #cbd5e1;
  --code-bg: #0f172a;
  --shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  font-size: 14px;
}
.mono, code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
code {
  background: var(--code-bg);
  padding: 1px 5px;
  border-radius: 4px;
  font-size: 12.5px;
}
.report-header {
  background: var(--header-bg);
  color: var(--header-text);
  padding: 24px 32px;
  border-bottom: 1px solid var(--border);
}
.header-inner {
  max-width: 1360px;
  margin: 0 auto;
}
.header-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.brand-title {
  margin: 0;
  font-size: 22px;
  font-weight: 700;
  letter-spacing: -0.02em;
}
.zt-pill {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  padding: 4px 10px;
  border-radius: 999px;
  background: rgba(59, 130, 246, 0.22);
  color: #93c5fd;
  border: 1px solid rgba(147, 197, 253, 0.35);
}
.header-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 18px;
  margin-top: 10px;
  font-size: 12.5px;
  color: #cbd5e1;
}
.theme-btn {
  background: rgba(255, 255, 255, 0.1);
  color: #f8fafc;
  border: 1px solid rgba(255, 255, 255, 0.22);
  border-radius: 6px;
  padding: 6px 12px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.theme-btn:hover { background: rgba(255, 255, 255, 0.18); }
.container {
  max-width: 1360px;
  margin: 0 auto;
  padding: 24px 32px 64px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
  box-shadow: var(--shadow);
}
.kpi-label {
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  font-weight: 600;
}
.kpi-value {
  font-size: 24px;
  font-weight: 700;
  margin-top: 4px;
}
.kpi-pass .kpi-value { color: var(--pass-fg); }
.kpi-fail .kpi-value { color: var(--fail-fg); }
.kpi-skip .kpi-value { color: var(--warn-fg); }
.kpi-zt .kpi-value { color: #dc2626; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 18px;
}
.filter-group {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.filter-btn {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 6px 14px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.filter-btn.active {
  background: var(--accent);
  color: #ffffff;
  border-color: var(--accent);
}
.search-input {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 12px;
  min-width: 240px;
  font-size: 13px;
}
.test-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  margin-bottom: 16px;
  box-shadow: var(--shadow);
  overflow: hidden;
}
.test-card.status-failed {
  border-left: 4px solid #dc2626;
}
.test-card.status-passed {
  border-left: 4px solid #16a34a;
}
.test-card.status-skipped {
  border-left: 4px solid #d97706;
}
.test-card-summary {
  list-style: none;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 16px 20px;
  cursor: pointer;
  background: var(--surface);
  user-select: none;
}
.test-card-summary::-webkit-details-marker { display: none; }
.test-card[open] .test-card-summary {
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}
.test-title-group {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.test-name {
  font-size: 15px;
  font-weight: 700;
}
.test-kpis {
  display: flex;
  gap: 14px;
  font-size: 12.5px;
  color: var(--text-muted);
}
.test-card-body {
  padding: 20px;
}
.badge {
  display: inline-block;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  padding: 3px 9px;
  border-radius: 999px;
  text-transform: uppercase;
  white-space: nowrap;
}
.badge-pass { background: var(--pass-bg); color: var(--pass-fg); border: 1px solid var(--pass-border); }
.badge-fail { background: var(--fail-bg); color: var(--fail-fg); border: 1px solid var(--fail-border); }
.badge-zt { background: var(--zt-bg); color: var(--zt-fg); border: 1px solid #ef4444; }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--warn-border); }
.badge-neutral { background: var(--neutral-bg); color: var(--neutral-fg); }
.error-banner {
  background: var(--fail-bg);
  color: var(--fail-fg);
  border: 1px solid var(--fail-border);
  border-radius: 8px;
  padding: 12px 16px;
  margin-bottom: 18px;
}
.error-banner-title {
  font-weight: 700;
  margin-bottom: 6px;
}
.error-banner ul {
  margin: 0;
  padding-left: 18px;
}
.skip-banner {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid var(--warn-border);
  border-radius: 8px;
  padding: 12px 16px;
  margin-bottom: 18px;
}
.evidence-section {
  margin-bottom: 24px;
}
.evidence-section:last-child { margin-bottom: 0; }
.section-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin-bottom: 10px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--border);
}
.section-header h3 {
  margin: 0;
  font-size: 14.5px;
  font-weight: 700;
}
.section-meta {
  font-size: 12px;
  color: var(--text-muted);
}
.goals-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.goals-list li {
  display: flex;
  align-items: baseline;
  gap: 10px;
  background: var(--surface-alt);
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
}
.goal-idx {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 20px;
  height: 20px;
  border-radius: 999px;
  background: var(--accent);
  color: #ffffff;
  font-size: 11px;
  font-weight: 700;
  flex-shrink: 0;
}
.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
}
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.data-table th {
  text-align: left;
  background: var(--surface-alt);
  color: var(--text-muted);
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
.data-table td {
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
.data-table tr:last-child td { border-bottom: none; }
.row-fail { background: rgba(220, 38, 38, 0.06); }
.row-warn { background: rgba(217, 119, 6, 0.06); }
.cell-wrap {
  word-break: break-word;
  max-width: 420px;
}
.cat-pill, .method-pill, .contract-pill, .chip {
  display: inline-block;
  font-size: 11.5px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--text);
}
.contract-pill {
  background: rgba(37, 99, 235, 0.12);
  border-color: rgba(37, 99, 235, 0.35);
  color: var(--accent);
  margin: 1px 2px;
}
.error-box {
  background: var(--fail-bg);
  color: var(--fail-fg);
  border: 1px solid var(--fail-border);
  border-radius: 8px;
  padding: 10px 14px;
  margin-bottom: 8px;
}
.error-box ul { margin: 6px 0 0; padding-left: 18px; }
.timeline {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.step-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  background: var(--surface);
}
.step-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  background: var(--surface-alt);
  border-bottom: 1px solid var(--border);
}
.step-header-left {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.step-num {
  font-weight: 800;
  font-size: 13px;
  color: var(--text-muted);
}
.action-badge {
  font-size: 11px;
  font-weight: 800;
  padding: 2px 8px;
  border-radius: 6px;
  background: #1d4ed8;
  color: #ffffff;
  letter-spacing: 0.04em;
}
.action-done { background: #15803d; }
.action-fail { background: #b91c1c; }
.action-fill, .action-type { background: #6d28d9; }
.action-navigate { background: #0f766e; }
.action-wait, .action-scroll { background: #475569; }
.step-duration { font-size: 12px; color: var(--text-muted); }
.step-body {
  display: grid;
  grid-template-columns: 1fr minmax(260px, 420px);
  gap: 16px;
  padding: 14px;
  align-items: start;
}
@media (max-width: 860px) {
  .step-body { grid-template-columns: 1fr; }
}
.step-url {
  font-size: 12px;
  color: var(--text-muted);
  word-break: break-all;
  margin-bottom: 8px;
}
.arrow { color: var(--accent); font-weight: 700; }
.step-params, .step-reason {
  margin-bottom: 6px;
  font-size: 13px;
}
.param-label {
  font-weight: 600;
  color: var(--text-muted);
}
.masked-val {
  letter-spacing: 0.12em;
  font-weight: 700;
}
.step-error, .inline-error {
  margin-top: 6px;
  padding: 6px 10px;
  border-radius: 6px;
  background: var(--fail-bg);
  color: var(--fail-fg);
  border: 1px solid var(--fail-border);
  font-size: 12.5px;
}
.step-shot-wrap {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.shot-tabs {
  display: flex;
  gap: 6px;
}
.shot-tab {
  font-size: 11.5px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text);
  cursor: pointer;
}
.shot-tab.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
.shot-stage {
  position: relative;
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  background: #020617;
  cursor: zoom-in;
}
.step-shot {
  display: block;
  width: 100%;
  height: auto;
}
.action-overlay {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
}
.zoom-hint {
  position: absolute;
  right: 8px;
  bottom: 8px;
  font-size: 11px;
  font-weight: 600;
  background: rgba(15, 23, 42, 0.78);
  color: #f8fafc;
  padding: 2px 7px;
  border-radius: 4px;
  opacity: 0.85;
}
.json-pre {
  margin: 0;
  padding: 8px 10px;
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 12px;
  max-height: 240px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.payload-details summary {
  cursor: pointer;
  color: var(--accent);
  font-weight: 600;
  font-size: 12.5px;
}
.payload-grid {
  margin-top: 8px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 260px;
}
.payload-block strong {
  display: block;
  font-size: 11.5px;
  margin-bottom: 4px;
  color: var(--text-muted);
}
.muted { color: var(--text-muted); }
.small { font-size: 11.5px; }
.empty-state {
  color: var(--text-muted);
  font-style: italic;
  margin: 8px 0;
}
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(2, 6, 23, 0.86);
  display: none;
  align-items: center;
  justify-content: center;
  padding: 24px;
  z-index: 9999;
}
.modal-backdrop.open { display: flex; }
.modal-content {
  max-width: 94vw;
  max-height: 92vh;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
}
.modal-caption { font-weight: 700; font-size: 13.5px; }
.modal-close {
  background: var(--surface-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 4px 10px;
  font-weight: 700;
  cursor: pointer;
}
.modal-stage {
  position: relative;
  overflow: auto;
  max-height: calc(90vh - 70px);
  border-radius: 8px;
  background: #020617;
}
.modal-stage img {
  display: block;
  max-width: 100%;
  height: auto;
}
.footer {
  margin-top: 32px;
  text-align: center;
  font-size: 12px;
  color: var(--text-muted);
}
/* HTML5 v2 Dynamic Tabs & Pillar Panels */
.card-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 18px 0 14px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--border);
}
.card-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: var(--surface-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 6px 12px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.card-tab-btn:hover {
  border-color: var(--accent);
}
.card-tab-btn.active {
  background: var(--accent);
  color: #ffffff;
  border-color: var(--accent);
}
.tab-count {
  font-size: 11px;
  font-weight: 700;
  padding: 1px 6px;
  border-radius: 999px;
  background: rgba(15, 23, 42, 0.14);
}
.card-tab-btn.active .tab-count {
  background: rgba(255, 255, 255, 0.24);
  color: #ffffff;
}
.card-tab-panel {
  display: none;
}
.card-tab-panel.active {
  display: block;
}
.cache-badge {
  background: rgba(14, 165, 233, 0.16);
  color: #0369a1;
  border: 1px solid rgba(14, 165, 233, 0.4);
}
[data-theme="dark"] .cache-badge {
  color: #7dd3fc;
}
.healed-badge {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid var(--warn-border);
}
.rw-svg-chart {
  display: block;
  width: 100%;
  height: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
  margin-bottom: 14px;
}
.vital-report-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  margin-bottom: 12px;
  background: var(--surface-alt);
}
.vital-url {
  font-size: 12px;
  font-weight: 600;
  color: var(--text-muted);
  margin-bottom: 10px;
  word-break: break-all;
}
.vitals-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 8px;
}
.vital-tile {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
}
.vital-label {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  color: var(--text-muted);
  margin-bottom: 4px;
}
.vital-val {
  font-size: 13px;
  font-weight: 700;
}
.visual-diff-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
}
.visual-diff-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px;
  background: var(--surface-alt);
}
.visual-diff-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
.cost-kpi-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}
.audit-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  margin-bottom: 12px;
  background: var(--surface);
}
.audit-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}
.pill-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
}
"""

__all__ = ["REPORT_CSS"]
