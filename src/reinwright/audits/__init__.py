"""Deterministic accessibility (WCAG), security, and Core Web Vitals audits."""

from __future__ import annotations

from reinwright.audits.a11y import (
    arun_a11y_audit,
    evaluate_axe_results,
    run_a11y_audit,
)
from reinwright.audits.security import (
    DEFAULT_HTTPONLY_EXEMPT_COOKIES,
    REQUIRED_SECURITY_HEADERS,
    audit_cookies,
    audit_cors_headers,
    audit_mixed_content,
    audit_security_headers,
    mask_secret_match,
    run_security_audit,
    scan_secrets,
)
from reinwright.audits.web_vitals import (
    DEFAULT_MAX_CLS,
    DEFAULT_MAX_INP_MS,
    DEFAULT_MAX_LCP_MS,
    DEFAULT_MAX_TTFB_MS,
    WEB_VITALS_JS,
    WebVitalsSLAResult,
    collect_web_vitals,
    compute_cls_session_window,
    compute_inp_p98,
    compute_ttfb_ms,
    evaluate_web_vitals,
    parse_web_vitals,
)

__all__ = [
    "DEFAULT_HTTPONLY_EXEMPT_COOKIES",
    "DEFAULT_MAX_CLS",
    "DEFAULT_MAX_INP_MS",
    "DEFAULT_MAX_LCP_MS",
    "DEFAULT_MAX_TTFB_MS",
    "REQUIRED_SECURITY_HEADERS",
    "WEB_VITALS_JS",
    "WebVitalsSLAResult",
    "arun_a11y_audit",
    "audit_cookies",
    "audit_cors_headers",
    "audit_mixed_content",
    "audit_security_headers",
    "collect_web_vitals",
    "compute_cls_session_window",
    "compute_inp_p98",
    "compute_ttfb_ms",
    "evaluate_axe_results",
    "evaluate_web_vitals",
    "mask_secret_match",
    "parse_web_vitals",
    "run_a11y_audit",
    "run_security_audit",
    "scan_secrets",
]
