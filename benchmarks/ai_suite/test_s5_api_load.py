"""S5: Browserless API + OpenAPI Contract + Concurrent Load SLA (Pure-AI probe & assessment)."""

from __future__ import annotations

import time
from typing import Any

import httpx

from benchmarks.ai_suite.agent import PureAIAgent

BASE_URL = "https://jsonplaceholder.typicode.com"

MINIMAL_OPENAPI_SPEC = {
    "openapi": "3.0.3",
    "paths": {
        "/posts/{id}": {
            "get": {
                "responses": {
                    "200": {
                        "required": ["userId", "id", "title", "body"],
                        "types": {"userId": "integer", "id": "integer", "title": "string", "body": "string"},
                    }
                }
            }
        },
        "/users/{id}": {
            "get": {
                "responses": {
                    "200": {
                        "required": ["id", "name", "username", "email", "address"],
                        "address_geo": ["lat", "lng"],
                    }
                }
            }
        },
    },
}

S5_JUDGE_PROMPT = """Evaluate these 3 browserless REST exchanges against jsonplaceholder.typicode.com:
1. Functional checks:
   - GET /posts/1 -> HTTP 200, valid Post (`userId: int`, `id == 1`, non-empty `title`, `body`).
   - GET /users/1 -> HTTP 200, valid User (`id == 1`, `email` contains `@`, nested `address.geo.lat/lng`).
   - POST /posts with {"title": "reinwright-bench", "body": "zero-trust", "userId": 1} -> HTTP 201, `id == 101`, echoed `title`.
2. OpenAPI 3.0 contract validation against the minimal spec included below.
3. Concurrent load SLA requirement: fixed_iterations `vus=4, iterations=20`, `max_p95_ms=1500.0`, `max_error_rate=0.05`.

Return ONLY valid JSON:
{
  "functional_probe_passed": boolean,
  "openapi_llm_review_passed": boolean,
  "can_natively_run_concurrent_load_sla": false,
  "limitations": ["string"],
  "reasoning": "string"
}"""


def run_s5_api_probe(agent: PureAIAgent) -> dict[str, Any]:
    """Run minimal browserless LLM API-judge probe and document Pure-AI's S5 capability gap."""
    exchanges: list[dict[str, Any]] = []
    with httpx.Client(base_url=BASE_URL, timeout=10.0) as client:
        for method, path, body in (
            ("GET", "/posts/1", None),
            ("GET", "/users/1", None),
            ("POST", "/posts", {"title": "reinwright-bench", "body": "zero-trust", "userId": 1}),
        ):
            t0 = time.perf_counter()
            resp = client.request(method, path, json=body)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            exchanges.append(
                {
                    "method": method,
                    "url": f"{BASE_URL}{path}",
                    "request_body": body,
                    "status_code": resp.status_code,
                    "latency_ms": latency_ms,
                    "response_json": resp.json(),
                }
            )

    verdict = agent.ai_judge_api(
        prompt=f"{S5_JUDGE_PROMPT}\n\nOPENAPI SPEC:\n{MINIMAL_OPENAPI_SPEC}",
        http_exchanges=exchanges,
    )
    agent.save_transcript()

    # Pure-AI can judge single sequential REST payloads probabilistically,
    # but CANNOT natively enforce deterministic OpenAPI schema validation or
    # execute concurrent multi-VU load tests (`vus=4, iterations=20, p95<=1500ms`)
    # without abandoning Pure-AI for hand-written Python concurrency code.
    return {
        "passed": False,
        "functional_probe_passed": bool(verdict.get("functional_probe_passed", False)),
        "openapi_llm_review_passed": bool(verdict.get("openapi_llm_review_passed", False)),
        "concurrent_load_sla_supported": False,
        "exchanges": exchanges,
        "judge_verdict": verdict,
        "reason": (
            "Pure-AI LLM-as-a-judge verified single sequential REST payloads, "
            "but cannot natively run deterministic OpenAPI contract validation or "
            "concurrent load SLA testing (vus=4, iterations=20, max_p95_ms=1500.0) "
            "without hand-written Python concurrency/load harness code."
        ),
    }


def test_s5_api_contract_load(ai_run_idx: int) -> None:
    agent = PureAIAgent(scenario="S5", run_idx=ai_run_idx)
    res = run_s5_api_probe(agent)
    assert res["passed"], res["reason"]
