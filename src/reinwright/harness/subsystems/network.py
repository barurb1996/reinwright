"""Network expectations and route mocking subsystem."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from reinwright.exceptions import ReinwrightError
from reinwright.harness.evaluator import RegisteredNetworkRule
from reinwright.types import (
    MockRouteConfig,
    NetworkExpectation,
    NetworkRecord,
)

if TYPE_CHECKING:
    from reinwright.harness.assertions import AssertionHarness


def _schema_name(schema: Any) -> str | None:
    if schema is None:
        return None
    name = getattr(schema, "__name__", None)
    if isinstance(name, str) and name:
        return name
    return str(schema)


class NetworkSubsystem:
    """Lazily-instantiated network contract and route mocking subsystem."""

    def __init__(self, harness: AssertionHarness) -> None:
        self._harness = harness

    @property
    def records(self) -> list[NetworkRecord]:
        """Return all captured network records."""
        return self._harness.network_records

    @property
    def expectations(self) -> list[NetworkExpectation]:
        """Return all registered serializable network expectations."""
        return self._harness.network_expectations

    def expect_network(
        self,
        url_pattern: str,
        *,
        method: str | None = None,
        status: int | Iterable[int] | None = None,
        status_range: tuple[int, int] | None = None,
        request_schema: Any | None = None,
        response_schema: Any | None = None,
        request_validator: Callable[[Any], bool] | None = None,
        response_validator: Callable[[Any], bool] | None = None,
        predicate: Callable[[NetworkRecord], bool] | None = None,
        min_calls: int = 1,
        max_calls: int | None = None,
        min_count: int | None = None,
        max_count: int | None = None,
        max_duration_ms: float | None = None,
        description: str | None = None,
    ) -> AssertionHarness:
        """Register a deterministic HTTP network contract verified against real traffic."""
        resolved_min = min_count if min_count is not None else min_calls
        resolved_max = max_count if max_count is not None else max_calls

        exact_status: int | None = None
        resolved_range: tuple[int, int] | None = status_range
        allowed_statuses: tuple[int, ...] | None = None

        if isinstance(status, int) and not isinstance(status, bool):
            exact_status = status
        elif isinstance(status, range):
            if status.step == 1 and len(status) > 0:
                resolved_range = (status.start, status.stop - 1)
            else:
                allowed_statuses = tuple(status)
        elif isinstance(status, bool):
            raise TypeError(f"Expected HTTP status code(s), got bool: {status!r}")
        elif status is not None:
            allowed_statuses = tuple(int(code) for code in status)

        expectation = NetworkExpectation(
            description=description or "",
            url_pattern=url_pattern,
            method=method.upper() if method else None,
            status=exact_status,
            status_range=resolved_range,
            request_schema_name=_schema_name(request_schema),
            response_schema_name=_schema_name(response_schema),
            min_calls=resolved_min,
            max_calls=resolved_max,
            max_duration_ms=max_duration_ms,
        )
        rule = RegisteredNetworkRule(
            expectation=expectation,
            request_schema=request_schema,
            response_schema=response_schema,
            request_validator=request_validator,
            response_validator=response_validator,
            predicate=predicate,
            allowed_statuses=allowed_statuses,
        )
        with self._harness._lock:
            self._harness._network_expectations.append(expectation)
            self._harness._network_rules.append(rule)
        return self._harness

    def mock_network(
        self,
        url_pattern: str,
        *,
        method: str | None = None,
        status: int = 200,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        body: str | None = None,
        delay_ms: int = 0,
        abort: bool = False,
    ) -> AssertionHarness:
        """Register a deterministic route mock or abort rule on the active driver."""
        driver = self._harness._require_driver()
        mock_fn = getattr(driver, "mock_route", None)
        if not callable(mock_fn):
            raise ReinwrightError(
                f"Active BrowserDriver ({type(driver).__name__}) does not support mock_route()."
            )
        config = MockRouteConfig(
            url_pattern=url_pattern,
            method=method.upper() if method else None,
            status=status,
            headers=dict(headers) if headers else {},
            json_body=json_body,
            body=body,
            delay_ms=delay_ms,
            abort=abort,
        )
        mock_fn(config)
        return self._harness

    def clear_network_mocks(self) -> AssertionHarness:
        """Clear all registered route mocks on the active driver if supported."""
        driver = self._harness._require_driver()
        clear_fn = getattr(driver, "clear_routes", None)
        if callable(clear_fn):
            clear_fn()
        return self._harness


__all__ = ["NetworkSubsystem"]
