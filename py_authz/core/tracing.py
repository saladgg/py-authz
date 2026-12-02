"""
Optional OpenTelemetry tracing (DX3-20).

Install `py-authz[otel]` (the OpenTelemetry *API*) and configure an SDK
in your application; py-authz then emits spans for decisions, cache calls
and OpenFGA requests, and propagates W3C trace context to OpenFGA.
Without the package every helper here is a no-op.

User and object ids are never recorded as span attributes: traces often
go to backends with looser access control than logs.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator, Mapping, MutableMapping
from typing import Any

try:
    from opentelemetry import propagate, trace
    from opentelemetry.trace import SpanKind, Status, StatusCode
except ImportError:
    trace = None  # type: ignore[assignment]

TRACER_NAME = "py_authz"


def enabled() -> bool:
    """Whether the OpenTelemetry API is importable."""
    return trace is not None


class _NoopSpan:
    def set_attribute(self, key: str, value: Any) -> None:
        return None

    def record_exception(self, exc: BaseException) -> None:
        return None

    def set_status(self, *args: Any, **kwargs: Any) -> None:
        return None


_NOOP_SPAN = _NoopSpan()


@contextlib.contextmanager
def start_span(
    name: str,
    *,
    client: bool = False,
    attributes: Mapping[str, Any] | None = None,
    expected: tuple[type[BaseException], ...] = (),
) -> Iterator[Any]:
    """
    A span around the block (a no-op without OpenTelemetry). Exceptions
    are recorded on the span and re-raised, except `expected` ones (an
    `AuthorizationDenied` is an answer, not a failure). `None` attribute
    values are dropped.
    """
    if trace is None:
        yield _NOOP_SPAN
        return
    tracer = trace.get_tracer(TRACER_NAME)
    attrs = {k: v for k, v in (attributes or {}).items() if v is not None}
    with tracer.start_as_current_span(
        name,
        kind=SpanKind.CLIENT if client else SpanKind.INTERNAL,
        attributes=attrs,
        record_exception=False,
        set_status_on_exception=False,
    ) as span:
        try:
            yield span
        except expected:
            raise
        except BaseException as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, type(exc).__name__))
            raise


def inject_trace_context(headers: MutableMapping[str, str]) -> MutableMapping[str, str]:
    """Add `traceparent`/`tracestate` for the current span (no-op without
    OpenTelemetry or outside any span)."""
    if trace is not None:
        propagate.inject(headers)
    return headers
