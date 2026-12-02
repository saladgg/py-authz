# DX3-20: optional OpenTelemetry tracing

**Status:** shipped (batch 5, 2026-12-02).

## Goal

A slow request should show *where* the authorization time went: the
cache, OpenFGA, or the audit sink. That trace should continue into
OpenFGA's own spans (OpenFGA emits OTel traces), with no cost for users
who don't trace.

## Design

- **Extra:** `py-authz[otel]` installs `opentelemetry-api` only. The
  application owns the SDK, exporter and sampling, as the OTel
  library guidelines recommend.
- **`py_authz/core/tracing.py`** provides `start_span(name, kind=,
  attributes=)` and `inject_trace_context(headers)`.
  - If `opentelemetry` isn't importable, both are no-ops, using a
    `nullcontext` and no allocations beyond that. The library never
    imports OTel at module load.
  - With the API installed but no SDK configured, OTel's own no-op
    tracer applies. That is cheap.
- **Spans** (tracer name `py_authz`):

  | Span | Where | Attributes |
  | --- | --- | --- |
  | `py_authz.enforce` | `AuthzEngine.enforce` | `py_authz.relation`, `py_authz.object_type`, `py_authz.cache_hit`, `py_authz.allowed`, `py_authz.tenant_id` |
  | `py_authz.bulk_enforce` | `AuthzEngine.bulk_enforce` | `py_authz.batch_size` |
  | `py_authz.list_objects` | `AuthzEngine.list_objects` | relation, type, `py_authz.result_count` |
  | `py_authz.cache.get` / `.set` | engine cache helpers | `py_authz.cache_hit` on get |
  | `OpenFGA <METHOD> <route>` (CLIENT) | `OpenFGAClient._request`, once per logical call including retries | `http.request.method`, `url.template`, `server.address`, `openfga.store_id`, `http.response.status_code`, `py_authz.retries` |

  The route uses `{store_id}` as a placeholder, so span names stay
  low-cardinality. Errors are recorded with `record_exception` and an
  ERROR status. A denial is a normal result, not an error.
- **Identities:** user ids are **not** span attributes. Traces are often
  exported to third-party backends with weaker access control than logs.
  Object type and relation are enough to group slow checks. Object ids
  are left out for the same reason.
- **Propagation:** the client injects `traceparent`/`tracestate` from the
  current span into every OpenFGA request, using OTel's global
  propagator, so OpenFGA's server spans join the trace.
  `opentelemetry-instrumentation-httpx` is compatible: it adds its own
  child span and re-injects, and the header then points at its span.
- **Control plane:** `CONTROL_PLANE_OTEL=true` calls
  `FastAPIInstrumentor.instrument_app(app)`
  (`opentelemetry-instrumentation-fastapi`, installed by the operator).
  If the package is missing, startup fails with a `ConfigurationError`
  naming it, rather than silently not tracing. Metrics stay with REL3-24
  (Prometheus).

## Not doing

- A bundled SDK or exporter configuration: that is the application's
  choice.
- OTel metrics: `PrometheusMetrics` already covers metrics, and a second
  metrics path would double-count.
