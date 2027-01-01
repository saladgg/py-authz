import asyncio
import inspect
import json
import logging
import time
from collections.abc import Collection
from datetime import datetime
from typing import NamedTuple

import anyio

from py_authz.audit.types import AuditEvent
from py_authz.cache.base import BaseCache
from py_authz.core.context import get_request_id
from py_authz.core.exceptions import (
    AuthorizationDenied,
    InvalidAuthzRequest,
    UpstreamRequestRejected,
)
from py_authz.core.logging import logger
from py_authz.core.protocols import FGAClientProtocol
from py_authz.core.tracing import start_span
from py_authz.core.types import (
    AuthzExplanation,
    AuthzRequest,
    BulkAuthzResult,
    Consistency,
    ContextualTuple,
    Identity,
)
from py_authz.utils.breaker import CircuitBreaker


class _CacheToken(NamedTuple):
    """The cache's state when a check started. A result is cached only if
    nothing has been invalidated since."""

    generation: int
    version: str | None
    #: False when the cache is failing: don't try to store the result.
    writable: bool = True


class AuthzEngine:
    """
    Core authorization engine responsible for enforcing access control.

    This class orchestrates:
        - Authorization checks via OpenFGA
        - Caching for performance
        - Validation of incoming requests

    It is the central component of the py-authz library.
    """

    def __init__(
        self,
        fga_client: FGAClientProtocol,
        cache: BaseCache | None = None,
        *,
        raise_on_denied: bool = False,
        audit_logger=None,
        metrics=None,
        cache_namespace: str | None = None,
        max_background_audit_tasks: int = 1000,
        tenant_id: str | None = None,
        cache_ttl: int = 60,
        invalidate_identity_on_write: bool = False,
        principal_types: Collection[str] = ("user", "service_account"),
        cache_breaker: CircuitBreaker | None = None,
    ):
        """
        Initialize the authorization engine.

        Args:
            fga_client (FGAClientProtocol):
                Client used to communicate with OpenFGA — any object
                implementing `check`/`list_objects`/`write_tuples`/
                `store_id` (structurally, per `FGAClientProtocol`; no
                inheritance required). `OpenFGAClient` and
                `testkit.InMemoryFGAClient` both satisfy this.

            cache (Optional[BaseCache]):
                Optional cache backend.

            raise_on_denied (bool):
                Default behavior when `enforce()`'s own `raise_on_denied`
                argument isn't given: if True, raises AuthorizationDenied
                instead of returning False.

            audit_logger:
                Save audit logs

            metrics:
                Optional object implementing `incr(name, amount=1)` /
                `observe(name, value)` (see `core/metrics.py:Metrics`, or
                pass the module-level `metrics` singleton from there).
                When given, `enforce()` records check/cache-hit/allowed/
                denied counters and check-duration observations. `None`
                (the default) records nothing — this is an optional,
                explicitly-injected dependency like `cache`/`audit_logger`,
                not a hardwired global.

            cache_namespace (Optional[str]):
                Prefix mixed into every cache key this engine computes.
                Required whenever a `cache` backend might ever be shared
                by more than one `AuthzEngine`/OpenFGA store — e.g. one
                Redis instance shared across `MultiTenantAuthz` tenants.
                Without it, two engines pointed at different stores but
                sharing one cache would read back each other's cached
                authorization decisions for any identity/action/resource
                triple that happens to match across tenants. Pass the
                tenant's `store_id` (or equivalent). `None` (the default)
                is fine for a single, standalone engine that owns its
                cache outright.

            max_background_audit_tasks (int):
                Upper bound on concurrently in-flight background audit
                writes (see `_dispatch_audit_event`). Previously
                unbounded: if the audit sink hangs (rather than failing
                fast) under sustained load, every `enforce()` call spawns
                one more never-completing task, growing process memory
                without bound for as long as the outage lasts. Once this
                many writes are in flight, a new one is dropped (logged as
                a warning) rather than queued indefinitely — audit writes
                are already documented as best-effort, not guaranteed
                delivery (see REL2-4).

            tenant_id (Optional[str]):
                The tenant this engine serves, recorded as
                `AuditEvent.tenant_id` (ARCH3-16). `MultiTenantAuthz` sets
                it; leave it `None` for a standalone engine. The store id
                is recorded separately, as `AuditEvent.store_id`.

            cache_ttl (int):
                Seconds a cached decision lives (default 60).

            invalidate_identity_on_write (bool):
                When True, `Authz.grant`/`revoke` drop *every* cached
                decision for the written identity (`invalidate_identity`),
                not only the exact (identity, relation, resource) entry.
                That covers relations implied through the model (granting
                `owner` makes a cached `viewer: false` stale). Needs a
                cache with `delete_by_prefix` (`InMemoryCache`,
                `RedisCache`), and costs a keyspace scan per write on
                Redis, so it's off by default. Other processes still see
                stale entries until `cache_ttl` expires. A write whose
                subject isn't a principal (a group's members, a parent
                folder) purges the whole namespace instead.

            principal_types (Collection[str]):
                Subject types that are only ever the one being checked.
                A changed tuple whose subject has any other type (say
                `folder:x` as the `parent` of a document) can change
                anyone's access, so bulk invalidation purges the whole
                namespace for it. Add your own types if your principals
                aren't `user:`/`service_account:`.

            cache_breaker (Optional[CircuitBreaker]):
                Decides when to stop trying a failing cache (by default
                after 3 failures in a row, then once every 5 seconds).
                Share one between engines that share a cache.
        """
        self.fga_client = fga_client
        self.tenant_id = tenant_id
        self.cache_ttl = cache_ttl
        self.invalidate_identity_on_write = invalidate_identity_on_write
        self.principal_types = frozenset(principal_types)
        self.cache = cache
        self._cache_breaker = cache_breaker or CircuitBreaker()
        self.raise_on_denied = raise_on_denied
        self.audit_logger = audit_logger
        self.metrics = metrics
        self.cache_namespace = cache_namespace
        self.max_background_audit_tasks = max_background_audit_tasks
        self._background_audit_tasks: set[asyncio.Task] = set()
        #: In-flight upstream `check()` calls, keyed by scoped cache key —
        #: lets concurrent `enforce()` calls that miss the cache on the
        #: *same* key share one OpenFGA round trip instead of each issuing
        #: their own (a "cache stampede" right after a flush/restart, or
        #: the instant a hot key's TTL expires — see REL2-6).
        #: The token is part of the key, so a check made after an
        #: invalidation never joins one that started before it.
        self._inflight_checks: dict[tuple[str, _CacheToken], asyncio.Task[bool]] = {}
        #: Goes up on every invalidation made through this engine.
        self._generation = 0
        #: Flipped off the first time the server answers 404 to
        #: `/batch-check` (OpenFGA < 1.8); `bulk_enforce` then fans out.
        self._batch_check_supported = True

    def _extract_path(self, explanation_data) -> list[str] | None:
        """
        Extract readable path from OpenFGA explanation.
        """
        if not explanation_data:
            return None

        # `OpenFGAClient.explain()` returns `{"path": [...]}` (ARCH3-8).
        if isinstance(explanation_data, dict) and isinstance(explanation_data.get("path"), list):
            return [str(step) for step in explanation_data["path"]]

        # Any other client-specific shape: keep it readable, as before.
        try:
            return [str(explanation_data)]
        except Exception:
            return None

    def _scoped_cache_key(self, request: AuthzRequest) -> str:
        """Apply `cache_namespace` (see `__init__`) to `request`'s cache key."""
        key = request.cache_key()
        return f"{self.cache_namespace}:{key}" if self.cache_namespace else key

    async def invalidate(self, request: AuthzRequest):
        if self.cache:
            self._generation += 1
            await self.cache.delete(self._scoped_cache_key(request))

    async def invalidate_identity(self, identity_id: str) -> None:
        """
        Drop every cached decision for `identity_id` in this engine's
        namespace. Falls back to clearing the whole cache when the backend
        has no `delete_by_prefix`.
        """
        if not self.cache:
            return
        self._generation += 1
        prefix = AuthzRequest.identity_prefix(identity_id)
        if self.cache_namespace:
            prefix = f"{self.cache_namespace}:{prefix}"
        delete_by_prefix = getattr(self.cache, "delete_by_prefix", None)
        if delete_by_prefix is not None:
            await delete_by_prefix(prefix)
        else:
            await self.cache.clear()

    async def purge_cache(self) -> None:
        """
        Drop every cached decision in this engine's namespace (all of the
        cache when it has none) — e.g. after a model change (ARCH3-12).
        Clears the whole cache when the backend has no `delete_by_prefix`.
        """
        if not self.cache:
            return
        self._generation += 1
        delete_by_prefix = getattr(self.cache, "delete_by_prefix", None)
        if self.cache_namespace and delete_by_prefix is not None:
            await delete_by_prefix(f"{self.cache_namespace}:")
        else:
            await self.cache.clear()

    async def invalidate_subjects(self, subjects: Collection[str]) -> None:
        """
        Drop the decisions that changed tuples with these subjects can
        affect: a principal's own entries, or the whole namespace if any
        subject is a userset (`group:eng#member`), a wildcard (`user:*`)
        or another object (`folder:x`), since those can change anyone's
        access. See `principal_types` in `__init__`.
        """
        if not all(self._is_principal(subject) for subject in subjects):
            await self.purge_cache()
            return
        delete_by_prefixes = getattr(self.cache, "delete_by_prefixes", None)
        if len(subjects) > 1 and delete_by_prefixes is not None:
            # One pass over the keys, however many subjects there are.
            self._generation += 1
            namespace = f"{self.cache_namespace}:" if self.cache_namespace else ""
            await delete_by_prefixes(
                [namespace + AuthzRequest.identity_prefix(s) for s in subjects]
            )
            return
        for subject in subjects:
            await self.invalidate_identity(subject)

    def _is_principal(self, subject: str) -> bool:
        type_name, _, subject_id = subject.partition(":")
        return type_name in self.principal_types and subject_id != "*" and "#" not in subject

    async def enforce(
        self,
        request: AuthzRequest,
        *,
        raise_on_denied: bool | None = None,
    ) -> bool:
        """
        Enforce an authorization decision.

        Args:
            request (AuthzRequest):
                The authorization request.

            raise_on_denied (Optional[bool]):
                Per-call override of the engine's own `raise_on_denied`
                default. `None` (the default) uses the engine's default;
                pass `True`/`False` explicitly to override it for just
                this call. This is what lets `Authz.require()` request
                raise-on-denied behavior without mutating the (possibly
                shared, concurrently-used) engine's own state — see
                `Authz.require()`.

        Returns:
            bool:
                True if access is allowed, False otherwise.

        Raises:
            InvalidAuthzRequest:
                If the request is malformed.

            AuthorizationDenied:
                If access is denied and raise_on_denied resolves to True.
        """
        with start_span(
            "py_authz.enforce",
            attributes={
                "py_authz.relation": request.action,
                "py_authz.object_type": getattr(request.resource, "type", None),
                "py_authz.tenant_id": self.tenant_id,
            },
            expected=(AuthorizationDenied, InvalidAuthzRequest),
        ) as span:
            return await self._enforce(request, raise_on_denied=raise_on_denied, span=span)

    async def _enforce(self, request: AuthzRequest, *, raise_on_denied: bool | None, span) -> bool:

        self._validate_request(request)

        effective_raise_on_denied = (
            self.raise_on_denied if raise_on_denied is None else raise_on_denied
        )

        start = time.time()
        cache_key = self._scoped_cache_key(request)
        cacheable = request.is_cacheable()

        # -------------------------------------------------
        # 1. Check cache (skipped when per-request state is present)
        # -------------------------------------------------
        cache_hit = False
        cache_ok = True

        if self.cache and request.reads_cache():
            cached, cache_ok = await self._cache_get(cache_key)

            if cached is not None:
                cache_hit = True
                span.set_attribute("py_authz.cache_hit", True)
                span.set_attribute("py_authz.allowed", bool(cached))
                duration = (time.time() - start) * 1000

                # Building/serializing this payload has a real cost
                # (attribute lookups, `json.dumps`) on a hot path meant to
                # run on every authorization decision — skip it entirely
                # when INFO logging is disabled and nothing would consume
                # the result (see REL2-16).
                if logger.isEnabledFor(logging.INFO):
                    logger.info(
                        json.dumps(
                            {
                                "event": "authz_check",
                                "request_id": get_request_id(),
                                "tenant": getattr(self.fga_client, "store_id", None),
                                "user": request.identity.id,
                                "relation": request.action,
                                "resource": request.resource.to_fga_object(),
                                "allowed": cached,
                                "cache_hit": True,
                                "latency_ms": round(duration, 2),
                            }
                        )
                    )

                self._record_metrics(allowed=cached, cache_hit=True, duration_ms=duration)
                self._audit_decision(request, cached, cache_hit=True)

                return self._handle_result(
                    cached, request, raise_on_denied=effective_raise_on_denied
                )

        # -------------------------------------------------
        # 2. Call OpenFGA (coalescing concurrent misses on the same key —
        #    see REL2-6) and cache the result (3.)
        # -------------------------------------------------
        contextual = (
            [t.to_fga() for t in request.contextual_tuples] if request.contextual_tuples else None
        )
        allowed = await self._check_upstream(
            request, cache_key, cacheable, contextual, cache_ok=cache_ok
        )
        span.set_attribute("py_authz.cache_hit", False)
        span.set_attribute("py_authz.allowed", bool(allowed))

        duration = (time.time() - start) * 1000

        # -------------------------------------------------
        # 4. Logging (AFTER decision)
        # -------------------------------------------------
        # Same guard as the cache-hit branch above (REL2-16) — this line
        # runs on every uncached/live-checked `enforce()` call, so skip
        # building/serializing the payload when INFO logging is disabled.
        if logger.isEnabledFor(logging.INFO):
            logger.info(
                json.dumps(
                    {
                        "event": "authz_check",
                        "request_id": get_request_id(),
                        "tenant": getattr(self.fga_client, "store_id", None),
                        "user": request.identity.id,
                        "relation": request.action,
                        "resource": request.resource.to_fga_object(),
                        "allowed": allowed,
                        "cache_hit": cache_hit,
                        "latency_ms": round(duration, 2),
                    }
                )
            )

        self._record_metrics(allowed=allowed, cache_hit=cache_hit, duration_ms=duration)

        # -------------------------------------------------
        # 5. Return / raise
        # -------------------------------------------------

        self._audit_decision(request, allowed, cache_hit=cache_hit)
        return self._handle_result(allowed, request, raise_on_denied=effective_raise_on_denied)

    async def _check_upstream(
        self,
        request: AuthzRequest,
        cache_key: str,
        cacheable: bool,
        contextual: list[dict] | None,
        *,
        cache_ok: bool,
    ) -> bool:
        """
        Call OpenFGA and cache the result — but if another `enforce()`
        call is already doing exactly that for this same `cache_key`,
        await its result instead of issuing a redundant upstream call
        (see REL2-6).

        Only coalesced when caching actually applies (`cacheable` and
        `self.cache` configured); an uncacheable request (ABAC context/
        contextual tuples) or a cacheless engine always calls through
        directly, since there's no shared key to coalesce on.
        """
        if not (self.cache and cacheable):
            return await self.fga_client.check(
                user=request.identity.id,
                relation=request.action,
                object=request.resource.to_fga_object(),
                contextual_tuples=contextual,
                context=request.context,
                **self._consistency_kwargs(request),
            )
        token = await self._cache_token(cache_ok)
        if not request.reads_cache():
            # HIGHER_CONSISTENCY (DX3-19): don't join an in-flight check
            # that may have started before the caller's write.
            return await self._check_and_cache(request, cache_key, contextual, token)

        # Every await on the shared task is shielded (REL3-1): the task is
        # shared by every coalesced caller, so cancelling one caller (a
        # client disconnect, a request timeout) must cancel only that
        # caller's wait — never the upstream check the others are still
        # waiting on. Without the shield, one disconnect fanned a
        # `CancelledError` (a `BaseException`, so it escaped both
        # `except AuthzError` and the `fail_open` policy) out to every
        # unrelated request sharing the key.
        inflight_key = (cache_key, token)
        existing = self._inflight_checks.get(inflight_key)
        if existing is not None:
            return await asyncio.shield(existing)

        task = asyncio.ensure_future(self._check_and_cache(request, cache_key, contextual, token))
        self._inflight_checks[inflight_key] = task

        def _forget(done: asyncio.Future) -> None:
            # The task removes its own entry when it finishes, not the
            # owning caller — so an owner cancelled mid-flight doesn't
            # evict an entry that other callers are still coalescing on.
            # Only remove it if it's still the current one: a newer task
            # installed after this one finished must never be evicted.
            if self._inflight_checks.get(inflight_key) is done:
                del self._inflight_checks[inflight_key]
            # Retrieve the exception so an owner-less failure (every
            # caller cancelled) doesn't log "exception was never
            # retrieved"; the callers that are still waiting get it
            # through their own shielded await.
            if not done.cancelled():
                done.exception()

        task.add_done_callback(_forget)
        return await asyncio.shield(task)

    async def _check_and_cache(
        self,
        request: AuthzRequest,
        cache_key: str,
        contextual: list[dict] | None,
        token: _CacheToken,
    ) -> bool:
        # Only ever called by `_check_upstream()` after it has already
        # confirmed `self.cache` is configured. Type-narrowing invariant,
        # not a security boundary — noqa'd rather than widening the
        # `S101` per-file-ignore to non-test code (see SEC2-8).
        assert self.cache is not None  # noqa: S101

        allowed = await self.fga_client.check(
            user=request.identity.id,
            relation=request.action,
            object=request.resource.to_fga_object(),
            contextual_tuples=contextual,
            context=request.context,
            **self._consistency_kwargs(request),
        )
        await self._cache_set(cache_key, allowed, token)
        return allowed

    @staticmethod
    def _consistency_kwargs(request: AuthzRequest) -> dict:
        """`consistency=` only when set, so FGA clients that predate it
        (custom ones, older fakes) keep working (DX3-19)."""
        return {"consistency": request.consistency} if request.consistency else {}

    async def _cache_token(self, cache_ok: bool) -> _CacheToken:
        """Read before asking OpenFGA; see `_CacheToken`. `cache_ok` is
        False when this request's cache read just failed, so it doesn't
        wait for the same timeout again."""
        generation = self._generation
        if not cache_ok:
            return _CacheToken(generation, None, writable=False)
        # Optional: a cache that isn't a `BaseCache` may not have it.
        read_version = getattr(self.cache, "version", None)
        if read_version is None:
            return _CacheToken(generation, None)
        if not self._cache_breaker.allow():
            return _CacheToken(generation, None, writable=False)
        try:
            version = await read_version()
            self._cache_breaker.success()
            return _CacheToken(generation, version)
        except Exception:
            self._cache_failed()
            logger.exception(
                json.dumps({"event": "cache_version_failed", "request_id": get_request_id()})
            )
            return _CacheToken(generation, None, writable=False)

    def _cache_failed(self) -> None:
        if self._cache_breaker.failure():
            if self.metrics:
                self.metrics.incr("authz_cache_suspended_total")
            logger.warning(
                json.dumps(
                    {"event": "cache_suspended", "retry_every_s": self._cache_breaker.cooldown}
                )
            )

    async def _cache_get(self, cache_key: str) -> tuple[bool | None, bool]:
        """Returns the cached decision, and whether the cache answered.

        The cache is advisory, never load-bearing: a Redis blip must
        degrade to a real OpenFGA check, not turn a pure performance
        optimization into an outage for every check (DX2-4 — the same
        failure class SEC-3/SEC-1 fixed for audit logging and Keycloak
        key rotation)."""
        assert self.cache is not None  # noqa: S101 — callers check first
        if not self._cache_breaker.allow():
            return None, False
        try:
            with start_span("py_authz.cache.get") as span:
                value = await self.cache.get(cache_key)
                span.set_attribute("py_authz.cache_hit", value is not None)
                self._cache_breaker.success()
                return value, True
        except Exception:
            self._cache_failed()
            logger.exception(
                json.dumps(
                    {
                        "event": "cache_get_failed",
                        "request_id": get_request_id(),
                        "cache_key": cache_key,
                    }
                )
            )
            return None, False

    async def _cache_get_many(self, cache_keys: list[str]) -> tuple[dict[str, bool], bool]:
        """`_cache_get()` for several keys: the ones found, and whether the
        cache answered."""
        if not cache_keys:
            return {}, True
        get_many = getattr(self.cache, "get_many", None)
        found: dict[str, bool] = {}
        if get_many is None:
            for key in cache_keys:
                value, cache_ok = await self._cache_get(key)
                if not cache_ok:
                    return found, False
                if value is not None:
                    found[key] = value
            return found, True
        if not self._cache_breaker.allow():
            return {}, False
        try:
            with start_span("py_authz.cache.get") as span:
                values = await get_many(cache_keys)
                found = {k: v for k, v in zip(cache_keys, values, strict=True) if v is not None}
                span.set_attribute("py_authz.cache_hits", len(found))
            self._cache_breaker.success()
            return found, True
        except Exception:
            self._cache_failed()
            logger.exception(
                json.dumps(
                    {
                        "event": "cache_get_failed",
                        "request_id": get_request_id(),
                        "keys": len(cache_keys),
                    }
                )
            )
            return {}, False

    async def _cache_set(self, cache_key: str, allowed: bool, token: _CacheToken) -> None:
        await self._cache_set_many({cache_key: allowed}, token)

    async def _cache_set_many(self, decisions: dict[str, bool], token: _CacheToken) -> None:
        """Same fail-safe policy as `_cache_get` (DX2-4): a cache write
        failure must never affect the decisions just made. Skipped if
        anything was invalidated since `token`: a decision may predate a
        revoke, and caching it would undo the invalidation."""
        assert self.cache is not None  # noqa: S101 — callers check first
        if not token.writable or token.generation != self._generation:
            return
        if not self._cache_breaker.allow():
            return
        set_many = getattr(self.cache, "set_many_if_version", None)
        try:
            with start_span("py_authz.cache.set"):
                if token.version is not None and set_many is not None:
                    await set_many(decisions, self.cache_ttl, token.version)
                else:
                    for key, allowed in decisions.items():
                        # An invalidation during the previous write counts too.
                        if token.generation != self._generation:
                            break
                        if token.version is None:
                            await self.cache.set(key, allowed, ttl=self.cache_ttl)
                        else:
                            await self.cache.set_if_version(
                                key, allowed, self.cache_ttl, token.version
                            )
            self._cache_breaker.success()
        except Exception:
            self._cache_failed()
            logger.exception(
                json.dumps(
                    {
                        "event": "cache_set_failed",
                        "request_id": get_request_id(),
                        "keys": len(decisions),
                    }
                )
            )

    def _record_metrics(self, *, allowed: bool, cache_hit: bool, duration_ms: float) -> None:
        """No-op when no `metrics` was injected (the common case)."""
        if not self.metrics:
            return

        self.metrics.incr("authz_check_total")
        self.metrics.incr("authz_allowed_total" if allowed else "authz_denied_total")
        if cache_hit:
            self.metrics.incr("authz_cache_hit_total")
        self.metrics.observe("authz_check_duration_ms", duration_ms)

    # ------------------------------------------------------------------
    # Audit dispatch
    # ------------------------------------------------------------------

    def _audit_decision(self, request: AuthzRequest, allowed: bool, *, cache_hit: bool) -> None:
        """
        Dispatch an audit event for an `enforce()` decision.

        Called from both the cache-hit and live-check branches of
        `enforce()` — a cache hit is a real access decision and must be
        recorded like any other, not silently skipped (see ARCH2-1: this
        used to be inlined only on the live-check path, so every decision
        served from the cache within its TTL produced zero audit records).
        """
        if not self.audit_logger:
            return

        reason = self._build_reason(request, allowed, cache_hit)
        event = AuditEvent(
            timestamp=datetime.now(),
            tenant_id=self.tenant_id,
            store_id=getattr(self.fga_client, "store_id", None),
            user_id=request.identity.id,
            action=request.action,
            resource=request.resource.to_fga_object(),
            allowed=allowed,
            reason=reason,
            reason_data={
                "cache_hit": cache_hit,
                "relation": request.action,
            },
            request_id=get_request_id(),
        )
        self._dispatch_audit_event(event)

    def record_write(
        self,
        *,
        identity: Identity,
        relation: str,
        resource_object: str,
        operation: str,
        reason: str | None = None,
        actor: Identity | None = None,
    ) -> None:
        """
        Record metrics and an audit event for a direct tuple write.

        `Authz.grant`/`revoke`/`grant_many`/`revoke_many` call
        `fga_client.write_tuples()` directly — they don't perform a check,
        so they never went through `enforce()`, which was previously the
        only place a check/audit event or metrics counter was ever
        produced (see ARCH2-2). This is the equivalent hook for the write
        path: call it once per granted/revoked tuple.

        Args:
            identity: The subject the tuple was written for.
            relation: The relation granted/revoked.
            resource_object: The OpenFGA object string ("<type>:<id>").
            operation: `"grant"` or `"revoke"`.
            reason: Optional human-readable justification for this
                write, folded into `reason_data` (and used as the audit
                event's top-level `reason` string, in place of the
                generic default). A caller that requires operators to
                explain a manual grant/revoke — e.g. a control-plane API
                (see CP-8) — passes this through from that mandatory
                field, rather than only having `operation`/`relation` to
                go on later.
            actor: Optional identity that *performed* this write, when it
                differs from `identity` (the write's subject) — e.g. an
                operator granting `alice` a relation on `alice`'s behalf.
                Recorded as `reason_data["actor"]`; `event.user_id` stays
                `identity.id` (the subject), matching every other audit
                event's convention of `user_id` naming the tuple's
                subject, not the caller.
        """
        if self.metrics:
            self.metrics.incr(f"authz_{operation}_total")

        if not self.audit_logger:
            return

        reason_data = {"operation": operation, "relation": relation}
        if reason is not None:
            reason_data["reason"] = reason
        if actor is not None:
            reason_data["actor"] = actor.id

        event = AuditEvent(
            timestamp=datetime.now(),
            tenant_id=self.tenant_id,
            store_id=getattr(self.fga_client, "store_id", None),
            user_id=identity.id,
            action=relation,
            resource=resource_object,
            allowed=True,
            reason=reason or f"{operation} via Authz.{operation}",
            reason_data=reason_data,
            request_id=get_request_id(),
        )
        self._dispatch_audit_event(event)

    def _dispatch_audit_event(self, event: AuditEvent) -> None:
        """
        Write an audit event off the synchronous enforcement hot path.

        The write is fired-and-forgotten as a background task rather than
        awaited inline: an unhealthy audit sink (a slow or unreachable
        database, say) must add latency to *its own* write, never become
        an availability incident for every authorization check in the
        process. Failures are caught inside `_log_audit_event` and never
        propagate — audit logging is a side effect of a decision, never a
        precondition for one.

        Note: a background task is best-effort. A process that exits
        immediately after its last `enforce()` call may drop the final
        write(s) — call `flush_audit_logs()` before shutdown if your audit
        sink needs every write to land.

        If `max_background_audit_tasks` in-flight writes are already
        queued (the audit sink is hung, not just slow — e.g. a Postgres
        connection stuck mid-query with no `command_timeout` configured),
        this write is dropped and logged as a warning instead of adding a
        task that would grow the backlog without bound (see REL2-4).
        """
        if len(self._background_audit_tasks) >= self.max_background_audit_tasks:
            if self.metrics:
                self.metrics.incr("audit_events_dropped_total")
            logger.warning(
                json.dumps(
                    {
                        "event": "audit_log_dropped_backpressure",
                        "request_id": get_request_id(),
                        "user": event.user_id,
                        "resource": event.resource,
                        "in_flight": len(self._background_audit_tasks),
                    }
                )
            )
            return

        task = asyncio.ensure_future(self._log_audit_event(event))
        self._background_audit_tasks.add(task)
        task.add_done_callback(self._background_audit_tasks.discard)

    async def _log_audit_event(self, event: AuditEvent) -> None:
        try:
            await self.audit_logger.log(event)
        except Exception:
            logger.exception(
                json.dumps(
                    {
                        "event": "audit_log_failed",
                        "request_id": get_request_id(),
                        "user": event.user_id,
                        "resource": event.resource,
                    }
                )
            )

    async def flush_audit_logs(self) -> None:
        """
        Await any in-flight background audit writes.

        Most callers don't need this — it exists for tests that assert on
        audit-logger state right after an `enforce()` call, and for hosts
        that want every audit write for their already-handled requests to
        land before shutting down. Wrap the call in your own timeout
        (e.g. `anyio.move_on_after`) if you need one.
        """
        pending = list(self._background_audit_tasks)
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        # A buffering logger (e.g. `BatchingAuditLogger`) has only queued
        # the events at this point; wait for it to write them too.
        flush = getattr(self.audit_logger, "flush", None)
        if flush is not None:
            result = flush()
            if inspect.isawaitable(result):
                await result

    # ------------------------------------------------------------------
    # Internal Helpers
    # ------------------------------------------------------------------

    def _validate_request(self, request: AuthzRequest) -> None:
        """
        Validate the authorization request.

        Args:
            request (AuthzRequest)

        Raises:
            InvalidAuthzRequest: If validation fails.
        """
        if not request.identity or not request.identity.id:
            raise InvalidAuthzRequest("Missing or invalid identity")

        if not request.action:
            raise InvalidAuthzRequest("Action must be provided")

        if not request.resource:
            raise InvalidAuthzRequest("Resource must be provided")

        if not request.resource.type or not request.resource.id:
            raise InvalidAuthzRequest("Invalid resource format")

    def _handle_result(
        self, allowed: bool, request: AuthzRequest, *, raise_on_denied: bool
    ) -> bool:
        """
        Handle the authorization result.

        Args:
            allowed (bool): Result from OpenFGA or cache
            request (AuthzRequest)
            raise_on_denied (bool): resolved per-call value (see
                `enforce()`) — this method no longer reads
                `self.raise_on_denied` directly, so it can't be affected
                by another concurrent call mutating engine state.

        Returns:
            bool

        Raises:
            AuthorizationDenied:
                If access is denied and raise_on_denied=True
        """
        if not allowed and raise_on_denied:
            logger.warning(
                json.dumps(
                    {
                        "event": "authz_denied_exception",
                        "request_id": get_request_id(),
                        "user": request.identity.id,
                        "resource": request.resource.to_fga_object(),
                    }
                )
            )
            raise AuthorizationDenied(
                f"Access denied for {request.identity.id} "
                f"to perform '{request.action}' on "
                f"{request.resource.to_fga_object()}"
            )

        return allowed

    def _build_reason(self, request: AuthzRequest, allowed: bool, cache_hit: bool) -> str:
        if cache_hit:
            return "cache_hit"

        if allowed:
            return f"allowed via relation '{request.action}'"

        return f"no matching relation '{request.action}'"

    async def explain(self, request: AuthzRequest) -> AuthzExplanation:
        """
        Explain an authorization decision.

        Returns:
            AuthzExplanation
        """
        self._validate_request(request)

        contextual = (
            [t.to_fga() for t in request.contextual_tuples] if request.contextual_tuples else None
        )

        # Basic check — forwarding `context`/`contextual_tuples` so the
        # explanation matches the decision it explains; the original
        # `enforce()` decision could depend on either, and dropping them
        # here would silently explain a *different* check.
        allowed = await self.fga_client.check(
            user=request.identity.id,
            relation=request.action,
            object=request.resource.to_fga_object(),
            contextual_tuples=contextual,
            context=request.context,
        )

        # Try advanced explanation (if supported)
        explanation_data = None

        if hasattr(self.fga_client, "explain"):
            try:
                explanation_data = await self.fga_client.explain(
                    user=request.identity.id,
                    relation=request.action,
                    object=request.resource.to_fga_object(),
                    contextual_tuples=contextual,
                    context=request.context,
                )
            except TypeError:
                # Backward-compatible with an `explain` implementation
                # that doesn't accept these newer keyword arguments.
                try:
                    explanation_data = await self.fga_client.explain(
                        user=request.identity.id,
                        relation=request.action,
                        object=request.resource.to_fga_object(),
                    )
                except Exception:
                    explanation_data = None
            except Exception:
                # fallback silently
                explanation_data = None

        # Build human-readable reason
        if allowed:
            reason = f"User has '{request.action}' on {request.resource.to_fga_object()}"
        else:
            reason = f"No '{request.action}' relation found"

        path = self._extract_path(explanation_data)

        return AuthzExplanation(
            allowed=allowed,
            reason=reason,
            path=path,
            details=explanation_data,
        )

    async def list_objects(
        self,
        user: Identity,
        relation: str,
        resource_type: str,
        *,
        context: dict | None = None,
        contextual_tuples: list[ContextualTuple] | None = None,
    ) -> list[str]:
        """
        Return all objects of `resource_type` that `user` has `relation` on.

        This is the inverse of `enforce`: instead of checking one object,
        OpenFGA returns the full set the user has access to. Required for
        list/index pages where checking each row would be O(n) round-trips.

        Returns:
            list[str]: object strings in "<type>:<id>" form. OpenFGA caps
            the result (1000 by default) and stops at its own deadline
            without saying so; a result at the client's
            `list_objects_max_results` is logged as possibly truncated and
            counted in `authz_list_objects_truncated_total`. For large
            sets, check candidates with `bulk_enforce` instead.
        """
        if not user or not user.id:
            raise InvalidAuthzRequest("Missing or invalid identity")
        if not relation:
            raise InvalidAuthzRequest("Relation must be provided")
        if not resource_type:
            raise InvalidAuthzRequest("resource_type must be provided")

        start = time.time()

        contextual = [t.to_fga() for t in contextual_tuples] if contextual_tuples else None

        with start_span(
            "py_authz.list_objects",
            attributes={"py_authz.relation": relation, "py_authz.object_type": resource_type},
        ) as span:
            objects = await self.fga_client.list_objects(
                user=user.id,
                relation=relation,
                type=resource_type,
                contextual_tuples=contextual,
                context=context,
            )
            span.set_attribute("py_authz.result_count", len(objects))

        duration = (time.time() - start) * 1000

        logger.info(
            json.dumps(
                {
                    "event": "authz_list_objects",
                    "request_id": get_request_id(),
                    "tenant": getattr(self.fga_client, "store_id", None),
                    "user": user.id,
                    "relation": relation,
                    "type": resource_type,
                    "count": len(objects),
                    "latency_ms": round(duration, 2),
                }
            )
        )

        # REL3-17: OpenFGA stops at its result cap (and at its own
        # deadline) without flagging it. A result at the cap is probably
        # incomplete; say so instead of passing it off as the full set.
        # A deadline cut-off below the cap can't be told apart here.
        cap = getattr(self.fga_client, "list_objects_max_results", None)
        if isinstance(cap, int) and len(objects) >= cap:
            if self.metrics:
                self.metrics.incr("authz_list_objects_truncated_total")
            logger.warning(
                json.dumps(
                    {
                        "event": "authz_list_objects_possibly_truncated",
                        "request_id": get_request_id(),
                        "store_id": getattr(self.fga_client, "store_id", None),
                        "user": user.id,
                        "relation": relation,
                        "type": resource_type,
                        "count": len(objects),
                        "max_results": cap,
                    }
                )
            )

        return objects

    async def bulk_enforce(
        self,
        requests: list[AuthzRequest],
        *,
        concurrency: int = 10,
    ) -> list[BulkAuthzResult]:
        """
        Enforce many requests at once.

        Cache hits are answered first. The misses go to OpenFGA in as few
        `/batch-check` calls as possible when the client supports it
        (DX3-19), otherwise as concurrent `/check` calls bounded by
        `concurrency`. Every decision is cached, audited and counted
        exactly as `enforce()` would.

        A failure on one request (an invalid request, a per-check error, a
        transient `ExternalServiceError`) never aborts the batch: it lands
        on that request's own `BulkAuthzResult.error`, with `allowed=False`
        (DX2-1). If the engine raises on denial, a denial is reported the
        same way, as an `AuthorizationDenied` error.

        Returns:
            list[BulkAuthzResult]: one result per input request, **in input
            order**.
        """
        with start_span("py_authz.bulk_enforce", attributes={"py_authz.batch_size": len(requests)}):
            return await self._bulk_enforce(requests, concurrency)

    async def _bulk_enforce(
        self, requests: list[AuthzRequest], concurrency: int
    ) -> list[BulkAuthzResult]:
        results: list[BulkAuthzResult | None] = [None] * len(requests)
        pending: list[int] = []
        for index, request in enumerate(requests):
            try:
                self._validate_request(request)
            except InvalidAuthzRequest as exc:
                results[index] = BulkAuthzResult(request, False, error=exc)
            else:
                pending.append(index)

        if pending and self._batch_check_supported and hasattr(self.fga_client, "batch_check"):
            pending = await self._bulk_via_batch_check(requests, pending, results)

        if pending:
            await self._bulk_fan_out(requests, pending, results, concurrency)

        return [r for r in results if r is not None]

    async def _bulk_fan_out(
        self,
        requests: list[AuthzRequest],
        pending: list[int],
        results: list[BulkAuthzResult | None],
        concurrency: int,
    ) -> None:
        semaphore = anyio.Semaphore(concurrency)

        async def worker(index: int) -> None:
            request = requests[index]
            async with semaphore:
                try:
                    results[index] = BulkAuthzResult(request, await self.enforce(request))
                except Exception as exc:
                    results[index] = BulkAuthzResult(request, False, error=exc)

        async with anyio.create_task_group() as tg:
            for index in pending:
                tg.start_soon(worker, index)

    def _bulk_settle(
        self,
        results: list[BulkAuthzResult | None],
        index: int,
        request: AuthzRequest,
        allowed: bool,
        *,
        cache_hit: bool,
        duration_ms: float,
    ) -> None:
        self._record_metrics(allowed=allowed, cache_hit=cache_hit, duration_ms=duration_ms)
        self._audit_decision(request, allowed, cache_hit=cache_hit)
        try:
            self._handle_result(allowed, request, raise_on_denied=self.raise_on_denied)
        except AuthorizationDenied as exc:
            results[index] = BulkAuthzResult(request, False, error=exc)
        else:
            results[index] = BulkAuthzResult(request, allowed)

    async def _bulk_via_batch_check(
        self,
        requests: list[AuthzRequest],
        pending: list[int],
        results: list[BulkAuthzResult | None],
    ) -> list[int]:
        """Settle `pending` via cache + `batch_check`. Returns the indexes
        still unsettled (all of them if the server lacks `/batch-check`)."""
        start = time.time()
        # Identical requests share one cache entry and one check.
        readable = {
            i: self._scoped_cache_key(requests[i])
            for i in pending
            if self.cache and requests[i].reads_cache()
        }
        cached, cache_ok = await self._cache_get_many(list(dict.fromkeys(readable.values())))
        groups: dict[str | int, list[int]] = {}
        for index in pending:
            request = requests[index]
            hit = cached.get(readable.get(index, ""))
            if hit is None:
                key = self._scoped_cache_key(request) if request.is_cacheable() else index
                groups.setdefault(key, []).append(index)
                continue
            self._bulk_settle(
                results,
                index,
                request,
                hit,
                cache_hit=True,
                duration_ms=(time.time() - start) * 1000,
            )
        if not groups:
            return []
        token = await self._cache_token(cache_ok) if self.cache else None
        misses = [indexes[0] for indexes in groups.values()]

        checks = []
        for index in misses:
            request = requests[index]
            item: dict = {
                "user": request.identity.id,
                "relation": request.action,
                "object": request.resource.to_fga_object(),
            }
            if request.contextual_tuples:
                item["contextual_tuples"] = [t.to_fga() for t in request.contextual_tuples]
            if request.context:
                item["context"] = request.context
            checks.append(item)
        # One consistency per request: the stronger one wins.
        strongest = (
            {"consistency": Consistency.HIGHER_CONSISTENCY}
            if any(
                requests[i].consistency is Consistency.HIGHER_CONSISTENCY
                for indexes in groups.values()
                for i in indexes
            )
            else {}
        )

        try:
            outcomes = await self.fga_client.batch_check(checks, **strongest)  # type: ignore[attr-defined]
        except UpstreamRequestRejected as exc:
            if exc.status_code != 404:
                outcomes = [exc] * len(misses)
            else:
                # OpenFGA < 1.8: no /batch-check. Fan out from now on.
                self._batch_check_supported = False
                logger.warning(
                    json.dumps({"event": "batch_check_unsupported", "fallback": "check"})
                )
                return [i for indexes in groups.values() for i in indexes]
        except Exception as exc:
            outcomes = [exc] * len(misses)

        duration = (time.time() - start) * 1000 / len(misses)
        fresh: dict[str, bool] = {}
        for (key, indexes), outcome in zip(groups.items(), outcomes, strict=True):
            if isinstance(outcome, Exception):
                for index in indexes:
                    results[index] = BulkAuthzResult(requests[index], False, error=outcome)
                continue
            if isinstance(key, str):
                fresh[key] = outcome
            for index in indexes:
                self._bulk_settle(
                    results, index, requests[index], outcome, cache_hit=False, duration_ms=duration
                )
        if token is not None and fresh:
            await self._cache_set_many(fresh, token)
        return []
