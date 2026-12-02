import asyncio
import contextlib
import json
import time
import warnings
from collections import OrderedDict
from typing import cast

from py_authz.clients.openfga import OpenFGAClient, OpenFGAConnection
from py_authz.core.enforcement import AuthzEngine
from py_authz.core.exceptions import ConfigurationError, TenantNotFoundError
from py_authz.core.logging import logger
from py_authz.core.model_lifecycle import ModelLifecycle
from py_authz.core.types import AuthzRequest, ContextualTuple, Identity, Resource
from py_authz.modeling.base import Relation, ResourceModel


def _to_resource(resource: "Resource | ResourceModel") -> Resource:
    """
    Normalize either a `Resource` or a `ResourceModel` instance to a
    `Resource` — the README and examples show passing a `ResourceModel`
    directly to `grant`/`revoke`/`grant_many`/`revoke_many` (e.g.
    `Document(id="report")`), same as `Authz.can()`/`enforce()` already
    accept.
    """
    if isinstance(resource, ResourceModel):
        return resource.to_resource()
    return resource


def _to_fga_object(resource: "Resource | ResourceModel") -> str:
    """
    Return the OpenFGA object string for either a `Resource` or a
    `ResourceModel` instance.

    `ResourceModel` doesn't itself have `to_fga_object()` (only `Resource`
    does), so calling it unconditionally raises `AttributeError` for the
    documented `ResourceModel` usage.
    """
    return _to_resource(resource).to_fga_object()


class Authz:
    """
    High-level authorization interface.

    This is the primary entry point for developers using py-authz.
    It provides a simple and expressive API for enforcing permissions.

    Example:
        authz = Authz(engine)

        allowed = await authz.enforce(
            action="view",
            user=Identity(id="user:123"),
            resource=Resource(type="document", id="456"),
        )
    """

    def __init__(self, engine: AuthzEngine):
        """
        Initialize the Authz interface.

        Args:
            engine (AuthzEngine):
                Core authorization engine instance.
        """
        self._engine = engine

    async def enforce(
        self,
        action: str,
        user: Identity,
        resource: "Resource | ResourceModel",
        *,
        context: dict | None = None,
        contextual_tuples: list[ContextualTuple] | None = None,
        raise_on_denied: bool | None = None,
    ) -> bool:
        """
        Enforce an authorization decision.

        Args:
            action (str):
                Action to check (e.g., "viewer", "editor").

            user (Identity):
                The subject performing the action.

            resource (Resource | ResourceModel):
                The target resource. A `ResourceModel` instance (e.g.
                `Document(id="roadmap")`) is normalized to a `Resource`
                (ARCH3-5 — it used to crash with an `AttributeError`,
                which isn't an `AuthzError`).

            context (Optional[dict]):
                ABAC context forwarded to OpenFGA conditions (e.g., current
                time, IP, request metadata).

            contextual_tuples (Optional[list[ContextualTuple]]):
                Per-request relationship tuples that participate in this
                check but are not persisted.

            raise_on_denied (Optional[bool]):
                Per-call override of the engine's configured default (see
                `AuthzEngine.enforce`). `Authz.require()` uses this
                instead of mutating the (possibly shared, concurrently
                used) engine's own `raise_on_denied` attribute.

        Returns:
            bool:
                True if access is allowed, False otherwise.

        Raises:
            AuthzError:
                If an error occurs during authorization.
        """
        request = AuthzRequest(
            identity=user,
            action=action,
            resource=_to_resource(resource),
            context=context,
            contextual_tuples=tuple(contextual_tuples) if contextual_tuples else None,
        )
        return await self._engine.enforce(request, raise_on_denied=raise_on_denied)

    async def can(
        self,
        action,
        user,
        resource,
        *,
        context: dict | None = None,
        contextual_tuples: list[ContextualTuple] | None = None,
    ):
        """
        Supports both:
            - string actions ("viewer")
            - Relation objects (Document.view)

        When `action` is a `Relation`, `resource` accepts either the
        matching `ResourceModel` instance (e.g. `Document(id="42")`) or a
        plain `Resource` whose `.type` matches `action.resource_cls.type`
        — the same dual support `grant`/`revoke` already have (see
        ARCH2-22). A `Resource` with a mismatched `.type` (or any other
        object) raises `TypeError`.

        Args:
            context (Optional[dict]):
                ABAC context forwarded to OpenFGA conditions.

            contextual_tuples (Optional[list[ContextualTuple]]):
                Per-request tuples that participate in this check but are
                not persisted.
        """

        # -------------------------------------------------
        # Relation-based API
        # -------------------------------------------------
        if isinstance(action, Relation):
            relation = action.name

            if isinstance(resource, ResourceModel):
                resource_obj = resource.to_resource()
            elif isinstance(resource, Resource):
                # Accept a plain `Resource` too, matching
                # `grant`/`revoke`'s existing dual support for either
                # shape (see ARCH2-22 — this used to be `can()`-only
                # asymmetry, with no reason for the two to differ). Only
                # when `relation` is bound to a `ResourceModel` class do
                # we have anything to check it against; an unbound
                # `Relation` (never assigned as a class attribute) can't
                # verify a type match, so any `Resource` is accepted as-is
                # (same as `list_objects()`'s handling of unbound
                # relations).
                if action.resource_cls is not None and resource.type != action.resource_cls.type:
                    raise TypeError(
                        f"Resource type {resource.type!r} does not match "
                        f"{action.name!r}'s bound resource type "
                        f"{action.resource_cls.type!r}"
                    )
                resource_obj = resource
            else:
                raise TypeError("Resource must be a ResourceModel or Resource instance")

        # -------------------------------------------------
        # String-based API (backward compatibility)
        # -------------------------------------------------
        else:
            relation = action
            resource_obj = resource

        return await self.enforce(
            action=relation,
            user=user,
            resource=resource_obj,
            context=context,
            contextual_tuples=contextual_tuples,
        )

    async def require(
        self,
        action: str,
        user: Identity,
        resource: "Resource | ResourceModel",
        *,
        context: dict | None = None,
        contextual_tuples: list[ContextualTuple] | None = None,
    ) -> None:
        """
        Enforce permission and raise if denied.

        This is useful in cases where denial should interrupt execution.

        Example:
            await authz.require("edit", user, document)

        Args:
            context (Optional[dict]):
                ABAC context forwarded to OpenFGA conditions.

            contextual_tuples (Optional[list[ContextualTuple]]):
                Per-request tuples that participate in this check but are
                not persisted.

        Raises:
            AuthorizationDenied:
                If access is denied.
        """
        # `raise_on_denied=True` is passed per-call rather than mutating
        # `self._engine.raise_on_denied` — the engine is normally shared
        # across concurrent requests, and mutating shared state around an
        # `await` could let a concurrent `enforce()` call on another task
        # observe (or restore) the wrong value mid-flight. See SEC-6.
        await self.enforce(
            action,
            user,
            resource,
            context=context,
            contextual_tuples=contextual_tuples,
            raise_on_denied=True,
        )

    async def list_objects(
        self,
        relation,
        user: Identity,
        resource_type: str | None = None,
        *,
        context: dict | None = None,
        contextual_tuples: list[ContextualTuple] | None = None,
    ) -> list[str]:
        """
        Return all object IDs of a given type the user has `relation` on.

        Accepts either a string relation (in which case `resource_type` is
        required) or a `Relation` bound to a `ResourceModel` (type is derived).

        Returns:
            list[str]: object strings in "<type>:<id>" form, as returned by
            OpenFGA.

        Example:
            allowed_docs = await authz.list_objects(Document.viewer, alice)
            # ["document:roadmap", "document:design"]

            allowed_docs = await authz.list_objects("viewer", alice, "document")
        """
        if isinstance(relation, Relation):
            relation_name = relation.name
            if relation.resource_cls is None:
                if not resource_type:
                    raise TypeError("Relation is unbound; pass resource_type explicitly.")
                type_name = resource_type
            else:
                type_name = resource_type or relation.resource_cls.type
        else:
            if not resource_type:
                raise TypeError("resource_type is required when relation is a string.")
            relation_name = relation
            type_name = resource_type

        return await self._engine.list_objects(
            user=user,
            relation=relation_name,
            resource_type=type_name,
            context=context,
            contextual_tuples=contextual_tuples,
        )

    async def sync_model(self, lifecycle: ModelLifecycle | None = None) -> str:
        """
        Generate, validate and sync the model with OpenFGA.

        Args:
            lifecycle: how to sync (ARCH3-12). Defaults to
                `ModelLifecycle()`: the global registry's model, validated
                with `DefaultModelValidator`. Also purges this engine's
                cache after a change.

        Returns:
            str: the active model_id

        Needs a real `OpenFGAClient` (model read/write endpoints are not
        part of `FGAClientProtocol`), not `testkit.InMemoryFGAClient`.
        """
        if not self._engine.fga_client:
            raise RuntimeError("FGA client not configured")

        lifecycle = lifecycle or ModelLifecycle()
        result = await lifecycle.sync(self._engine.fga_client)
        if result.changed:
            await self._engine.purge_cache()
        return result.model_id

    async def read_tuples(
        self,
        *,
        user: str | None = None,
        relation: str | None = None,
        object: str | None = None,
        page_size: int | None = None,
        continuation_token: str | None = None,
    ) -> dict:
        """
        Read relationship tuples matching a (partial) filter — see
        `OpenFGAClient.read_tuples()`. Exposed here (rather than only on
        the raw client) because a "what relationships actually exist"
        query — e.g. a control-plane relationship explorer (CP-8) — is a
        `py-authz` consumer operation in its own right, not something
        that should require reaching into `Authz`'s internals for.
        Part of `FGAClientProtocol`, so this works against
        `testkit.InMemoryFGAClient` too, not just a real `OpenFGAClient`.
        """
        return await self._engine.fga_client.read_tuples(
            user=user,
            relation=relation,
            object=object,
            page_size=page_size,
            continuation_token=continuation_token,
        )

    async def grant(
        self,
        identity,
        relation: str,
        resource,
        *,
        reason: str | None = None,
        actor: Identity | None = None,
    ) -> None:
        """
        Grant a relation between a user and resource.

        Invalidates the cache entry for this exact (identity, relation,
        resource) triple, so an immediately-following `enforce`/`can` for
        the *same* relation doesn't return a stale cached "denied". This
        does NOT invalidate other relations implied by this one through
        the model (e.g. granting "owner" when "editor"/"viewer" union
        from it) — those remain cached until their TTL expires, since
        nothing here has static knowledge of the model's union graph. Use
        a short cache TTL, or `AuthzEngine.invalidate(...)` directly for
        relations you know are affected, if that matters for your use
        case.

        Args:
            reason (Optional[str]):
                Optional justification for this grant, recorded in the
                audit event's `reason_data` — e.g. a control-plane API's
                mandatory "why" field on a manual grant (see CP-8).

            actor (Optional[Identity]):
                Optional identity performing this grant on `identity`'s
                behalf (e.g. an operator), if different from `identity`
                itself — recorded in the audit event's `reason_data`
                without changing whose relation was granted.
        """
        await self._engine.fga_client.write_tuples(
            writes=[
                {
                    "user": identity.id,
                    "relation": relation,
                    "object": _to_fga_object(resource),
                }
            ]
        )
        self._engine.record_write(
            identity=identity,
            relation=relation,
            resource_object=_to_fga_object(resource),
            operation="grant",
            reason=reason,
            actor=actor,
        )
        await self._invalidate_cache(identity, relation, resource)

    async def revoke(
        self,
        identity,
        relation: str,
        resource,
        *,
        reason: str | None = None,
        actor: Identity | None = None,
    ) -> None:
        """
        Revoke a relation.

        See `grant`'s docstring — invalidates the cache entry for this
        exact (identity, relation, resource) triple only, not other
        relations implied by it through the model. `reason`/`actor` are
        also as `grant`'s.
        """
        await self._engine.fga_client.write_tuples(
            writes=[],
            deletes=[
                {
                    "user": identity.id,
                    "relation": relation,
                    "object": _to_fga_object(resource),
                }
            ],
        )
        self._engine.record_write(
            identity=identity,
            relation=relation,
            resource_object=_to_fga_object(resource),
            operation="revoke",
            reason=reason,
            actor=actor,
        )
        await self._invalidate_cache(identity, relation, resource)

    async def grant_many(
        self,
        tuples: list[tuple],
        *,
        reason: str | None = None,
        actor: Identity | None = None,
    ) -> None:
        """
        Grant many.
        tuples: [(identity, relation, resource)]

        See `grant`'s docstring — invalidates the cache entry for each
        exact (identity, relation, resource) triple granted. `reason`/
        `actor` are recorded on every tuple's audit event, as for
        `grant` (ARCH3-17).
        """
        writes = [
            {
                "user": i.id,
                "relation": r,
                "object": _to_fga_object(res),
            }
            for i, r, res in tuples
        ]

        await self._engine.fga_client.write_tuples(writes=writes)

        for identity, relation, resource in tuples:
            self._engine.record_write(
                identity=identity,
                relation=relation,
                resource_object=_to_fga_object(resource),
                operation="grant",
                reason=reason,
                actor=actor,
            )
            await self._invalidate_cache(identity, relation, resource)

    async def revoke_many(
        self,
        tuples: list[tuple],
        *,
        reason: str | None = None,
        actor: Identity | None = None,
    ) -> None:
        """
        Revoke many.
        tuples: [(identity, relation, resource)]

        See `grant`'s docstring — invalidates the cache entry for each
        exact (identity, relation, resource) triple revoked. `reason`/
        `actor` are recorded on every tuple's audit event, as for
        `revoke` (ARCH3-17).
        """
        deletes = [
            {
                "user": i.id,
                "relation": r,
                "object": _to_fga_object(res),
            }
            for i, r, res in tuples
        ]

        await self._engine.fga_client.write_tuples(writes=[], deletes=deletes)

        for identity, relation, resource in tuples:
            self._engine.record_write(
                identity=identity,
                relation=relation,
                resource_object=_to_fga_object(resource),
                operation="revoke",
                reason=reason,
                actor=actor,
            )
            await self._invalidate_cache(identity, relation, resource)

    async def _invalidate_cache(self, identity, relation: str, resource) -> None:
        if not self._engine.cache:
            return

        if self._engine.invalidate_identity_on_write:
            await self._engine.invalidate_identity(identity.id)
            return

        # Routed through `AuthzEngine.invalidate()` (rather than touching
        # `self._engine.cache` directly) so this respects `cache_namespace`
        # scoping — required once a cache is shared across engines/tenants
        # (see SEC2-4).
        request = AuthzRequest(identity=identity, action=relation, resource=_to_resource(resource))
        await self._engine.invalidate(request)

    async def aclose(self, *, flush_audit_timeout: float | None = 5.0) -> None:
        """
        Flush in-flight audit writes, then release the underlying
        `OpenFGAClient`'s HTTP connection pool.

        A standalone `Authz` constructed directly (not via
        `MultiTenantAuthz`) owns exactly one `OpenFGAClient` for its whole
        lifetime, so this is usually only worth calling on shutdown of a
        long-running process. `MultiTenantAuthz.aclose()` calls this on
        every cached tenant's `Authz` instance.

        Args:
            flush_audit_timeout: seconds to wait for background audit
                writes still in flight (REL3-8) — previously none were
                awaited, so a shutdown right after a grant could drop the
                audit row carrying its `reason`/`actor`. `None` waits
                without bound; `0` skips the flush.
        """
        if flush_audit_timeout != 0:
            # Best effort — never block shutdown indefinitely.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._engine.flush_audit_logs(), timeout=flush_audit_timeout)
        fga_client = self._engine.fga_client
        aclose = getattr(fga_client, "aclose", None)
        if aclose is not None:
            await aclose()


class MultiTenantAuthz:
    """
    Multi-tenant wrapper around Authz.

    `for_tenant()` resolves a tenant to its OpenFGA store and caches one
    `Authz` per tenant. Every tenant's client is a view over one shared
    `OpenFGAConnection` (ARCH3-11): one connection pool, one set of
    credentials, timeouts and retries for all tenants. Before, each
    cached tenant held its own `httpx` pool, multi-tenant code couldn't
    configure the connection at all, and evicting a tenant closed a pool
    a concurrent request might still be using.

    The cache is an LRU bounded by `max_cached_tenants` (default 1000);
    see SEC2-3 for why it must be bounded. Pass `max_cached_tenants=None`
    only for a small, fixed, trusted tenant set. Call `aclose()` on
    process shutdown.

    Args:
        tenant_resolver: maps a tenant id to its store id.
        connection: the shared `OpenFGAConnection`. Alternatively pass
            `api_url` and this opens (and `aclose()` closes) its own
            unauthenticated connection.
        model_registry: per-tenant model pinning (ARCH3-13). When given,
            each tenant's checks run against the model id the registry
            holds for it (written by `ModelLifecycle` on provision, sync
            and migration), instead of whatever model is newest in the
            store. A migration then takes effect on a replica when its
            pin refreshes, not halfway through a request. A tenant with
            no registry entry uses its store's latest model.
        pin_refresh_interval: seconds between re-reads of a cached
            tenant's pin (default 60), so every replica picks up a
            migration without a restart. `None` reads it only when the
            tenant is first resolved; `evict()` forces a re-read.
        model_id: **deprecated.** One model id for every tenant, but
            OpenFGA model ids are per store, so any value is wrong for all
            tenants but one. Use `model_registry`.
        tenant_manager: provisions tenants the resolver doesn't know.
        cache, audit_logger, metrics, raise_on_denied: forwarded into
            every `AuthzEngine`. A shared `cache` is safe: each tenant's
            engine uses `cache_namespace=store_id` (SEC2-4).
        max_cached_tenants: LRU bound; `None` disables it.
    """

    def __init__(
        self,
        *,
        tenant_resolver,
        api_url: str | None = None,
        connection: OpenFGAConnection | None = None,
        model_registry=None,
        pin_refresh_interval: float | None = 60.0,
        model_id: str | None = None,
        tenant_manager=None,
        cache=None,
        audit_logger=None,
        metrics=None,
        raise_on_denied: bool = False,
        max_cached_tenants: int | None = 1000,
    ):
        if connection is None and not api_url:
            raise ConfigurationError("MultiTenantAuthz needs a connection or an api_url")
        if model_id is not None:
            warnings.warn(
                "MultiTenantAuthz(model_id=...) applies one model id to every tenant, but "
                "OpenFGA model ids are per store; use model_registry= for per-tenant pinning",
                DeprecationWarning,
                stacklevel=2,
            )
        self._owns_connection = connection is None
        self.connection = connection or OpenFGAConnection(api_url)  # type: ignore[arg-type]
        self.api_url = self.connection.api_url
        self.model_id = model_id
        self.model_registry = model_registry
        self.pin_refresh_interval = pin_refresh_interval
        self.tenant_resolver = tenant_resolver
        self.tenant_manager = tenant_manager
        self.cache = cache
        self.audit_logger = audit_logger
        self.metrics = metrics
        self.raise_on_denied = raise_on_denied
        self.max_cached_tenants = max_cached_tenants

        self._cache: OrderedDict[str, Authz] = OrderedDict()
        #: When each cached tenant's model pin was last read.
        self._pinned_at: dict[str, float] = {}
        self._clock = time.monotonic
        self._eviction_tasks: set[asyncio.Task] = set()
        # Guards the whole check-then-act resolve/provision/construct
        # sequence in `for_tenant()` (see ARCH2-9). One lock for the whole
        # cache (not per tenant) keeps SEC2-3's size bound meaningful;
        # cache hits never take it.
        self._resolution_lock = asyncio.Lock()

    async def aclose(self) -> None:
        """
        Flush and drop every cached tenant's `Authz`, then close the
        connection if this instance opened it. Call from your host app's
        shutdown hook (e.g. FastAPI's `lifespan`).
        """
        for authz in self._cache.values():
            await authz.aclose()
        self._cache.clear()
        self._pinned_at.clear()

        # In-flight LRU evictions (see `for_tenant()`), awaited so shutdown
        # doesn't race ahead of their audit flushes.
        if self._eviction_tasks:
            await asyncio.gather(*self._eviction_tasks, return_exceptions=True)

        if self._owns_connection:
            await self.connection.aclose()

    async def evict(self, tenant_id: str) -> bool:
        """
        Drop `tenant_id`'s cached `Authz` so the next `for_tenant()`
        re-resolves its store and model pin from scratch (REL3-4).

        Call after deprovisioning or re-provisioning a tenant: the cached
        instance is bound to the tenant's old store id. Only affects this
        process; other replicas must evict too.

        Returns:
            bool: whether an entry was cached.
        """
        async with self._resolution_lock:
            authz = self._cache.pop(tenant_id, None)
            self._pinned_at.pop(tenant_id, None)
        if authz is None:
            return False
        await authz.aclose()
        return True

    async def for_tenant(self, tenant_id: str):
        authz = self._cache.get(tenant_id)
        if authz is not None:
            self._cache.move_to_end(tenant_id)  # mark as most-recently-used
            await self._maybe_refresh_pin(tenant_id, authz)
            return authz

        async with self._resolution_lock:
            # Re-check: another concurrent call may have finished
            # resolving this exact tenant while we were waiting for the
            # lock (see ARCH2-9).
            if tenant_id in self._cache:
                self._cache.move_to_end(tenant_id)
                return self._cache[tenant_id]

            return await self._resolve_and_cache_tenant(tenant_id)

    async def _pinned_model_id(self, tenant_id: str) -> str | None:
        if self.model_registry is not None:
            pinned = await self.model_registry.get(tenant_id)
            if pinned:
                return pinned
        return self.model_id

    async def _maybe_refresh_pin(self, tenant_id: str, authz: "Authz") -> None:
        if self.model_registry is None or self.pin_refresh_interval is None:
            return
        now = self._clock()
        if now - self._pinned_at.get(tenant_id, now) < self.pin_refresh_interval:
            return
        # Stamped before the read, so concurrent hits don't all re-read.
        self._pinned_at[tenant_id] = now
        try:
            pinned = await self._pinned_model_id(tenant_id)
        except Exception:
            # Keep serving on the current pin; a registry blip must not
            # fail authorization checks.
            logger.warning(
                json.dumps({"event": "model_pin_refresh_failed", "tenant": tenant_id}),
                exc_info=True,
            )
            return
        # Always an `OpenFGAClient` view: this class built it.
        cast(OpenFGAClient, authz._engine.fga_client).model_id = pinned

    async def _resolve_and_cache_tenant(self, tenant_id: str):
        try:
            store_id = await self.tenant_resolver.resolve(tenant_id)
        except TenantNotFoundError:
            # This is the one, specific signal a `TenantResolver` is
            # expected to raise for "no such tenant yet" — see
            # `TenantNotFoundError`'s docstring. Any other exception
            # (a database timeout, a network error, a bug) is NOT caught
            # here: reinterpreting an arbitrary failure as "tenant not
            # found" could otherwise cause a transient resolver error for
            # an *existing* tenant to trigger provisioning a brand-new,
            # empty store and silently overwriting that tenant's mapping.
            if not self.tenant_manager:
                raise

            # Auto-provision tenant
            store_id = await self.tenant_manager.provision(tenant_id)

        client = self.connection.client(store_id, await self._pinned_model_id(tenant_id))

        engine = AuthzEngine(
            fga_client=client,
            cache=self.cache,
            cache_namespace=store_id,
            tenant_id=tenant_id,
            raise_on_denied=self.raise_on_denied,
            audit_logger=self.audit_logger,
            metrics=self.metrics,
        )

        authz = Authz(engine)

        self._cache[tenant_id] = authz
        self._pinned_at[tenant_id] = self._clock()

        if self.max_cached_tenants is not None:
            while len(self._cache) > self.max_cached_tenants:
                evicted_id, evicted_authz = self._cache.popitem(last=False)
                self._pinned_at.pop(evicted_id, None)
                # The evicted client is a view, so closing it never touches
                # the shared pool (ARCH3-11); `aclose()` here just flushes
                # its audit writes, off this request's path. Tracked so
                # `aclose()` can wait for it on shutdown.
                task = asyncio.ensure_future(evicted_authz.aclose())
                self._eviction_tasks.add(task)
                task.add_done_callback(self._eviction_tasks.discard)

        return authz
