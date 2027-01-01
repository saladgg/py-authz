"""
`ModelLifecycle`: the one implementation of "sync a model to a store"
(ARCH3-12).

Before this, syncing lived in five places — `Authz.sync_model()`, the CLI
`sync` command, `TenantManager.provision()`, `MigrationManager` and the
control plane's `/models/sync` and rollback routes — with different side
effects: only the CLI validated, only migrations wrote the per-tenant
model registry, only the control plane recorded versions, and nothing
dropped cached decisions computed under the old model. Every caller now
goes through `ModelLifecycle.sync()`/`plan()`, configured once with:

- a model factory (default: the global `ResourceModel` registry);
- a validator (on by default — `DefaultModelValidator`);
- an optional model registry (`ModelRegistry`), written with the active
  model id on every tenant sync, which is what `MultiTenantAuthz` pins
  tenants to (ARCH3-13);
- an optional version store (the control plane's `ModelVersionStore`),
  appended to whenever a sync uploads a model;
- an optional decision cache, purged for the store whenever its model
  changes.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from py_authz.cache.retry import invalidate_or_retry
from py_authz.core.model_diff import ModelDiffer
from py_authz.modeling.generator import generate_model
from py_authz.validation.base import ModelValidator
from py_authz.validation.default import DefaultModelValidator


class ModelVersionRecorder(Protocol):
    """What `ModelLifecycle` needs from a version store (e.g. the
    control plane's `ModelVersionStore`)."""

    async def record(
        self,
        *,
        tenant_id: str | None,
        model_id: str,
        schema_json: dict[str, Any],
        change_summary: str | None,
        created_by: str | None,
    ) -> Any: ...


@dataclass(frozen=True)
class ModelPlan:
    """What a sync would do, computed without uploading anything."""

    would_change: bool
    current: dict[str, Any] | None
    proposed: dict[str, Any]

    @property
    def summary(self) -> str:
        """Type/relation-level summary of the change (`ModelDiffer.summarize_diff`)."""
        return ModelDiffer.summarize_diff(self.current, self.proposed)


@dataclass(frozen=True)
class ModelSyncResult:
    """Outcome of `ModelLifecycle.sync()`."""

    #: The model the store is now running.
    model_id: str
    #: Whether a model was uploaded (`False`: the current one matched).
    changed: bool
    #: The store's latest model before the sync (`None` for a new store).
    previous: dict[str, Any] | None
    #: Summary of the change, when `changed`.
    summary: str | None = None


_DEFAULT_VALIDATOR: Any = object()


class ModelLifecycle:
    """
    Plan and apply model syncs, with the side effects every caller needs.

    Args:
        model_factory: zero-argument callable returning the model to sync.
            Defaults to `generate_model` (the global registry).
        validator: run on every model before upload. Defaults to
            `DefaultModelValidator()`; pass `None` to skip validation.
        model_registry: optional `ModelRegistry`; `sync(tenant_id=...)`
            records the active model id for the tenant.
        version_store: optional `ModelVersionRecorder`; a sync that
            uploads a model records a version.
        cache: optional decision cache (anything with
            `delete_by_prefix`); a sync that uploads a model purges the
            store's cached decisions (`f"{store_id}:"`, the namespace
            `MultiTenantAuthz` gives each tenant's engine).
    """

    def __init__(
        self,
        *,
        model_factory: Callable[[], dict[str, Any]] | None = None,
        validator: ModelValidator | None = _DEFAULT_VALIDATOR,
        model_registry=None,
        version_store: ModelVersionRecorder | None = None,
        cache=None,
    ):
        self.model_factory = model_factory or generate_model
        self.validator: ModelValidator | None = (
            DefaultModelValidator() if validator is _DEFAULT_VALIDATOR else validator
        )
        self.model_registry = model_registry
        self.version_store = version_store
        self.cache = cache

    def build(self, model: dict[str, Any] | None = None) -> dict[str, Any]:
        """The model to sync — `model` if given, else the factory's —
        validated."""
        built = model if model is not None else self.model_factory()
        if self.validator is not None:
            self.validator.validate(built)
        return built

    async def plan(self, client, *, model: dict[str, Any] | None = None) -> ModelPlan:
        """Compare the model with the store's latest, uploading nothing."""
        proposed = self.build(model)
        current = await client.get_latest_model()
        would_change = not (current and ModelDiffer.is_equal(proposed, current))
        return ModelPlan(would_change=would_change, current=current, proposed=proposed)

    async def sync(
        self,
        client,
        *,
        tenant_id: str | None = None,
        force: bool = False,
        model: dict[str, Any] | None = None,
        actor: str | None = None,
        change_note: str | None = None,
    ) -> ModelSyncResult:
        """
        Upload the model to `client`'s store unless it already matches.

        Args:
            client: an `OpenFGAClient` for the target store. Its
                `model_id` is set to the active model.
            tenant_id: the tenant that owns the store, if any — enables
                the registry and version-store side effects.
            force: upload even when the current model matches.
            model: sync this model instead of the factory's (e.g. a
                rollback to a recorded version).
            actor: recorded as the version's `created_by`.
            change_note: prefixed to the recorded version's summary.
        """
        plan = await self.plan(client, model=model)

        if not force and not plan.would_change:
            # List-models items are keyed "id"; only the write response
            # uses "authorization_model_id" (see ARCH-1).
            model_id = plan.current["id"]  # type: ignore[index]
            client.model_id = model_id
            await self._record_active(tenant_id, model_id)
            return ModelSyncResult(model_id=model_id, changed=False, previous=plan.current)

        response = await client.write_authorization_model(plan.proposed)
        model_id = response["authorization_model_id"]
        client.model_id = model_id
        summary = plan.summary

        await self._record_active(tenant_id, model_id)
        if self.version_store is not None:
            await self.version_store.record(
                tenant_id=tenant_id,
                model_id=model_id,
                schema_json=plan.proposed,
                change_summary=f"{change_note}: {summary}" if change_note else summary,
                created_by=actor,
            )
        await self._purge_decisions(client.store_id)
        return ModelSyncResult(
            model_id=model_id, changed=True, previous=plan.current, summary=summary
        )

    async def _record_active(self, tenant_id: str | None, model_id: str) -> None:
        if tenant_id is not None and self.model_registry is not None:
            await self.model_registry.set(tenant_id, model_id)

    async def _purge_decisions(self, store_id: str | None) -> None:
        # Decisions cached under the old model may no longer hold.
        delete_by_prefix = getattr(self.cache, "delete_by_prefix", None)
        if store_id and delete_by_prefix is not None:
            # The model is live already; syncing again would find nothing
            # to do and never purge.
            await invalidate_or_retry(lambda: delete_by_prefix(f"{store_id}:"))
