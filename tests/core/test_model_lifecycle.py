"""ARCH3-12: `ModelLifecycle`, the single model-sync implementation."""

import pytest

from py_authz.cache import retry
from py_authz.cache.memory import InMemoryCache
from py_authz.core.exceptions import ModelValidationError
from py_authz.core.model_lifecycle import ModelLifecycle
from py_authz.core.model_registry import InMemoryModelRegistry

MODEL = {
    "schema_version": "1.1",
    "type_definitions": [
        {"type": "user"},
        {
            "type": "doc",
            "relations": {"viewer": {"this": {}}},
            "metadata": {
                "relations": {"viewer": {"directly_related_user_types": [{"type": "user"}]}}
            },
        },
    ],
}


class FakeClient:
    def __init__(self, latest=None, store_id="store-1"):
        self.latest = latest
        self.store_id = store_id
        self.model_id = None
        self.uploads = []

    async def get_latest_model(self):
        return self.latest

    async def write_authorization_model(self, model):
        self.uploads.append(model)
        return {"authorization_model_id": f"new-{len(self.uploads)}"}


class RecordingVersionStore:
    def __init__(self):
        self.records = []

    async def record(self, **kwargs):
        self.records.append(kwargs)


@pytest.mark.asyncio
async def test_first_sync_uploads_and_runs_every_side_effect():
    registry = InMemoryModelRegistry()
    versions = RecordingVersionStore()
    cache = InMemoryCache()
    await cache.set("store-1:k", True)
    await cache.set("store-2:k", True)
    lifecycle = ModelLifecycle(
        model_factory=lambda: MODEL, model_registry=registry, version_store=versions, cache=cache
    )
    client = FakeClient(latest=None)

    result = await lifecycle.sync(client, tenant_id="acme", actor="user:alice")

    assert (result.model_id, result.changed, result.previous) == ("new-1", True, None)
    assert "doc" in result.summary
    assert client.model_id == "new-1"
    assert client.uploads == [MODEL]
    assert await registry.get("acme") == "new-1"
    assert versions.records == [
        {
            "tenant_id": "acme",
            "model_id": "new-1",
            "schema_json": MODEL,
            "change_summary": result.summary,
            "created_by": "user:alice",
        }
    ]
    # Only this store's cached decisions are dropped.
    assert await cache.get("store-1:k") is None
    assert await cache.get("store-2:k") is True


@pytest.mark.asyncio
async def test_unchanged_sync_reuses_the_model_and_still_records_the_pin():
    registry = InMemoryModelRegistry()
    versions = RecordingVersionStore()
    cache = InMemoryCache()
    await cache.set("store-1:k", True)
    lifecycle = ModelLifecycle(
        model_factory=lambda: MODEL, model_registry=registry, version_store=versions, cache=cache
    )
    client = FakeClient(latest={"id": "current", **MODEL})

    result = await lifecycle.sync(client, tenant_id="acme")

    assert (result.model_id, result.changed, result.summary) == ("current", False, None)
    assert client.model_id == "current"
    assert client.uploads == []
    assert await registry.get("acme") == "current"
    assert versions.records == []
    assert await cache.get("store-1:k") is True


@pytest.mark.asyncio
async def test_force_and_an_explicit_model_upload_with_a_change_note():
    versions = RecordingVersionStore()
    lifecycle = ModelLifecycle(version_store=versions)
    client = FakeClient(latest={"id": "current", **MODEL})

    result = await lifecycle.sync(
        client, tenant_id="acme", force=True, model=MODEL, change_note="rolled back to version 3"
    )

    assert result.changed is True
    assert client.uploads == [MODEL]
    assert versions.records[0]["change_summary"].startswith("rolled back to version 3: ")


@pytest.mark.asyncio
async def test_validator_is_on_by_default_and_can_be_disabled():
    bad = {"schema_version": "1.1", "type_definitions": [{"type": "doc", "relations": {"x": {}}}]}
    client = FakeClient()

    with pytest.raises(ModelValidationError):
        await ModelLifecycle(model_factory=lambda: bad).sync(client)
    assert client.uploads == []

    result = await ModelLifecycle(model_factory=lambda: bad, validator=None).sync(client)
    assert result.changed is True


@pytest.mark.asyncio
async def test_plan_uploads_nothing():
    lifecycle = ModelLifecycle(model_factory=lambda: MODEL)
    client = FakeClient(latest={"id": "current", "schema_version": "1.1", "type_definitions": []})

    plan = await lifecycle.plan(client)

    assert plan.would_change is True
    assert plan.proposed == MODEL
    assert "doc" in plan.summary
    assert client.uploads == []
    assert not (await lifecycle.plan(FakeClient(latest={"id": "c", **MODEL}))).would_change


@pytest.mark.asyncio
async def test_without_a_tenant_or_store_the_side_effects_are_skipped():
    registry = InMemoryModelRegistry()
    cache = InMemoryCache()
    await cache.set("k", True)
    lifecycle = ModelLifecycle(model_factory=lambda: MODEL, model_registry=registry, cache=cache)

    await lifecycle.sync(FakeClient(store_id=None))

    assert registry._data == {}
    assert await cache.get("k") is True


@pytest.mark.asyncio
async def test_a_model_change_succeeds_when_the_cache_is_down(monkeypatch):
    class DownCache(InMemoryCache):
        async def delete_by_prefix(self, prefix):
            raise ConnectionError("cache is down")

    monkeypatch.setattr(retry, "MAX_RETRIES_IN_FLIGHT", 0)
    registry = InMemoryModelRegistry()
    lifecycle = ModelLifecycle(
        model_factory=lambda: MODEL, model_registry=registry, cache=DownCache()
    )
    result = await lifecycle.sync(FakeClient(latest=None), tenant_id="acme")
    assert result.changed
    assert await registry.get("acme") == result.model_id


@pytest.mark.asyncio
async def test_engine_purge_cache_respects_its_namespace():
    from py_authz.core.enforcement import AuthzEngine

    cache = InMemoryCache()
    for key in ("s1:a", "s2:a", "plain"):
        await cache.set(key, True)

    await AuthzEngine(fga_client=FakeClient(), cache=cache, cache_namespace="s1").purge_cache()
    assert [await cache.get(k) for k in ("s1:a", "s2:a", "plain")] == [None, True, True]

    await AuthzEngine(fga_client=FakeClient(), cache=cache).purge_cache()
    assert await cache.get("plain") is None

    await AuthzEngine(fga_client=FakeClient()).purge_cache()  # no cache: no-op
