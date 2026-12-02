import json

import pytest

from py_authz.cli.commands import sync as sync_module
from py_authz.cli.commands.sync import sync_command


class FakeOpenFGAClient:
    instances: list["FakeOpenFGAClient"] = []

    def __init__(self, *, api_url, store_id, model_id):
        self.api_url = api_url
        self.store_id = store_id
        self.model_id = model_id
        FakeOpenFGAClient.instances.append(self)


class FakeConnection:
    instances: list["FakeConnection"] = []

    def __init__(self, api_url, auth=None):
        self.api_url = api_url
        self.auth = auth
        self.closed = False
        FakeConnection.instances.append(self)

    def client(self, store_id=None, model_id=None):
        return FakeOpenFGAClient(api_url=self.api_url, store_id=store_id, model_id=model_id)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        self.closed = True


class FakeModelSync:
    """`ModelLifecycle` stand-in."""

    instances: list["FakeModelSync"] = []

    def __init__(self):
        from py_authz.validation.default import DefaultModelValidator

        self.validator = DefaultModelValidator()  # the real default: on
        self.sync_calls: list[bool] = []
        FakeModelSync.instances.append(self)

    async def sync(self, client, force=False):
        from py_authz.core.model_lifecycle import ModelSyncResult

        self.fga_client = client
        self.sync_calls.append(force)
        return ModelSyncResult(model_id="model-from-sync", changed=True, previous=None)


@pytest.fixture(autouse=True)
def patch_sync_dependencies(monkeypatch):
    FakeOpenFGAClient.instances = []
    FakeModelSync.instances = []
    FakeConnection.instances = []
    for name in ("FGA_API_TOKEN", "FGA_CLIENT_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sync_module, "OpenFGAConnection", FakeConnection)
    monkeypatch.setattr(sync_module, "ModelLifecycle", FakeModelSync)


@pytest.mark.asyncio
async def test_sync_command_uses_cli_args_when_provided(capsys):
    await sync_command(
        store_id="store-1",
        api_url="http://fake",
        model_id="model-1",
        force=True,
    )

    assert FakeOpenFGAClient.instances[0].store_id == "store-1"
    assert FakeOpenFGAClient.instances[0].api_url == "http://fake"
    assert FakeModelSync.instances[0].sync_calls == [True]
    assert FakeConnection.instances[0].closed is True
    assert FakeConnection.instances[0].auth is None

    captured = capsys.readouterr()
    assert "model-from-sync" in captured.out


@pytest.mark.asyncio
async def test_sync_command_falls_back_to_env(monkeypatch, capsys):
    monkeypatch.setenv("FGA_STORE_ID", "env-store")
    monkeypatch.setenv("FGA_API_URL", "http://env-host")
    monkeypatch.delenv("FGA_MODEL_ID", raising=False)

    await sync_command()

    client = FakeOpenFGAClient.instances[0]
    assert client.store_id == "env-store"
    assert client.api_url == "http://env-host"
    assert client.model_id is None

    assert FakeModelSync.instances[0].validator is not None
    captured = capsys.readouterr()
    assert "model-from-sync" in captured.out


# ----------------------------------------------------------------------
# Regression coverage for DX2-15: opt-in `--json` machine-readable output.
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sync_command_json_output_prints_structured_summary(capsys):
    await sync_command(
        store_id="store-1",
        api_url="http://fake",
        json_output=True,
    )

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload == {"store_id": "store-1", "active_model_id": "model-from-sync"}


@pytest.mark.asyncio
async def test_sync_command_authenticates_with_fga_api_token(monkeypatch):
    """SEC3-5: `FGA_API_TOKEN` becomes a preshared-key auth."""
    from py_authz.clients.openfga_auth import PresharedKeyAuth

    monkeypatch.setenv("FGA_API_TOKEN", "secret-key")

    await sync_command(store_id="store-1", api_url="http://fake")

    assert isinstance(FakeConnection.instances[0].auth, PresharedKeyAuth)
