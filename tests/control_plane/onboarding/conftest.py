"""A whole onboarding stack in memory: real planner, provisioner,
`TenantManager`, `MultiTenantAuthz` and `JobRunner` over a strict
in-memory OpenFGA and a fake Keycloak realm."""

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

from py_authz.api import MultiTenantAuthz
from py_authz.clients.keycloak import KeycloakAdminClient
from py_authz.control_plane.auth import CurrentPrincipal
from py_authz.control_plane.errors import authz_error_handler
from py_authz.control_plane.jobs import JobRunner
from py_authz.control_plane.onboarding.planner import OnboardingPlanner
from py_authz.control_plane.onboarding.provisioner import OnboardingProvisioner
from py_authz.control_plane.rbac_model import SYSTEM_OBJECT_ID, System, Tenant
from py_authz.control_plane.routes import onboarding as onboarding_routes
from py_authz.core.exceptions import AuthzError
from py_authz.core.locks import InProcessLockManager
from py_authz.core.model_lifecycle import ModelLifecycle
from py_authz.core.model_registry import InMemoryModelRegistry
from py_authz.core.tenant_manager import TenantManager
from py_authz.core.tenant_resolver import StoreBackedResolver
from py_authz.core.tenant_store import InMemoryTenantStore
from py_authz.modeling.base import Relation, ResourceModel
from py_authz.modeling.conditions import Condition
from py_authz.modeling.generator import generate_model
from py_authz.modeling.registry import ResourceModelRegistry
from py_authz.testkit import InMemoryFGAClient
from tests.control_plane.conftest import ALICE
from tests.control_plane.test_migrations_routes import FakeJobStore
from tests.fake_keycloak import ISSUER, FakeKeycloak

office_hours = Condition("office_hours", "hour >= start", {"hour": "int", "start": "int"})


class Team(ResourceModel):
    type = "team"
    member = Relation("member")


class Doc(ResourceModel):
    type = "doc"
    owner = Relation("owner")
    editor = Relation("editor", union=["owner"], subjects=["user", "team#member"])
    viewer = Relation(
        "viewer", union=["editor"], subjects=["user", "user:*", office_hours.on("user")]
    )
    can_read = Relation("can_read", union=["viewer"], subjects=[])


MODELS = [Team, Doc]
FULL = """
version: 1
tenant: {id: acme}
users:
  - {username: Jane, email: jane@acme.io, groups: [eng]}
  - {username: bob, email: bob@acme.io, roles: [auditor]}
groups:
  - {name: eng, roles: [editor], openfga: {object: "team:eng", relation: member}}
roles:
  - {name: editor, permissions: [{relation: editor, object: "doc:plan"}]}
  - {name: auditor, description: Reads, permissions: [{relation: viewer, object: "doc:plan"}]}
relationships:
  - {user: "team:eng#member", relation: editor, object: "doc:wiki"}
  - user: user:bob
    relation: viewer
    object: doc:wiki
    condition: {name: office_hours, context: {start: 9}}
operators:
  - {subject: jane, role: admin}
checks:
  - {user: "user:jane", relation: viewer, object: "doc:plan"}
  - {user: "user:bob", relation: editor, object: "doc:plan", allowed: false}
  - {user: "user:bob", relation: viewer, object: "doc:wiki", context: {hour: 10}}
"""


class StoreClient(InMemoryFGAClient):
    def __init__(self, connection, store_id):
        registry = ResourceModelRegistry()
        for model in MODELS:
            registry.register(model)
        super().__init__(
            store_id=store_id,
            model_registry=registry,
            strict=True,
            condition_evaluators={"office_hours": lambda c: c["hour"] >= c["start"]},
        )
        self.connection = connection
        self.model = None
        self.write_error: Exception | None = None

    async def create_store(self, name):  # noqa: ARG002
        store_id = f"store-{len(self.connection.stores)}"
        self.connection.stores[store_id] = StoreClient(self.connection, store_id)
        return store_id

    async def delete_store(self, store_id):
        del self.connection.stores[store_id]

    async def get_latest_model(self):
        return self.model

    async def write_authorization_model(self, model):
        self.model = {"id": "model-1", **model}
        return {"authorization_model_id": "model-1"}

    async def write_tuples(self, writes, deletes=None):
        if self.connection.write_error and writes:
            raise self.connection.write_error
        # `on_missing: ignore`, as the real client sends.
        known = [
            d for d in deletes or [] if (d["user"], d["relation"], d["object"]) in self._tuples
        ]
        await super().write_tuples(writes, known)


class Connection:
    api_url = "http://openfga.test"

    def __init__(self):
        self.stores: dict[str, StoreClient] = {}
        self.write_error: Exception | None = None

    def client(self, store_id=None, model_id=None):  # noqa: ARG002
        return self.stores[store_id] if store_id else StoreClient(self, None)


class Stack:
    """Everything a test needs, by name."""

    def __init__(self, rbac_authz, *, keycloak=True, **planner_options):
        self.rbac = rbac_authz
        self.kc = FakeKeycloak()
        self.fga = Connection()
        self.tenants = InMemoryTenantStore()
        self.models = InMemoryModelRegistry()
        self.lifecycle = ModelLifecycle(
            model_factory=lambda: generate_model(models=MODELS), model_registry=self.models
        )
        self.manager = TenantManager(
            connection=self.fga, tenant_store=self.tenants, model_lifecycle=self.lifecycle
        )
        self.planner = OnboardingPlanner(
            tenant_store=self.tenants,
            tenant_manager=self.manager,
            model_lifecycle=self.lifecycle,
            connection=self.fga,
            rbac_authz=rbac_authz,
            keycloak=KeycloakAdminClient(
                ISSUER, "p", "s", max_retries=0, http_client=self.kc.http_client()
            )
            if keycloak
            else None,
            **planner_options,
        )
        self.provisioner = OnboardingProvisioner(
            planner=self.planner,
            tenant_manager=self.manager,
            model_registry=self.models,
            multi_tenant_authz=MultiTenantAuthz(
                connection=self.fga, tenant_resolver=StoreBackedResolver(self.tenants)
            ),
            rbac_authz=rbac_authz,
            connection=self.fga,
            lock_manager=InProcessLockManager(),
        )
        self.principal = CurrentPrincipal(identity=ALICE, kind="user", scopes=(), claims={})

    async def be(self, role: str) -> None:
        await self.rbac.grant(ALICE, role, System(id=SYSTEM_OBJECT_ID))

    async def administer(self, tenant="acme") -> None:
        """System roles don't imply tenant ones; merging needs this."""
        await self.rbac.grant(ALICE, "admin", Tenant(id=tenant))

    async def plan(self, text=FULL):
        return await self.planner.plan(text, self.principal)

    async def onboard(self, text=FULL):
        plan = await self.plan(text)
        assert plan.valid, plan.log.items
        return await self.provisioner.apply(
            text,
            tenant_id=plan.tenant_id,
            digest=plan.digest,
            reason="ticket 42",
            principal=self.principal,
        )

    async def tuples(self, tenant="acme"):
        store = self.fga.stores[await self.tenants.get(tenant)]
        return set(store._tuples)

    def user_id(self, username):
        return next(i for i, u in self.kc.users.items() if u["username"] == username)


@pytest.fixture
async def stack(rbac_authz):
    built = Stack(rbac_authz)
    await built.be("owner")
    return built


@pytest.fixture
def make_stack(rbac_authz):
    return lambda **options: Stack(rbac_authz, **options)


@pytest.fixture
def client(stack, oidc_validator, operator_store, bootstrapper):
    app = FastAPI()
    app.add_exception_handler(AuthzError, authz_error_handler)
    app.include_router(onboarding_routes.router, prefix="/api/v1")
    app.state.rbac_authz = stack.rbac
    app.state.oidc_validator = oidc_validator
    app.state.operator_store = operator_store
    app.state.bootstrapper = bootstrapper
    app.state.model_lifecycle = stack.lifecycle
    app.state.onboarding_planner = stack.planner
    app.state.onboarding_provisioner = stack.provisioner
    app.state.job_store = FakeJobStore()
    app.state.job_runner = JobRunner(app.state.job_store)
    # Entered, so background jobs share one event loop with requests.
    with TestClient(app) as test_client:
        yield test_client
