"""The /onboarding HTTP surface."""

import asyncio

import pytest

from py_authz.control_plane.jobs import Job
from py_authz.control_plane.onboarding.template import parse_template
from py_authz.control_plane.rbac_model import SYSTEM_OBJECT_ID, System
from tests.control_plane.conftest import ALICE, bearer
from tests.control_plane.test_migrations_routes import _wait_for_job

from .conftest import FULL

pytestmark = pytest.mark.asyncio

URL = "/api/v1/onboarding"


def post(client, path, **body):
    return client.post(f"{URL}/{path}", headers=bearer(), json=body)


async def test_everything_needs_system_operator(client, stack):
    await stack.rbac.revoke(ALICE, "owner", System(id=SYSTEM_OBJECT_ID))
    for path in ("template", "jobs", "jobs/x"):
        assert client.get(f"{URL}/{path}", headers=bearer()).status_code == 403
    assert post(client, "preview", template=FULL).status_code == 403
    assert post(client, "apply", template=FULL, plan_hash="x", reason="r").status_code == 403


@pytest.mark.parametrize("format", ["yaml", "json"])
async def test_template_download(client, format):
    resp = client.get(f"{URL}/template", params={"format": format}, headers=bearer())
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith(f"application/{format}")
    assert f'filename="tenant-template.{format}"' in resp.headers["content-disposition"]
    assert parse_template(resp.text)[1].items == []


async def test_preview_then_apply(client, stack):
    preview = post(client, "preview", template=FULL).json()
    assert preview["valid"] and not preview["tenant_exists"] and preview["keycloak_enabled"]
    assert preview["actions"][0] == {
        "kind": "tenant",
        "target": "acme",
        "status": "create",
        "detail": "",
    }

    resp = post(client, "apply", template=FULL, plan_hash=preview["plan_hash"], reason="go")
    job = resp.json()
    assert resp.status_code == 200
    assert job["params"] == {"tenant_id": "acme", "reason": "go"}  # no names or emails
    await _wait_for_job(client.app.state.job_store, job["id"])

    done = client.get(f"{URL}/jobs/{job['id']}", headers=bearer()).json()
    assert done["status"] == "succeeded" and done["result"]["checks_passed"] == 3
    listed = client.get(f"{URL}/jobs", headers=bearer()).json()
    assert [j["id"] for j in listed["items"]] == [job["id"]]
    assert len(await stack.tuples()) == 5


async def test_an_invalid_template_is_a_normal_preview_but_not_applicable(client):
    resp = post(client, "preview", template="version: 1\nversion: 2\ntenant: {id: a}")
    assert resp.status_code == 200
    body = resp.json()
    assert not body["valid"] and body["plan_hash"] is None
    assert body["issues"][0] == {
        "severity": "error",
        "code": "duplicate_key",
        "message": "'version' appears twice in this mapping",
        "path": "version",
        "line": 2,
    }
    assert post(client, "apply", template="a: [", plan_hash="x", reason="r").status_code == 422
    bad = FULL.replace("jane@acme.io", "bob@acme.io")
    assert post(client, "apply", template=bad, plan_hash="x", reason="r").status_code == 422


async def test_a_stale_preview_is_a_conflict(client):
    assert post(client, "apply", template=FULL, plan_hash="stale", reason="r").status_code == 409


async def test_a_failed_run_is_a_failed_job(client):
    text = FULL + "\n  - {user: 'user:bob', relation: owner, object: 'doc:plan'}\n"
    preview = post(client, "preview", template=text).json()
    job = post(client, "apply", template=text, plan_hash=preview["plan_hash"], reason="r").json()
    await _wait_for_job(client.app.state.job_store, job["id"])
    assert client.app.state.job_store.jobs[job["id"]].status == "failed"


async def test_other_job_kinds_are_not_served_here(client):
    store = client.app.state.job_store
    job: Job = await store.create(kind="migrate", params={}, initiated_by="user:x")
    await asyncio.sleep(0)
    assert client.get(f"{URL}/jobs/{job.id}", headers=bearer()).status_code == 404
    assert client.get(f"{URL}/jobs/nope", headers=bearer()).status_code == 404
