"""Job submission against a real Postgres: the lock that keeps two
conflicting jobs from starting at the same moment."""

import asyncio

import pytest

from py_authz.control_plane.jobs import Job, JobConflict, JobStore

from .conftest import requires_postgres


@requires_postgres
@pytest.mark.asyncio
async def test_only_one_of_several_simultaneous_conflicting_jobs_starts(
    postgres_schema, postgres_dsn
):
    async with JobStore(postgres_dsn) as store:
        outcomes = await asyncio.gather(
            *(
                store.create(kind="migrate", params={}, initiated_by=None, conflicts=lambda _: True)
                for _ in range(8)
            ),
            return_exceptions=True,
        )
        assert sum(isinstance(o, Job) for o in outcomes) == 1
        assert sum(isinstance(o, JobConflict) for o in outcomes) == 7
