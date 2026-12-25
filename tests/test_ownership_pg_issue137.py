from __future__ import annotations

import uuid

import pytest

from fusion_identity.store import StoreConflict
from tests.test_acceptance_issue71 import PG_URL

pytestmark = pytest.mark.integration


@pytest.fixture
async def pg_store():
    from fusion_identity.db import PgStore

    store = PgStore(PG_URL)
    await store.connect()
    yield store
    await store.close()


async def test_pg_ownership_declare_and_get(pg_store):
    store = pg_store
    ref = f"fac/pg-137-{uuid.uuid4().hex[:8]}"
    rec = await store.declare_ownership("default", "account", ref, 5)
    assert rec["owner_tenant"] == "default"
    assert rec["epoch"] == 5
    got = await store.get_ownership(ref)
    assert got is not None
    assert got["owner_tenant"] == "default"
    assert got["epoch"] == 5
    assert got["floor"] == 5
    assert await store.get_ownership("fac/pg-137-missing") is None
    assert await store.get_ownership_floor("fac/pg-137-missing") == 0


async def test_pg_ownership_regression_raises(pg_store):
    store = pg_store
    ref = f"fac/pg-137-{uuid.uuid4().hex[:8]}"
    await store.declare_ownership("default", "account", ref, 10)
    for bad in (10, 4):
        with pytest.raises(StoreConflict):
            await store.declare_ownership("default", "account", ref, bad)
    assert (await store.get_ownership(ref))["epoch"] == 10
    rec = await store.declare_ownership("default", "account", ref, 11)
    assert rec["epoch"] == 11


async def test_pg_ownership_declaration_log(pg_store):
    store = pg_store
    ref = f"fac/pg-137-{uuid.uuid4().hex[:8]}"
    await store.declare_ownership("default", "account", ref, 1)
    await store.declare_ownership("default", "account", ref, 2)
    rows = await store.fetch(
        "SELECT tenant_id, epoch FROM ownership_declarations "
        "WHERE resource_ref=$1 ORDER BY declaration_id",
        ref,
    )
    assert [r["epoch"] for r in rows] == [1, 2]


async def test_pg_ownership_floor_survives_row_purge(pg_store):
    store = pg_store
    ref = f"fac/pg-137-{uuid.uuid4().hex[:8]}"
    await store.declare_ownership("default", "account", ref, 6)
    await store.execute("DELETE FROM ownership_resources WHERE resource_ref=$1", ref)
    assert await store.get_ownership(ref) is None
    assert await store.get_ownership_floor(ref) == 6
    with pytest.raises(StoreConflict):
        await store.declare_ownership("default", "account", ref, 6)
    rec = await store.declare_ownership("default", "account", ref, 7)
    assert rec["epoch"] == 7
