from __future__ import annotations

import time
import uuid

import pytest

from tests.test_acceptance_issue71 import PG_URL

pytestmark = pytest.mark.integration


@pytest.fixture
async def pg_store():
    from fusion_identity.db import PgStore

    store = PgStore(PG_URL)
    await store.connect()
    yield store
    await store.close()


async def test_pg_ops_user_stats(pg_store):
    store = pg_store
    suffix = uuid.uuid4().hex[:8]
    uids = []
    try:
        now = time.time()
        for i, (created_offset, last_login_offset) in enumerate(
            [(now - 40 * 86400, now - 10 * 86400), (now - 86400, now - 3600), (now - 7200, None)]
        ):
            uid = f"usr_ops130_{suffix}_{i}"
            uids.append(uid)
            await store.create_user(uid, f"u_{suffix}_{i}", "x-not-used")
            if last_login_offset is None:
                await store.execute(
                    "UPDATE users SET created_at=to_timestamp($2), last_login_at=NULL "
                    "WHERE user_id=$1",
                    uid,
                    created_offset,
                )
            else:
                await store.execute(
                    "UPDATE users SET created_at=to_timestamp($2), "
                    "last_login_at=to_timestamp($3) WHERE user_id=$1",
                    uid,
                    created_offset,
                    last_login_offset,
                )
        stats = await store.ops_user_stats(now - 30 * 86400)
        assert stats["total_users"] >= 3
        assert stats["new_users"] >= 2
        assert stats["active_users"] >= 2
        assert len(stats["daily_registrations"]) >= 2
        assert all(len(k) == 10 for k in stats["daily_registrations"])
    finally:
        for uid in uids:
            await store.execute("DELETE FROM tenant_members WHERE user_id=$1", uid)
            await store.execute("DELETE FROM users WHERE user_id=$1", uid)
