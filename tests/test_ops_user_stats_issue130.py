from __future__ import annotations

import logging
import time

from starlette.testclient import TestClient

from fusion_identity.app import build_app
from fusion_identity.store import InMemoryStore
from tests.conftest import TEST_SERVICE_TOKEN, _settings

logger = logging.getLogger(__name__)

SVC = {"Authorization": f"Bearer {TEST_SERVICE_TOKEN}", "X-Tenant-Id": "_system"}
URL = "/api/v1/admin/ops/user-stats"


def _client(store: InMemoryStore, run_bootstrap: bool = False) -> TestClient:
    app = build_app(_settings(), store=store, run_bootstrap=run_bootstrap)
    return TestClient(app)


async def _seed_users(store: InMemoryStore, spec: list[tuple[str, float, float | None]]) -> None:
    # (suffix, created_at, last_login_at) — mutate recs after create_user.
    for suffix, created, last_login in spec:
        uid = f"usr_{suffix}"
        await store.create_user(uid, f"u_{suffix}", "pw-not-checked-here")
        rec = store._users[uid]
        rec["created_at"] = created
        rec["last_login_at"] = last_login


async def test_ops_user_stats_via_service_token():
    store = InMemoryStore()
    await store.connect()
    try:
        now = time.time()
        await _seed_users(
            store,
            [
                ("old", now - 40 * 86400, now - 10 * 86400),
                ("new_active", now - 2 * 86400, now - 3600),
                ("new_idle", now - 86400, None),
            ],
        )
        client = _client(store)
        with client:
            r = client.get(URL, headers={**SVC, "X-Tenant-Id": "_system"})
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["total_users"] == 3
            assert body["new_users"] == 2
            assert body["active_users"] == 2
            days = body["daily_registrations"]
            assert len(days) == 30
            assert days[-1]["date"] == time.strftime("%Y-%m-%d", time.gmtime())
            counts = [d["count"] for d in days]
            assert 1 in counts and 0 in counts
            assert sum(counts) == 2
            # Window param clamps buckets.
            r = client.get(f"{URL}?window_days=7", headers=SVC)
            assert len(r.json()["daily_registrations"]) == 7
            # Success audited to _system.
            audit = await store.list_audit("_system", limit=10)
            assert any(a["action"] == "admin.ops.user_stats" for a in audit)
            # Count-only payload — no emails/user ids/tenant names.
            text = r.text
            assert "usr_" not in text and "@" not in text and "default" not in text
    finally:
        await store.close()


async def test_ops_user_stats_admin_bearer_allowed():
    store = InMemoryStore()
    await store.connect()
    try:
        client = _client(store, run_bootstrap=True)
        with client:
            r = client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "adminpass", "tenant_id": "default"},
            )
            assert r.status_code == 200, r.text
            bearer = r.json()["access_token"]
            r = client.get(
                URL, headers={"Authorization": f"Bearer {bearer}", "X-Tenant-Id": "default"}
            )
            assert r.status_code == 200, r.text
            assert r.json()["total_users"] == 1
    finally:
        await store.close()


async def test_ops_user_stats_non_admin_denied_with_audit():
    store = InMemoryStore()
    await store.connect()
    try:
        client = _client(store, run_bootstrap=True)
        with client:
            r = client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "adminpass", "tenant_id": "default"},
            )
            admin_bearer = r.json()["access_token"]
            admin_hdr = {"Authorization": f"Bearer {admin_bearer}", "X-Tenant-Id": "default"}
            # Seed a plain member in the default tenant.
            r = client.post(
                "/api/v1/tenants/default/members",
                headers=admin_hdr,
                json={"username": "plainmember", "password": "memberpass123", "role": "member"},
            )
            assert r.status_code in (200, 201), r.text
            r = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "plainmember",
                    "password": "memberpass123",
                    "tenant_id": "default",
                },
            )
            assert r.status_code == 200, r.text
            member_hdr = {
                "Authorization": f"Bearer {r.json()['access_token']}",
                "X-Tenant-Id": "default",
            }
            r = client.get(URL, headers=member_hdr)
            assert r.status_code == 403, r.text
            assert r.json()["detail"]["error"] == "admin_only"
            audit = await store.list_audit("default", limit=10)
            assert any(a["action"] == "admin.ops.denied" for a in audit)
            r = client.get(URL)
            assert r.status_code == 401
    finally:
        await store.close()


async def test_ops_user_stats_window_validation():
    store = InMemoryStore()
    await store.connect()
    try:
        client = _client(store)
        with client:
            for bad in ("0", "91", "-5"):
                r = client.get(f"{URL}?window_days={bad}", headers=SVC)
                assert r.status_code == 422, bad
    finally:
        await store.close()
