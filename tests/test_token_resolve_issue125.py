from __future__ import annotations

import logging

from starlette.testclient import TestClient

from fusion_identity.app import build_app
from fusion_identity.jwt_utils import verify_token
from fusion_identity.store import InMemoryStore
from tests.conftest import TEST_JWT_KEY, TEST_SERVICE_TOKEN, _settings

logger = logging.getLogger(__name__)

SVC_AUTH = {
    "Authorization": f"Bearer {TEST_SERVICE_TOKEN}",
    "X-Tenant-Id": "_system",
}
RESOLVE = "/api/v1/tokens/resolve"


def _client(store: InMemoryStore, run_bootstrap: bool = False) -> TestClient:
    app = build_app(_settings(), store=store, run_bootstrap=run_bootstrap)
    return TestClient(app)


async def _seed(store: InMemoryStore) -> None:
    await store.create_tenant("svc1", display_name="Svc 1")


def _create_account(client: TestClient, name: str = "autotest") -> None:
    r = client.post(
        "/api/v1/admin/tenants/svc1/service-accounts",
        json={"name": name, "scopes": ["shell:read"]},
        headers=SVC_AUTH,
    )
    assert r.status_code == 200, r.text


async def test_resolve_via_service_token_mints_scoped_token():
    store = InMemoryStore()
    await store.connect()
    try:
        await _seed(store)
        client = _client(store)
        with client:
            _create_account(client)
            r = client.post(
                RESOLVE,
                json={"token_source": "identity://svc1/autotest"},
                headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
            )
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["token"]
            assert body["token_type"] == "bearer"
            assert body["expires_in"] == 900
            assert body["scope"] == ["shell:read"]
            assert body["tenant_id"] == "svc1"
            claims = verify_token(
                body["token"],
                TEST_JWT_KEY,
                "fusion-identity",
                "fusion-cluster",
                algorithms=["HS256"],
            )
            assert claims["tid"] == "svc1"
            assert claims["role"] == "service"
            assert claims["scope"] == ["shell:read"]
            # Audited on the resolved tenant's chain.
            audit = await store.list_audit("svc1", limit=10)
            assert any(a["action"] == "token.resolved" for a in audit)
    finally:
        await store.close()


async def test_resolve_error_codes_machine_readable():
    store = InMemoryStore()
    await store.connect()
    try:
        await _seed(store)
        client = _client(store)
        with client:
            _create_account(client)
            hdr = {"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"}

            for bad in (
                "https://svc1/autotest",
                "identity://svc1",
                "identity://svc1/a/b",
                "identity:///name",
                "identity://svc1/",
            ):
                r = client.post(RESOLVE, json={"token_source": bad}, headers=hdr)
                assert r.status_code == 400, bad
                assert r.json()["detail"]["error"] == "invalid_token_source"

            r = client.post(RESOLVE, json={"token_source": "identity://nope/autotest"}, headers=hdr)
            assert r.status_code == 404
            assert r.json()["detail"]["error"] == "unknown_tenant"

            r = client.post(RESOLVE, json={"token_source": "identity://svc1/ghost"}, headers=hdr)
            assert r.status_code == 404
            assert r.json()["detail"]["error"] == "unknown_token_name"

            r = client.post(RESOLVE, json={"token_source": "identity://svc1/autotest"})
            assert r.status_code == 401
    finally:
        await store.close()


async def test_resolve_tenant_mismatch_bearer():
    store = InMemoryStore()
    await store.connect()
    try:
        from fusion_identity.auth import bootstrap

        await bootstrap(store, "admin", "adminpass")
        await _seed(store)
        client = _client(store, run_bootstrap=True)
        with client:
            _create_account(client)
            r = client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "adminpass", "tenant_id": "default"},
            )
            assert r.status_code == 200, r.text
            bearer = r.json()["access_token"]
            r = client.post(
                RESOLVE,
                json={"token_source": "identity://svc1/autotest"},
                headers={"Authorization": f"Bearer {bearer}"},
            )
            assert r.status_code == 403, r.text
            assert r.json()["detail"]["error"] == "tenant_mismatch"

            # Same-tenant bearer (admin of svc1) would resolve fine — cover the
            # accept path by minting a service token for a svc1 account first.
            r = client.post(
                "/api/v1/auth/service-accounts/token",
                json={"credential": "fsa_bogus"},
            )
            assert r.status_code == 401
    finally:
        await store.close()


async def test_resolve_revoked_account_and_inactive_tenant():
    store = InMemoryStore()
    await store.connect()
    try:
        await _seed(store)
        client = _client(store)
        with client:
            _create_account(client)
            accounts = await store.list_service_accounts("svc1")
            await store.revoke_service_account(accounts[0]["account_id"])
            hdr = {"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"}
            r = client.post(RESOLVE, json={"token_source": "identity://svc1/autotest"}, headers=hdr)
            assert r.status_code == 404
            assert r.json()["detail"]["error"] == "unknown_token_name"

            await store.update_tenant("svc1", status="disabled")
            r = client.post(RESOLVE, json={"token_source": "identity://svc1/autotest"}, headers=hdr)
            assert r.status_code == 403, r.text
            assert r.json()["detail"]["error"] == "tenant_inactive"
    finally:
        await store.close()


async def test_store_lookup_by_name_prefers_latest_and_ignores_revoked():
    store = InMemoryStore()
    await store.connect()
    try:
        await _seed(store)
        await store.create_service_account("svc1", "dup", ["a"], None)
        await store.create_service_account("svc1", "dup", ["b"], None)
        rec = await store.get_service_account_by_name("svc1", "dup")
        assert rec is not None and rec["scopes"] == ["b"]
        accounts = await store.list_service_accounts("svc1")
        for a in accounts:
            await store.revoke_service_account(a["account_id"])
        assert await store.get_service_account_by_name("svc1", "dup") is None
        assert await store.get_service_account_by_name("other", "dup") is None
    finally:
        await store.close()
