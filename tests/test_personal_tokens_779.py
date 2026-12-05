from __future__ import annotations

import dataclasses
import logging

import pytest
from starlette.testclient import TestClient

from fusion_identity.app import build_app
from tests.conftest import TEST_SERVICE_TOKEN, _settings

logger = logging.getLogger(__name__)

PASSWORD = "Str0ngPassw0rd!x"

# Admin-plane calls go through the tenant middleware even with a service
# token: the header is required on every non-exempt path (the route re-checks
# auth itself; "_system" is the ops-plane convention, see test_admin_aggregation).
ADMIN_AUTH = {"Authorization": f"Bearer {TEST_SERVICE_TOKEN}", "X-Tenant-Id": "_system"}

# gateway#779 phases 2+3: personal access tokens (single-active PAT per
# user) + quota_unlimited whitelist flag + gateway introspection plane.


@pytest.fixture
def client(store):
    app = build_app(
        dataclasses.replace(
            _settings(),
            email_verification_required=False,
            retention_sweep_seconds=0,
        ),
        store=store,
        run_bootstrap=True,
    )
    with TestClient(app) as c:
        yield c


def _signup(client: TestClient, username: str) -> str:
    r = client.post(
        "/api/v1/auth/register",
        json={"username": username, "password": PASSWORD, "email": f"{username}@example.com"},
    )
    assert r.status_code == 201, r.text
    login = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert login.status_code == 200, login.text
    return login.json()["access_token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_create_token_once_and_list(client):
    token = _signup(client, "alice779")
    r = client.post("/api/v1/personal-tokens", headers=_auth(token))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token"].startswith("fmk_")
    listing = client.get("/api/v1/personal-tokens", headers=_auth(token)).json()
    assert len(listing["tokens"]) == 1
    assert listing["tokens"][0]["token_id"] == body["token_id"]


def test_single_active_rotation(client):
    token = _signup(client, "bob779")
    first = client.post("/api/v1/personal-tokens", headers=_auth(token)).json()
    second = client.post("/api/v1/personal-tokens", headers=_auth(token)).json()
    listing = client.get("/api/v1/personal-tokens", headers=_auth(token)).json()
    active = [t for t in listing["tokens"] if not t["revoked"]]
    assert len(active) == 1 and active[0]["token_id"] == second["token_id"]
    # The rotated-out token must stop introspecting as active.
    for plaintext in (first["token"], second["token"]):
        intro = client.post(
            "/api/v1/personal-tokens/introspect",
            json={"token": plaintext},
            headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
        )
        assert intro.status_code == 200
    assert (
        client.post(
            "/api/v1/personal-tokens/introspect",
            json={"token": first["token"]},
            headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
        ).json()["active"]
        is False
    )
    assert (
        client.post(
            "/api/v1/personal-tokens/introspect",
            json={"token": second["token"]},
            headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
        ).json()["active"]
        is True
    )


def test_introspect_reports_quota_view(client, store):
    token = _signup(client, "carol779")
    plaintext = client.post("/api/v1/personal-tokens", headers=_auth(token)).json()["token"]
    intro = client.post(
        "/api/v1/personal-tokens/introspect",
        json={"token": plaintext},
        headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
    ).json()
    assert intro["active"] is True
    assert intro["quota_unlimited"] is False
    assert intro["balance"] == 0
    assert intro["sub"].startswith("usr_") or intro["sub"]
    # Whitelist flip via the admin plane shows up on the next introspection.
    user_id = intro["sub"]
    flip = client.post(
        f"/api/v1/admin/users/{user_id}/quota-unlimited",
        json={"enabled": True},
        headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}", "X-Tenant-Id": "_system"},
    )
    assert flip.status_code == 200, flip.text
    intro2 = client.post(
        "/api/v1/personal-tokens/introspect",
        json={"token": plaintext},
        headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
    ).json()
    assert intro2["quota_unlimited"] is True


def test_introspect_unknown_token_inactive(client):
    r = client.post(
        "/api/v1/personal-tokens/introspect",
        json={"token": "fmk_not_a_real_token_value"},
        headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
    )
    assert r.status_code == 200 and r.json()["active"] is False


def test_introspect_requires_service_token(client):
    r = client.post("/api/v1/personal-tokens/introspect", json={"token": "fmk_whatever"})
    assert r.status_code == 401


def test_revoke_and_recreate(client):
    token = _signup(client, "dave779")
    first = client.post("/api/v1/personal-tokens", headers=_auth(token)).json()
    r = client.delete(f"/api/v1/personal-tokens?token_id={first['token_id']}", headers=_auth(token))
    assert r.status_code == 200 and r.json()["revoked"] is True
    # Another user cannot revoke someone else's token.
    other = _signup(client, "eve779")
    second = client.post("/api/v1/personal-tokens", headers=_auth(other)).json()
    r = client.delete(
        f"/api/v1/personal-tokens?token_id={second['token_id']}", headers=_auth(token)
    )
    assert r.status_code == 404


# gateway#779 phase 3: admin balance grants. The tenant balance ledger is the
# SSOT the introspect endpoint reports; grants append a positive 'grant'
# entry (append-only ledger, no UPDATE path). Service-token gated like every
# /api/v1/admin op.
def test_admin_balance_grant(client, store):
    token = _signup(client, "grace779")
    minted = client.post("/api/v1/personal-tokens", headers=_auth(token)).json()
    view = client.post(
        "/api/v1/personal-tokens/introspect",
        json={"token": minted["token"]},
        headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
    ).json()
    before = view["balance"]
    tenant_id = view["tenant_id"]

    r = client.post(
        f"/api/v1/admin/tenants/{tenant_id}/balance-grant",
        json={"amount": 5000},
        headers=ADMIN_AUTH,
    )
    assert r.status_code == 200, r.text
    assert r.json()["balance"] == before + 5000

    after = client.post(
        "/api/v1/personal-tokens/introspect",
        json={"token": minted["token"]},
        headers={"Authorization": f"Bearer {TEST_SERVICE_TOKEN}"},
    ).json()["balance"]
    assert after == before + 5000


def test_admin_balance_grant_rejects_nonpositive(client):
    r = client.post(
        "/api/v1/admin/tenants/local/balance-grant",
        json={"amount": 0},
        headers=ADMIN_AUTH,
    )
    assert r.status_code == 422


def test_admin_balance_grant_requires_service_token(client):
    r = client.post(
        "/api/v1/admin/tenants/local/balance-grant",
        json={"amount": 100},
    )
    assert r.status_code == 401
