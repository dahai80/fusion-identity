from __future__ import annotations

import jwt
import pytest

from fusion_identity.jwt_utils import issue_token
from tests.conftest import TEST_SERVICE_TOKEN

URL = "/api/v1/auth/principal"
TENANT = "default"
SUB = "usr_principal_viewer"


@pytest.fixture
def viewer_pair(client, store):
    password = "synthetic-viewer-42"
    client.portal.call(store.create_user, SUB, "principal-viewer", password)
    client.portal.call(store.add_member, TENANT, SUB, "viewer")
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "principal-viewer", "password": password, "tenant_id": TENANT},
    )
    assert response.status_code == 200
    return response.json()


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def _issue(settings, *, role="viewer", scopes=None, ttl=60, token_type="access"):
    return issue_token(
        sub=SUB,
        tid=TENANT,
        role=role,
        scopes=scopes if scopes is not None else ["tasks:read"],
        signing_key=settings.jwt_signing_key,
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        ttl_seconds=ttl,
        token_type=token_type,
    )[0]


def _denied(response):
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert "schema" not in response.json()


def test_viewer_login_returns_only_current_principal(client, viewer_pair):
    token = viewer_pair["access_token"]
    response = client.get(URL, headers=_bearer(token))
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert type(response.json()["exp"]) is int
    assert response.json() == {
        "schema": "principal.v1",
        "tenant_id": TENANT,
        "sub": SUB,
        "role": "viewer",
        "exp": jwt.decode(token, options={"verify_signature": False})["exp"],
        "scopes": ["models:read", "tasks:read"],
    }


def test_principal_uses_signed_tenant_not_request_hint(client, viewer_pair):
    response = client.get(
        URL, headers={**_bearer(viewer_pair["access_token"]), "X-Tenant-Id": "other-tenant"}
    )
    assert response.status_code == 200
    assert response.json()["tenant_id"] == TENANT


def test_neighbor_remains_tenant_header_protected(client, viewer_pair):
    response = client.post("/api/v1/auth/ticket", headers=_bearer(viewer_pair["access_token"]))
    assert response.status_code == 401


def test_scopes_are_intersection_and_not_expanded(client, viewer_pair, settings):
    token = _issue(settings, scopes=["tasks:read", "tasks:write", "tasks:read"])
    response = client.get(URL, headers=_bearer(token))
    assert response.status_code == 200
    assert response.json()["scopes"] == ["tasks:read"]


def test_principal_does_not_require_tasks_read(client, viewer_pair, settings):
    response = client.get(URL, headers=_bearer(_issue(settings, scopes=[])))
    assert response.status_code == 200
    assert response.json()["scopes"] == []


@pytest.mark.parametrize("change", ["role", "membership", "user", "tenant", "revoked"])
def test_rechecks_live_authorization(client, store, viewer_pair, admin_token, change):
    token = viewer_pair["access_token"]
    assert client.get(URL, headers=_bearer(token)).status_code == 200
    if change == "role":
        client.portal.call(store.update_member_role, TENANT, SUB, "operator")
    elif change == "membership":
        client.portal.call(store.remove_member, TENANT, SUB)
    elif change == "user":
        client.portal.call(lambda: store.update_user(SUB, status="disabled"))
    elif change == "tenant":
        client.portal.call(lambda: store.update_tenant(TENANT, status="disabled"))
    elif change == "revoked":
        response = client.post(
            "/api/v1/auth/revoke",
            headers={**_bearer(admin_token), "X-Tenant-Id": TENANT},
            json={"jti": jwt.decode(token, options={"verify_signature": False})["jti"]},
        )
        assert response.status_code == 200
    _denied(client.get(URL, headers=_bearer(token)))


@pytest.mark.parametrize(
    "token", ["", "invalid", TEST_SERVICE_TOKEN], ids=["missing", "invalid", "service-secret"]
)
def test_denies_missing_invalid_and_service_secret(client, token):
    _denied(client.get(URL, headers=_bearer(token) if token else {}))


def test_denies_refresh_session_and_expired_credentials(client, settings, viewer_pair):
    for token in (
        viewer_pair["refresh_token"],
        _issue(settings, token_type="session"),
        _issue(settings, ttl=-60),
    ):
        _denied(client.get(URL, headers=_bearer(token)))


def test_denies_active_service_account(client):
    response = client.post(
        f"/api/v1/admin/tenants/{TENANT}/service-accounts",
        json={"name": "synthetic-machine", "scopes": ["tasks:read"]},
        headers={**_bearer(TEST_SERVICE_TOKEN), "X-Tenant-Id": "_system"},
    )
    assert response.status_code == 200
    exchanged = client.post(
        "/api/v1/auth/service-accounts/token", json={"credential": response.json()["credential"]}
    )
    assert exchanged.status_code == 200
    _denied(client.get(URL, headers=_bearer(exchanged.json()["access_token"])))
