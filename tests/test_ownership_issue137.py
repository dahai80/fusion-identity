from __future__ import annotations

import logging

from starlette.testclient import TestClient

logger = logging.getLogger(__name__)

SVC = {"Authorization": "Bearer test-service-token"}


def _declare(client: TestClient, tenant: str, ref: str, epoch: int, rtype: str = "repo"):
    return client.post(
        "/v1/ownership/declare",
        json={"tenant_id": tenant, "resource_type": rtype, "resource_ref": ref, "epoch": epoch},
        headers=SVC,
    )


def test_declare_new_resource_returns_floor(client: TestClient):
    resp = _declare(client, "default", "fac/repo-1", 7)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["declared"] is True
    assert body["owner_tenant"] == "default"
    assert body["epoch"] == 7
    assert body["floor"] == 7


def test_declare_requires_service_token(client: TestClient):
    resp = _declare(client, "default", "fac/repo-x", 1)
    resp.headers.pop("Authorization", None)
    anon = client.post(
        "/v1/ownership/declare",
        json={"tenant_id": "default", "resource_type": "repo", "resource_ref": "r", "epoch": 1},
    )
    assert anon.status_code in (401, 403), anon.text
    bad = client.post(
        "/v1/ownership/declare",
        json={"tenant_id": "default", "resource_type": "repo", "resource_ref": "r", "epoch": 1},
        headers={"Authorization": "Bearer test-service-token-wrong"},
    )
    assert bad.status_code in (401, 403), bad.text


def test_epoch_monotonic_higher_accepted(client: TestClient):
    assert _declare(client, "default", "fac/mono", 5).status_code == 200
    resp = _declare(client, "default", "fac/mono", 9)
    assert resp.status_code == 200, resp.text
    assert resp.json()["floor"] == 9


def test_epoch_regression_fails_visible(client: TestClient):
    assert _declare(client, "default", "fac/reg", 10).status_code == 200
    resp = _declare(client, "default", "fac/reg", 4)
    assert resp.status_code == 409, resp.text
    body = resp.json()
    assert body["detail"]["error"] == "epoch_below_floor"
    assert body["detail"]["floor"] == 10
    assert body["detail"]["epoch"] == 4
    equal = _declare(client, "default", "fac/reg", 10)
    assert equal.status_code == 409
    assert equal.json()["detail"]["error"] == "epoch_below_floor"


def test_declare_unknown_or_inactive_tenant(client: TestClient):
    resp = _declare(client, "nope", "fac/ghost", 1)
    assert resp.status_code == 404, resp.text


def test_declare_validation_errors(client: TestClient):
    missing_ref = client.post(
        "/v1/ownership/declare",
        json={"tenant_id": "default", "resource_type": "repo", "epoch": 1},
        headers=SVC,
    )
    assert missing_ref.status_code == 422
    zero_epoch = client.post(
        "/v1/ownership/declare",
        json={"tenant_id": "default", "resource_type": "repo", "resource_ref": "r", "epoch": 0},
        headers=SVC,
    )
    assert zero_epoch.status_code == 422


def test_get_found_returns_owner_and_floor(client: TestClient):
    assert _declare(client, "default", "fac/get-1", 3).status_code == 200
    assert _declare(client, "default", "fac/get-1", 8).status_code == 200
    resp = client.get("/v1/ownership/get", params={"resource_ref": "fac/get-1"}, headers=SVC)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["declared"] is True
    assert body["owner_tenant"] == "default"
    assert body["epoch"] == 8
    assert body["floor"] == 8


def test_get_missing_is_structured_ownership_missing(client: TestClient):
    # Red-team defect (2026-12-25): missing resource used to surface as a
    # transport error (502 / -32000). Contract requires a structured state.
    resp = client.get("/v1/ownership/get", params={"resource_ref": "fac/absent"}, headers=SVC)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["declared"] is False
    assert body["error"] == "ownership_missing"
    assert body["resource_ref"] == "fac/absent"
    assert body["floor"] == 0


def test_floor_survives_purged_resource_row(client: TestClient, store):
    assert _declare(client, "default", "fac/purged", 6).status_code == 200
    store._ownership_resources.pop("fac/purged")
    resp = client.get("/v1/ownership/get", params={"resource_ref": "fac/purged"}, headers=SVC)
    assert resp.status_code == 200
    body = resp.json()
    assert body["declared"] is False
    assert body["floor"] == 6
    reg = _declare(client, "default", "fac/purged", 6)
    assert reg.status_code == 409
    assert reg.json()["detail"]["floor"] == 6
    fresh = _declare(client, "default", "fac/purged", 7)
    assert fresh.status_code == 200


def test_declare_audited_to_tenant(client: TestClient, admin_token: str):
    assert _declare(client, "default", "fac/audit-1", 2).status_code == 200
    resp = client.get(
        "/api/v1/tenants/default/audit",
        headers={"Authorization": f"Bearer {admin_token}", "X-Tenant-Id": "default"},
    )
    assert resp.status_code == 200, resp.text
    actions = [row["action"] for row in resp.json()]
    assert "ownership.declared" in actions


async def test_declare_transfer_between_tenants(client: TestClient, store):
    await store.create_tenant("own_t2", "Own T2")
    assert _declare(client, "default", "fac/xfer", 1).status_code == 200
    resp = _declare(client, "own_t2", "fac/xfer", 2)
    assert resp.status_code == 200, resp.text
    assert resp.json()["owner_tenant"] == "own_t2"
    stale = _declare(client, "default", "fac/xfer", 1)
    assert stale.status_code == 409
