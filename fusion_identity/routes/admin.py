from __future__ import annotations

import logging
import time
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from fusion_identity.deps import (
    get_cache,
    get_settings,
    get_store,
    invalidate_tenant_api_keys_cache,
    invalidate_tenant_cache,
    require_service_token,
)
from fusion_identity.events import (
    EVENT_APIKEY_CREATED,
    EVENT_APIKEY_REVOKED,
    EVENT_TENANT_CREATED,
    EVENT_TENANT_QUOTA_CHANGED,
    EVENT_TENANT_STATUS_CHANGED,
    emit_event,
)
from fusion_identity.store import InMemoryStore, StoreConflict

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/admin",
    tags=["admin"],
    dependencies=[Depends(require_service_token)],
)


class AdminTenantCreate(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=128)
    plan: str = Field(default="standard", max_length=32)
    tier: str | None = Field(default=None, max_length=32)
    max_concurrency: int | None = Field(default=None, ge=0)
    daily_token_limit: int | None = Field(default=None, ge=0)
    allowed_modules: list[str] | None = None
    allowed_models: list[str] | None = None
    join_policy: str | None = Field(default=None, max_length=16)
    data_classification: str | None = Field(default=None, max_length=16)


class AdminTenantUpdate(BaseModel):
    max_concurrency: int | None = Field(default=None, ge=0)
    daily_token_limit: int | None = Field(default=None, ge=0)
    allowed_modules: list[str] | None = None
    allowed_models: list[str] | None = None
    display_name: str | None = Field(default=None, max_length=128)
    status: str | None = Field(default=None, max_length=16)
    join_policy: str | None = Field(default=None, max_length=16)
    data_classification: str | None = Field(default=None, max_length=16)


class AdminApiKeyCreate(BaseModel):
    user_id: str | None = None
    name: str | None = None
    scopes: list[str] = Field(default_factory=list)
    expires_in_days: int | None = Field(default=None, ge=1)


def _quota_fields(body: AdminTenantCreate | AdminTenantUpdate) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if getattr(body, "max_concurrency", None) is not None:
        fields["concurrent"] = body.max_concurrency
    if getattr(body, "daily_token_limit", None) is not None:
        fields["tpm"] = body.daily_token_limit
    if getattr(body, "allowed_modules", None) is not None:
        fields["allowed_modules"] = body.allowed_modules
    if getattr(body, "allowed_models", None) is not None:
        fields["allowed_models"] = body.allowed_models
    return fields


@router.get("/tenants")
async def admin_list_tenants(
    store: InMemoryStore = Depends(get_store),
) -> list[dict[str, Any]]:
    return await store.list_tenants()


@router.post("/tenants", status_code=201)
async def admin_create_tenant(
    body: AdminTenantCreate,
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    try:
        t = await store.create_tenant(
            body.tenant_id,
            display_name=body.display_name,
            plan=body.plan,
            join_policy=body.join_policy or "invite",
            data_classification=body.data_classification or "standard",
        )
    except StoreConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    quota_fields = _quota_fields(body)
    if quota_fields:
        await store.put_quota(body.tenant_id, **quota_fields)
    await invalidate_tenant_cache(request, body.tenant_id)
    await emit_event(
        store,
        EVENT_TENANT_CREATED,
        body.tenant_id,
        {"tenant_id": body.tenant_id, "plan": body.plan, "display_name": body.display_name},
    )
    logger.info("admin_create_tenant: %s plan=%s", body.tenant_id, body.plan)
    return t


@router.put("/tenants/{tenant_id}")
async def admin_update_tenant(
    tenant_id: str,
    body: AdminTenantUpdate,
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    t = await store.get_tenant(tenant_id)
    if not t:
        raise HTTPException(status_code=404, detail="tenant not found")
    tenant_fields: dict[str, Any] = {}
    if body.display_name is not None:
        tenant_fields["display_name"] = body.display_name
    if body.status is not None:
        tenant_fields["status"] = body.status
    if body.join_policy is not None:
        tenant_fields["join_policy"] = body.join_policy
    if body.data_classification is not None:
        tenant_fields["data_classification"] = body.data_classification
    if tenant_fields:
        try:
            updated = await store.update_tenant(tenant_id, **tenant_fields)
        except StoreConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if updated is not None:
            t = updated
    quota_fields = _quota_fields(body)
    if quota_fields:
        await store.put_quota(tenant_id, **quota_fields)
    if quota_fields:
        # Issue #71: the per-api-key cache blob embeds max_concurrency/daily
        # limits — a quota tighten via the admin plane must drop those blobs
        # too, or the gRPC plane enforces the stale lenient quota for up to
        # 300s (routes/quotas.py already did this; the admin path did not).
        await invalidate_tenant_api_keys_cache(request, tenant_id)
    else:
        await invalidate_tenant_cache(request, tenant_id)
    if body.status is not None:
        await emit_event(
            store,
            EVENT_TENANT_STATUS_CHANGED,
            tenant_id,
            {"tenant_id": tenant_id, "status": body.status},
        )
    if quota_fields:
        await emit_event(
            store,
            EVENT_TENANT_QUOTA_CHANGED,
            tenant_id,
            {"tenant_id": tenant_id, "quota": quota_fields},
        )
    logger.info("admin_update_tenant: %s", tenant_id)
    return t


@router.get("/tenants/{tenant_id}/quota")
async def admin_get_tenant_quota(
    tenant_id: str,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    t = await store.get_tenant(tenant_id)
    if not t:
        raise HTTPException(status_code=404, detail="tenant not found")
    q = await store.get_quota(tenant_id) or {}
    return {"tenant_id": tenant_id, "quota": q}


@router.post("/tenants/{tenant_id}/api-keys", status_code=201)
async def admin_create_api_key(
    tenant_id: str,
    body: AdminApiKeyCreate,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    t = await store.get_tenant(tenant_id)
    if not t:
        raise HTTPException(status_code=404, detail="tenant not found")
    raw, record = await store.create_api_key(tenant_id, body.user_id, scopes=body.scopes)
    logger.info("admin_create_api_key: tenant=%s user=%s", tenant_id, body.user_id)
    await emit_event(
        store,
        EVENT_APIKEY_CREATED,
        tenant_id,
        {"tenant_id": tenant_id, "key_id": record["key_id"], "prefix": record["prefix"]},
    )
    safe = {k: v for k, v in record.items() if k != "key_hash"}
    safe["raw_key"] = raw
    return safe


@router.post("/tenants/{tenant_id}/keys", status_code=201)
async def admin_create_api_key_alias(
    tenant_id: str,
    body: AdminApiKeyCreate,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    return await admin_create_api_key(tenant_id, body, store)


async def _revoke_tenant_api_key(
    request: Request, store: InMemoryStore, tenant_id: str, key_id: str
) -> None:
    keys = await store.list_api_keys(tenant_id)
    match = next((k for k in keys if k["key_id"] == key_id), None)
    if match is None:
        raise HTTPException(status_code=404, detail="api key not found in tenant")
    ok = await store.revoke_api_key(key_id)
    if not ok:
        raise HTTPException(status_code=404, detail="api key already revoked")
    cache = get_cache(request)
    if cache is not None and match.get("key_hash"):
        # P2-11: fail-closed — match the api_keys route behavior. A swallowed
        # cache-invalidate failure leaves the revoked key live for up to TTL.
        try:
            await cache.invalidate_api_key_by_hash(match["key_hash"])
        except Exception as exc:
            logger.error("admin_revoke_api_key: cache invalidate failed (fail-closed): %s", exc)
            raise HTTPException(
                status_code=500,
                detail=(
                    "api key revoked but cache invalidation failed — key may remain valid up to TTL"
                ),
            ) from exc
    logger.warning("admin_revoke_api_key: tenant=%s key=%s", tenant_id, key_id)
    await emit_event(
        store,
        EVENT_APIKEY_REVOKED,
        tenant_id,
        {"tenant_id": tenant_id, "key_id": key_id},
    )


@router.delete("/tenants/{tenant_id}/api-keys/{key_id}")
async def admin_revoke_api_key(
    tenant_id: str,
    key_id: str,
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    await _revoke_tenant_api_key(request, store, tenant_id, key_id)
    return {"revoked": True, "key_id": key_id}


@router.delete("/tenants/{tenant_id}/keys/{key_id}")
async def admin_revoke_api_key_alias(
    tenant_id: str,
    key_id: str,
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    await _revoke_tenant_api_key(request, store, tenant_id, key_id)
    return {"revoked": True, "key_id": key_id}


@router.get("/tenants/{tenant_id}/usage/today")
async def admin_usage_today(
    tenant_id: str,
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    t = await store.get_tenant(tenant_id)
    if not t:
        raise HTTPException(status_code=404, detail="tenant not found")
    day_start = time.time() - 86400
    agg = await store.aggregate_usage(tenant_id, since=day_start)
    by_metric = {r["metric"]: int(r.get("value", 0)) for r in agg}
    prompt = by_metric.get("prompt_tokens", 0)
    completion = by_metric.get("completion_tokens", 0)
    total_tokens = by_metric.get("tokens", 0)
    token_total = total_tokens + prompt + completion
    quota = await store.get_quota(tenant_id) or {}
    daily_limit = int(quota.get("tpm", 50000)) if quota.get("tpm") is not None else 50000
    usage_pct = round(token_total / daily_limit * 100, 2) if daily_limit > 0 else 0.0
    max_limit = int(quota.get("concurrent", 0)) if quota.get("concurrent") is not None else 0
    current_active = 0
    concurrency = request.app.state.concurrency
    if concurrency is not None:
        try:
            current_active = await concurrency.active_count(tenant_id)
        except Exception as exc:
            logger.warning("admin_usage_today: concurrency count failed: %s", exc)
    logger.info(
        "admin_usage_today: tenant=%s tokens=%d active=%d/%d",
        tenant_id,
        token_total,
        current_active,
        max_limit,
    )
    return {
        "tenant_id": tenant_id,
        "window": "24h",
        "concurrency": {"current_active": current_active, "max_limit": max_limit},
        "tokens": {
            "prompt_tokens_today": prompt,
            "completion_tokens_today": completion,
            "total_today": token_total,
            "daily_limit": daily_limit,
            "usage_percentage": usage_pct,
        },
    }


# ---------------------------------------------------------------------------
# Issue #35 (DC-3): service-token-gated aggregation reads for the fusion-security
# Admin Console. fusion-security is a service holding only the service token —
# the user-JWT member/IdP reads are unreachable for it, and the union-web shell
# iframe never holds the user JWT. Counts/capability state only: no usernames,
# no emails, no client_secret material. RBAC at the data source stays
# authoritative; these endpoints add no mutation surface.
# ---------------------------------------------------------------------------


@router.get("/tenants/{tenant_id}/members/summary")
async def admin_member_summary(
    tenant_id: str,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    if not await store.get_tenant(tenant_id):
        raise HTTPException(status_code=404, detail="tenant not found")
    summary = await store.get_member_summary(tenant_id)
    logger.info("admin_member_summary: tenant=%s total=%d", tenant_id, summary["total"])
    return summary


# Issue #79: service-plane member enumeration + removal for operator
# purge/offboarding (e.g. gateway acceptance probe cleanup). The member-plane
# routes require a member JWT — a service-plane operator cannot reach them,
# and the summary endpoint is counts-only. Read returns identity fields;
# removal keeps the same fail-closed pre-last-admin rule as the member plane.


@router.get("/tenants/{tenant_id}/members")
async def admin_list_members(
    tenant_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    if not await store.get_tenant(tenant_id):
        raise HTTPException(status_code=404, detail="tenant not found")
    out = await store.admin_list_members(tenant_id, limit, offset)
    logger.info(
        "admin_list_members: tenant=%s total=%d limit=%d offset=%d",
        tenant_id,
        out["total"],
        limit,
        offset,
    )
    return out


@router.delete("/tenants/{tenant_id}/members/{user_id}")
async def admin_remove_member(
    tenant_id: str,
    user_id: str,
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    if not await store.get_tenant(tenant_id):
        raise HTTPException(status_code=404, detail="tenant not found")
    member = await store.get_member(tenant_id, user_id)
    if member is None:
        raise HTTPException(status_code=404, detail="member not found")
    count = await store.count_members_by_role(tenant_id, "tenant_admin")
    if member["role"] == "tenant_admin" and count <= 1:
        raise HTTPException(status_code=403, detail="cannot remove last tenant_admin")
    await store.remove_member(tenant_id, user_id)
    await invalidate_tenant_cache(request, tenant_id)
    await store.append_audit(
        tenant_id,
        "service",
        None,
        "service",
        "member.remove",
        "member",
        {"user_id": user_id, "via": "admin"},
    )
    logger.info("admin_remove_member: tenant=%s user=%s", tenant_id, user_id)
    return {"removed": True}


class AdminElevateAdminRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=64)


@router.post("/tenants/{tenant_id}/admins")
async def admin_elevate_tenant_admin(
    tenant_id: str,
    body: AdminElevateAdminRequest,
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    # Issue #63: supported operator path to cure admin-less tenants (e.g.
    # open-join communities created before the first-member elevation rule,
    # or an admin-less tenant detected via members/summary by_role counts).
    # Service-token gated like the rest of /api/v1/admin; promotes an
    # EXISTING member — it does not create users.
    if not await store.get_tenant(tenant_id):
        raise HTTPException(status_code=404, detail="tenant not found")
    current = await store.get_member_role(tenant_id, body.user_id)
    if current is None:
        raise HTTPException(status_code=404, detail="user is not a member of this tenant")
    if current == "tenant_admin":
        return {"user_id": body.user_id, "role": "tenant_admin", "changed": False}
    try:
        m = await store.update_member_role(tenant_id, body.user_id, "tenant_admin")
    except StoreConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await invalidate_tenant_cache(request, tenant_id)
    logger.info("admin_elevate_tenant_admin: tenant=%s user=%s", tenant_id, body.user_id)
    return {"user_id": body.user_id, "role": m["role"], "changed": True}


@router.get("/tenants/{tenant_id}/idps/summary")
async def admin_idp_summary(
    tenant_id: str,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    if not await store.get_tenant(tenant_id):
        raise HTTPException(status_code=404, detail="tenant not found")
    summary = await store.get_idp_summary(tenant_id)
    logger.info(
        "admin_idp_summary: tenant=%s configured=%s count=%d",
        tenant_id,
        summary["configured"],
        summary["count"],
    )
    return summary


@router.get("/app-secrets")
async def admin_app_secret_inventory(
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    rows = await store.list_all_app_secrets()
    by_app: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_app.setdefault(r["app_id"], []).append(r)
    apps = []
    for app_id in sorted(by_app):
        versions = by_app[app_id]  # already version-desc from the store
        current = next((v for v in versions if v["status"] == "current"), None)
        latest = versions[0]
        grace = next((v["grace_until"] for v in versions if v["status"] == "grace"), None)
        apps.append(
            {
                "app_id": app_id,
                "versions": len(versions),
                "current_version": current["version"] if current else None,
                "status": "active" if current else "inactive",
                "created_at": latest["created_at"],
                "grace_until": grace,
            }
        )
    logger.info("admin_app_secret_inventory: apps=%d", len(apps))
    return {"apps": apps}


# ---------------------------------------------------------------------------
# D2: KEK online rotation — re-encrypt all at-rest secrets to the current KEK.
# Operator workflow:
#   1. set FUSION_IDENTITY_KEK=<new>  FUSION_IDENTITY_KEK_PREV=<old>, restart
#   2. POST /api/v1/admin/kek/reencrypt (service token, X-Tenant-Id: _system)
#   3. drop FUSION_IDENTITY_KEK_PREV, restart — dual window closed.
# The endpoint decrypts every IdP client_secret + MFA secret with the PREVIOUS
# kek and re-encrypts with the CURRENT kek, so no secret survives the rotation
# encrypted under the retired key.
# ---------------------------------------------------------------------------


@router.post("/kek/reencrypt")
async def admin_kek_reencrypt(
    request: Request,
    store: InMemoryStore = Depends(get_store),
) -> dict[str, Any]:
    from fusion_identity.crypto import CryptoError, decrypt_secret, encrypt_secret

    settings = get_settings(request)
    kek = settings.kek
    kek_prev = settings.kek_prev
    if not kek_prev:
        logger.warning("admin_kek_reencrypt: no KEK_PREV configured — nothing to rotate")
        raise HTTPException(
            status_code=409,
            detail="FUSION_IDENTITY_KEK_PREV not set — no rotation window active",
        )
    if not hasattr(store, "list_all_idps") or not hasattr(store, "list_all_mfa"):
        raise HTTPException(status_code=501, detail="store backend does not support KEK rotation")

    idp_total = 0
    idp_migrated = 0
    idp_skipped = 0
    idp_failed = 0
    for idp in await store.list_all_idps():
        idp_total += 1
        blob = idp.get("client_secret_enc")
        if not blob:
            idp_skipped += 1
            continue
        try:
            plain = decrypt_secret(blob, kek_prev)
            new_blob = encrypt_secret(plain, kek)
        except CryptoError as exc:
            idp_failed += 1
            logger.error(
                "admin_kek_reencrypt: idp=%s decrypt failed: %s (already on current kek?)",
                idp.get("idp_id"),
                exc,
            )
            continue
        await store.update_idp(idp["idp_id"], client_secret_enc=new_blob)
        idp_migrated += 1
        logger.info("admin_kek_reencrypt: idp=%s re-encrypted", idp["idp_id"])

    mfa_total = 0
    mfa_migrated = 0
    mfa_failed = 0
    for rec in await store.list_all_mfa():
        mfa_total += 1
        blob = rec.get("secret_enc")
        if not blob:
            continue
        try:
            plain = decrypt_secret(blob, kek_prev)
            new_blob = encrypt_secret(plain, kek)
        except CryptoError as exc:
            mfa_failed += 1
            logger.error(
                "admin_kek_reencrypt: mfa user=%s method=%s decrypt failed: %s",
                rec.get("user_id"),
                rec.get("method"),
                exc,
            )
            continue
        await store.upsert_mfa(
            rec["user_id"],
            rec["method"],
            secret_enc=new_blob,
            enabled=bool(rec.get("enabled", True)),
        )
        mfa_migrated += 1
        logger.info(
            "admin_kek_reencrypt: mfa user=%s method=%s re-encrypted",
            rec["user_id"],
            rec["method"],
        )

    logger.warning(
        "admin_kek_reencrypt: done idps(migrated=%s skipped=%s failed=%s of %s) "
        "mfa(migrated=%s failed=%s of %s)",
        idp_migrated,
        idp_skipped,
        idp_failed,
        idp_total,
        mfa_migrated,
        mfa_failed,
        mfa_total,
    )
    return {
        "idps": {
            "total": idp_total,
            "migrated": idp_migrated,
            "skipped": idp_skipped,
            "failed": idp_failed,
        },
        "mfa": {"total": mfa_total, "migrated": mfa_migrated, "failed": mfa_failed},
        "next_step": "drop FUSION_IDENTITY_KEK_PREV and restart to close the grace window",
    }


class DataReflowFlagsRequest(BaseModel):
    # Issue #99/#101: reflow emitters check this flag before storing any
    # prompt content for a user. Batch shape keeps per-event checks to a
    # single call. Unknown ids read as True (opted-in default).
    user_ids: list[str] = Field(min_length=1, max_length=500)


@router.post("/data-reflow/flags")
async def admin_data_reflow_flags(
    req: DataReflowFlagsRequest,
    store: Any = Depends(get_store),
) -> dict:
    flags = await store.data_reflow_flags(req.user_ids)
    logger.info("admin data-reflow flags: %d ids queried", len(req.user_ids))
    return {"flags": flags}


# Issue #130: platform-level ops aggregate. Separate router WITHOUT the
# service-token dependency — the endpoint accepts the service token OR an
# admin bearer (role tenant_admin), and a denied non-admin caller must get
# 403 plus an audit row (AC), which the router-level dependency cannot do.
ops_router = APIRouter(prefix="/api/v1/admin/ops", tags=["admin"])


def _is_service_token(request: Request, authorization: str) -> bool:
    import hmac

    from fusion_identity.jwt_utils import JwtError, extract_bearer

    settings = get_settings(request)
    try:
        token = extract_bearer(authorization)
    except JwtError:
        return False
    if hmac.compare_digest(token, settings.service_token):
        return True
    prev = getattr(settings, "service_token_prev", None)
    return bool(prev and hmac.compare_digest(token, prev))


@ops_router.get("/user-stats")
async def ops_user_stats(
    request: Request,
    window_days: int = Query(default=30, ge=1, le=90),
    authorization: str = Header(default=""),
) -> dict:
    import time as _time

    from fusion_identity.deps import get_auth_service
    from fusion_identity.jwt_utils import JwtError

    store = get_store(request)
    auth_service = get_auth_service(request)
    if not authorization:
        raise HTTPException(status_code=401, detail="missing token")

    if _is_service_token(request, authorization):
        caller_tid = "_system"
        caller_sub = None
        caller_role = "service"
    else:
        try:
            claims = await auth_service.resolve_bearer_claims(authorization)
        except JwtError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        caller_tid = claims["tid"]
        caller_sub = claims["sub"]
        caller_role = claims.get("role", "")
        if caller_role != "tenant_admin":
            await store.append_audit(
                caller_tid,
                caller_sub,
                None,
                caller_role or "member",
                "admin.ops.denied",
                "ops/user-stats",
                {"window_days": window_days},
            )
            logger.warning("ops user-stats: denied role=%s tid=%s", caller_role, caller_tid)
            raise HTTPException(
                status_code=403,
                detail={"error": "admin_only", "message": "ops aggregate is admin-only"},
            )

    window_start = _time.time() - window_days * 86400
    stats = await store.ops_user_stats(window_start)

    # Fill zero buckets so reports get a continuous daily trend in one call.
    daily = []
    for offset in range(window_days - 1, -1, -1):
        day = _time.strftime("%Y-%m-%d", _time.gmtime(_time.time() - offset * 86400))
        daily.append({"date": day, "count": stats["daily_registrations"].get(day, 0)})

    await store.append_audit(
        caller_tid,
        caller_sub,
        None,
        caller_role,
        "admin.ops.user_stats",
        "ops/user-stats",
        {"window_days": window_days},
    )
    logger.info(
        "ops user-stats: ok role=%s tid=%s window=%dd total=%s",
        caller_role,
        caller_tid,
        window_days,
        stats["total_users"],
    )
    return {
        "window_days": window_days,
        "total_users": stats["total_users"],
        "new_users": stats["new_users"],
        "active_users": stats["active_users"],
        "daily_registrations": daily,
    }
