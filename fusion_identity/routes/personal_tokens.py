from __future__ import annotations

import hashlib
import logging
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from fusion_identity.deps import get_store, require_bearer, require_service_token

logger = logging.getLogger(__name__)

# gateway#779 phases 2+3: per-user personal access tokens (PAT) and quota
# flags. One ACTIVE token per user — creating a new one revokes the previous
# (rotation); multiple tokens are a later phase. The gateway introspects a
# bearer fmk_ token server-side and meters it under the user's identity sub
# in the same ledger the website surfaces share. Quota resolution order
# lives gateway-side: whitelist (quota_unlimited) > daily free > balance.

router = APIRouter(prefix="/api/v1/personal-tokens", tags=["personal-tokens"])
admin_router = APIRouter(prefix="/api/v1/admin", tags=["token-economy"])

_TOKEN_PREFIX = "fmk_"
_DISPLAY_PREFIX_CHARS = 12


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _err(status: int, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail=message)


class TokenIntrospectRequest(BaseModel):
    token: str = Field(min_length=8, max_length=256)


class QuotaUnlimitedRequest(BaseModel):
    enabled: bool


@router.post("")
async def create_personal_token(
    request: Request,
    claims: dict[str, Any] = Depends(require_bearer),
    store: Any = Depends(get_store),
) -> dict[str, Any]:
    sub = claims["sub"]
    user = await store.get_user(sub)
    if user is None or user.get("status", "active") != "active":
        raise _err(401, "account not found")
    plaintext = _TOKEN_PREFIX + secrets.token_urlsafe(32)
    token_id = "pat_" + secrets.token_hex(8)
    # Single-active rotation: any previous active token dies here.
    revoked = await store.revoke_all_personal_tokens(sub)
    row = await store.create_personal_token(
        sub, _hash_token(plaintext), plaintext[:_DISPLAY_PREFIX_CHARS], token_id
    )
    memberships = await store.memberships_for_user(sub)
    tenant_id = memberships[0]["tenant_id"] if memberships else "_system"
    await store.append_audit(tenant_id, sub, None, "member", "personal_token.created", token_id, {})
    logger.info("personal_token: created id=%s user=%s revoked_previous=%d", token_id, sub, revoked)
    return {
        "token_id": token_id,
        "token": plaintext,
        "prefix": row["prefix"],
        "created_at": row["created_at"],
        "note": "store this token now — it is not shown again",
    }


@router.get("")
async def list_personal_tokens(
    claims: dict[str, Any] = Depends(require_bearer),
    store: Any = Depends(get_store),
) -> dict[str, Any]:
    rows = await store.list_personal_tokens(claims["sub"])
    return {"tokens": rows}


@router.delete("")
async def revoke_personal_token(
    token_id: str,
    claims: dict[str, Any] = Depends(require_bearer),
    store: Any = Depends(get_store),
) -> dict[str, Any]:
    ok = await store.revoke_personal_token(claims["sub"], token_id)
    if not ok:
        raise _err(404, "token not found")
    logger.info("personal_token: revoked id=%s user=%s", token_id, claims["sub"])
    return {"revoked": True}


@router.post("/introspect")
async def introspect_personal_token(
    body: TokenIntrospectRequest,
    request: Request,
    store: Any = Depends(get_store),
    _: None = Depends(require_service_token),
) -> dict[str, Any]:
    # Gateway plane (service token). Returns the metering view: identity sub,
    # tenant, whitelist flag, tenant balance. Inactive/unknown tokens report
    # active=false with 200 so the gateway caches negative answers uniformly.
    token = body.token.strip()
    rec = await store.get_personal_token_by_hash(_hash_token(token))
    if rec is None or rec.get("revoked"):
        logger.info("personal_token introspect: miss prefix=%s", token[:_DISPLAY_PREFIX_CHARS])
        return {"active": False}
    await store.touch_personal_token(rec["token_id"])
    user = await store.get_user(rec["user_id"])
    if user is None or user.get("status", "active") != "active":
        return {"active": False}
    # Consumer users hold one membership (their personal tenant); balance
    # lives tenant-level, so resolve the first membership for metering.
    memberships = await store.memberships_for_user(rec["user_id"])
    tenant_id = memberships[0]["tenant_id"] if memberships else ""
    balance = await store.get_balance(tenant_id) if tenant_id else 0
    result = {
        "active": True,
        "sub": rec["user_id"],
        "username": user.get("username", ""),
        "tenant_id": tenant_id,
        "quota_unlimited": bool(user.get("quota_unlimited", False)),
        "balance": balance,
    }
    logger.info(
        "personal_token introspect: hit user=%s unlimited=%s balance=%d",
        rec["user_id"],
        result["quota_unlimited"],
        balance,
    )
    return result


@admin_router.post("/users/{user_id}/quota-unlimited")
async def set_quota_unlimited(
    user_id: str,
    body: QuotaUnlimitedRequest,
    store: Any = Depends(get_store),
    _: None = Depends(require_service_token),
) -> dict[str, Any]:
    user = await store.get_user(user_id)
    if user is None:
        raise _err(404, "user not found")
    await store.set_user_quota_unlimited(user_id, body.enabled)
    memberships = await store.memberships_for_user(user_id)
    tenant_id = memberships[0]["tenant_id"] if memberships else "_system"
    await store.append_audit(
        tenant_id,
        None,
        None,
        "service",
        "quota.unlimited_set",
        user_id,
        {"enabled": body.enabled},
    )
    logger.info("quota_unlimited: user=%s enabled=%s", user_id, body.enabled)
    return {"user_id": user_id, "quota_unlimited": body.enabled}


class BalanceGrantRequest(BaseModel):
    amount: int = Field(gt=0, le=100_000_000)
    ref_id: str | None = Field(default=None, max_length=128)


# gateway#779 phase 3: admin grant ops. Appends a positive 'grant' entry to
# the tenant balance ledger — the SSOT the introspect endpoint reports back
# to the gateway budget chain (whitelist > daily free > balance). The ledger
# is append-only, so a grant is never an UPDATE; ref_id ties the entry to the
# operator ticket that justified it.
@admin_router.post("/tenants/{tenant_id}/balance-grant")
async def grant_tenant_balance(
    tenant_id: str,
    body: BalanceGrantRequest,
    store: Any = Depends(get_store),
    _: None = Depends(require_service_token),
) -> dict[str, Any]:
    balance = await store.grant_balance(tenant_id, body.amount, body.ref_id)
    await store.append_audit(
        tenant_id,
        None,
        None,
        "service",
        "balance.grant",
        tenant_id,
        {"amount": body.amount, "ref_id": body.ref_id},
    )
    logger.info(
        "balance_grant: tenant=%s amount=%d ref=%s balance=%d",
        tenant_id,
        body.amount,
        body.ref_id,
        balance,
    )
    return {"tenant_id": tenant_id, "granted": body.amount, "balance": balance}
