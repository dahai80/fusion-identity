from __future__ import annotations

import hmac
import logging

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field

from fusion_identity.deps import get_auth_service, get_settings, get_store
from fusion_identity.jwt_utils import JwtError, extract_bearer
from fusion_identity.ratelimit import check_login_rate

logger = logging.getLogger(__name__)

# Issue #125: token brokering for the cowork multi-repo seam. The engine
# declares `identity://<tenant>/<token-name>` and exchanges it for a
# short-TTL, tenant-pinned service token minted from the matching service
# account (#76 plane). Machine-readable 4xx on every failure mode.

router = APIRouter(prefix="/api/v1/tokens", tags=["tokens"])

_URI_SCHEME = "identity://"


class TokenResolveRequest(BaseModel):
    token_source: str = Field(min_length=1, max_length=256)


def _err(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"error": code, "message": message})


def _parse_token_source(token_source: str) -> tuple[str, str]:
    if not token_source.startswith(_URI_SCHEME):
        raise _err(400, "invalid_token_source", "token_source must use the identity:// scheme")
    rest = token_source[len(_URI_SCHEME) :]
    parts = rest.split("/", 1)
    if len(parts) != 2 or not parts[0] or not parts[1] or "/" in parts[1]:
        raise _err(
            400,
            "invalid_token_source",
            "token_source must be identity://<tenant>/<token-name>",
        )
    return parts[0], parts[1]


def _is_service_token(request: Request, authorization: str) -> bool:
    settings = get_settings(request)
    token = extract_bearer(authorization)
    if hmac.compare_digest(token, settings.service_token):
        return True
    prev = getattr(settings, "service_token_prev", None)
    if prev and hmac.compare_digest(token, prev):
        logger.warning("tokens.resolve: caller authenticated via PREV service token (grace)")
        return True
    return False


@router.post("/resolve")
async def resolve_token(
    request: Request,
    body: TokenResolveRequest,
    authorization: str = Header(default=""),
):
    # TENANT_EXEMPT: the target tenant comes from the URI, not a header.
    # Caller must hold the service token (ops plane, cross-tenant allowed)
    # or a bearer whose tid matches the URI tenant (fail-closed on drift).
    if not authorization:
        raise HTTPException(status_code=401, detail="missing token")
    store = get_store(request)
    auth_service = get_auth_service(request)

    tenant_id, name = _parse_token_source(body.token_source)

    try:
        if _is_service_token(request, authorization):
            caller_tid = None
        else:
            claims = await auth_service.resolve_bearer_claims(authorization)
            caller_tid = claims["tid"]
    except JwtError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    if caller_tid is not None and caller_tid != tenant_id:
        logger.warning(
            "tokens.resolve: tenant mismatch caller_tid=%s uri_tenant=%s", caller_tid, tenant_id
        )
        raise _err(403, "tenant_mismatch", "bearer tenant does not match token_source tenant")

    await check_login_rate(request, tenant_id, name)

    tenant = await store.get_tenant(tenant_id)
    if tenant is None:
        raise _err(404, "unknown_tenant", f"no tenant {tenant_id}")
    if tenant.get("status", "active") != "active":
        raise _err(403, "tenant_inactive", f"tenant {tenant_id} is {tenant.get('status')}")

    account = await store.get_service_account_by_name(tenant_id, name)
    if account is None:
        raise _err(404, "unknown_token_name", f"no active service account named {name}")

    minted = await auth_service.mint_service_token(account, audit_action="token.resolved")
    logger.info("tokens.resolve: ok tenant=%s name=%s", tenant_id, name)
    return {
        "token": minted["access_token"],
        "token_type": minted["token_type"],
        "expires_in": minted["expires_in"],
        "scope": minted["scope"],
        "account_id": account["account_id"],
        "tenant_id": tenant_id,
    }
