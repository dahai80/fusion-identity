from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from fusion_identity.deps import get_store, require_service_token
from fusion_identity.store import StoreConflict

logger = logging.getLogger(__name__)

# Issue #137 (settlement P5): ownership authority plane, moved from
# factory-ai (contract: architecture/fusion-factory-platform-settlement-
# 2026-12-25.md §2.4). Monotonic epoch floor per resource; a missing
# resource is a STRUCTURED ownership_missing state, never a transport
# error (red-team audit 2026-12-25 defect #1).
#
# TENANT_EXEMPT: caller is the service plane (console / factory-ai via the
# gateway) acting on named tenants; auth is the service token, enforced by
# require_service_token.

router = APIRouter(prefix="/v1/ownership", tags=["ownership"])


class OwnershipDeclareRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    resource_type: str = Field(min_length=1, max_length=64)
    resource_ref: str = Field(min_length=1, max_length=256)
    epoch: int = Field(gt=0)


@router.post("/declare")
async def declare_ownership(
    body: OwnershipDeclareRequest,
    store=Depends(get_store),
    _svc: None = Depends(require_service_token),
):
    tenant = await store.get_tenant(body.tenant_id)
    if tenant is None:
        raise HTTPException(404, f"unknown tenant {body.tenant_id}")
    if tenant.get("status", "active") != "active":
        raise HTTPException(403, f"tenant {body.tenant_id} is {tenant.get('status')}")
    try:
        rec = await store.declare_ownership(
            body.tenant_id, body.resource_type, body.resource_ref, body.epoch
        )
    except StoreConflict:
        floor = await store.get_ownership_floor(body.resource_ref)
        logger.warning(
            "ownership.declare: epoch regression tenant=%s ref=%s epoch=%d floor=%d",
            body.tenant_id,
            body.resource_ref,
            body.epoch,
            floor,
        )
        raise HTTPException(
            409,
            {
                "error": "epoch_below_floor",
                "resource_ref": body.resource_ref,
                "epoch": body.epoch,
                "floor": floor,
            },
        ) from None
    await store.append_audit(
        body.tenant_id,
        None,
        None,
        "service",
        "ownership.declared",
        body.resource_ref,
        {"resource_type": body.resource_type, "epoch": body.epoch, "floor": rec["epoch"]},
    )
    logger.info(
        "ownership.declare: ok tenant=%s ref=%s epoch=%d",
        body.tenant_id,
        body.resource_ref,
        body.epoch,
    )
    return {
        "declared": True,
        "owner_tenant": rec["owner_tenant"],
        "resource_type": rec["resource_type"],
        "resource_ref": rec["resource_ref"],
        "epoch": rec["epoch"],
        "floor": rec["epoch"],
    }


@router.get("/get")
async def get_ownership(
    resource_ref: str = Query(min_length=1, max_length=256),
    store=Depends(get_store),
    _svc: None = Depends(require_service_token),
):
    rec = await store.get_ownership(resource_ref)
    if rec is None:
        # Structured missing state (contract) — HTTP 200, not a transport
        # error. The floor still reports even without a resource row.
        floor = await store.get_ownership_floor(resource_ref)
        return {
            "declared": False,
            "error": "ownership_missing",
            "resource_ref": resource_ref,
            "floor": floor,
        }
    return {
        "declared": True,
        "owner_tenant": rec["owner_tenant"],
        "resource_type": rec["resource_type"],
        "resource_ref": rec["resource_ref"],
        "epoch": rec["epoch"],
        "floor": rec["floor"],
    }
