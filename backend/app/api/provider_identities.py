"""Explicit administrator-attested provider actor mappings for future events."""

import hashlib
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError

from app.core.dependencies import get_current_admin_user, require_admin_mfa_if_enabled
from app.database.mongodb import get_database
from app.services.audit import record_audit
from app.services.providers import normalize_provider

router = APIRouter()


class MappingInput(BaseModel):
    provider: str = Field(min_length=2, max_length=64)
    account_namespace: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    provider_actor_id: str = Field(min_length=1, max_length=128, pattern=r"^[^\x00-\x1f]+$")
    user_id: str = Field(min_length=1, max_length=64)
    attested: Literal[True]


def mapping_id(provider, namespace, actor):
    return hashlib.sha256(f"{provider}\0{namespace}\0{actor}".encode()).hexdigest()


@router.get("")
async def list_mappings(current=Depends(get_current_admin_user)):
    db = get_database()
    if db is None:
        raise HTTPException(503, "Database not connected")
    docs = await db.provider_identities.find({"active": {"$ne": False}}, {"_id": 0}).limit(200).to_list(length=200)
    return {"mappings": docs, "limit": 200}


@router.post("")
async def create_mapping(body: MappingInput, request: Request, current=Depends(require_admin_mfa_if_enabled)):
    db = get_database()
    if db is None:
        raise HTTPException(503, "Database not connected")
    provider = normalize_provider(body.provider)
    if provider in {"unknown_saas", "endpoint"}:
        raise HTTPException(400, "Unsupported provider")
    actor = body.provider_actor_id.strip()
    if not actor:
        raise HTTPException(400, "Provider actor ID is required")
    user = await db.users.find_one({"user_id": body.user_id, "is_active": {"$ne": False}})
    if not user:
        raise HTTPException(404, "Active application user not found")
    key = {"provider": provider, "account_namespace": body.account_namespace, "provider_actor_id": actor}
    ident = mapping_id(provider, body.account_namespace, actor)
    try:
        await db.provider_identities.update_one(
            {**key, "$or": [{"user_id": body.user_id}, {"active": False}]},
            {"$set": {**key, "mapping_id": ident, "user_id": body.user_id, "active": True,
                      "attested_by": current.user_id, "attested_at": datetime.now(timezone.utc)}}, upsert=True,
        )
    except DuplicateKeyError as exc:
        raise HTTPException(409, "Actor is already mapped to another user") from exc
    await record_audit(db, current.user_id, current.role, "provider_identity.attested", "provider_identity", ident,
                       "success", metadata={"provider": provider}, client_ip=request.client.host if request.client else None)
    return {"mapping_id": ident, "status": "active"}


@router.post("/{ident}/revoke")
async def revoke_mapping(ident: str, request: Request, current=Depends(require_admin_mfa_if_enabled)):
    db = get_database()
    if db is None:
        raise HTTPException(503, "Database not connected")
    result = await db.provider_identities.update_one({"mapping_id": ident, "active": True},
        {"$set": {"active": False, "revoked_by": current.user_id, "revoked_at": datetime.now(timezone.utc)}})
    if not result.matched_count:
        raise HTTPException(404, "Active mapping not found")
    await record_audit(db, current.user_id, current.role, "provider_identity.revoked", "provider_identity", ident,
                       "success", client_ip=request.client.host if request.client else None)
    return {"status": "revoked"}
