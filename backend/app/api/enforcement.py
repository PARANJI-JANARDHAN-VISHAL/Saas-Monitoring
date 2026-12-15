import logging
import math
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pymongo.errors import DuplicateKeyError

from app.core.dependencies import (
    ensure_self_or_admin,
    get_current_active_user,
    get_current_admin_user,
    get_current_editor_or_admin_user,
    require_ingestion_key,
)
from app.database.mongodb import get_database
from app.behavior.role_analytics import assess_role_activity
from app.enforcement.policy import determine_response_action, requires_confirmation
from app.enforcement.schemas import (
    EnforcementRecommendation,
    EnforcementRequest,
    EnforcementResponseModel,
    InlineEvaluationRequest,
    InlineEvaluationResponse,
    RollbackRequest,
)
from app.enforcement.service import (
    EnforcementConfirmationRequired,
    EnforcementConflict,
    EnforcementNotFound,
    execute_response,
    rollback_response,
)
from app.models.event import ActionEnum
from app.models.user import UserModel
from app.services.audit import record_audit
from app.services.alerts import create_alert
from app.services.providers import normalize_provider
from app.services.token_validator import IdentityValidationStatus, verify_identity_proof

logger = logging.getLogger(__name__)
router = APIRouter()


def _not_found(message: str) -> HTTPException:
    return HTTPException(status_code=404, detail=message)


async def _resolve_local_user_id(db, verified_identity: Optional[str]) -> Optional[str]:
    """Resolve a verified provider subject to the local account used by policy data.

    SaaS token subjects are commonly email addresses (or provider IDs), while
    local account IDs are generated independently. Only call this with identity
    data whose HMAC proof has already been verified.
    """
    if not verified_identity:
        return None

    user = await db.users.find_one({"user_id": verified_identity})
    if user is None:
        user = await db.users.find_one({"email": verified_identity.strip().lower()})
    if not isinstance(user, dict) or not user.get("user_id"):
        return None
    return str(user["user_id"])


async def _audit_inline_block(
    db,
    request: Request,
    payload: InlineEvaluationRequest,
    provider: str,
    identity_status: str,
    verified_user_id: Optional[str],
    reason: str,
) -> None:
    """Record an enforcement decision as the authenticated service, not the body actor.

    record_audit is intentionally best-effort. Its own write failures are logged and
    do not change the enforcement decision or make a protected request fail open.
    """
    await record_audit(
        db,
        "saas_proxy",
        "SERVICE",
        "enforcement.inline_block",
        "file" if payload.resource_id else "user",
        payload.resource_id or verified_user_id,
        "success",
        reason=reason,
        metadata={
            "saas_app": provider,
            "action": payload.action,
            "identity_status": identity_status,
            "verified_subject_id": verified_user_id,
            "evaluation_id": payload.evaluation_id,
        },
        client_ip=request.client.host if request.client else None,
    )


@router.get(
    "/recommendation/{risk_id}", response_model=EnforcementRecommendation
)
async def get_recommendation(
    risk_id: str,
    current_user: UserModel = Depends(get_current_active_user),
):
    """Advisory recommendation only; nothing is executed."""
    if current_user.role not in ("ADMIN", "EDITOR", "VISITOR"):
        raise HTTPException(status_code=403, detail="Security console access required")

    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    risk = await db.risk_assessments.find_one({"risk_id": risk_id})
    if not risk:
        raise _not_found("Risk assessment not found")

    user_id = risk.get("user_id")
    user = await db.users.find_one({"user_id": user_id}) if user_id else None
    active_devices = (
        await db.devices.count_documents({"user_id": user_id, "status": "ACTIVE"})
        if user_id
        else 0
    )
    existing = await db.enforcement_responses.find_one({"risk_id": risk_id})
    action = determine_response_action(risk.get("risk_category", "LOW"))
    return EnforcementRecommendation(
        risk_id=risk_id,
        user_id=user_id,
        event_id=risk.get("event_id"),
        risk_category=risk.get("risk_category", "UNKNOWN"),
        combined_score=risk.get("combined_score"),
        recommended_action=action,
        requires_confirmation=requires_confirmation(action),
        current_enforcement_status=user.get("enforcement_status") if user else None,
        active_devices=active_devices,
        existing_response_id=existing.get("response_id") if existing else None,
    )


@router.post("/respond", response_model=EnforcementResponseModel, status_code=201)
async def trigger_enforcement_response(
    payload: EnforcementRequest,
    request: Request,
    current_user: UserModel = Depends(get_current_editor_or_admin_user),
):
    """Execute an administrator-confirmed response for a risk assessment."""
    try:
        response = await execute_response(payload, current_user.user_id)
    except EnforcementNotFound as exc:
        raise _not_found(str(exc))
    except EnforcementConfirmationRequired as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EnforcementConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    db = get_database()
    if db is not None:
        await record_audit(
            db,
            current_user.user_id,
            current_user.role,
            f"enforcement.{response.action_taken.value.lower()}",
            "risk_assessment",
            payload.risk_id,
            response.response_status.value.lower(),
            reason=response.reason,
            metadata={
                "response_id": response.response_id,
                "user_id": response.user_id,
                "revoked_devices": response.revoked_devices,
                "confirmed": response.confirmed,
            },
            client_ip=request.client.host if request.client else None,
        )
    return response


@router.get("/responses", response_model=List[EnforcementResponseModel])
async def get_enforcement_responses(
    limit: int = Query(50, ge=1, le=200),
    skip: int = Query(0, ge=0),
    user_id: Optional[str] = Query(default=None, max_length=64),
    action: Optional[str] = Query(default=None, max_length=32),
    current_user: UserModel = Depends(get_current_active_user),
):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    query: dict = {}
    if current_user.role in ("ADMIN", "EDITOR", "VISITOR"):
        if user_id:
            query["user_id"] = user_id
    else:
        query["user_id"] = current_user.user_id
    if action:
        query["action_taken"] = action

    cursor = (
        db.enforcement_responses.find(query)
        .sort("timestamp", -1)
        .skip(skip)
        .limit(limit)
    )
    return await cursor.to_list(length=limit)


@router.get("/responses/{response_id}", response_model=EnforcementResponseModel)
async def get_enforcement_response(
    response_id: str,
    current_user: UserModel = Depends(get_current_active_user),
):
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    response = await db.enforcement_responses.find_one({"response_id": response_id})
    if not response:
        raise _not_found("Response not found")
    ensure_self_or_admin(current_user, response.get("user_id"))
    return response


@router.post(
    "/responses/{response_id}/rollback", response_model=EnforcementResponseModel
)
async def rollback_enforcement_response(
    response_id: str,
    payload: RollbackRequest,
    request: Request,
    current_user: UserModel = Depends(get_current_editor_or_admin_user),
):
    """Undo an active restriction. Revoked devices must re-enroll."""
    try:
        response = await rollback_response(response_id, current_user.user_id, payload.reason)
    except EnforcementNotFound as exc:
        raise _not_found(str(exc))
    except EnforcementConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    db = get_database()
    if db is not None:
        await record_audit(
            db,
            current_user.user_id,
            current_user.role,
            "enforcement.rollback",
            "enforcement_response",
            response_id,
            "success",
            reason=payload.reason,
            metadata={"user_id": response.user_id},
            client_ip=request.client.host if request.client else None,
        )
    return response


@router.get("/users/{user_id}", response_model=List[EnforcementResponseModel])
async def get_user_responses(
    user_id: str,
    limit: int = Query(50, ge=1, le=200),
    current_user: UserModel = Depends(get_current_active_user),
):
    ensure_self_or_admin(current_user, user_id)
    db = get_database()
    if db is None:
        raise HTTPException(status_code=503, detail="Database not connected")

    cursor = (
        db.enforcement_responses.find({"user_id": user_id})
        .sort("timestamp", -1)
        .limit(limit)
    )
    return await cursor.to_list(length=limit)


@router.post("/evaluate-request", response_model=InlineEvaluationResponse)
async def evaluate_inline_request(
    payload: InlineEvaluationRequest,
    request: Request,
    _: None = Depends(require_ingestion_key),
):
    """Evaluate real-time inline enforcement for intercepted SaaS requests.
    
    Inspects user status, target resource sensitivity, and risk profile.
    Used by the transparent MITM proxy prior to upstream forwarding.
    """
    protected_actions = {"DOWNLOAD", "DELETE", "PERMISSION_CHANGE"}
    action = payload.action
    if action not in {item.value for item in ActionEnum}:
        raise HTTPException(status_code=422, detail="Unsupported action")
    provider = normalize_provider(payload.saas_app)
    if provider == "unknown_saas" or payload.saas_app != provider:
        raise HTTPException(status_code=422, detail="Canonical SaaS provider required")

    try:
        parsed_id = uuid.UUID(payload.evaluation_id)
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=422, detail="Invalid evaluation ID")
    if str(parsed_id) != payload.evaluation_id:
        raise HTTPException(status_code=422, detail="Invalid evaluation ID")

    now = datetime.now(timezone.utc)
    age_seconds = now.timestamp() - payload.issued_at
    if age_seconds < -30 or age_seconds > 120:
        raise HTTPException(status_code=401, detail="Expired evaluation proof")

    if payload.identity_status not in IdentityValidationStatus.__members__:
        raise HTTPException(status_code=401, detail="Invalid identity evidence")
    identity_status = payload.identity_status
    if identity_status == IdentityValidationStatus.VERIFIED.value:
        if not payload.user_id:
            raise HTTPException(status_code=401, detail="Verified identity is incomplete")
        verified_user_id = payload.user_id
    else:
        if payload.user_id is not None:
            raise HTTPException(status_code=401, detail="Unverified identity cannot include a user ID")
        verified_user_id = None

    proof_context = {
        "action": action,
        "resource_id": payload.resource_id or "",
        "tenant_id": payload.tenant_id or "",
        "issued_at": payload.issued_at,
    }
    if not verify_identity_proof(
        status=identity_status,
        user_id=verified_user_id,
        session_id=payload.session_id,
        provider=provider,
        proof=payload.identity_proof,
        event_id=payload.evaluation_id,
        request_context=proof_context,
        allow_legacy=False,
    ):
        raise HTTPException(status_code=401, detail="Invalid identity proof")

    db = get_database()
    if db is None:
        if action in protected_actions:
            return InlineEvaluationResponse(
                decision="BLOCK",
                reason="database_unavailable_fail_closed",
                policy_id="POL-DB-UNAVAILABLE-BLOCK",
            )
        return InlineEvaluationResponse(
            decision="ALLOW",
            reason="database_unavailable_fail_open",
            policy_id="POL-DB-UNAVAILABLE-FAIL-OPEN",
        )

    local_user_id = await _resolve_local_user_id(db, verified_user_id)

    # Mongo's built-in unique _id plus TTL provides single-use evaluation IDs.
    try:
        await db.inline_evaluation_nonces.insert_one({
            "_id": payload.evaluation_id,
            "expires_at": now + timedelta(minutes=10),
        })
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Evaluation proof has already been used")

    # 1. Check user account enforcement status
    user = None
    role_alert = False
    if local_user_id:
        user = await db.users.find_one({"user_id": local_user_id})
        if user and user.get("enforcement_status") == "RESTRICTED":
            await record_audit(
                db,
                "saas_proxy",
                "SERVICE",
                "enforcement.inline_block",
                "user",
                local_user_id,
                "success",
                reason="User account is restricted by administrator",
                metadata={
                    "saas_app": provider,
                    "action": action,
                    "identity_status": identity_status,
                    "verified_subject_id": verified_user_id,
                    "local_user_id": local_user_id,
                },
                client_ip=request.client.host if request.client else None,
            )
            return InlineEvaluationResponse(
                decision="BLOCK",
                reason="User account is restricted by administrator",
                policy_id="POL-RESTRICTED-USER",
                user_enforcement_status="RESTRICTED",
            )

    # 2. Check target resource sensitivity if known in db.files
    file_providers = {"google_drive", "onedrive", "sharepoint"}
    if provider in file_providers and action in protected_actions and not payload.resource_id:
        await _audit_inline_block(db, request, payload, provider, identity_status, verified_user_id, "resource_scope_unavailable")
        return InlineEvaluationResponse(
            decision="BLOCK",
            reason="Resource identifier is required for this protected operation",
            policy_id="POL-SENSITIVE-RESOURCE-PROTECT",
        )

    if payload.resource_id and provider in file_providers:
        source_scope = {
            "google_drive": [
                {"source": "google_drive"},
                {"source": None},
                {"source": {"$exists": False}},
            ],
            "onedrive": [
                {"source": "onedrive", "site_id": None},
                {"source": "onedrive", "site_id": ""},
                {"source": "onedrive", "site_id": {"$exists": False}},
            ],
            "sharepoint": [
                {"source": "sharepoint"},
                {"source": "onedrive", "site_id": {"$nin": [None, ""]}},
            ],
        }[provider]
        resource_id_scope = [
            {"file_id": payload.resource_id},
            {"provider_file_id": payload.resource_id},
        ]
        if provider in {"onedrive", "sharepoint"}:
            # Graph file records use a provider prefix for globally unique IDs;
            # proxy paths expose the raw Graph item ID.
            resource_id_scope.append({"file_id": f"onedrive_{payload.resource_id}"})
        file_docs = await db.files.find({
            "$and": [
                {"$or": resource_id_scope},
                {"$or": source_scope},
            ],
        }).limit(2).to_list(length=2)
        file_doc = file_docs[0] if len(file_docs) == 1 else None
        sensitive_operation = action in protected_actions

        def block_resource(reason: str, score: Optional[float] = None):
            return InlineEvaluationResponse(
                decision="BLOCK",
                reason=reason,
                policy_id="POL-SENSITIVE-RESOURCE-PROTECT",
                risk_score=score,
            )

        if file_doc is None and sensitive_operation:
            response_model = block_resource("Resource provider or ownership scope is unavailable")
            await _audit_inline_block(db, request, payload, provider, identity_status, verified_user_id, "resource_scope_unavailable")
            return response_model

        if file_doc:
            critical_credential = file_doc.get("critical_credentials_detected") is True
            if not critical_credential and file_doc.get("finding_id"):
                finding = await db.pii_findings.find_one({"finding_id": file_doc["finding_id"]})
                critical_credential = bool(finding and finding.get("critical_credentials_detected"))
            if critical_credential and sensitive_operation:
                await _audit_inline_block(db, request, payload, provider, identity_status, verified_user_id,
                                          "critical_credential_resource")
                return block_resource("Resource contains a critical credential or identifier")
            raw_sensitivity = file_doc.get("sensitivity_score")
            try:
                sensitivity = float(raw_sensitivity) if raw_sensitivity is not None else None
            except (TypeError, ValueError):
                sensitivity = None
            if sensitivity is not None and (not math.isfinite(sensitivity) or not 0.0 <= sensitivity <= 100.0):
                sensitivity = None
            if sensitive_operation and sensitivity is None:
                await _audit_inline_block(db, request, payload, provider, identity_status, verified_user_id, "resource_sensitivity_unavailable")
                return block_resource("Resource sensitivity could not be verified")
            if sensitivity is not None and sensitivity >= 60.0 and sensitive_operation:
                file_tenant = str(file_doc.get("tenant_id") or "").strip().lower()
                trusted_tenant = str(payload.tenant_id or "").strip().lower()
                file_owner = str(file_doc.get("owner_email") or "").strip().lower()
                ownership_matches = bool(verified_user_id and file_owner and verified_user_id.strip().lower() == file_owner)
                tenant_matches = (
                    provider == "google_drive" and not file_tenant
                ) or bool(file_tenant and trusted_tenant and file_tenant == trusted_tenant)
                if not ownership_matches or not tenant_matches:
                    await _audit_inline_block(db, request, payload, provider, identity_status, verified_user_id, "resource_ownership_unverified")
                    return block_resource("Sensitive resource ownership or tenant scope could not be verified")

            # Only server-resolved identities and provider-scoped file metadata
            # may drive role policy. Unattributed requests never acquire a role
            # from a client-supplied name or header.
            if user and verified_user_id:
                role_result = assess_role_activity(user.get("business_role"), {
                    "user_id": local_user_id,
                    "source": "provider_api",
                    "action": action,
                    "resource_name": file_doc.get("name"),
                    "metadata": {"identity_verified": True},
                })
                if role_result["role_mismatch"]:
                    role_alert = True
                    try:
                        await create_alert(
                            db, severity="HIGH", title="Inline role-based access mismatch detected",
                            reason=role_result["role_reason"], user_id=local_user_id,
                            saas_app=provider, resource_id=payload.resource_id,
                            event_id=payload.evaluation_id, source="inline_role_policy",
                            evidence=[{"type": "role_policy", "business_role": role_result["business_role"],
                                       "categories": role_result["observed_resource_categories"]}],
                        )
                    except Exception:
                        logger.exception("Could not persist inline role alert")
                    if action in {"DELETE", "SHARE", "PERMISSION_CHANGE"}:
                        await _audit_inline_block(db, request, payload, provider, identity_status,
                                                  verified_user_id, "role_policy_mismatch")
                        return InlineEvaluationResponse(
                            decision="BLOCK", reason="Role policy prohibits this operation on the resource",
                            policy_id="POL-ROLE-RESOURCE-MISMATCH",
                        )

    # 3. Check active critical risk assessment
    if verified_user_id and action in ("DELETE", "PERMISSION_CHANGE"):
        risk_subjects = {verified_user_id}
        if local_user_id:
            risk_subjects.add(local_user_id)
        critical_risk = await db.risk_assessments.find_one(
            {
                "user_id": {"$in": list(risk_subjects)},
                "risk_category": "CRITICAL",
            },
            sort=[("timestamp", -1)],
        )
        if critical_risk:
            await _audit_inline_block(db, request, payload, provider, identity_status, verified_user_id, "critical_risk_destructive_operation")
            return InlineEvaluationResponse(
                decision="BLOCK",
                reason="Critical risk assessment restricts destructive operations",
                policy_id="POL-CRITICAL-RISK-DESTRUCTIVE",
                risk_score=critical_risk.get("combined_score"),
            )

    return InlineEvaluationResponse(
        decision="ALLOW",
        reason="Allowed with role-policy alert" if role_alert else "Allowed by security policy",
        policy_id="POL-ROLE-ALERT" if role_alert else "POL-DEFAULT-ALLOW",
    )
