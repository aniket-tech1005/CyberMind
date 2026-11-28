from typing import Any, Dict, List
from fastapi import APIRouter, Depends, Query
from app.core.audit import verify_chain
from app.core.policy import AGENT_PERMISSIONS, FORBIDDEN_ACTIONS, ROLE_PERMISSIONS
from app.core.rbac import require_admin, require_analyst_or_admin, require_any_role
from app.db.mongo import get_db
from app.models.schemas import AuditLogEntry, ChainVerificationResult

router = APIRouter(prefix="/api/ethics", tags=["Ethics & Audit"])


@router.get("/policies")
async def get_policies(current_user: Dict[str, Any] = Depends(require_any_role)):
    return {
        "forbidden_actions": sorted(FORBIDDEN_ACTIONS),
        "role_permissions": {k: sorted(v) for k, v in ROLE_PERMISSIONS.items()},
        "agent_permissions": {k: sorted(v) for k, v in AGENT_PERMISSIONS.items()},
    }


@router.get("/audit", response_model=List[AuditLogEntry])
async def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    cursor = db["audit_logs"].find({}, {"_id": 0}).sort("seq", -1).limit(limit)
    return await cursor.to_list(length=limit)


@router.get("/audit/verify", response_model=ChainVerificationResult)
async def verify_audit_chain(
    current_user: Dict[str, Any] = Depends(require_analyst_or_admin),
):
    db = get_db()
    return await verify_chain(db)


@router.get("/admin-only-check")
async def admin_only_check(current_user: Dict[str, Any] = Depends(require_admin)):
    return {
        "status": "ok",
        "message": "Admin access verified.",
        "username": current_user["username"],
    }
