from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from app.core.audit import log_audit_event
from app.core.policy import check_policy
from app.core.rbac import require_analyst_or_admin, require_any_role
from app.db.chroma import search_similar_incidents
from app.db.mongo import get_db

router = APIRouter(prefix="/api", tags=["Approvals & Threat Intel"])


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject", "request_more_investigation"]
    reason: str = Field(..., min_length=5, max_length=500)


DECISION_TO_ACTION = {
    "approve": "approve_finding",
    "reject": "reject_finding",
    "request_more_investigation": "request_more_investigation",
}

DECISION_TO_STATUS = {
    "approve": "approved",
    "reject": "rejected",
    "request_more_investigation": "more_investigation_requested",
}


@router.get("/approvals")
async def list_approvals(
    approval_status: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: Dict[str, Any] = Depends(require_any_role),
) -> List[Dict[str, Any]]:
    db = get_db()
    query: Dict[str, Any] = {}
    if approval_status:
        query["status"] = approval_status.strip().lower()
    cursor = db["approvals"].find(query, {"_id": 0}).sort("created_at", -1).limit(limit)
    return await cursor.to_list(length=limit)


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    current_user: Dict[str, Any] = Depends(require_analyst_or_admin),
):
    db = get_db()
    action_name = DECISION_TO_ACTION[payload.decision]
    policy = check_policy(
        user=current_user,
        agent=None,
        action=action_name,
        resource=approval_id,
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        action=action_name,
        resource=approval_id,
        decision="allow" if policy.allow else "deny",
        reason=f"{policy.reason} | Human reason: {payload.reason}",
    )
    if not policy.allow:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=policy.reason)

    existing = await db["approvals"].find_one({"approval_id": approval_id})
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval item not found.")

    new_status = DECISION_TO_STATUS[payload.decision]
    now_iso = datetime.now(timezone.utc).isoformat()

    await db["approvals"].update_one(
        {"approval_id": approval_id},
        {
            "$set": {
                "status": new_status,
                "decision_reason": payload.reason,
                "decided_by": current_user["username"],
                "decided_at": now_iso,
            }
        },
    )
    await db["incident_reports"].update_one(
        {"report_id": existing["report_id"]},
        {
            "$set": {
                "approval_status": new_status,
                "approval_reason": payload.reason,
                "approved_by": current_user["username"],
                "approved_at": now_iso,
            }
        },
    )

    return {
        "approval_id": approval_id,
        "status": new_status,
        "decided_by": current_user["username"],
        "reason": payload.reason,
        "note": "Advisory decision recorded. Any external remediation must be executed by authorized humans outside CyberMind.",
    }


@router.get("/incidents/similar")
async def find_similar_incidents(
    q: str = Query(..., min_length=3, max_length=300),
    top_k: int = Query(default=3, ge=1, le=10),
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    matches = search_similar_incidents(query_text=q, top_k=top_k)
    return {"query": q, "matches": matches}
