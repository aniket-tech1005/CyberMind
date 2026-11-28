from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from app.core.audit import log_audit_event
from app.core.policy import check_policy
from app.core.rbac import require_admin, require_any_role
from app.db.mongo import get_db

router = APIRouter(prefix="/api/agents", tags=["Agent Management"])


class AgentToggleRequest(BaseModel):
    enabled: bool


@router.get("")
async def list_agents(current_user: Dict[str, Any] = Depends(require_any_role)) -> List[Dict[str, Any]]:
    db = get_db()
    return await db["agents"].find({}, {"_id": 0}).sort("name", 1).to_list(length=50)


@router.post("/{agent_name}/toggle")
async def toggle_agent(
    agent_name: str,
    payload: AgentToggleRequest,
    current_user: Dict[str, Any] = Depends(require_admin),
):
    db = get_db()
    policy = check_policy(
        user=current_user,
        agent=None,
        action="manage_agents",
        resource=agent_name,
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        agent=agent_name,
        action="manage_agents",
        resource=agent_name,
        decision="allow" if policy.allow else "deny",
        reason=policy.reason,
        metadata={"enabled": payload.enabled},
    )
    if not policy.allow:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=policy.reason)

    res = await db["agents"].update_one(
        {"name": agent_name},
        {"$set": {"enabled": payload.enabled, "status": "idle" if payload.enabled else "disabled"}},
    )
    if res.matched_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    return {"name": agent_name, "enabled": payload.enabled}
