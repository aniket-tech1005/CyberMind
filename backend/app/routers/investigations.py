import asyncio
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from app.agents.graph import build_graph_visualization, investigation_graph
from app.core.audit import log_audit_event
from app.core.policy import check_policy
from app.core.rbac import require_analyst_or_admin, require_any_role
from app.db.mongo import get_db

router = APIRouter(prefix="/api/investigations", tags=["AI Investigations"])


class InvestigationCreateRequest(BaseModel):
    request: str = Field(..., min_length=5, max_length=500)
    batch_id: Optional[str] = None


async def _execute_investigation_task(investigation_id: str, initial_state: Dict[str, Any]) -> None:
    db = get_db()
    try:
        final_state: Dict[str, Any] = dict(initial_state)
        async for step_update in investigation_graph.astream(initial_state, stream_mode="updates"):
            for node_name, update in step_update.items():
                if isinstance(update, dict):
                    for k, v in update.items():
                        if k == "agent_records":
                            merged = dict(final_state.get("agent_records", {}))
                            merged.update(v)
                            final_state["agent_records"] = merged
                        elif k == "execution_trace":
                            final_state["execution_trace"] = final_state.get("execution_trace", []) + v
                        else:
                            final_state[k] = v

                    await db["investigations"].update_one(
                        {"investigation_id": investigation_id},
                        {
                            "$set": {
                                "plan": final_state.get("plan", []),
                                "current_node": final_state.get("current_node", node_name),
                                "retry_count": final_state.get("retry_count", 0),
                                "finding": final_state.get("finding", {}),
                                "verification": final_state.get("verification", {}),
                                "ethics_decision": final_state.get("ethics_decision", {}),
                                "report_id": final_state.get("report_id", ""),
                                "approval_id": final_state.get("approval_id", ""),
                                "agent_records": final_state.get("agent_records", {}),
                                "execution_trace": final_state.get("execution_trace", []),
                                "status": final_state.get("status", "running"),
                            }
                        },
                    )

        await db["investigations"].update_one(
            {"investigation_id": investigation_id},
            {
                "$set": {
                    "status": "completed",
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
            },
        )
    except Exception as exc:
        await db["investigations"].update_one(
            {"investigation_id": investigation_id},
            {"$set": {"status": "failed", "error": str(exc)}},
        )


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def submit_investigation(
    payload: InvestigationCreateRequest,
    current_user: Dict[str, Any] = Depends(require_analyst_or_admin),
):
    db = get_db()
    investigation_id = f"inv_{uuid.uuid4().hex[:10]}"

    policy = check_policy(
        user=current_user,
        agent="orchestrator",
        action="run_investigation",
        resource=payload.batch_id or "latest_logs",
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        agent="orchestrator",
        action="run_investigation",
        resource=investigation_id,
        decision="allow" if policy.allow else "deny",
        reason=policy.reason,
    )
    if not policy.allow:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=policy.reason)

    log_query: Dict[str, Any] = {"batch_id": payload.batch_id} if payload.batch_id else {}
    logs = await db["security_logs"].find(log_query, {"_id": 0}).sort("timestamp", -1).limit(100).to_list(100)
    detections = await db["detections"].find(log_query, {"_id": 0}).sort("risk_score", -1).limit(50).to_list(50)

    is_demo = any(d.get("is_demo", False) for d in detections) or any(l.get("is_demo", False) for l in logs)
    data_label = "DEMO DATA" if is_demo else "USER DATA"
    batch_id = payload.batch_id or (logs[0]["batch_id"] if logs else "none")
    now_iso = datetime.now(timezone.utc).isoformat()

    initial_state: Dict[str, Any] = {
        "investigation_id": investigation_id,
        "request": payload.request,
        "batch_id": batch_id,
        "requested_by": current_user["username"],
        "requested_by_role": current_user["role"],
        "is_demo": is_demo,
        "data_label": data_label,
        "plan": [],
        "logs": logs,
        "detections": detections,
        "detection_summary": {},
        "log_timeline": {},
        "threat_intel": {},
        "finding": {},
        "verification": {},
        "retry_count": 0,
        "evidence_sufficient": False,
        "ethics_decision": {},
        "report_id": "",
        "approval_id": "",
        "agent_records": {},
        "execution_trace": [],
        "current_node": "orchestrator",
        "status": "running",
    }

    await db["investigations"].insert_one(
        {
            "investigation_id": investigation_id,
            "request": payload.request,
            "batch_id": batch_id,
            "requested_by": current_user["username"],
            "created_at": now_iso,
            "status": "running",
            "current_node": "orchestrator",
            "retry_count": 0,
            "plan": [],
            "finding": {},
            "verification": {},
            "ethics_decision": {},
            "report_id": "",
            "approval_id": "",
            "agent_records": {},
            "execution_trace": [],
            "is_demo": is_demo,
            "data_label": data_label,
        }
    )

    asyncio.create_task(_execute_investigation_task(investigation_id, initial_state))

    return {
        "investigation_id": investigation_id,
        "status": "running",
        "data_label": data_label,
        "message": "Multi-agent investigation started.",
    }


@router.get("")
async def list_investigations(
    limit: int = Query(default=25, ge=1, le=100),
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    cursor = (
        db["investigations"]
        .find({}, {"_id": 0, "logs": 0})
        .sort("created_at", -1)
        .limit(limit)
    )
    return await cursor.to_list(length=limit)


@router.get("/{investigation_id}")
async def get_investigation_detail(
    investigation_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    doc = await db["investigations"].find_one({"investigation_id": investigation_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return doc


@router.get("/{investigation_id}/plan")
async def get_investigation_plan(
    investigation_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    doc = await db["investigations"].find_one(
        {"investigation_id": investigation_id},
        {"_id": 0, "investigation_id": 1, "plan": 1, "status": 1},
    )
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return doc


@router.get("/{investigation_id}/progress")
async def get_investigation_progress(
    investigation_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    doc = await db["investigations"].find_one(
        {"investigation_id": investigation_id},
        {
            "_id": 0,
            "investigation_id": 1,
            "status": 1,
            "current_node": 1,
            "retry_count": 1,
            "execution_trace": 1,
            "report_id": 1,
            "approval_id": 1,
        },
    )
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return doc


@router.get("/{investigation_id}/stream")
async def stream_investigation_progress(
    investigation_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    doc = await db["investigations"].find_one({"investigation_id": investigation_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")

    async def event_generator():
        for _ in range(60):
            cur = await db["investigations"].find_one(
                {"investigation_id": investigation_id},
                {
                    "_id": 0,
                    "investigation_id": 1,
                    "status": 1,
                    "current_node": 1,
                    "retry_count": 1,
                    "execution_trace": 1,
                },
            )
            if not cur:
                break
            yield f"data: {json.dumps(cur)}\n\n"
            if cur.get("status") in {"completed", "failed"}:
                break
            await asyncio.sleep(0.5)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.get("/{investigation_id}/agents")
async def get_per_agent_outputs(
    investigation_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    doc = await db["investigations"].find_one(
        {"investigation_id": investigation_id},
        {"_id": 0, "investigation_id": 1, "agent_records": 1},
    )
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return doc


@router.get("/{investigation_id}/graph")
async def get_investigation_graph(
    investigation_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    doc = await db["investigations"].find_one({"investigation_id": investigation_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return build_graph_visualization(doc)
