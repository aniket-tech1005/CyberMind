import io
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from app.core.audit import log_audit_event
from app.core.policy import check_policy
from app.core.rbac import require_analyst_or_admin, require_any_role
from app.db.mongo import get_db
from app.services.pdf_export import generate_incident_pdf

router = APIRouter(prefix="/api/reports", tags=["Incident Reports"])


class GenerateReportRequest(BaseModel):
    investigation_id: str = Field(..., min_length=5, max_length=64)


def _extract_agent_trail(inv_doc: Dict[str, Any] | None) -> List[Dict[str, Any]]:
    if not inv_doc:
        return []
    agent_records = inv_doc.get("agent_records", {})
    trail: List[Dict[str, Any]] = []
    for name, rec in agent_records.items():
        hist = rec.get("execution_history", [])
        last_dur = hist[-1].get("duration_ms", 0) if hist else 0
        trail.append(
            {
                "name": name,
                "status": rec.get("status", "completed"),
                "duration_ms": last_dur,
                "assigned_task": rec.get("assigned_task", ""),
            }
        )
    return trail


@router.get("")
async def list_reports(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: Dict[str, Any] = Depends(require_any_role),
) -> List[Dict[str, Any]]:
    db = get_db()
    cursor = db["incident_reports"].find({}, {"_id": 0}).sort("created_at", -1).limit(limit)
    return await cursor.to_list(length=limit)


@router.get("/{report_id}")
async def get_report_detail(
    report_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
) -> Dict[str, Any]:
    db = get_db()
    report = await db["incident_reports"].find_one({"report_id": report_id}, {"_id": 0})
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    inv_doc = await db["investigations"].find_one(
        {"investigation_id": report.get("investigation_id")},
        {"_id": 0, "agent_records": 1},
    )
    report["agent_trail"] = _extract_agent_trail(inv_doc)
    return report


@router.post("/generate", status_code=status.HTTP_201_CREATED)
async def generate_report(
    payload: GenerateReportRequest,
    current_user: Dict[str, Any] = Depends(require_analyst_or_admin),
) -> Dict[str, Any]:
    db = get_db()
    policy = check_policy(
        user=current_user,
        agent=None,
        action="export_report",
        resource=payload.investigation_id,
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        action="generate_report",
        resource=payload.investigation_id,
        decision="allow" if policy.allow else "deny",
        reason=policy.reason,
    )
    if not policy.allow:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=policy.reason)

    inv_doc = await db["investigations"].find_one(
        {"investigation_id": payload.investigation_id},
        {"_id": 0},
    )
    if not inv_doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")

    report_id = f"rep_{uuid.uuid4().hex[:10]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    report_doc = {
        "report_id": report_id,
        "investigation_id": inv_doc["investigation_id"],
        "batch_id": inv_doc.get("batch_id", ""),
        "title": f"CyberMind Incident Report: {inv_doc.get('request', '')[:80]}",
        "created_by": current_user["username"],
        "created_at": now_iso,
        "severity": "high" if inv_doc.get("finding", {}).get("confidence_level") == "high" else "medium",
        "finding": inv_doc.get("finding", {}),
        "threat_intel": inv_doc.get("agent_records", {}).get("threat_intelligence", {}).get("output", {}),
        "log_timeline": inv_doc.get("agent_records", {}).get("log_analysis", {}).get("output", {}),
        "approval_status": "pending",
        "is_demo": inv_doc.get("is_demo", False),
        "data_label": inv_doc.get("data_label", "USER DATA"),
    }
    await db["incident_reports"].insert_one(report_doc)
    report_doc.pop("_id", None)
    report_doc["agent_trail"] = _extract_agent_trail(inv_doc)
    return report_doc


@router.get("/{report_id}/pdf")
async def export_report_pdf(
    report_id: str,
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    policy = check_policy(
        user=current_user,
        agent=None,
        action="export_report",
        resource=report_id,
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        action="export_report",
        resource=report_id,
        decision="allow" if policy.allow else "deny",
        reason=policy.reason,
    )
    if not policy.allow:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=policy.reason)

    report = await db["incident_reports"].find_one({"report_id": report_id}, {"_id": 0})
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    inv_doc = await db["investigations"].find_one(
        {"investigation_id": report.get("investigation_id")},
        {"_id": 0, "agent_records": 1},
    )
    agent_trail = _extract_agent_trail(inv_doc)
    pdf_bytes = generate_incident_pdf(report=report, agent_trail=agent_trail)

    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report_id}.pdf"'},
    )
