import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from app.core.audit import log_audit_event
from app.core.policy import check_policy
from app.core.rbac import require_analyst_or_admin, require_any_role
from app.db.mongo import get_db
from app.models.schemas import DetectionResult, LogUploadResponse, SecurityLogRecord
from app.services.detector import analyze_logs
from app.services.log_validator import validate_and_parse_log_file

router = APIRouter(prefix="/api", tags=["Logs & Detection"])


@router.post("/logs/upload", response_model=LogUploadResponse)
async def upload_logs(
    file: UploadFile = File(...),
    is_demo: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(require_analyst_or_admin),
):
    db = get_db()
    filename = file.filename or "uploaded_logs"

    policy = check_policy(
        user=current_user,
        agent=None,
        action="upload_logs",
        resource=filename,
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        action="upload_logs",
        resource=filename,
        decision="allow" if policy.allow else "deny",
        reason=policy.reason,
    )
    if not policy.allow:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=policy.reason)

    df, clean_filename = await validate_and_parse_log_file(file)

    # Mark as DEMO DATA if explicitly requested or if notes/filename indicate demo sample
    demo_detected = (
        is_demo
        or "demo" in clean_filename.lower()
        or "sample" in clean_filename.lower()
        or df["notes"].str.contains("DEMO DATA", case=False, na=False).any()
    )
    data_label = "DEMO DATA" if demo_detected else "USER DATA"
    batch_id = f"batch_{uuid.uuid4().hex[:10]}"

    log_records, detections = analyze_logs(df, batch_id=batch_id, is_demo=demo_detected)

    await db["log_batches"].insert_one(
        {
            "batch_id": batch_id,
            "filename": clean_filename,
            "uploaded_by": current_user["username"],
            "uploaded_at": datetime.now(timezone.utc).isoformat(),
            "total_events": len(log_records),
            "detections_count": len(detections),
            "is_demo": demo_detected,
            "data_label": data_label,
        }
    )
    if log_records:
        await db["security_logs"].insert_many(log_records)
    if detections:
        await db["detections"].insert_many(detections)

    high_crit = sum(1 for d in detections if d["severity"] in {"high", "critical"})

    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        action="run_detection",
        resource=batch_id,
        decision="allow",
        reason=f"Processed {len(log_records)} events; generated {len(detections)} detections.",
        metadata={"filename": clean_filename, "data_label": data_label},
    )

    return LogUploadResponse(
        batch_id=batch_id,
        filename=clean_filename,
        total_events=len(log_records),
        detections_count=len(detections),
        high_or_critical_count=high_crit,
        data_label=data_label,
        summary=(
            f"Ingested {len(log_records)} events from {clean_filename} ({data_label}). "
            f"Flagged {len(detections)} suspicious events ({high_crit} high/critical)."
        ),
    )


@router.get("/logs", response_model=List[SecurityLogRecord])
async def list_security_logs(
    search: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    log_status: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    query: Dict[str, Any] = {}
    if event_type:
        query["event_type"] = event_type.strip().lower()
    if log_status:
        query["status"] = log_status.strip().lower()
    if search:
        pattern = {"$regex": search.strip(), "$options": "i"}
        query["$or"] = [
            {"source_ip": pattern},
            {"username": pattern},
            {"event_type": pattern},
            {"notes": pattern},
        ]

    cursor = db["security_logs"].find(query, {"_id": 0}).sort("timestamp", -1).limit(limit)
    return await cursor.to_list(length=limit)


@router.get("/detections", response_model=List[DetectionResult])
async def list_detections(
    search: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    min_risk: Optional[float] = Query(default=None, ge=0, le=100),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: Dict[str, Any] = Depends(require_any_role),
):
    db = get_db()
    query: Dict[str, Any] = {}
    if severity:
        query["severity"] = severity.strip().lower()
    if event_type:
        query["event_type"] = event_type.strip().lower()
    if min_risk is not None:
        query["risk_score"] = {"$gte": min_risk}
    if search:
        pattern = {"$regex": search.strip(), "$options": "i"}
        query["$or"] = [
            {"source_ip": pattern},
            {"username": pattern},
            {"evidence": pattern},
            {"explanation": pattern},
            {"rule_hits": pattern},
        ]

    cursor = db["detections"].find(query, {"_id": 0}).sort("risk_score", -1).limit(limit)
    return await cursor.to_list(length=limit)
