from collections import Counter
from typing import Any, Dict, List
from fastapi import APIRouter, Depends
from app.core.rbac import require_any_role
from app.db.mongo import get_db

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/overview")
async def get_dashboard_overview(
    current_user: Dict[str, Any] = Depends(require_any_role),
) -> Dict[str, Any]:
    db = get_db()

    total_logs = await db["security_logs"].count_documents({})
    total_detections = await db["detections"].count_documents({})
    high_or_critical = await db["detections"].count_documents(
        {"severity": {"$in": ["high", "critical"]}}
    )
    pending_approvals = await db["approvals"].count_documents({"status": "pending"})
    total_investigations = await db["investigations"].count_documents({})

    detections = await db["detections"].find({}, {"_id": 0, "severity": 1, "timestamp": 1, "risk_score": 1}).to_list(500)
    sev_counts = Counter(d.get("severity", "info") for d in detections)
    severity_chart = [
        {"severity": sev, "count": sev_counts.get(sev, 0)}
        for sev in ("critical", "high", "medium", "low", "info")
    ]

    hour_counts: Counter = Counter()
    for d in detections:
        ts = str(d.get("timestamp", ""))
        bucket = ts[11:13] + ":00" if len(ts) >= 13 else "00:00"
        hour_counts[bucket] += 1
    timeline = [
        {"time": hr, "detections": count}
        for hr, count in sorted(hour_counts.items())
    ]

    recent_incidents: List[Dict[str, Any]] = (
        await db["incident_reports"]
        .find({}, {"_id": 0, "report_id": 1, "title": 1, "severity": 1, "approval_status": 1, "created_at": 1, "data_label": 1})
        .sort("created_at", -1)
        .limit(5)
        .to_list(5)
    )

    agents = await db["agents"].find({}, {"_id": 0, "history": 0}).sort("name", 1).to_list(20)

    return {
        "kpis": {
            "total_logs": total_logs,
            "total_detections": total_detections,
            "high_or_critical": high_or_critical,
            "pending_approvals": pending_approvals,
            "total_investigations": total_investigations,
        },
        "severity_chart": severity_chart,
        "timeline": timeline,
        "recent_incidents": recent_incidents,
        "agents": agents,
    }
