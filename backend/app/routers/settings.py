from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from app.config import get_settings
from app.core.audit import log_audit_event
from app.core.policy import check_policy
from app.core.rbac import require_admin
from app.db.mongo import get_db

router = APIRouter(prefix="/api/settings", tags=["Settings"])


class RuntimeSettingsUpdate(BaseModel):
    demo_mode: bool
    rate_limit_per_minute: int = Field(..., ge=10, le=1000)
    max_upload_mb: int = Field(..., ge=1, le=50)


@router.get("")
async def get_runtime_settings(
    current_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    settings = get_settings()
    db = get_db()
    override = await db["runtime_settings"].find_one({"_id": "global"})

    return {
        "app_name": settings.APP_NAME,
        "app_env": settings.APP_ENV,
        "demo_mode": override.get("demo_mode", settings.is_demo_mode) if override else settings.is_demo_mode,
        "rate_limit_per_minute": override.get("rate_limit_per_minute", settings.RATE_LIMIT_PER_MINUTE) if override else settings.RATE_LIMIT_PER_MINUTE,
        "max_upload_mb": override.get("max_upload_mb", settings.MAX_UPLOAD_MB) if override else settings.MAX_UPLOAD_MB,
        "gemini_key_configured": bool(settings.GEMINI_API_KEY.strip()),
        "threat_intel_key_configured": bool(settings.THREAT_INTEL_API_KEY.strip()),
    }


@router.post("")
async def update_runtime_settings(
    payload: RuntimeSettingsUpdate,
    current_user: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    db = get_db()
    policy = check_policy(
        user=current_user,
        agent=None,
        action="manage_settings",
        resource="runtime_settings",
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        action="manage_settings",
        resource="runtime_settings",
        decision="allow" if policy.allow else "deny",
        reason=policy.reason,
        metadata=payload.model_dump(),
    )
    if not policy.allow:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=policy.reason)

    await db["runtime_settings"].update_one(
        {"_id": "global"},
        {"$set": payload.model_dump()},
        upsert=True,
    )
    return await get_runtime_settings(current_user=current_user)
