from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, status
from app.core.audit import log_audit_event
from app.core.policy import check_policy
from app.core.rbac import get_current_user
from app.core.security import create_access_token, verify_password
from app.db.mongo import get_db
from app.models.schemas import (
    LoginRequest,
    PolicyCheckRequest,
    PolicyCheckResult,
    TokenResponse,
    UserPublic,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
async def login(payload: LoginRequest):
    db = get_db()
    user = await db["users"].find_one({"username": payload.username})

    if not user or not verify_password(payload.password, user.get("hashed_password", "")):
        await log_audit_event(
            db=db,
            actor_id=payload.username,
            actor_role="anonymous",
            action="login",
            resource="auth_session",
            decision="deny",
            reason="Invalid username or password.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if not user.get("is_active", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    token = create_access_token({"sub": user["username"], "role": user["role"]})
    await log_audit_event(
        db=db,
        actor_id=user["username"],
        actor_role=user["role"],
        action="login",
        resource="auth_session",
        decision="allow",
        reason="User authenticated successfully.",
    )

    return TokenResponse(
        access_token=token,
        user=UserPublic(
            id=str(user["_id"]),
            username=user["username"],
            email=user["email"],
            role=user["role"],
            is_active=user["is_active"],
            is_demo=user.get("is_demo", False),
        ),
    )


@router.get("/me", response_model=UserPublic)
async def get_me(current_user: Dict[str, Any] = Depends(get_current_user)):
    return UserPublic(
        id=current_user["id"],
        username=current_user["username"],
        email=current_user["email"],
        role=current_user["role"],
        is_active=current_user["is_active"],
        is_demo=current_user.get("is_demo", False),
    )


@router.post("/policy-check", response_model=PolicyCheckResult)
async def evaluate_policy(
    payload: PolicyCheckRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    db = get_db()
    result = check_policy(
        user=current_user,
        agent=payload.agent,
        action=payload.action,
        resource=payload.resource,
    )
    await log_audit_event(
        db=db,
        actor_id=current_user["username"],
        actor_role=current_user["role"],
        agent=payload.agent,
        action=result.action,
        resource=result.resource,
        decision="allow" if result.allow else "deny",
        reason=result.reason,
    )
    return result
