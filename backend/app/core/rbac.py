from typing import Callable, Dict, Any
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from app.core.security import decode_access_token
from app.db.mongo import get_db
from app.models.schemas import Role

bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> Dict[str, Any]:
    """Authenticate request via Bearer JWT and return the active user document."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(credentials.credentials)
    username = payload.get("sub")
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        )

    db = get_db()
    user = await db["users"].find_one({"username": username})
    if not user or not user.get("is_active", False):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or unavailable.",
        )

    user["id"] = str(user["_id"])
    return user


def require_roles(*allowed_roles: Role) -> Callable:
    """FastAPI dependency enforcing role-based access control."""
    allowed_values = {r.value if isinstance(r, Role) else str(r) for r in allowed_roles}

    async def _role_guard(
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        if current_user.get("role") not in allowed_values:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            )
        return current_user

    return _role_guard


require_admin = require_roles(Role.ADMIN)
require_analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)
require_any_role = require_roles(Role.ADMIN, Role.ANALYST, Role.VIEWER)
