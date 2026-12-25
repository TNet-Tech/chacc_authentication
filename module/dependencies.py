"""
RBAC Dependencies for route protection.

- require_privileges: Require one or several privileges to access a route
- get_user_privileges: The current user's effective privileges
"""

from typing import List, Optional

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from chacc_authentication.module.auth import get_current_user, security
from chacc_authentication.module.context_factory import get_db, get_redis_client
from chacc_authentication.module.models import User
from chacc_authentication.module.services import get_rbac_service
from chacc_authentication.module.services.privilege_provider import has_privileges


def require_privileges(*privilege_names: str, require_all: bool = False):
    """
    Dependency factory for protecting routes by privilege: 401 when not signed in, 403 without the privilege.

    With several names any one of them is enough (OR); ``require_all=True`` asks for every one (AND).
    The ALL privilege grants access to all protected routes.

    Usage:
        @router.get("/users", dependencies=[Depends(require_privileges("READ_USERS"))])

    or, when the route needs the user:
        current_user: User = Depends(require_privileges("WRITE_USERS"))
    """

    async def _dependency(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)) -> User:
        return await has_privileges(credentials, list(privilege_names), require_all=require_all)

    return _dependency


async def get_user_privileges(
    current_user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> List[str]:
    """
    Dependency to get current user's effective privileges.

    Usage:
        @router.get("/my-permissions")
        async def get_my_permissions(privs: List[str] = Depends(get_user_privileges)):
            return {"privileges": privs}
    """
    redis_client = await get_redis_client()

    rbac = get_rbac_service(db, redis_client)

    return await rbac.get_user_privileges(current_user.id)
