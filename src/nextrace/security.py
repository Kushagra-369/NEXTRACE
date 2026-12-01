import os
import secrets

from fastapi import Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

security = HTTPBasic(auto_error=False)


def require_admin(
    credentials: HTTPBasicCredentials | None = Depends(security),
):
    username = os.getenv("NEXTRACE_ADMIN_USERNAME")
    password = os.getenv("NEXTRACE_ADMIN_PASSWORD")

    if not username or not password:
        raise HTTPException(
            status_code=503,
            detail="Admin authentication is not configured",
        )

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Admin authentication required",
            headers={"WWW-Authenticate": "Basic"},
        )

    valid_user = secrets.compare_digest(credentials.username, username)
    valid_password = secrets.compare_digest(credentials.password, password)

    if not (valid_user and valid_password):
        raise HTTPException(
            status_code=401,
            detail="Invalid admin credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    return credentials.username
