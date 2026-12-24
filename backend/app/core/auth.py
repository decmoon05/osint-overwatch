"""Authentication dependency for admin-only endpoints.

Provides a FastAPI dependency that verifies the X-Admin-Token header.
Use `Depends(require_admin)` on any endpoint that requires admin access.
"""

from fastapi import Depends, HTTPException, Request

from app.routers.auth import verify_admin_token


def require_admin(request: Request) -> None:
    """FastAPI dependency — raises 401 if the request lacks a valid admin token."""
    if not verify_admin_token(request):
        raise HTTPException(
            status_code=401,
            detail="관리자 인증이 필요합니다",
        )
