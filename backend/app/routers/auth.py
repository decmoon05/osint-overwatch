"""2-tier access control: viewer (no password) / admin (password required).

Viewer mode: dashboard, threats list, assets list, docs — read-only.
Admin mode: collector execution, threat management, reports, settings — full access.
"""

import hashlib
import secrets
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.config import settings

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# Simple token store (in-memory, cleared on restart)
_active_tokens: dict[str, float] = {}  # token -> expiry timestamp
_TOKEN_TTL = 86400  # 24 hours


class LoginRequest(BaseModel):
    password: str


class LoginResponse(BaseModel):
    success: bool
    token: str | None = None
    message: str = ""


class AuthStatus(BaseModel):
    authenticated: bool
    mode: str  # "viewer" or "admin"


def _generate_token() -> str:
    return secrets.token_hex(32)


def _cleanup_expired():
    """Remove expired tokens."""
    now = time.time()
    expired = [t for t, exp in _active_tokens.items() if now > exp]
    for t in expired:
        del _active_tokens[t]


def verify_admin_token(request: Request) -> bool:
    """Check if request has a valid admin token."""
    _cleanup_expired()
    auth_header = request.headers.get("X-Admin-Token", "")
    if not auth_header:
        return False
    return auth_header in _active_tokens and time.time() < _active_tokens[auth_header]


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest):
    """Authenticate with admin password. Returns a session token."""
    # Constant-time comparison to prevent timing attacks
    if not secrets.compare_digest(body.password, settings.admin_password):
        raise HTTPException(status_code=401, detail="잘못된 비밀번호입니다")

    token = _generate_token()
    _active_tokens[token] = time.time() + _TOKEN_TTL

    return LoginResponse(
        success=True,
        token=token,
        message="관리자 인증 성공",
    )


@router.post("/logout")
async def logout(request: Request):
    """Invalidate admin token."""
    token = request.headers.get("X-Admin-Token", "")
    if token in _active_tokens:
        del _active_tokens[token]
    return {"success": True}


@router.get("/status", response_model=AuthStatus)
async def auth_status(request: Request):
    """Check current authentication status."""
    is_admin = verify_admin_token(request)
    return AuthStatus(
        authenticated=is_admin,
        mode="admin" if is_admin else "viewer",
    )
