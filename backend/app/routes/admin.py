import time
from collections import defaultdict

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.config import settings
from app.services.auth_service import create_admin_token, verify_password

router = APIRouter(prefix="/api/admin", tags=["Administration"])

_login_attempts: dict[str, list[float]] = defaultdict(list)


class AdminLogin(BaseModel):
    username: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=1024)


@router.post("/login")
def admin_login(payload: AdminLogin, request: Request):
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    attempts = [timestamp for timestamp in _login_attempts[ip] if now - timestamp < 900]
    _login_attempts[ip] = attempts
    if len(attempts) >= 5:
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.")

    if not settings.ADMIN_USERNAME or not settings.ADMIN_PASSWORD or not settings.ADMIN_SESSION_SECRET:
        raise HTTPException(status_code=503, detail="Administrator authentication is not configured.")
    if payload.username != settings.ADMIN_USERNAME or not verify_password(payload.password):
        attempts.append(now)
        _login_attempts[ip] = attempts
        raise HTTPException(status_code=401, detail="Invalid administrator credentials.")

    _login_attempts.pop(ip, None)
    return {
        "access_token": create_admin_token(settings.ADMIN_USERNAME),
        "token_type": "bearer",
        "expires_in": 28800,
    }
