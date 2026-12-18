"""Web user authentication (JWT)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import write_audit
from ..database import get_db
from ..deps import client_ip, get_current_user
from ..models import User, utcnow
from ..security import (
    create_access_token,
    hash_password,
    login_limiter,
    password_policy_error,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordChangeIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


def user_out(u: User) -> dict:
    return {
        "id": u.id, "username": u.username, "full_name": u.full_name, "email": u.email, "role": u.role,
        "must_change_password": u.must_change_password,
    }


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    key = f"{body.username.lower()}|{ip}"
    if login_limiter.blocked(key):
        write_audit(category="auth", action="login_blocked", username=body.username, method="POST",
                    path=request.url.path, status_code=429, client_ip=ip)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "로그인 시도가 너무 많습니다. 10분 후 다시 시도하세요.")
    user = db.scalar(select(User).where(User.username == body.username))
    if not user or not user.is_active or not verify_password(body.password, user.password_hash):
        login_limiter.fail(key)
        write_audit(category="auth", action="login_failed", username=body.username, method="POST",
                    path=request.url.path, status_code=401, client_ip=ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "아이디 또는 비밀번호가 올바르지 않습니다.")
    login_limiter.reset(key)
    user.last_login_at = utcnow()
    db.commit()
    write_audit(category="auth", action="login_success", username=user.username, role=user.role, method="POST",
                path=request.url.path, status_code=200, client_ip=ip)
    return {
        "access_token": create_access_token(user.id, user.username, user.role),
        "token_type": "bearer",
        "user": user_out(user),
    }


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return user_out(user)


@router.post("/change-password")
def change_password(body: PasswordChangeIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "현재 비밀번호가 올바르지 않습니다.")
    err = password_policy_error(body.new_password)
    if err:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, err)
    if body.new_password == body.current_password:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "이전과 다른 비밀번호를 사용하세요.")
    u = db.get(User, user.id)
    u.password_hash = hash_password(body.new_password)
    u.must_change_password = False
    db.commit()
    return {"ok": True}
