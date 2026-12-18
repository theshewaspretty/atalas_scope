"""FastAPI dependencies: web user auth (JWT + RBAC) and agent auth (HMAC)."""
from __future__ import annotations

import hmac
import time

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .database import get_db
from .models import Agent, User
from .security import agent_signature, decode_access_token, decrypt, nonce_cache, sha256_hex

settings = get_settings()
_bearer = HTTPBearer(auto_error=False)

ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}


def get_current_user(
    cred: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if cred is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "인증이 필요합니다.")
    claims = decode_access_token(cred.credentials)
    if not claims:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "토큰이 유효하지 않거나 만료되었습니다.")
    user = db.get(User, int(claims["sub"]))
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "사용할 수 없는 계정입니다.")
    return user


def require_role(min_role: str):
    def _dep(user: User = Depends(get_current_user)) -> User:
        if ROLE_RANK.get(user.role, 0) < ROLE_RANK[min_role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "권한이 없습니다.")
        return user

    return _dep


require_viewer = require_role("viewer")
require_operator = require_role("operator")
require_admin = require_role("admin")


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def is_https(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    return request.headers.get("x-forwarded-proto", "").lower() == "https"


async def get_verified_agent(request: Request, db: Session = Depends(get_db)) -> Agent:
    """Authenticates an agent request and verifies payload integrity.

    Signature = HMAC-SHA256(secret, METHOD \\n PATH \\n TIMESTAMP \\n NONCE \\n SHA256(body)).
    The verified raw body is exposed as ``request.state.raw_body``.
    """
    if settings.require_https_for_agents and not is_https(request):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Agent 통신은 HTTPS(TLS)만 허용됩니다.")
    h = request.headers
    agent_uid, ts, nonce, sig = (
        h.get("x-agent-id"),
        h.get("x-agent-timestamp"),
        h.get("x-agent-nonce"),
        h.get("x-agent-signature"),
    )
    if not (agent_uid and ts and nonce and sig):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Agent 인증 헤더가 없습니다.")
    try:
        skew = abs(time.time() - int(ts))
    except ValueError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "잘못된 timestamp") from None
    if skew > settings.agent_clock_skew_sec:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "timestamp 허용 범위를 벗어났습니다(시간 동기화 확인).")

    agent = db.scalar(select(Agent).where(Agent.agent_uid == agent_uid))
    if not agent or agent.status != "active":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "등록되지 않았거나 폐기된 Agent입니다.")
    secret = decrypt(agent.secret_enc)
    if not secret:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Agent 자격 증명을 확인할 수 없습니다.")

    body = await request.body()
    if len(body) > settings.max_payload_mb * 1024 * 1024:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "payload가 너무 큽니다.")
    expected = agent_signature(secret, request.method, request.url.path, ts, nonce, sha256_hex(body))
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "서명 검증 실패(무결성 오류).")
    if not nonce_cache.check_and_store(f"{agent_uid}:{nonce}"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "재전송된 요청입니다(nonce 중복).")

    request.state.raw_body = body
    return agent
