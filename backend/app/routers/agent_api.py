"""Agent <-> central server API (collection channel).

All calls except ``/enroll`` are authenticated and integrity-protected with an
HMAC-SHA256 signature over method, path, timestamp, nonce and body hash.
The channel is strictly one-way (agent pushes inventory); the server never
sends commands to execute.
"""
from __future__ import annotations

import json
import logging
import uuid
import zlib

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import write_audit
from ..config import get_settings
from ..database import get_db
from ..deps import client_ip, get_verified_agent, is_https
from ..models import Agent, CollectionRun, EnrollmentToken, utcnow
from ..security import encrypt, enroll_limiter, new_agent_secret, sha256_hex
from ..services.agents import resolve_server
from ..services.ingest import ingest_inventory

log = logging.getLogger("infra.agent_api")
settings = get_settings()
router = APIRouter(prefix="/api/agent/v1", tags=["agent"])

HEARTBEAT_SEC = 300


class EnrollIn(BaseModel):
    enrollment_token: str = Field(min_length=10, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    os_family: str | None = Field(default=None, max_length=16)
    agent_version: str | None = Field(default=None, max_length=32)


class HeartbeatIn(BaseModel):
    agent_version: str | None = Field(default=None, max_length=32)
    heartbeat_sec: int | None = Field(default=None, ge=10, le=86400)
    last_error: str | None = Field(default=None, max_length=1000)


def _config(agent: Agent) -> dict:
    return {
        "collect_interval_sec": agent.collect_interval_sec,
        "heartbeat_sec": HEARTBEAT_SEC,
        "server_time": utcnow().isoformat() + "Z",
    }


@router.post("/enroll")
def enroll(body: EnrollIn, request: Request, db: Session = Depends(get_db)):
    if settings.require_https_for_agents and not is_https(request):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Agent 통신은 HTTPS(TLS)만 허용됩니다.")
    ip = client_ip(request) or "?"
    if enroll_limiter.blocked(ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "등록 시도가 너무 많습니다.")
    token = db.scalar(
        select(EnrollmentToken).where(EnrollmentToken.token_hash == sha256_hex(body.enrollment_token.encode()))
    )
    now = utcnow()
    reason = None
    if token is None:
        reason = "unknown token"
    elif token.revoked:
        reason = "revoked token"
    elif token.expires_at and token.expires_at < now:
        reason = "expired token"
    elif token.max_uses is not None and token.used_count >= token.max_uses:
        reason = "token use limit reached"
    if reason:
        enroll_limiter.fail(ip)
        write_audit(category="agent", action="enroll_rejected", method="POST", path=request.url.path,
                    status_code=401, client_ip=ip, detail={"hostname": body.hostname, "reason": reason})
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "등록 토큰이 유효하지 않습니다.")

    secret = new_agent_secret()
    agent = Agent(
        agent_uid=str(uuid.uuid4()),
        environment_id=token.environment_id,
        hostname=body.hostname,
        secret_enc=encrypt(secret),
        version=body.agent_version,
        os_family=(body.os_family or "").lower() or None,
        collect_interval_sec=settings.agent_default_interval_sec,
        last_ip=ip,
    )
    token.used_count += 1
    db.add(agent)
    db.commit()
    write_audit(category="agent", action="enroll", method="POST", path=request.url.path, status_code=200,
                client_ip=ip, detail={"agent_uid": agent.agent_uid, "hostname": body.hostname, "token": token.name})
    return {"agent_id": agent.agent_uid, "secret": secret, **_config(agent)}


@router.post("/heartbeat")
def heartbeat(body: HeartbeatIn, request: Request, agent: Agent = Depends(get_verified_agent),
              db: Session = Depends(get_db)):
    agent.last_seen_at = utcnow()
    agent.health = "online"
    agent.last_ip = client_ip(request)
    if body.agent_version:
        agent.version = body.agent_version
    if body.heartbeat_sec:
        agent.heartbeat_sec = body.heartbeat_sec
    if body.last_error is not None:
        agent.last_error = body.last_error or None
    db.commit()
    return _config(agent)


@router.get("/config")
def config(agent: Agent = Depends(get_verified_agent)):
    return _config(agent)


def _decode_body(request: Request) -> dict:
    raw: bytes = request.state.raw_body
    if request.headers.get("content-encoding", "").lower() == "gzip":
        limit = settings.max_payload_mb * 1024 * 1024 * 8
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            data = d.decompress(raw, limit)
        except zlib.error:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "gzip 본문을 해제할 수 없습니다.") from None
        if d.unconsumed_tail:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "압축 해제 크기가 한도를 초과했습니다.")
    else:
        data = raw
    try:
        payload = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "JSON 본문이 올바르지 않습니다.") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("system"), dict):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "inventory payload 형식이 올바르지 않습니다.")
    return payload


@router.post("/inventory")
def inventory(request: Request, agent: Agent = Depends(get_verified_agent), db: Session = Depends(get_db)):
    payload = _decode_body(request)
    raw: bytes = request.state.raw_body
    digest = sha256_hex(raw)
    now = utcnow()
    agent_id = agent.id
    try:
        server = resolve_server(db, agent, payload)
        run = ingest_inventory(
            db, server, agent, payload, payload_sha256=digest, payload_bytes=len(raw), integrity_verified=True,
        )
        agent.last_seen_at = agent.last_collect_at = now
        agent.health = "online"
        agent.last_ip = client_ip(request)
        agent.hostname = server.hostname
        agent.os_family = server.os_family or agent.os_family
        if payload.get("agent_version"):
            agent.version = str(payload["agent_version"])[:32]
        if run.errors:
            agent.last_error = "; ".join(f"{e.get('section')}: {e.get('message')}" for e in run.errors[:5])[:1000]
        elif not (agent.last_error or "").startswith("동일한 machine-id"):
            agent.last_error = None
        db.commit()
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        log.exception("inventory ingest failed for agent %s", agent_id)
        a = db.get(Agent, agent_id)
        a.last_seen_at = now
        a.last_error = f"수집 데이터 처리 실패: {type(exc).__name__}"
        db.add(CollectionRun(agent_id=agent_id, server_id=a.server_id, status="failed", payload_sha256=digest,
                             payload_bytes=len(raw), integrity_verified=True,
                             errors=[{"section": "ingest", "message": f"{type(exc).__name__}: {str(exc)[:300]}"}]))
        db.commit()
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "수집 데이터 처리 중 오류가 발생했습니다.") from None
    return {
        "run_id": run.id, "status": run.status, "server_id": server.id, "baseline": run.is_baseline,
        "changes": run.changes_count, "sections": run.section_counts, **_config(agent),
    }
